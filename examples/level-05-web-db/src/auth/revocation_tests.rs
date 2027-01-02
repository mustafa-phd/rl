use super::*;

#[test]
fn empty_and_saturated_fast_paths_bypass_rwlock_read() {
    let list = RevocationList::try_with_max_entries(1).unwrap();

    // Hold the write lock exclusively while checking the empty fast path on another thread.
    {
        let _write_guard = list.write_state().unwrap();
        std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                assert!(list.is_empty());
                assert_eq!(list.len(), 0);
                assert!(!list.is_saturated());
                assert_eq!(list.is_revoked("jti-1"), Ok(false));
                assert_eq!(list.is_revoked_at("jti-1", 1_000), Ok(false));
            });
            handle
                .join()
                .expect("empty fast path must not block on RwLock");
        });
    }

    // Fill capacity and trigger fail-closed saturation.
    list.revoke_until("jti-1", 1_000).unwrap();
    list.revoke_until("jti-2", 1_100).unwrap();
    assert!(list.is_saturated());

    // Hold the write lock exclusively while checking the saturated fast path on another thread.
    {
        let _write_guard = list.write_state().unwrap();
        std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                assert!(list.is_saturated());
                assert_eq!(list.is_revoked("jti-unseen"), Ok(true));
                assert_eq!(list.is_revoked_at("jti-unseen", 500), Ok(true));
            });
            handle
                .join()
                .expect("saturated fast path must not block on RwLock");
        });
    }
}

#[test]
fn revocation_list_blinds_jti_keys_and_redacts_debug() {
    let list = RevocationList::try_with_max_entries(4).unwrap();
    list.revoke_until("jti-secret-blinded-1", 1_500).unwrap();

    assert_eq!(list.is_revoked("jti-secret-blinded-1"), Ok(true));
    assert_eq!(list.is_revoked_at("jti-secret-blinded-1", 1_500), Ok(true));

    let rendered = format!("{list:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("jti-secret-blinded-1"));
}

#[test]
fn prune_expired_restores_empty_fast_path_when_not_saturated() {
    let list = RevocationList::try_with_max_entries(4).unwrap();
    list.revoke_until("jti-temp", 1_000).unwrap();
    assert_eq!(list.len(), 1);
    assert!(!list.is_empty());

    assert_eq!(
        list.prune_expired(1_000 + DEFAULT_JWT_MAX_LEEWAY_SECS),
        Ok(1)
    );
    assert_eq!(list.len(), 0);
    assert!(list.is_empty());

    let _write_guard = list.write_state().unwrap();
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            assert_eq!(list.is_revoked_at("jti-temp", 2_000), Ok(false));
        });
        handle
            .join()
            .expect("pruned-to-empty list must re-enable lock-free fast path");
    });
}

#[test]
fn revoke_until_at_and_revoke_at_prune_expired_entries_before_saturating() {
    let list = RevocationList::try_with_max_entries(2).unwrap();
    let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

    // Churn through 20 expiring revocations across capacity=2 without ever saturating.
    for i in 0..20u64 {
        let exp = 1_000 + i * 100;
        let now = exp; // previous entries with exp <= now - leeway have expired
        list.revoke_until_at(format!("jti-churn-{i}"), exp, now)
            .unwrap();
        assert!(
            !list.is_saturated(),
            "churn iteration {i} must prune expired entries instead of saturating"
        );
        assert_eq!(list.is_revoked_at(&format!("jti-churn-{i}"), exp), Ok(true));
    }

    // Fill both slots with expiring entries, then insert a permanent entry after they expire.
    let list2 = RevocationList::try_with_max_entries(2).unwrap();
    list2.revoke_until_at("tmp-1", 2_000, 1_900).unwrap();
    list2.revoke_until_at("tmp-2", 2_010, 1_900).unwrap();
    list2.revoke_at("perm-1", 2_010 + leeway).unwrap();
    assert!(!list2.is_saturated());
    assert_eq!(list2.is_revoked("perm-1"), Ok(true));
    assert_eq!(list2.is_revoked_at("tmp-1", 2_010 + leeway), Ok(false));
}

#[test]
fn temporary_saturation_fails_closed_until_watermark_and_recovers_on_prune() {
    let list = RevocationList::try_with_max_entries(1).unwrap();
    let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

    list.revoke_until_at("jti-1", 1_000, 900).unwrap();
    // Live entry occupies capacity; jti-2 cannot fit -> temporary saturation until 1_200 + leeway.
    list.revoke_until_at("jti-2", 1_200, 950).unwrap();
    assert!(list.is_saturated());
    assert_eq!(list.is_revoked("jti-unseen"), Ok(true));
    assert_eq!(list.is_revoked_at("jti-unseen", 950), Ok(true));

    // Pruning after jti-1 expires but before jti-2's retain watermark must remain fail-closed.
    let watermark = 1_200 + leeway;
    assert_eq!(list.prune_expired(watermark - 1), Ok(1));
    assert!(list.is_saturated());
    assert_eq!(list.is_revoked_at("jti-unseen", watermark - 1), Ok(true));

    // Once now_unix reaches saturated_until_unix, prune_expired clears temporary saturation.
    assert_eq!(list.prune_expired(watermark), Ok(0));
    assert!(!list.is_saturated());
    assert_eq!(list.is_revoked("jti-unseen"), Ok(false));
    assert_eq!(list.is_revoked_at("jti-unseen", watermark), Ok(false));
}

#[test]
fn permanent_saturation_never_clears_after_prune() {
    let list = RevocationList::try_with_max_entries(1).unwrap();
    list.revoke_until_at("jti-live", 1_000, 900).unwrap();
    // Live entry cannot be pruned at 950 -> permanent revocation dropped -> permanent saturation.
    list.revoke_at("jti-perm-dropped", 950).unwrap();
    assert!(list.is_saturated());

    assert_eq!(list.prune_expired(u64::MAX), Ok(1));
    assert!(list.is_saturated());
    assert_eq!(list.is_revoked("jti-unseen"), Ok(true));
    assert_eq!(list.is_revoked_at("jti-unseen", u64::MAX), Ok(true));
}

#[test]
fn revocation_list_implements_zeroize_on_drop() {
    rl_test_utils::assert_zeroize_on_drop::<RevocationList>();
}

#[test]
fn expired_jti_revocation_is_ignored_without_consuming_capacity_or_saturating() {
    let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

    // 1) Empty store: expired jti consumes zero slots.
    let empty = RevocationList::try_with_max_entries(2).unwrap();
    empty
        .revoke_until_at("jti-expired-exact", 1_000, 1_000 + leeway)
        .unwrap();
    empty
        .revoke_until_at("jti-expired-past", 900, 1_000 + leeway)
        .unwrap();
    assert!(empty.is_empty());
    assert!(!empty.is_saturated());
    assert_eq!(empty.is_revoked("jti-expired-exact"), Ok(false));

    // 2) Full store: expired jti must NOT set SATURATED_BIT or block valid tokens.
    let full = RevocationList::try_with_max_entries(1).unwrap();
    full.revoke_until_at("jti-live", 2_000, 1_000).unwrap();
    assert_eq!(full.len(), 1);
    full.revoke_until_at("jti-expired", 1_000, 1_000 + leeway)
        .unwrap();
    assert!(!full.is_saturated());
    assert_eq!(full.len(), 1);
    assert_eq!(
        full.is_revoked_at("jti-valid-other", 1_000 + leeway),
        Ok(false)
    );

    // 3) Zero-capacity store: expired jti is a no-op, while live jti still saturates.
    let zero = RevocationList::try_with_max_entries(0).unwrap();
    zero.revoke_until_at("jti-expired", 500, 500 + leeway)
        .unwrap();
    assert!(!zero.is_saturated());
    zero.revoke_until_at("jti-live", 2_000, 1_000).unwrap();
    assert!(zero.is_saturated());
}

#[test]
fn temporary_saturation_recovers_via_revoke_until_at_and_revoke_at() {
    let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

    // Recovery via revoke_until_at on a full store and on an occupied entry.
    let list = RevocationList::try_with_max_entries(1).unwrap();
    list.revoke_until_at("jti-1", 1_000, 900).unwrap();
    list.revoke_until_at("jti-dropped", 1_200, 950).unwrap();
    assert!(list.is_saturated());

    // Re-revoking existing jti-1 after watermark clears temporary saturation and syncs fast_state.
    let watermark = 1_200 + leeway;
    list.revoke_until_at("jti-1", 2_000, watermark).unwrap();
    assert!(!list.is_saturated());
    assert_eq!(list.is_revoked_at("jti-unrelated", watermark), Ok(false));
    assert_eq!(list.is_revoked_at("jti-1", watermark), Ok(true));

    // Recovery via revoke_at after watermark on a non-full store.
    let list2 = RevocationList::try_with_max_entries(1).unwrap();
    list2.revoke_until_at("tmp-1", 1_000, 900).unwrap();
    list2.revoke_until_at("tmp-dropped", 1_200, 950).unwrap();
    assert!(list2.is_saturated());
    assert_eq!(list2.prune_expired(1_000 + leeway), Ok(1));
    assert_eq!(list2.len(), 0);
    assert!(list2.is_saturated());
    list2.revoke_at("perm-1", watermark).unwrap();
    assert!(!list2.is_saturated());
    assert_eq!(list2.is_revoked("perm-1"), Ok(true));
    assert_eq!(list2.is_revoked("other-valid"), Ok(false));
}

#[test]
fn clock_rollback_stays_fail_closed_for_saturation_and_denylist_entries() {
    let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;
    let list = RevocationList::try_with_max_entries(1).unwrap();

    // Fill capacity with jti-1 (retain until 1_000 + leeway) and saturate temporarily via jti-2 (1_200 + leeway).
    list.revoke_until_at("jti-1", 1_000, 900).unwrap();
    list.revoke_until_at("jti-2", 1_200, 950).unwrap();
    assert!(list.is_saturated());

    // Advance time to 1_100 (prunes jti-1, still saturated until 1_200 + leeway).
    assert_eq!(list.prune_expired(1_100), Ok(1));
    assert!(list.is_saturated());

    // Step wall clock backward to 800: temporary saturation must remain active.
    assert_eq!(list.prune_expired(800), Ok(0));
    assert!(list.is_saturated());
    assert_eq!(list.is_revoked_at("jti-1", 800), Ok(true));
    assert_eq!(list.is_revoked_at("jti-2", 800), Ok(true));

    // Only forward time reaching 1_200 + leeway clears temporary saturation.
    let saturation_deadline = 1_200 + leeway;
    assert_eq!(list.prune_expired(saturation_deadline - 1), Ok(0));
    assert!(list.is_saturated());
    assert_eq!(list.prune_expired(saturation_deadline), Ok(0));
    assert!(!list.is_saturated());

    // After time reached saturation_deadline, stepping wall clock backward to 900 and revoking
    // a token with exp = 1_000 (live at now = 900) MUST insert it (fail-closed denylist).
    list.revoke_until_at("jti-old-rollback", 1_000, 900)
        .unwrap();
    assert_eq!(list.len(), 1);
    assert!(!list.is_saturated());
    assert_eq!(list.is_revoked_at("jti-old-rollback", 900), Ok(true));

    // Pre-existing revocation stays rejected when clock steps backward after observing a higher timestamp.
    let list2 = RevocationList::try_with_max_entries(4).unwrap();
    list2.revoke_until_at("jti-live", 1_500, 1_000).unwrap();
    // Another call observes a higher timestamp beyond 1_500 + leeway without pruning jti-live.
    list2.revoke_until_at("jti-later", 2_000, 1_600).unwrap();
    assert_eq!(list2.is_revoked_at("jti-live", 1_400), Ok(true));
    assert_eq!(list2.prune_expired(1_500 + leeway), Ok(1));
    assert_eq!(list2.is_revoked_at("jti-live", 1_400), Ok(false));
}

#[test]
fn verify_jwt_hs256_with_revocation_stays_fail_closed_under_clock_rollback() {
    use super::super::AuthError;
    use super::super::jwt::{sign_jwt_hs256, verify_jwt_hs256_with_revocation};
    use token_primitives::{Hs256Key, JwtAudience, JwtClaims, JwtValidationPolicy};

    let key = Hs256Key::new([0x4Bu8; 32]);
    let revocations = RevocationList::try_with_max_entries(8).unwrap();

    let make_claims = |jti: &str, exp: u64| JwtClaims {
        sub: "user-rollback".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        jti: Some(jti.to_string()),
        iat: Some(1_000),
        exp,
        nbf: Some(1_000),
    };

    // 1) Pre-existing revocation must remain rejected after a backward wall-clock step.
    let preexisting_token = sign_jwt_hs256(&key, &make_claims("jti-preexisting", 1_500)).unwrap();
    revocations
        .revoke_until_at("jti-preexisting", 1_500, 1_000)
        .unwrap();

    // Advance wall-clock observation past 1_500 + leeway via an unrelated revocation (store not full).
    revocations
        .revoke_until_at("jti-unrelated", 2_000, 1_600)
        .unwrap();

    // Wall clock steps backward to 1_400: token exp (1_500) is valid at 1_400, so denylist MUST reject it.
    let policy_1400 = JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_400,
        DEFAULT_JWT_MAX_LEEWAY_SECS,
        3_600,
    )
    .unwrap();
    let err_preexisting = verify_jwt_hs256_with_revocation(
        preexisting_token.as_str(),
        &key,
        &policy_1400,
        &revocations,
    )
    .unwrap_err();
    assert!(
        matches!(
            err_preexisting,
            AuthError::Revocation(RevocationError::TokenRevoked(_))
        ),
        "expected TokenRevoked for pre-existing revocation after rollback, got: {err_preexisting:?}"
    );

    // 2) Newly revoked token during a backward wall-clock step must be inserted and rejected.
    let rollback_token = sign_jwt_hs256(&key, &make_claims("jti-new-rollback", 1_400)).unwrap();
    revocations
        .revoke_until_at("jti-new-rollback", 1_400, 1_200)
        .unwrap();

    let policy_1200 = JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_200,
        DEFAULT_JWT_MAX_LEEWAY_SECS,
        3_600,
    )
    .unwrap();
    let err_new =
        verify_jwt_hs256_with_revocation(rollback_token.as_str(), &key, &policy_1200, &revocations)
            .unwrap_err();
    assert!(
        matches!(
            err_new,
            AuthError::Revocation(RevocationError::TokenRevoked(_))
        ),
        "expected TokenRevoked for newly revoked token during rollback, got: {err_new:?}"
    );

    // 3) Unrevoked token at the rolled-back timestamp still verifies cleanly (not falsely saturated).
    let valid_token = sign_jwt_hs256(&key, &make_claims("jti-valid-other", 1_400)).unwrap();
    let verified =
        verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &policy_1200, &revocations)
            .unwrap();
    assert_eq!(verified.jti.as_deref(), Some("jti-valid-other"));
}

#[test]
fn u64_max_retention_overflow_promotes_entry_to_permanent_for_skewed_verifiers() {
    let list =
        RevocationList::with_max_leeway_and_capacity(DEFAULT_JWT_MAX_LEEWAY_SECS, 4).unwrap();

    // Even when now_unix == u64::MAX, expires_at_unix + max_leeway_secs overflows u64,
    // so the revocation must not be dropped and must be promoted to permanent.
    list.revoke_until_at("jti-overflow-new", u64::MAX - 5, u64::MAX)
        .unwrap();
    assert!(!list.is_saturated());
    assert_eq!(list.len(), 1);
    assert_eq!(list.is_revoked("jti-overflow-new"), Ok(true));
    assert_eq!(
        list.is_revoked_at("jti-overflow-new", u64::MAX - 10),
        Ok(true)
    );
    assert_eq!(list.is_revoked_at("jti-overflow-new", u64::MAX), Ok(true));
    assert_eq!(list.prune_expired(u64::MAX), Ok(0));
    assert_eq!(
        list.is_revoked_at("jti-overflow-new", u64::MAX - 10),
        Ok(true)
    );
    assert_eq!(list.is_revoked_at("jti-overflow-new", u64::MAX), Ok(true));

    // An existing temporary entry for the same jti must upgrade to permanent on overflow.
    list.revoke_until_at("jti-upgrade", 1_000, 900).unwrap();
    assert_eq!(list.len(), 2);
    list.revoke_until_at("jti-upgrade", u64::MAX - 5, u64::MAX)
        .unwrap();
    assert!(!list.is_saturated());
    assert_eq!(list.len(), 2);
    assert_eq!(list.prune_expired(u64::MAX), Ok(0));
    assert_eq!(list.is_revoked_at("jti-upgrade", u64::MAX - 10), Ok(true));
    assert_eq!(list.is_revoked_at("jti-upgrade", u64::MAX), Ok(true));
}

#[test]
fn u64_max_retention_overflow_prunes_expired_before_permanent_saturation() {
    // 1) Full store with a genuinely expired entry: pruning frees a slot, so no saturation occurs.
    let list =
        RevocationList::with_max_leeway_and_capacity(DEFAULT_JWT_MAX_LEEWAY_SECS, 1).unwrap();
    list.revoke_until_at("jti-expired-slot", 1_000, 900)
        .unwrap();
    assert_eq!(list.len(), 1);

    list.revoke_until_at("jti-overflow-after-prune", u64::MAX - 5, u64::MAX)
        .unwrap();
    assert!(!list.is_saturated());
    assert_eq!(list.len(), 1);
    assert_eq!(
        list.is_revoked_at("jti-expired-slot", u64::MAX - 10),
        Ok(false)
    );
    assert_eq!(
        list.is_revoked_at("jti-overflow-after-prune", u64::MAX - 10),
        Ok(true)
    );
    assert_eq!(list.prune_expired(u64::MAX), Ok(0));
    assert_eq!(
        list.is_revoked_at("jti-overflow-after-prune", u64::MAX - 10),
        Ok(true)
    );

    // 2) Full store with a live/permanent entry: capacity exhaustion promotes to permanent saturation,
    // which must NOT clear at prune_expired(u64::MAX) and must stay fail-closed for skewed clocks.
    let saturated =
        RevocationList::with_max_leeway_and_capacity(DEFAULT_JWT_MAX_LEEWAY_SECS, 1).unwrap();
    saturated.revoke("jti-permanent-holder").unwrap();
    assert!(!saturated.is_saturated());

    saturated
        .revoke_until_at("jti-overflow-dropped", u64::MAX - 5, u64::MAX)
        .unwrap();
    assert!(saturated.is_saturated());
    assert_eq!(
        saturated.is_revoked_at("jti-overflow-dropped", u64::MAX - 10),
        Ok(true)
    );
    assert_eq!(
        saturated.is_revoked_at("jti-unseen", u64::MAX - 10),
        Ok(true)
    );

    assert_eq!(saturated.prune_expired(u64::MAX), Ok(0));
    assert!(saturated.is_saturated());
    assert_eq!(
        saturated.is_revoked_at("jti-overflow-dropped", u64::MAX - 10),
        Ok(true)
    );
    assert_eq!(saturated.is_revoked_at("jti-unseen", u64::MAX), Ok(true));
}

#[test]
fn revocation_list_fails_closed_when_rwlock_is_poisoned() {
    use std::sync::Arc;

    // 1. Even on an empty list (fast_state == 0), a poisoned RwLock must fail closed.
    let empty_list = Arc::new(RevocationList::try_with_max_entries(4).expect("revocation list"));
    let poisoned_ref = Arc::clone(&empty_list);
    let _ = std::thread::spawn(move || {
        let _guard = poisoned_ref.state.write().expect("write lock before panic");
        panic!("simulated panic while holding revocation RwLock");
    })
    .join();

    assert_eq!(
        empty_list.is_revoked("jti-any"),
        Err(RevocationError::StatePoisoned)
    );
    assert_eq!(
        empty_list.is_revoked_at("jti-any", 1_000),
        Err(RevocationError::StatePoisoned)
    );
    assert_eq!(
        empty_list.revoke("jti-new"),
        Err(RevocationError::StatePoisoned)
    );
    assert_eq!(
        empty_list.revoke_at("jti-new", 1_000),
        Err(RevocationError::StatePoisoned)
    );
    assert_eq!(
        empty_list.revoke_until("jti-new", 2_000),
        Err(RevocationError::StatePoisoned)
    );
    assert_eq!(
        empty_list.revoke_until_at("jti-new", 2_000, 1_000),
        Err(RevocationError::StatePoisoned)
    );
    assert_eq!(
        empty_list.prune_expired(2_000),
        Err(RevocationError::StatePoisoned)
    );
    assert_eq!(
        enforce_jti_revocation(
            "jti-any",
            1_000,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
            empty_list.as_ref()
        ),
        Err(RevocationError::StatePoisoned)
    );
}
