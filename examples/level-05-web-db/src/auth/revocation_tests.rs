use super::*;

#[test]
fn empty_and_saturated_fast_paths_bypass_rwlock_read() {
    let list = RevocationList::try_with_max_entries(1).unwrap();

    // Hold the write lock exclusively while checking the empty fast path on another thread.
    {
        let _write_guard = list.write_state();
        std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                assert!(list.is_empty());
                assert_eq!(list.len(), 0);
                assert!(!list.is_saturated());
                assert!(!list.is_revoked("jti-1"));
                assert!(!list.is_revoked_at("jti-1", 1_000));
            });
            handle
                .join()
                .expect("empty fast path must not block on RwLock");
        });
    }

    // Fill capacity and trigger fail-closed saturation.
    list.revoke_until("jti-1", 1_000);
    list.revoke_until("jti-2", 1_100);
    assert!(list.is_saturated());

    // Hold the write lock exclusively while checking the saturated fast path on another thread.
    {
        let _write_guard = list.write_state();
        std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                assert!(list.is_saturated());
                assert!(list.is_revoked("jti-unseen"));
                assert!(list.is_revoked_at("jti-unseen", 500));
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
    list.revoke_until("jti-secret-blinded-1", 1_500);

    assert!(list.is_revoked("jti-secret-blinded-1"));
    assert!(list.is_revoked_at("jti-secret-blinded-1", 1_500));

    let rendered = format!("{list:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("jti-secret-blinded-1"));
}

#[test]
fn prune_expired_restores_empty_fast_path_when_not_saturated() {
    let list = RevocationList::try_with_max_entries(4).unwrap();
    list.revoke_until("jti-temp", 1_000);
    assert_eq!(list.len(), 1);
    assert!(!list.is_empty());

    assert_eq!(list.prune_expired(1_000 + DEFAULT_JWT_MAX_LEEWAY_SECS), 1);
    assert_eq!(list.len(), 0);
    assert!(list.is_empty());

    let _write_guard = list.write_state();
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            assert!(!list.is_revoked_at("jti-temp", 2_000));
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
        list.revoke_until_at(format!("jti-churn-{i}"), exp, now);
        assert!(
            !list.is_saturated(),
            "churn iteration {i} must prune expired entries instead of saturating"
        );
        assert!(list.is_revoked_at(&format!("jti-churn-{i}"), exp));
    }

    // Fill both slots with expiring entries, then insert a permanent entry after they expire.
    let list2 = RevocationList::try_with_max_entries(2).unwrap();
    list2.revoke_until_at("tmp-1", 2_000, 1_900);
    list2.revoke_until_at("tmp-2", 2_010, 1_900);
    list2.revoke_at("perm-1", 2_010 + leeway);
    assert!(!list2.is_saturated());
    assert!(list2.is_revoked("perm-1"));
    assert!(!list2.is_revoked_at("tmp-1", 2_010 + leeway));
}

#[test]
fn temporary_saturation_fails_closed_until_watermark_and_recovers_on_prune() {
    let list = RevocationList::try_with_max_entries(1).unwrap();
    let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

    list.revoke_until_at("jti-1", 1_000, 900);
    // Live entry occupies capacity; jti-2 cannot fit -> temporary saturation until 1_200 + leeway.
    list.revoke_until_at("jti-2", 1_200, 950);
    assert!(list.is_saturated());
    assert!(list.is_revoked("jti-unseen"));
    assert!(list.is_revoked_at("jti-unseen", 950));

    // Pruning after jti-1 expires but before jti-2's retain watermark must remain fail-closed.
    let watermark = 1_200 + leeway;
    assert_eq!(list.prune_expired(watermark - 1), 1);
    assert!(list.is_saturated());
    assert!(list.is_revoked_at("jti-unseen", watermark - 1));

    // Once now_unix reaches saturated_until_unix, prune_expired clears temporary saturation.
    assert_eq!(list.prune_expired(watermark), 0);
    assert!(!list.is_saturated());
    assert!(!list.is_revoked("jti-unseen"));
    assert!(!list.is_revoked_at("jti-unseen", watermark));
}

#[test]
fn permanent_saturation_never_clears_after_prune() {
    let list = RevocationList::try_with_max_entries(1).unwrap();
    list.revoke_until_at("jti-live", 1_000, 900);
    // Live entry cannot be pruned at 950 -> permanent revocation dropped -> permanent saturation.
    list.revoke_at("jti-perm-dropped", 950);
    assert!(list.is_saturated());

    assert_eq!(list.prune_expired(u64::MAX), 1);
    assert!(list.is_saturated());
    assert!(list.is_revoked("jti-unseen"));
    assert!(list.is_revoked_at("jti-unseen", u64::MAX));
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
    empty.revoke_until_at("jti-expired-exact", 1_000, 1_000 + leeway);
    empty.revoke_until_at("jti-expired-past", 900, 1_000 + leeway);
    assert!(empty.is_empty());
    assert!(!empty.is_saturated());
    assert!(!empty.is_revoked("jti-expired-exact"));

    // 2) Full store: expired jti must NOT set SATURATED_BIT or block valid tokens.
    let full = RevocationList::try_with_max_entries(1).unwrap();
    full.revoke_until_at("jti-live", 2_000, 1_000);
    assert_eq!(full.len(), 1);
    full.revoke_until_at("jti-expired", 1_000, 1_000 + leeway);
    assert!(!full.is_saturated());
    assert_eq!(full.len(), 1);
    assert!(!full.is_revoked_at("jti-valid-other", 1_000 + leeway));

    // 3) Zero-capacity store: expired jti is a no-op, while live jti still saturates.
    let zero = RevocationList::try_with_max_entries(0).unwrap();
    zero.revoke_until_at("jti-expired", 500, 500 + leeway);
    assert!(!zero.is_saturated());
    zero.revoke_until_at("jti-live", 2_000, 1_000);
    assert!(zero.is_saturated());
}

#[test]
fn temporary_saturation_recovers_via_revoke_until_at_and_revoke_at() {
    let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;

    // Recovery via revoke_until_at on a full store and on an occupied entry.
    let list = RevocationList::try_with_max_entries(1).unwrap();
    list.revoke_until_at("jti-1", 1_000, 900);
    list.revoke_until_at("jti-dropped", 1_200, 950);
    assert!(list.is_saturated());

    // Re-revoking existing jti-1 after watermark clears temporary saturation and syncs fast_state.
    let watermark = 1_200 + leeway;
    list.revoke_until_at("jti-1", 2_000, watermark);
    assert!(!list.is_saturated());
    assert!(!list.is_revoked_at("jti-unrelated", watermark));
    assert!(list.is_revoked_at("jti-1", watermark));

    // Recovery via revoke_at after watermark on a non-full store.
    let list2 = RevocationList::try_with_max_entries(1).unwrap();
    list2.revoke_until_at("tmp-1", 1_000, 900);
    list2.revoke_until_at("tmp-dropped", 1_200, 950);
    assert!(list2.is_saturated());
    assert_eq!(list2.prune_expired(1_000 + leeway), 1);
    assert_eq!(list2.len(), 0);
    assert!(list2.is_saturated());
    list2.revoke_at("perm-1", watermark);
    assert!(!list2.is_saturated());
    assert!(list2.is_revoked("perm-1"));
    assert!(!list2.is_revoked("other-valid"));
}

#[test]
fn clock_rollback_never_clears_saturation_early_or_reverts_monotonic_watermark() {
    let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;
    let list = RevocationList::try_with_max_entries(1).unwrap();

    // Fill capacity with jti-1 (retain until 1_000 + leeway) and saturate temporarily via jti-2 (1_200 + leeway).
    list.revoke_until_at("jti-1", 1_000, 900);
    list.revoke_until_at("jti-2", 1_200, 950);
    assert!(list.is_saturated());

    // Advance time to 1_100 (prunes jti-1, watermark = 1_100, still saturated until 1_200 + leeway).
    assert_eq!(list.prune_expired(1_100), 1);
    assert!(list.is_saturated());

    // Step wall clock backward to 800: saturation must remain active and watermark must not regress.
    assert_eq!(list.prune_expired(800), 0);
    assert!(list.is_saturated());
    assert!(list.is_revoked_at("jti-1", 800));
    assert!(list.is_revoked_at("jti-2", 800));

    // Only real forward time reaching 1_200 + leeway clears temporary saturation.
    let saturation_deadline = 1_200 + leeway;
    assert_eq!(list.prune_expired(saturation_deadline - 1), 0);
    assert!(list.is_saturated());
    assert_eq!(list.prune_expired(saturation_deadline), 0);
    assert!(!list.is_saturated());

    // After watermark reached saturation_deadline, stepping clock backward to 900 and calling
    // revoke_until_at for an already-expired jti must not insert or consume capacity.
    list.revoke_until_at("jti-old-rollback", 1_000, 900);
    assert!(list.is_empty());
    assert!(!list.is_saturated());

    // Live revocation evaluated under rolled-back read timestamp stays revoked via effective_now.
    let list2 = RevocationList::try_with_max_entries(2).unwrap();
    list2.revoke_until_at("jti-live", 2_000, 1_500);
    assert_eq!(list2.prune_expired(1_900), 0);
    assert!(list2.is_revoked_at("jti-live", 1_000));
    assert_eq!(list2.prune_expired(2_000 + leeway), 1);
    assert!(!list2.is_revoked_at("jti-live", 1_000));
}
