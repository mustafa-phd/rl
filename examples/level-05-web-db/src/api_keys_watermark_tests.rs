use super::*;

#[test]
fn verify_advances_atomic_watermark_after_mac_and_blocks_rollback_resurrection() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xE1; 32])).unwrap();
    let expiring = issue_live(&mut store, "k-exp", "svc", &[0x11; 32], "r", Some(1_100)).unwrap();
    let active = issue_live(&mut store, "k-act", "svc", &[0x22; 32], "r", Some(2_000)).unwrap();

    // Unauthenticated requests at a future timestamp must NOT poison the watermark.
    let forged = format!("sk_live_k-act_{}", base64url_encode(&[0xFF; 32]));
    assert_eq!(
        store.verify(&forged, "r", 9_999),
        Err(ApiKeyError::InvalidKey)
    );
    let unknown = format!("sk_live_k-missing_{}", base64url_encode(&[0xEE; 32]));
    assert_eq!(
        store.verify(&unknown, "r", 9_999),
        Err(ApiKeyError::InvalidKey)
    );
    assert!(store.verify(active.expose_once(), "r", 1_050).is_ok());
    assert_eq!(store.watermark(), Some(1_050));

    // Rejected expired verify at t=1200 must NOT advance the atomic watermark.
    assert_eq!(
        store.verify(expiring.expose_once(), "r", 1_200),
        Err(ApiKeyError::Expired)
    );
    assert_eq!(store.watermark(), Some(1_050));

    // Valid verify of active key at t=1200 legitimately advances the atomic watermark.
    assert!(store.verify(active.expose_once(), "r", 1_200).is_ok());
    assert_eq!(store.watermark(), Some(1_200));

    // Backward clock jump to t=1050 must NOT resurrect the expired key.
    assert_eq!(
        store.verify(expiring.expose_once(), "r", 1_050),
        Err(ApiKeyError::Expired)
    );
    // Still-valid key (expires at 2000) remains accepted at effective_now=1200.
    assert!(store.verify(active.expose_once(), "r", 1_050).is_ok());
}

#[test]
fn rejected_issue_at_and_rotate_with_grace_preserve_watermark_and_live_keys() {
    let mut store = ApiKeyStore::try_with_capacity(ApiKeyPepper::new([0xE2; 32]), 2).unwrap();
    let k1 = store
        .issue_at(
            EnvPrefix::Live,
            &kid("k-live"),
            &owner("svc"),
            &[0x31; 32],
            &[scope("r")],
            Some(2_000),
            1_000,
        )
        .unwrap();
    let _k2 = store
        .issue_at(
            EnvPrefix::Live,
            &kid("k-rev"),
            &owner("svc"),
            &[0x32; 32],
            &[scope("r")],
            Some(2_000),
            1_000,
        )
        .unwrap();
    store.revoke("k-rev").unwrap();
    assert_eq!(store.watermark(), Some(1_000));

    // Rejected issue_at branches with future timestamps must preserve watermark and live keys.
    assert_eq!(
        store
            .issue_at(
                EnvPrefix::Live,
                &kid("k-exp"),
                &owner("svc"),
                &[0x33; 32],
                &[scope("r")],
                Some(5_000),
                9_999,
            )
            .unwrap_err(),
        ApiKeyError::Expired
    );
    assert_eq!(
        store
            .issue_at(
                EnvPrefix::Live,
                &kid("k-live"),
                &owner("svc"),
                &[0x34; 32],
                &[scope("r")],
                Some(9_999),
                1_500,
            )
            .unwrap_err(),
        ApiKeyError::DuplicateKeyId
    );
    assert_eq!(
        store
            .issue_at(
                EnvPrefix::Live,
                &kid("k-cap"),
                &owner("svc"),
                &[0x35; 32],
                &[scope("r")],
                Some(9_999),
                1_500,
            )
            .unwrap_err(),
        ApiKeyError::CapacityExceeded
    );
    assert_eq!(store.watermark(), Some(1_000));

    // Rejected rotate_with_grace branches (UnknownKeyId, Revoked, Expired, DuplicateKeyId, CapacityExceeded)
    // with large future timestamps must preserve watermark and live keys.
    assert_eq!(
        store
            .rotate_with_grace("missing", "k-new", &[0x36; 32], 9_999, 60, Some(20_000))
            .unwrap_err(),
        ApiKeyError::UnknownKeyId
    );
    assert_eq!(
        store
            .rotate_with_grace("k-rev", "k-new", &[0x36; 32], 9_999, 60, Some(20_000))
            .unwrap_err(),
        ApiKeyError::Revoked
    );
    assert_eq!(
        store
            .rotate_with_grace("k-live", "k-new", &[0x36; 32], 9_999, 60, Some(20_000))
            .unwrap_err(),
        ApiKeyError::Expired
    );
    assert_eq!(
        store
            .rotate_with_grace("k-live", "k-rev", &[0x36; 32], 1_500, 60, Some(20_000))
            .unwrap_err(),
        ApiKeyError::DuplicateKeyId
    );
    assert_eq!(
        store
            .rotate_with_grace("k-live", "k-cap", &[0x36; 32], 1_500, 60, Some(20_000))
            .unwrap_err(),
        ApiKeyError::CapacityExceeded
    );
    assert_eq!(store.watermark(), Some(1_000));
    assert!(store.verify(k1.expose_once(), "r", 1_050).is_ok());
}

#[test]
fn rotate_with_grace_rejects_clock_overflow_without_poisoning_watermark_or_expiring_keys() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xE4; 32])).unwrap();
    let old_key = issue_live(&mut store, "k-1", "svc", &[0x51; 32], "r", Some(2_000)).unwrap();
    let other_key =
        issue_live(&mut store, "k-other", "svc", &[0x52; 32], "r", Some(2_000)).unwrap();

    // Overflowing grace window at u64::MAX and u64::MAX - k must fail closed with ClockOverflow
    // without mutating the watermark or inserting the new key.
    assert_eq!(
        store
            .rotate_with_grace("k-1", "k-2", &[0x53; 32], u64::MAX, 60, None)
            .unwrap_err(),
        ApiKeyError::ClockOverflow
    );
    assert_eq!(
        store
            .rotate_with_grace("k-1", "k-2", &[0x53; 32], u64::MAX - 59, 60, None)
            .unwrap_err(),
        ApiKeyError::ClockOverflow
    );
    assert!(!store.records.contains_key("k-2"));

    // Existing live keys must remain valid (watermark was not poisoned).
    assert!(store.verify(old_key.expose_once(), "r", 1_500).is_ok());
    assert!(store.verify(other_key.expose_once(), "r", 1_500).is_ok());

    // Valid follow-up rotation succeeds and preserves the full grace window on the old key.
    let new_key = store
        .rotate_with_grace("k-1", "k-2", &[0x53; 32], 1_500, 300, Some(5_000))
        .unwrap();
    assert!(store.verify(old_key.expose_once(), "r", 1_799).is_ok());
    assert_eq!(
        store.verify(old_key.expose_once(), "r", 1_800),
        Err(ApiKeyError::Expired)
    );
    assert!(store.verify(new_key.expose_once(), "r", 1_800).is_ok());
}

#[test]
fn verify_prune_and_issue_at_with_u64_max_never_poison_watermark_or_break_rotation() {
    let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xE5; 32])).unwrap();
    let active = issue_live(&mut store, "k-act", "svc", &[0x61; 32], "r", Some(2_000)).unwrap();
    let permanent = issue_live(&mut store, "k-perm", "svc", &[0x62; 32], "r", None).unwrap();
    let revoked = issue_live(&mut store, "k-rev", "svc", &[0x63; 32], "r", Some(2_000)).unwrap();
    store.revoke("k-rev").unwrap();

    assert!(store.verify(active.expose_once(), "r", 1_000).is_ok());
    assert_eq!(store.watermark(), Some(1_000));

    // Rejected verify calls at u64::MAX must return exact domain errors without advancing watermark.
    assert_eq!(
        store.verify(revoked.expose_once(), "r", u64::MAX),
        Err(ApiKeyError::Revoked)
    );
    assert_eq!(
        store.verify(active.expose_once(), "r", u64::MAX),
        Err(ApiKeyError::Expired)
    );
    assert_eq!(
        store.verify(permanent.expose_once(), "admin", u64::MAX),
        Err(ApiKeyError::MissingScope)
    );
    assert_eq!(
        store.verify(permanent.expose_once(), "r", u64::MAX),
        Err(ApiKeyError::ClockOverflow)
    );
    assert_eq!(store.watermark(), Some(1_000));

    // prune_expired(u64::MAX) and issue_at(..., None, u64::MAX) must fail closed without poisoning watermark.
    assert_eq!(store.prune_expired(u64::MAX), 0);
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(
        store
            .issue_at(
                EnvPrefix::Live,
                &kid("k-max"),
                &owner("svc"),
                &[0x64; 32],
                &[scope("r")],
                None,
                u64::MAX,
            )
            .unwrap_err(),
        ApiKeyError::ClockOverflow
    );
    assert_eq!(store.watermark(), Some(1_000));
    assert!(!store.records.contains_key("k-max"));

    // Active key remains valid and rotate_with_grace continues working cleanly.
    assert!(store.verify(active.expose_once(), "r", 1_500).is_ok());
    let rotated = store
        .rotate_with_grace("k-act", "k-act-2", &[0x65; 32], 1_500, 300, Some(5_000))
        .unwrap();
    assert!(store.verify(rotated.expose_once(), "r", 1_600).is_ok());
}
