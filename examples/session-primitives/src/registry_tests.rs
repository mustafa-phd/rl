use super::*;

ttl_store::define_key_domains! {
    HmacCountDomain => b"session_primitives.test.hmac_count.v1",
}

fn reset_hmac_count() {
    TEST_HMAC_BLIND_COUNT.with(|c| c.set(0));
}

fn hmac_count() -> usize {
    TEST_HMAC_BLIND_COUNT.with(std::cell::Cell::get)
}

#[test]
fn verify_status_executes_at_most_one_hmac_for_live_expired_and_unknown_tokens() {
    let mut registry =
        BlindedSessionRegistry::<HmacCountDomain, u64>::try_with_capacity(4, 60).unwrap();
    registry.register("tok-live", 7, 1_000).unwrap();

    reset_hmac_count();
    assert_eq!(
        registry.verify_status("tok-live", 1_030),
        SessionStatus::Live(&7)
    );
    assert_eq!(
        hmac_count(),
        1,
        "live verify_status must compute exactly 1 HMAC"
    );

    reset_hmac_count();
    assert_eq!(
        registry.verify_status("tok-live", 1_060),
        SessionStatus::Expired
    );
    assert_eq!(
        hmac_count(),
        1,
        "expired verify_status must compute exactly 1 HMAC"
    );

    reset_hmac_count();
    assert_eq!(
        registry.verify_status("tok-missing", 1_060),
        SessionStatus::Unknown
    );
    assert_eq!(
        hmac_count(),
        1,
        "unknown verify_status must compute exactly 1 HMAC"
    );

    reset_hmac_count();
    assert_eq!(registry.verify_status("   ", 1_060), SessionStatus::Unknown);
    assert_eq!(hmac_count(), 0, "whitespace token must reject before HMAC");
}

#[test]
fn rotate_with_ttl_executes_at_most_two_hmacs_and_blinded_methods_execute_zero() {
    let mut registry =
        BlindedSessionRegistry::<HmacCountDomain, u64>::try_with_capacity(2, 60).unwrap();
    registry.register("tok-old", 10, 1_000).unwrap();

    reset_hmac_count();
    assert_eq!(
        registry.rotate_with_ttl("tok-old", "tok-old", 1_010, 60, |c| c + 1),
        Err(SessionRegistryError::DuplicateToken)
    );
    assert_eq!(hmac_count(), 0, "equal tokens must be rejected before HMAC");

    reset_hmac_count();
    registry
        .rotate_with_ttl("tok-old", "tok-new", 1_010, 60, |c| c + 1)
        .unwrap();
    assert_eq!(
        hmac_count(),
        2,
        "rotate_with_ttl must compute at most 2 HMACs for two tokens"
    );
    assert_eq!(registry.verify("tok-old", 1_010), None);
    assert_eq!(registry.verify("tok-new", 1_010), Some(&11));

    // Detached split registry runs zero HMACs internally.
    let (blinder, mut split_reg) =
        BlindedSessionRegistry::<HmacCountDomain, u64>::try_split_with_capacity(2, 60).unwrap();
    assert!(split_reg.blinder().is_none());
    assert_eq!(
        split_reg.register("raw", 1, 1_000),
        Err(SessionRegistryError::BlinderDetached)
    );
    assert_eq!(split_reg.verify("raw", 1_000), None);
    assert_eq!(
        split_reg.verify_status("raw", 1_000),
        SessionStatus::Unknown
    );
    assert!(!split_reg.revoke("raw"));

    let k1 = blinder.blind("split-1");
    let k2 = blinder.blind("split-2");
    reset_hmac_count();
    split_reg.register_blinded(&k1, 55, 1_000).unwrap();
    assert_eq!(split_reg.verify_blinded(&k1, 1_010), Some(&55));
    assert_eq!(
        split_reg.verify_status_blinded(&k1, 1_010),
        SessionStatus::Live(&55)
    );
    split_reg
        .rotate_blinded(&k1, &k2, 1_020, |v| v + 5)
        .unwrap();
    assert_eq!(
        split_reg.verify_status_blinded(&k1, 1_020),
        SessionStatus::Unknown
    );
    assert_eq!(split_reg.verify_blinded(&k2, 1_020), Some(&60));
    assert!(split_reg.revoke_blinded(&k2));
    assert_eq!(
        hmac_count(),
        0,
        "blinded registry methods must run zero HMACs"
    );
}

#[test]
fn unknown_token_future_timestamp_leaves_watermark_unchanged_while_expired_blocks_rollback() {
    let mut registry =
        BlindedSessionRegistry::<HmacCountDomain, u64>::try_with_capacity(4, 60).unwrap();
    registry
        .register_with_ttl("tok-active", 10, 1_000, 60)
        .unwrap();
    registry
        .register_with_ttl("tok-expiring", 20, 1_000, 20)
        .unwrap();
    assert_eq!(registry.watermark(), Some(1_000));

    // Unauthenticated probes with unknown tokens at far-future timestamps must NOT advance watermark.
    assert_eq!(
        registry.verify_status("tok-forged-1", 9_999),
        SessionStatus::Unknown
    );
    assert_eq!(registry.verify("tok-forged-2", 9_999), None);
    assert_eq!(registry.watermark(), Some(1_000));
    assert_eq!(
        registry.verify_status("tok-active", 1_010),
        SessionStatus::Live(&10)
    );

    // Detached/blinded verification path must uphold the same invariant.
    let (blinder, mut split_reg) =
        BlindedSessionRegistry::<HmacCountDomain, u64>::try_split_with_capacity(4, 60).unwrap();
    let active_key = blinder.blind("split-active");
    let unknown_key = blinder.blind("split-unknown");
    split_reg
        .register_blinded_with_ttl(&active_key, 42, 1_000, 60)
        .unwrap();
    assert_eq!(
        split_reg.verify_status_blinded(&unknown_key, 9_999),
        SessionStatus::Unknown
    );
    assert_eq!(split_reg.watermark(), Some(1_000));
    assert_eq!(split_reg.verify_blinded(&active_key, 1_010), Some(&42));

    // Read-only `&self` verify_status on an expired session does NOT advance the watermark.
    assert_eq!(
        registry.verify_status("tok-expiring", 1_030),
        SessionStatus::Expired
    );
    assert_eq!(registry.watermark(), Some(1_000));
    assert_eq!(
        registry.verify_status("tok-expiring", 1_010),
        SessionStatus::Live(&20)
    );

    // Explicit maintenance prune advances the watermark and blocks rollback resurrection.
    assert_eq!(registry.prune_expired(1_030), 1);
    assert_eq!(registry.watermark(), Some(1_030));
    assert_eq!(
        registry.verify_status("tok-expiring", 1_010),
        SessionStatus::Unknown
    );
    assert_eq!(
        registry.verify_status("tok-active", 1_010),
        SessionStatus::Live(&10)
    );
}

#[test]
fn rejected_register_and_rotate_with_future_timestamp_preserve_watermark_and_live_sessions() {
    let (blinder, mut reg) =
        BlindedSessionRegistry::<HmacCountDomain, u64>::try_split_with_capacity(2, 60).unwrap();
    let k1 = blinder.blind("s1");
    let k2 = blinder.blind("s2");
    let k3 = blinder.blind("s3");
    let missing = blinder.blind("missing");

    reg.register_blinded_with_ttl(&k1, 1, 1_000, 100).unwrap();
    reg.register_blinded_with_ttl(&k2, 2, 1_000, 200).unwrap();
    assert_eq!(reg.watermark(), Some(1_000));

    // DuplicateToken at future timestamp must not advance watermark.
    assert_eq!(
        reg.register_blinded_with_ttl(&k1, 99, 1_050, 60),
        Err(SessionRegistryError::DuplicateToken)
    );
    assert_eq!(reg.watermark(), Some(1_000));

    // CapacityExceeded at future timestamp (while k1, k2 are live) must not advance watermark.
    assert_eq!(
        reg.register_blinded_with_ttl(&k3, 3, 1_050, 60),
        Err(SessionRegistryError::CapacityExceeded)
    );
    assert_eq!(reg.watermark(), Some(1_000));

    // InvalidTtl at u64::MAX must not advance watermark.
    assert_eq!(
        reg.register_blinded_with_ttl(&k3, 3, u64::MAX, 60),
        Err(SessionRegistryError::InvalidTtl)
    );
    assert_eq!(reg.watermark(), Some(1_000));

    // Rejected rotations (UnknownToken, ExpiredToken, DuplicateToken) at large future timestamp
    // must preserve watermark and live sessions.
    assert_eq!(
        reg.rotate_blinded_with_ttl(&missing, &k3, 9_999, 60, |v| v),
        Err(SessionRegistryError::UnknownToken)
    );
    assert_eq!(
        reg.rotate_blinded_with_ttl(&k1, &k3, 9_999, 60, |v| v),
        Err(SessionRegistryError::ExpiredToken)
    );
    assert_eq!(
        reg.rotate_blinded_with_ttl(&k1, &k2, 1_050, 60, |v| v),
        Err(SessionRegistryError::DuplicateToken)
    );
    assert_eq!(reg.watermark(), Some(1_000));
    assert_eq!(reg.verify_blinded(&k1, 1_050), Some(&1));
    assert_eq!(reg.verify_blinded(&k2, 1_050), Some(&2));
}

#[test]
fn blinded_session_registry_prune_expired_rejects_horizon_overflow() {
    let mut reg =
        BlindedSessionRegistry::<HmacCountDomain, u64>::try_with_capacity(4, 300).unwrap();
    reg.register("tok-1", 10, 1_000).unwrap();
    assert_eq!(reg.watermark(), Some(1_000));

    assert_eq!(reg.prune_expired(u64::MAX), 0);
    assert_eq!(reg.prune_expired(u64::MAX - 299), 0);
    assert_eq!(reg.watermark(), Some(1_000));
    assert_eq!(reg.verify("tok-1", 1_050), Some(&10));

    // Normal writes continue working after rejected prune_expired calls.
    reg.register("tok-2", 20, 1_050).unwrap();
    assert_eq!(reg.len(), 2);
}
