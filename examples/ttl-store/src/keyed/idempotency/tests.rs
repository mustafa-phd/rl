use super::*;
use crate::clock::FixedClock;
use secret_primitives::SecretKeyBytes;

crate::define_key_domains! {
    TestIdemDomain => b"ttl_store.test.idempotency.v1",
}

fn digest(byte: u8) -> CtDigest32 {
    CtDigest32::new([byte; 32])
}

#[test]
fn idempotency_config_validates_bounds_and_exposes_getters() {
    assert_eq!(
        IdempotencyConfig::try_new(0, 60),
        Err(IdempotencyError::InvalidConfig)
    );
    assert_eq!(
        IdempotencyConfig::try_new(4, 0),
        Err(IdempotencyError::InvalidConfig)
    );

    let cfg = IdempotencyConfig::try_new(8, 120)
        .unwrap()
        .try_with_max_inflight(4)
        .unwrap()
        .try_with_max_completed(16)
        .unwrap()
        .try_with_inflight_ttl_secs(30)
        .unwrap()
        .try_with_completed_ttl_secs(300)
        .unwrap();
    assert_eq!(cfg.max_inflight(), 4);
    assert_eq!(cfg.max_completed(), 16);
    assert_eq!(cfg.inflight_ttl_secs(), 30);
    assert_eq!(cfg.completed_ttl_secs(), 300);

    assert_eq!(
        cfg.try_with_max_inflight(0),
        Err(IdempotencyError::InvalidConfig)
    );
    assert_eq!(
        cfg.try_with_max_completed(0),
        Err(IdempotencyError::InvalidConfig)
    );
    assert_eq!(
        cfg.try_with_inflight_ttl_secs(0),
        Err(IdempotencyError::InvalidConfig)
    );
    assert_eq!(
        cfg.try_with_completed_ttl_secs(0),
        Err(IdempotencyError::InvalidConfig)
    );
}

#[test]
fn completed_entries_do_not_starve_inflight_leases() {
    let config = IdempotencyConfig::try_new(2, 100).unwrap();
    let store = IdempotencyStore::<TestIdemDomain, u32>::from_blinder(
        KeyBlinder::from_key(SecretKeyBytes::new([0x11; 32])),
        config,
    );

    // Fill `completed` table (cap = 2) and verify `inflight` still has full capacity (2).
    for (idx, key) in ["c1", "c2", "c3"].into_iter().enumerate() {
        let IdempotencyDecision::Proceed(lease) = store
            .reserve_at(key, digest(idx as u8 + 1), 1_000 + idx as u64)
            .unwrap()
        else {
            panic!("expected Proceed");
        };
        lease
            .complete_at(100 + idx as u32, 1_000 + idx as u64)
            .unwrap();
    }
    // `completed` uses EvictSoonest, so c1 was evicted and c2/c3 remain (len == 2), while inflight == 0.
    assert_eq!(store.completed_len(), 2);
    assert_eq!(store.inflight_len(), 0);

    let _l1 = match store.reserve_at("in1", digest(0xA1), 1_010).unwrap() {
        IdempotencyDecision::Proceed(lease) => lease,
        IdempotencyDecision::Replay(_) => panic!("expected Proceed"),
    };
    let _l2 = match store.reserve_at("in2", digest(0xA2), 1_011).unwrap() {
        IdempotencyDecision::Proceed(lease) => lease,
        IdempotencyDecision::Replay(_) => panic!("expected Proceed"),
    };
    assert_eq!(store.inflight_len(), 2);

    // Third concurrent inflight fails closed with CapacityExceeded without evicting in1/in2.
    assert_eq!(
        store.reserve_at("in3", digest(0xA3), 1_012),
        Err(IdempotencyError::CapacityExceeded)
    );
    assert_eq!(
        store.reserve_at("in1", digest(0xA1), 1_012),
        Err(IdempotencyError::InFlightConflict)
    );
}

#[test]
fn dropping_unsettled_lease_automatically_rolls_back_inflight() {
    let store = IdempotencyStore::<TestIdemDomain, u32>::try_new(
        IdempotencyConfig::try_new(4, 60).unwrap(),
    )
    .unwrap();
    {
        let IdempotencyDecision::Proceed(lease) =
            store.reserve_at("k-drop", digest(0x22), 1_000).unwrap()
        else {
            panic!("expected Proceed");
        };
        assert_eq!(store.inflight_len(), 1);
        drop(lease);
    }
    assert_eq!(store.inflight_len(), 0);

    let IdempotencyDecision::Proceed(lease2) =
        store.reserve_at("k-drop", digest(0x22), 1_001).unwrap()
    else {
        panic!("expected Proceed after RAII drop rollback");
    };
    let clock = FixedClock::new(1_001);
    lease2.complete(42, &clock).unwrap();
    assert_eq!(
        store.reserve("k-drop", digest(0x22), &clock),
        Ok(IdempotencyDecision::Replay(42))
    );
}

#[test]
fn stale_lease_drop_and_complete_do_not_clobber_newer_generation() {
    let store = IdempotencyStore::<TestIdemDomain, u32>::try_new(
        IdempotencyConfig::try_new(4, 10).unwrap(),
    )
    .unwrap();

    let IdempotencyDecision::Proceed(lease_a) =
        store.reserve_at("k-race", digest(0x33), 1_000).unwrap()
    else {
        panic!("expected Proceed for worker A");
    };
    // After expiry (1010), worker B takes over the key.
    let IdempotencyDecision::Proceed(lease_b) =
        store.reserve_at("k-race", digest(0x33), 1_015).unwrap()
    else {
        panic!("expected Proceed for worker B");
    };

    // Worker A dropping or attempting complete/abort must not remove or overwrite worker B.
    assert_eq!(
        lease_a.complete_at(999, 1_016),
        Err(IdempotencyError::StaleLease)
    );
    assert_eq!(
        store.reserve_at("k-race", digest(0x33), 1_016),
        Err(IdempotencyError::InFlightConflict)
    );

    lease_b.complete_at(777, 1_016).unwrap();
    assert_eq!(
        store.reserve_at("k-race", digest(0x33), 1_017),
        Ok(IdempotencyDecision::Replay(777))
    );
}

#[test]
fn payload_digest_mismatch_rejected_for_both_inflight_and_completed() {
    let store = IdempotencyStore::<TestIdemDomain, u32>::try_new(
        IdempotencyConfig::try_new(4, 60).unwrap(),
    )
    .unwrap();
    let IdempotencyDecision::Proceed(lease) =
        store.reserve_at("k-fp", digest(0x44), 1_000).unwrap()
    else {
        panic!("expected Proceed");
    };
    assert_eq!(
        store.reserve_at("k-fp", digest(0x45), 1_001),
        Err(IdempotencyError::PayloadMismatch)
    );
    lease.complete_at(1, 1_002).unwrap();
    assert_eq!(
        store.reserve_at("k-fp", digest(0x45), 1_003),
        Err(IdempotencyError::PayloadMismatch)
    );
}
