use super::*;
use secret_primitives::SecretKeyBytes;
use ttl_store::FixedClock;

ttl_store::define_key_domains! {
    TestIdemDomain => b"idempotency_primitives.test.idempotency.v1",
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
    assert_eq!(store.completed_len(), Ok(2));
    assert_eq!(store.inflight_len(), Ok(0));

    let _l1 = match store.reserve_at("in1", digest(0xA1), 1_010).unwrap() {
        IdempotencyDecision::Proceed(lease) => lease,
        IdempotencyDecision::Replay(_) => panic!("expected Proceed"),
    };
    let _l2 = match store.reserve_at("in2", digest(0xA2), 1_011).unwrap() {
        IdempotencyDecision::Proceed(lease) => lease,
        IdempotencyDecision::Replay(_) => panic!("expected Proceed"),
    };
    assert_eq!(store.inflight_len(), Ok(2));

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
        assert_eq!(store.inflight_len(), Ok(1));
        drop(lease);
    }
    assert_eq!(store.inflight_len(), Ok(0));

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

#[test]
fn clock_rollback_does_not_revive_expired_inflight_or_completed_entries() {
    let store = IdempotencyStore::<TestIdemDomain, u32>::try_new(
        IdempotencyConfig::try_new(4, 10).unwrap(),
    )
    .unwrap();

    // Reserve inflight lease at t=1000 (expires at 1010).
    let IdempotencyDecision::Proceed(expired_lease) =
        store.reserve_at("k-inflight", digest(0x51), 1_000).unwrap()
    else {
        panic!("expected Proceed");
    };

    // Advance watermark past expiry via another call at t=1015.
    let IdempotencyDecision::Proceed(other) =
        store.reserve_at("k-advance", digest(0x52), 1_015).unwrap()
    else {
        panic!("expected Proceed");
    };
    other.abort().unwrap();

    // Rolling wall clock backward to t=1005 must NOT revive the expired inflight lease.
    assert_eq!(
        expired_lease.complete_at(123, 1_005),
        Err(IdempotencyError::StaleLease)
    );
    let IdempotencyDecision::Proceed(fresh_lease) =
        store.reserve_at("k-inflight", digest(0x51), 1_005).unwrap()
    else {
        panic!("expected Proceed after monotonic expiry");
    };
    fresh_lease.complete_at(456, 1_005).unwrap();

    // Advance watermark past completed expiry (1015 + 10 = 1025) to t=1030.
    let IdempotencyDecision::Proceed(adv2) = store
        .reserve_at("k-advance-2", digest(0x53), 1_030)
        .unwrap()
    else {
        panic!("expected Proceed");
    };
    adv2.abort().unwrap();

    // Rolling wall clock backward to t=1020 must NOT replay the expired completed entry.
    let decision = store.reserve_at("k-inflight", digest(0x51), 1_020).unwrap();
    assert!(matches!(decision, IdempotencyDecision::Proceed(_)));
}

#[test]
fn cross_store_complete_and_abort_return_unconsumed_lease_and_preserve_live_lock() {
    let cfg = IdempotencyConfig::try_new(4, 60).unwrap();
    let store_a = IdempotencyStore::<TestIdemDomain, u32>::try_new(cfg).unwrap();
    let store_b = IdempotencyStore::<TestIdemDomain, u32>::try_new(cfg).unwrap();

    // 1. complete_at on wrong store returns unconsumed lease without dropping store_a's live lock.
    let IdempotencyDecision::Proceed(lease_1) =
        store_a.reserve_at("k1", digest(0x61), 1_000).unwrap()
    else {
        panic!("expected Proceed");
    };
    let err_1 = store_b.complete_at(lease_1, 10, 1_001).unwrap_err();
    let LeaseSettlementError::StoreMismatch { lease: recovered_1 } = err_1 else {
        panic!("expected StoreMismatch");
    };
    assert_eq!(store_a.inflight_len(), Ok(1));
    assert_eq!(store_b.completed_len(), Ok(0));
    assert_eq!(
        store_a.reserve_at("k1", digest(0x61), 1_002),
        Err(IdempotencyError::InFlightConflict)
    );
    assert_eq!(store_a.complete_at(recovered_1, 10, 1_002), Ok(()));
    assert_eq!(store_a.inflight_len(), Ok(0));
    assert_eq!(
        store_a.reserve_at("k1", digest(0x61), 1_003),
        Ok(IdempotencyDecision::Replay(10))
    );

    // 2. complete on wrong store returns unconsumed lease and allows settlement on store_a.
    let IdempotencyDecision::Proceed(lease_2) =
        store_a.reserve_at("k2", digest(0x62), 1_003).unwrap()
    else {
        panic!("expected Proceed");
    };
    let clock = FixedClock::new(1_004);
    let err_2 = store_b.complete(lease_2, 20, &clock).unwrap_err();
    let recovered_2 = err_2.into_lease().expect("expected StoreMismatch lease");
    assert_eq!(store_a.inflight_len(), Ok(1));
    assert_eq!(store_b.completed_len(), Ok(0));
    assert_eq!(
        store_a.reserve_at("k2", digest(0x62), 1_004),
        Err(IdempotencyError::InFlightConflict)
    );
    assert_eq!(store_a.complete(recovered_2, 20, &clock), Ok(()));
    assert_eq!(
        store_a.reserve_at("k2", digest(0x62), 1_005),
        Ok(IdempotencyDecision::Replay(20))
    );

    // 3. abort on wrong store returns unconsumed lease without releasing store_a's lock.
    let IdempotencyDecision::Proceed(lease_3) =
        store_a.reserve_at("k3", digest(0x63), 1_006).unwrap()
    else {
        panic!("expected Proceed");
    };
    let err_3 = store_b.abort(lease_3).unwrap_err();
    let recovered_3 = err_3.into_lease().expect("expected StoreMismatch lease");
    assert_eq!(store_a.inflight_len(), Ok(1));
    assert_eq!(
        store_a.reserve_at("k3", digest(0x63), 1_007),
        Err(IdempotencyError::InFlightConflict)
    );
    assert_eq!(store_a.abort(recovered_3), Ok(()));
    assert_eq!(store_a.inflight_len(), Ok(0));

    // 4. A stale-generation lease passed to store_b returns StoreMismatch and settling it on
    // store_a yields StaleLease without removing a newer reservation on store_a.
    let IdempotencyDecision::Proceed(old_lease) =
        store_a.reserve_at("k-gen", digest(0x64), 2_000).unwrap()
    else {
        panic!("expected Proceed");
    };
    let IdempotencyDecision::Proceed(new_lease) =
        store_a.reserve_at("k-gen", digest(0x64), 2_100).unwrap()
    else {
        panic!("expected Proceed after TTL expiry");
    };
    let recovered_old = store_b
        .abort(old_lease)
        .unwrap_err()
        .into_lease()
        .expect("expected StoreMismatch lease");
    assert_eq!(
        store_a.abort(recovered_old),
        Err(LeaseSettlementError::Idempotency(
            IdempotencyError::StaleLease
        ))
    );
    assert_eq!(store_a.inflight_len(), Ok(1));
    assert_eq!(
        store_a.reserve_at("k-gen", digest(0x64), 2_101),
        Err(IdempotencyError::InFlightConflict)
    );
    new_lease.complete_at(99, 2_101).unwrap();
    assert_eq!(
        store_a.reserve_at("k-gen", digest(0x64), 2_102),
        Ok(IdempotencyDecision::Replay(99))
    );
}

#[test]
fn reserve_at_and_complete_at_fail_closed_on_u64_max_deadline_overflow() {
    use ttl_store::ClockError;

    let cfg = IdempotencyConfig::try_new(4, 60)
        .unwrap()
        .try_with_inflight_ttl_secs(10)
        .unwrap()
        .try_with_completed_ttl_secs(100)
        .unwrap();
    let store = IdempotencyStore::<TestIdemDomain, u32>::try_new(cfg).unwrap();

    // Reserve near u64::MAX where inflight deadline fits (u64::MAX - 50 + 10) but completed deadline overflows.
    let IdempotencyDecision::Proceed(lease) = store
        .reserve_at("k-near-max", digest(0x71), u64::MAX - 50)
        .unwrap()
    else {
        panic!("expected Proceed");
    };
    assert_eq!(store.inflight_len(), Ok(1));
    assert_eq!(
        lease.complete_at(99, u64::MAX - 45),
        Err(IdempotencyError::Clock(ClockError::ClockOverflow))
    );
    // Dropping the failed lease must release the inflight lock cleanly without inserting a completed entry.
    assert_eq!(store.inflight_len(), Ok(0));
    assert_eq!(store.completed_len(), Ok(0));

    // Reserve at u64::MAX must fail closed with ClockOverflow instead of returning Proceed with an unstored lease.
    assert_eq!(
        store.reserve_at("k-max", digest(0x72), u64::MAX),
        Err(IdempotencyError::Clock(ClockError::ClockOverflow))
    );
    assert_eq!(store.inflight_len(), Ok(0));
    assert_eq!(store.completed_len(), Ok(0));

    // Complete at u64::MAX on a fresh store must also fail closed with ClockOverflow.
    let store2 = IdempotencyStore::<TestIdemDomain, u32>::try_new(cfg).unwrap();
    let IdempotencyDecision::Proceed(lease2) = store2
        .reserve_at("k-complete-max", digest(0x73), 1_000)
        .unwrap()
    else {
        panic!("expected Proceed");
    };
    assert_eq!(
        lease2.complete_at(123, u64::MAX),
        Err(IdempotencyError::Clock(ClockError::ClockOverflow))
    );
    assert_eq!(store2.inflight_len(), Ok(0));
    assert_eq!(store2.completed_len(), Ok(0));

    // Overflowing reserve_at or complete_at must not poison the watermark or wipe live completed records.
    let store3 = IdempotencyStore::<TestIdemDomain, u32>::try_new(cfg).unwrap();
    let IdempotencyDecision::Proceed(live_lease) =
        store3.reserve_at("k-live", digest(0x74), 1_000).unwrap()
    else {
        panic!("expected Proceed");
    };
    live_lease.complete_at(42, 1_001).unwrap();
    assert_eq!(store3.completed_len(), Ok(1));

    assert_eq!(
        store3.reserve_at("k-bad", digest(0x75), u64::MAX),
        Err(IdempotencyError::Clock(ClockError::ClockOverflow))
    );
    assert_eq!(store3.completed_len(), Ok(1));

    // Live completed record must still replay at a valid timestamp after the rejected u64::MAX call.
    assert_eq!(
        store3.reserve_at("k-live", digest(0x74), 1_010),
        Ok(IdempotencyDecision::Replay(42))
    );

    // Overflowing complete_at on a second key must also preserve watermark and live completed entries.
    let IdempotencyDecision::Proceed(other_lease) =
        store3.reserve_at("k-other", digest(0x76), 1_011).unwrap()
    else {
        panic!("expected Proceed");
    };
    assert_eq!(
        other_lease.complete_at(77, u64::MAX),
        Err(IdempotencyError::Clock(ClockError::ClockOverflow))
    );
    assert_eq!(
        store3.reserve_at("k-live", digest(0x74), 1_012),
        Ok(IdempotencyDecision::Replay(42))
    );
}

#[test]
fn rejected_reserve_and_stale_complete_preserve_watermark_and_entries() {
    let cfg = IdempotencyConfig::try_new(1, 100)
        .unwrap()
        .try_with_max_completed(4)
        .unwrap()
        .try_with_inflight_ttl_secs(100)
        .unwrap()
        .try_with_completed_ttl_secs(50)
        .unwrap();
    let store = IdempotencyStore::<TestIdemDomain, u32>::try_new(cfg).unwrap();

    // Complete c1 at t=1_000 (completed expires at 1_050).
    let IdempotencyDecision::Proceed(c1_lease) =
        store.reserve_at("c1", digest(0x81), 1_000).unwrap()
    else {
        panic!("expected Proceed");
    };
    c1_lease.complete_at(10, 1_000).unwrap();

    // Reserve in1 at t=1_010 (inflight expires at 1_110), filling max_inflight=1.
    let IdempotencyDecision::Proceed(in1_lease) =
        store.reserve_at("in1", digest(0x82), 1_010).unwrap()
    else {
        panic!("expected Proceed");
    };
    assert_eq!(store.watermark(), Ok(Some(1_010)));
    assert_eq!(store.completed_len(), Ok(1));
    assert_eq!(store.inflight_len(), Ok(1));

    // 1. PayloadMismatch on completed c1 at t=1_040 must NOT advance watermark.
    assert_eq!(
        store.reserve_at("c1", digest(0xFF), 1_040),
        Err(IdempotencyError::PayloadMismatch)
    );
    assert_eq!(store.watermark(), Ok(Some(1_010)));
    assert_eq!(store.completed_len(), Ok(1));

    // 2. InFlightConflict on in1 at t=1_080 (past c1's completed expiry 1_050) must NOT advance
    // watermark or prune c1.
    assert_eq!(
        store.reserve_at("in1", digest(0x82), 1_080),
        Err(IdempotencyError::InFlightConflict)
    );
    assert_eq!(store.watermark(), Ok(Some(1_010)));
    assert_eq!(store.completed_len(), Ok(1));

    // 3. PayloadMismatch on in1 at t=1_080 must NOT advance watermark or prune c1.
    assert_eq!(
        store.reserve_at("in1", digest(0xFE), 1_080),
        Err(IdempotencyError::PayloadMismatch)
    );
    assert_eq!(store.watermark(), Ok(Some(1_010)));
    assert_eq!(store.completed_len(), Ok(1));

    // 4. CapacityExceeded for in2 at t=1_080 must NOT advance watermark or prune c1.
    assert_eq!(
        store.reserve_at("in2", digest(0x83), 1_080),
        Err(IdempotencyError::CapacityExceeded)
    );
    assert_eq!(store.watermark(), Ok(Some(1_010)));
    assert_eq!(store.completed_len(), Ok(1));

    // 5. StaleLease on complete_at at t=1_500 (past in1's inflight expiry 1_110) must NOT advance
    // watermark or prune c1.
    assert_eq!(
        in1_lease.complete_at(20, 1_500),
        Err(IdempotencyError::StaleLease)
    );
    assert_eq!(store.watermark(), Ok(Some(1_010)));
    assert_eq!(store.completed_len(), Ok(1));

    // c1 is still live and replays at t=1_020 because none of the rejected calls advanced watermark.
    assert_eq!(
        store.reserve_at("c1", digest(0x81), 1_020),
        Ok(IdempotencyDecision::Replay(10))
    );
    assert_eq!(store.watermark(), Ok(Some(1_020)));
}

#[test]
fn idempotency_store_and_lease_fail_closed_when_mutex_is_poisoned() {
    use std::sync::Arc;

    let cfg = IdempotencyConfig::try_new(4, 600).expect("valid config");
    let store = Arc::new(IdempotencyStore::<TestIdemDomain, u32>::try_new(cfg).expect("store"));
    let IdempotencyDecision::Proceed(lease_for_complete) = store
        .reserve_at("k-complete", digest(0x11), 1_000)
        .expect("reserve")
    else {
        panic!("expected Proceed");
    };
    let IdempotencyDecision::Proceed(lease_for_abort) = store
        .reserve_at("k-abort", digest(0x22), 1_000)
        .expect("reserve")
    else {
        panic!("expected Proceed");
    };
    let IdempotencyDecision::Proceed(lease_for_drop) = store
        .reserve_at("k-drop", digest(0x33), 1_000)
        .expect("reserve")
    else {
        panic!("expected Proceed");
    };

    let poisoned_ref = Arc::clone(&store);
    let _ = std::thread::spawn(move || {
        let _guard = poisoned_ref.tables.lock().expect("lock before panic");
        panic!("simulated panic while holding idempotency mutex");
    })
    .join();

    assert_eq!(
        store.reserve_at("k-new", digest(0x44), 1_001),
        Err(IdempotencyError::StatePoisoned)
    );
    assert_eq!(
        lease_for_complete.complete_at(200, 1_002),
        Err(IdempotencyError::StatePoisoned)
    );
    assert_eq!(
        lease_for_abort.abort(),
        Err(IdempotencyError::StatePoisoned)
    );
    assert_eq!(store.watermark(), Err(IdempotencyError::StatePoisoned));
    assert_eq!(store.inflight_len(), Err(IdempotencyError::StatePoisoned));
    assert_eq!(store.completed_len(), Err(IdempotencyError::StatePoisoned));
    assert_eq!(store.len(), Err(IdempotencyError::StatePoisoned));
    assert_eq!(store.is_empty(), Err(IdempotencyError::StatePoisoned));

    // Dropping an unsettled lease after lock poisoning must not panic.
    drop(lease_for_drop);
}
