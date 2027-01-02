#![cfg(test)]
#![forbid(unsafe_code)]

use ttl_store::{MonotonicReplayStore, ReplayError};

fn assert_ttl_replay_and_clock_rollback() {
    let mut store = MonotonicReplayStore::<[u8; 16]>::new(2);
    assert!(store.is_empty());
    assert_eq!(store.max_entries(), 2);
    assert_eq!(store.watermark(), None);

    // Advance watermark to 1_000 and record first nonce with TTL=60 (expires at 1_060).
    let wm = store
        .check_and_record_with_ttl(&[0xA1; 16], 1_000, 60)
        .expect("first nonce accepted");
    assert_eq!(wm, 1_000);
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.len(), 1);

    // Roll clock back to 900 with TTL=10 (raw 900 + 10 <= watermark 1_000).
    // Watermark stays 1_000 and deadline is derived from watermark (1_010).
    let wm2 = store
        .check_and_record_with_ttl(&[0xB2; 16], 900, 10)
        .expect("second nonce accepted under clock rollback");
    assert_eq!(wm2, 1_000);
    assert_eq!(store.len(), 2);

    // Replaying either nonce at rolled-back or forward timestamps fails.
    assert_eq!(
        store.check_and_record_with_ttl(&[0xB2; 16], 900, 10),
        Err(ReplayError::Replayed)
    );
    assert_eq!(
        store.check_and_record_with_ttl(&[0xB2; 16], 1_005, 10),
        Err(ReplayError::Replayed)
    );

    // Store is full (max_entries = 2): RejectOnFull holds under rollback.
    assert_eq!(
        store.check_and_record_with_ttl(&[0xC3; 16], 850, 30),
        Err(ReplayError::CapacityExceeded)
    );
    assert_eq!(store.len(), 2);

    // Advance to 1_010: second nonce expires and is pruned automatically on insert.
    assert_eq!(
        store.check_and_record_with_ttl(&[0xC3; 16], 1_010, 30),
        Ok(1_010)
    );
    assert_eq!(store.len(), 2);
    assert_eq!(store.watermark(), Some(1_010));

    // Pruning with a rolled-back timestamp must not regress watermark or drop live entries.
    assert_eq!(store.prune_expired(500), 0);
    assert_eq!(store.watermark(), Some(1_010));
    assert_eq!(store.len(), 2);
}

fn assert_explicit_deadline_rollback_rejection() {
    let mut store = MonotonicReplayStore::<[u8; 16]>::new(2);

    // Record JTI A valid until 200 at t = 150.
    assert_eq!(store.check_and_record_until(&[1; 16], 150, 200), Ok(150));
    assert_eq!(
        store.check_and_record_until(&[1; 16], 160, 200),
        Err(ReplayError::Replayed)
    );

    // Advance clock to 250 with JTI B (expires at 300): JTI A is pruned.
    assert_eq!(store.check_and_record_until(&[2; 16], 250, 300), Ok(250));
    assert_eq!(store.len(), 1);
    assert_eq!(store.watermark(), Some(250));

    // Step clock backward to 150 and attempt to replay pruned JTI A (expires_at = 200):
    // watermark is 250 >= 200, so it must be rejected as ExpiredDeadline.
    assert_eq!(store.effective_now(150), 250);
    assert_eq!(
        store.check_and_record_until(&[1; 16], 150, 200),
        Err(ReplayError::ExpiredDeadline)
    );
    assert_eq!(store.len(), 1);
    assert_eq!(store.watermark(), Some(250));
}

fn assert_permanent_record_and_pruning() {
    let mut store = MonotonicReplayStore::<[u8; 16]>::new(2);

    assert_eq!(store.check_and_record_with_ttl(&[1; 16], 100, 20), Ok(100));
    assert_eq!(store.check_and_record_with_ttl(&[2; 16], 100, 50), Ok(100));
    assert_eq!(
        store.check_and_record_permanent(&[3; 16]),
        Err(ReplayError::CapacityExceeded)
    );

    // Advance watermark to 120 without explicit pruning, then insert permanent record:
    // entry_live_ref prunes key 1 (expires_at = 120) and admits key 3 permanently.
    assert_eq!(store.observe_time(120), 120);
    assert_eq!(store.check_and_record_permanent(&[3; 16]), Ok(()));
    assert_eq!(store.len(), 2);

    // Permanent record survives future pruning and rejects replays.
    assert_eq!(store.prune_expired(1_000_000), 1);
    assert_eq!(store.len(), 1);
    assert_eq!(
        store.check_and_record_permanent(&[3; 16]),
        Err(ReplayError::Replayed)
    );
}

fn assert_u64_max_and_initial_watermark() {
    let mut store = MonotonicReplayStore::<u64>::with_initial_watermark(4, 500);
    assert_eq!(store.watermark(), Some(500));
    assert_eq!(store.effective_now(100), 500);
    assert_eq!(
        store.check_and_record_until(&1, 100, 500),
        Err(ReplayError::ExpiredDeadline)
    );

    let mut sat = MonotonicReplayStore::<u64>::new(4);
    assert_eq!(
        sat.check_and_record_with_ttl(&1, u64::MAX, 60),
        Err(ReplayError::ExpiredDeadline)
    );
    assert!(sat.is_empty());
    assert!(!ReplayError::Replayed.to_string().is_empty());
    assert!(!ReplayError::CapacityExceeded.to_string().is_empty());
    assert!(!ReplayError::ExpiredDeadline.to_string().is_empty());
}

fn assert_zero_alloc_hot_rejection_paths() {
    let mut store = MonotonicReplayStore::<String>::new(2);
    store
        .check_and_record_with_ttl("tok-1", 1_000, 60)
        .expect("warmup 1");
    store
        .check_and_record_with_ttl("tok-2", 1_000, 60)
        .expect("warmup 2");

    // Replayed borrowed &str key must allocate zero bytes (no String clone).
    let replay_res = ALLOC.assert_zero_allocs("MonotonicReplayStore::replayed", || {
        store.check_and_record_with_ttl("tok-1", 1_010, 60)
    });
    assert_eq!(replay_res, Err(ReplayError::Replayed));

    // CapacityExceeded on borrowed &str key must allocate zero bytes (no String clone).
    let cap_res = ALLOC.assert_zero_allocs("MonotonicReplayStore::capacity_exceeded", || {
        store.check_and_record_with_ttl("tok-3", 1_010, 60)
    });
    assert_eq!(cap_res, Err(ReplayError::CapacityExceeded));

    // ExpiredDeadline must allocate zero bytes.
    let exp_res = ALLOC.assert_zero_allocs("MonotonicReplayStore::expired_deadline", || {
        store.check_and_record_until("tok-4", 900, 1_000)
    });
    assert_eq!(exp_res, Err(ReplayError::ExpiredDeadline));
}

fn assert_clear_preserves_monotonic_watermark() {
    let mut store = MonotonicReplayStore::<[u8; 16]>::new(2);
    assert_eq!(
        store.check_and_record_until(&[9; 16], 1_000, 1_060),
        Ok(1_000)
    );
    assert_eq!(store.len(), 1);
    assert_eq!(store.watermark(), Some(1_000));

    store.clear();
    assert!(store.is_empty());
    // Watermark must NEVER reset backward after clear().
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.effective_now(500), 1_000);
    // An expired deadline relative to the preserved watermark is still rejected.
    assert_eq!(
        store.check_and_record_until(&[9; 16], 500, 950),
        Err(ReplayError::ExpiredDeadline)
    );
}

fn assert_horizon_guarded_pruning_prevents_watermark_latch() {
    let mut store = MonotonicReplayStore::<[u8; 16]>::new(4);
    assert_eq!(
        store.check_and_record_with_ttl(&[0x11; 16], 1_000, 60),
        Ok(1_000)
    );
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.len(), 1);

    // Default 1-second horizon rejects u64::MAX without latching watermark or evicting live entries.
    let pruned_max = ALLOC.assert_zero_allocs("MonotonicReplayStore::prune_expired_max", || {
        store.prune_expired(u64::MAX)
    });
    assert_eq!(pruned_max, 0);
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.len(), 1);

    // Custom 60-second horizon rejects u64::MAX - 59 without latching watermark.
    let pruned_horizon = ALLOC.assert_zero_allocs(
        "MonotonicReplayStore::prune_expired_with_horizon_overflow",
        || store.prune_expired_with_horizon(u64::MAX - 59, 60),
    );
    assert_eq!(pruned_horizon, 0);
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.len(), 1);

    // Live entry still blocks replay and subsequent timed recording succeeds.
    assert_eq!(
        store.check_and_record_with_ttl(&[0x11; 16], 1_020, 60),
        Err(ReplayError::Replayed)
    );
    assert_eq!(
        store.check_and_record_with_ttl(&[0x22; 16], 1_020, 60),
        Ok(1_020)
    );
    assert_eq!(store.watermark(), Some(1_020));
    assert_eq!(store.len(), 2);

    // Legitimate pruning with a valid horizon removes expired entries.
    assert_eq!(store.prune_expired_with_horizon(1_060, 60), 1);
    assert_eq!(store.watermark(), Some(1_060));
    assert_eq!(store.len(), 1);
}

rl_alloc_counter::allocation_budget_suite! {
    runner monotonic_replay_store_invariants_and_zero_alloc_rejections {
        assert_ttl_replay_and_clock_rollback,
        assert_explicit_deadline_rollback_rejection,
        assert_permanent_record_and_pruning,
        assert_u64_max_and_initial_watermark,
        assert_clear_preserves_monotonic_watermark,
        assert_horizon_guarded_pruning_prevents_watermark_latch,
        assert_zero_alloc_hot_rejection_paths,
    }
}
