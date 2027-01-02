#![cfg(test)]
#![forbid(unsafe_code)]
#![cfg(feature = "keyed")]

use ttl_store::OverflowPolicy;
use ttl_store::rate_limit::{
    FixedWindowLimiter, LockoutPolicy, LockoutWindowState, RateLimitError, SplitLockoutStore,
};

ttl_store::define_key_domains! {
    TestRateLimitDomain => b"ttl_store.test.rate_limit.v1",
    TestIpLockoutDomain => b"ttl_store.test.ip_lockout.v1",
}

#[test]
fn fixed_window_limiter_enforces_quota_resets_after_window_and_redacts_debug() {
    let limiter = FixedWindowLimiter::<TestRateLimitDomain>::try_new(2, 60, 8).unwrap();
    assert_eq!(limiter.is_empty(), Ok(true));
    assert_eq!(limiter.max_entries(), 8);

    assert_eq!(limiter.check_at("alice", 1_000), Ok(()));
    assert_eq!(limiter.check_at("alice", 1_010), Ok(()));
    assert_eq!(
        limiter.check_at("alice", 1_020),
        Err(RateLimitError::LimitExceeded {
            retry_after_unix: 1_060
        })
    );
    assert_eq!(limiter.len(), Ok(1));

    let debug_str = format!("{limiter:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("alice"));

    // Window rolls over at t = 1_060.
    assert_eq!(limiter.check_at("alice", 1_060), Ok(()));

    // Composite multi-part keys are isolated from single-part keys.
    assert_eq!(limiter.check_parts_at(&[b"admin", b"alice"], 1_060), Ok(()));
    assert_eq!(limiter.len(), Ok(2));

    assert_eq!(limiter.reset("alice"), Ok(()));
    assert_eq!(limiter.len(), Ok(1));
    assert_eq!(limiter.clear(), Ok(()));
    assert_eq!(limiter.is_empty(), Ok(true));
}

#[test]
fn fixed_window_limiter_reject_on_full_and_zeroize_on_drop() {
    rl_test_utils::assert_zeroize_on_drop::<FixedWindowLimiter<TestRateLimitDomain>>();
    rl_test_utils::assert_zeroize_on_drop::<LockoutWindowState>();
    rl_test_utils::assert_zeroize_on_drop::<SplitLockoutStore<TestIpLockoutDomain>>();

    let limiter = FixedWindowLimiter::<TestRateLimitDomain>::try_with_overflow_policy(
        2,
        60,
        1,
        OverflowPolicy::RejectOnFull,
    )
    .unwrap();
    assert_eq!(limiter.check_at("k1", 500), Ok(()));
    assert_eq!(
        limiter.check_at("k2", 505),
        Err(RateLimitError::LimitExceeded {
            retry_after_unix: 565
        })
    );
    assert_eq!(limiter.prune_expired(560), Ok(1));
    assert_eq!(limiter.check_at("k2", 560), Ok(()));
}

#[test]
fn split_lockout_store_evicts_unlocked_before_locked_and_redacts_debug() {
    let policy = LockoutPolicy::new(2, 60, 120);
    let mut store = SplitLockoutStore::<TestIpLockoutDomain>::try_new(policy, 2).unwrap();

    assert_eq!(store.record_failure("203.0.113.1", 1_000), Ok(None));
    assert_eq!(store.record_failure("203.0.113.1", 1_001), Ok(Some(1_121)));
    assert_eq!(store.record_failure("203.0.113.2", 1_002), Ok(None));
    assert_eq!(store.locked_len(), 1);
    assert_eq!(store.unlocked_len(), 1);

    // Full table evicts unlocked 203.0.113.2 first, preserving locked 203.0.113.1.
    assert_eq!(store.record_failure("203.0.113.3", 1_003), Ok(None));
    assert_eq!(store.len(), 2);
    assert_eq!(store.active_lockout("203.0.113.1", 1_004), Some(1_121));
    assert!(store.get("203.0.113.2").is_none());

    let debug_str = format!("{store:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("203.0.113.1"));
}

#[test]
fn fixed_window_limiter_fails_closed_on_clock_overflow_and_handles_ntp_rollback() {
    let limiter = FixedWindowLimiter::<TestRateLimitDomain>::try_new(1, 60, 4).unwrap();
    assert_eq!(limiter.check_at("alice", 1_000), Ok(()));
    assert_eq!(limiter.len(), Ok(1));

    // u64::MAX and u64::MAX - 1 must fail closed without pruning existing buckets.
    assert_eq!(
        limiter.check_at("alice", u64::MAX),
        Err(RateLimitError::ClockOverflow)
    );
    assert_eq!(
        limiter.check_at("bob", u64::MAX - 1),
        Err(RateLimitError::ClockOverflow)
    );
    assert_eq!(limiter.len(), Ok(1));

    // Backward NTP step does not reset quota or stall expiry.
    assert_eq!(
        limiter.check_at("alice", 900),
        Err(RateLimitError::LimitExceeded {
            retry_after_unix: 1_060
        })
    );
    assert_eq!(limiter.check_at("alice", 1_060), Ok(()));
    // Stepping back to 1_000 after observing 1_060 still enforces the new window at 1_060..1_120.
    assert_eq!(
        limiter.check_at("alice", 1_000),
        Err(RateLimitError::LimitExceeded {
            retry_after_unix: 1_120
        })
    );
}

#[test]
fn lockout_state_and_split_store_fail_closed_on_overflow_and_preserve_lockouts() {
    let policy = LockoutPolicy::new(2, 60, 120);
    let mut state = LockoutWindowState::new(1_000);
    assert_eq!(state.record_failure(1_000, policy), Ok(None));
    assert_eq!(state.failures(), 1);
    assert_eq!(
        state.record_failure(u64::MAX, policy),
        Err(RateLimitError::ClockOverflow)
    );
    assert_eq!(state.failures(), 1);
    assert_eq!(
        state.record_failure(u64::MAX - 1, policy),
        Err(RateLimitError::ClockOverflow)
    );
    assert_eq!(state.failures(), 1);

    let mut store = SplitLockoutStore::<TestIpLockoutDomain>::try_new(policy, 4).unwrap();
    assert_eq!(store.record_failure("198.51.100.7", 1_000), Ok(None));
    assert_eq!(store.record_failure("198.51.100.7", 1_001), Ok(Some(1_121)));
    assert_eq!(store.locked_len(), 1);

    assert_eq!(
        store.record_failure("198.51.100.7", u64::MAX),
        Err(RateLimitError::ClockOverflow)
    );
    assert_eq!(
        store.record_failure("198.51.100.8", u64::MAX - 1),
        Err(RateLimitError::ClockOverflow)
    );
    // Active lockout is preserved and not bypassed or dropped.
    assert_eq!(store.locked_len(), 1);
    assert_eq!(store.active_lockout("198.51.100.7", 1_010), Some(1_121));

    // Backward NTP step does not extend lockout past 1_121.
    store.prune_expired(1_121);
    assert_eq!(store.active_lockout("198.51.100.7", 1_050), None);
}

#[test]
fn fixed_window_and_split_lockout_prune_expired_reject_horizon_overflow() {
    let limiter = FixedWindowLimiter::<TestRateLimitDomain>::try_new(2, 60, 4).unwrap();
    limiter.check_at("user-a", 1_000).unwrap();
    assert_eq!(limiter.watermark(), Ok(Some(1_000)));

    assert_eq!(limiter.prune_expired(u64::MAX), Ok(0));
    assert_eq!(limiter.prune_expired(u64::MAX - 59), Ok(0));
    assert_eq!(limiter.watermark(), Ok(Some(1_000)));
    assert_eq!(limiter.len(), Ok(1));
    limiter.check_at("user-a", 1_010).unwrap();

    let policy = LockoutPolicy::new(2, 60, 120);
    let mut lockout = SplitLockoutStore::<TestIpLockoutDomain>::try_new(policy, 4).unwrap();
    assert_eq!(lockout.record_failure("ip-1", 1_000), Ok(None));
    assert_eq!(lockout.record_failure("ip-1", 1_001), Ok(Some(1_121)));

    // Both u64::MAX and timestamps within max(window_secs, lockout_secs) of u64::MAX must no-op.
    lockout.prune_expired(u64::MAX);
    lockout.prune_expired(u64::MAX - 119);
    assert_eq!(lockout.locked_len(), 1);
    assert_eq!(lockout.active_lockout("ip-1", 1_010), Some(1_121));
    assert_eq!(lockout.record_failure("ip-2", 1_010), Ok(None));
}
