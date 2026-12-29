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
    assert!(limiter.is_empty());
    assert_eq!(limiter.max_entries(), 8);

    assert_eq!(limiter.check_at("alice", 1_000), Ok(()));
    assert_eq!(limiter.check_at("alice", 1_010), Ok(()));
    assert_eq!(
        limiter.check_at("alice", 1_020),
        Err(RateLimitError::LimitExceeded {
            retry_after_unix: 1_060
        })
    );
    assert_eq!(limiter.len(), 1);

    let debug_str = format!("{limiter:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("alice"));

    // Window rolls over at t = 1_060.
    assert_eq!(limiter.check_at("alice", 1_060), Ok(()));

    // Composite multi-part keys are isolated from single-part keys.
    assert_eq!(limiter.check_parts_at(&[b"admin", b"alice"], 1_060), Ok(()));
    assert_eq!(limiter.len(), 2);

    limiter.reset("alice");
    assert_eq!(limiter.len(), 1);
    limiter.clear();
    assert!(limiter.is_empty());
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
    assert_eq!(limiter.prune_expired(560), 1);
    assert_eq!(limiter.check_at("k2", 560), Ok(()));
}

#[test]
fn split_lockout_store_evicts_unlocked_before_locked_and_redacts_debug() {
    let policy = LockoutPolicy::new(2, 60, 120);
    let mut store = SplitLockoutStore::<TestIpLockoutDomain>::try_new(policy, 2).unwrap();

    assert_eq!(store.record_failure("203.0.113.1", 1_000), None);
    assert_eq!(store.record_failure("203.0.113.1", 1_001), Some(1_121));
    assert_eq!(store.record_failure("203.0.113.2", 1_002), None);
    assert_eq!(store.locked_len(), 1);
    assert_eq!(store.unlocked_len(), 1);

    // Full table evicts unlocked 203.0.113.2 first, preserving locked 203.0.113.1.
    assert_eq!(store.record_failure("203.0.113.3", 1_003), None);
    assert_eq!(store.len(), 2);
    assert_eq!(store.active_lockout("203.0.113.1", 1_004), Some(1_121));
    assert!(store.get("203.0.113.2").is_none());

    let debug_str = format!("{store:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("203.0.113.1"));
}
