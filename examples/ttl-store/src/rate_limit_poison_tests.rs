use std::sync::Arc;

use super::{FixedWindowLimiter, RateLimitError};

crate::define_key_domains! {
    PoisonTestRateLimitDomain => b"ttl_store.test.rate_limit.poison.v1",
}

#[test]
fn fixed_window_limiter_fails_closed_when_mutex_is_poisoned() {
    let limiter = Arc::new(
        FixedWindowLimiter::<PoisonTestRateLimitDomain>::try_new(2, 60, 4).expect("limiter"),
    );
    assert_eq!(limiter.check_at("alice", 1_000), Ok(()));

    let poisoned_ref = Arc::clone(&limiter);
    let _ = std::thread::spawn(move || {
        let _guard = poisoned_ref.buckets.lock().expect("lock before panic");
        panic!("simulated panic while holding rate limiter mutex");
    })
    .join();

    assert_eq!(
        limiter.check_at("alice", 1_001),
        Err(RateLimitError::StatePoisoned)
    );
    assert_eq!(
        limiter.check_parts_at(&[b"alice"], 1_001),
        Err(RateLimitError::StatePoisoned)
    );
    assert_eq!(limiter.watermark(), Err(RateLimitError::StatePoisoned));
    assert_eq!(
        limiter.prune_expired(1_100),
        Err(RateLimitError::StatePoisoned)
    );
    assert_eq!(limiter.reset("alice"), Err(RateLimitError::StatePoisoned));
    assert_eq!(limiter.clear(), Err(RateLimitError::StatePoisoned));
    assert_eq!(limiter.len(), Err(RateLimitError::StatePoisoned));
    assert_eq!(limiter.is_empty(), Err(RateLimitError::StatePoisoned));

    let rendered = format!("{limiter:?}");
    assert!(rendered.contains("<poisoned>"));
    assert!(rendered.contains("[REDACTED]"));
}
