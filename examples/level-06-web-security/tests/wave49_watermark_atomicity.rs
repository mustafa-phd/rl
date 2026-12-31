#![forbid(unsafe_code)]

use level_06_web_security::auth::{AccountPresence, LoginRateLimiter, RateLimitError};
use level_06_web_security::modern_auth::{
    DEFAULT_USED_TOKEN_TTL_SECS, RecoveryError, RecoveryService,
};

#[test]
fn login_rate_limiter_prune_expired_overflow_does_not_latch_watermark() {
    let mut limiter =
        LoginRateLimiter::try_with_ip_and_account_limits(3, 60, 120, 4, 5, 60, 180, 4).unwrap();

    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.10",
            "alice@example.com",
            AccountPresence::Existing,
            50,
        ),
        Ok(())
    );
    assert_eq!(limiter.tracked_keys_len(), 1);
    assert_eq!(limiter.tracked_ip_keys_len(), 1);

    // Overflowing timestamps must be ignored before advancing the monotonic watermark.
    limiter.prune_expired(u64::MAX);
    limiter.prune_expired(u64::MAX - 100);
    // Near-max timestamp that fits account lockout (120) but overflows IP lockout (180).
    limiter.prune_expired(u64::MAX - 150);

    // Existing live entries were not pruned by rejected overflow calls.
    assert_eq!(limiter.tracked_keys_len(), 1);
    assert_eq!(limiter.tracked_ip_keys_len(), 1);

    // Normal timestamps continue to work without RateLimitError::ClockOverflow.
    assert_eq!(
        limiter.check_login_allowed(
            "203.0.113.10",
            "alice@example.com",
            AccountPresence::Existing,
            100,
        ),
        Ok(())
    );
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.10",
            "alice@example.com",
            AccountPresence::Existing,
            100,
        ),
        Ok(())
    );

    // Explicit overflowing check still reports ClockOverflow.
    assert_eq!(
        limiter.check_login_allowed(
            "203.0.113.10",
            "alice@example.com",
            AccountPresence::Existing,
            u64::MAX,
        ),
        Err(RateLimitError::ClockOverflow)
    );

    // Valid future prune clears expired records normally.
    limiter.prune_expired(500);
    assert_eq!(limiter.tracked_keys_len(), 0);
    assert_eq!(limiter.tracked_ip_keys_len(), 0);
}

#[test]
fn recovery_service_complete_email_verify_overflow_does_not_poison_watermark() {
    let mut recovery = RecoveryService::try_new().unwrap();

    let ev1 = recovery
        .issue_email_verify_at(1, "ev-overflow-1", 1_000, 60)
        .unwrap();
    let ev2 = recovery
        .issue_email_verify_at(2, "ev-overflow-2", 1_000, 60)
        .unwrap();
    let ev3 = recovery
        .issue_email_verify_at(3, "ev-overflow-3", 1_000, 60)
        .unwrap();

    // Overflow at u64::MAX and at the exact used_tokens TTL boundary must fail closed
    // before mutating active_email_verifies' monotonic watermark.
    assert_eq!(
        recovery.complete_email_verify_at(ev1, u64::MAX),
        Err(RecoveryError::InvalidTtl)
    );
    assert_eq!(
        recovery.complete_email_verify_at(ev2, u64::MAX - DEFAULT_USED_TOKEN_TTL_SECS + 1),
        Err(RecoveryError::InvalidTtl)
    );

    // Active tokens and subsequent issuance at normal timestamps remain unaffected.
    assert_eq!(recovery.complete_email_verify_at(ev3, 1_020), Ok(3));
    let ev4 = recovery
        .issue_email_verify_at(4, "ev-after-overflow", 1_030, 60)
        .unwrap();
    assert_eq!(recovery.complete_email_verify_at(ev4, 1_040), Ok(4));
}

#[test]
fn recovery_service_complete_password_reset_overflow_does_not_poison_watermark() {
    let mut recovery = RecoveryService::try_new().unwrap();

    let pr1 = recovery
        .issue_password_reset_at(10, "pr-overflow-1", 1_000, 60)
        .unwrap();
    let pr2 = recovery
        .issue_password_reset_at(20, "pr-overflow-2", 1_000, 60)
        .unwrap();
    let pr3 = recovery
        .issue_password_reset_at(30, "pr-overflow-3", 1_000, 60)
        .unwrap();

    // Overflow at u64::MAX and at the exact used_tokens TTL boundary must fail closed
    // before mutating active_password_resets' monotonic watermark.
    assert_eq!(
        recovery.complete_password_reset_at(pr1, u64::MAX),
        Err(RecoveryError::InvalidTtl)
    );
    assert_eq!(
        recovery.complete_password_reset_at(pr2, u64::MAX - DEFAULT_USED_TOKEN_TTL_SECS + 1),
        Err(RecoveryError::InvalidTtl)
    );

    // Active tokens and subsequent issuance at normal timestamps remain unaffected.
    assert_eq!(recovery.complete_password_reset_at(pr3, 1_020), Ok(2));
    assert_eq!(recovery.session_version(30), 2);
    let pr4 = recovery
        .issue_password_reset_at(40, "pr-after-overflow", 1_030, 60)
        .unwrap();
    assert_eq!(recovery.complete_password_reset_at(pr4, 1_040), Ok(2));
    assert_eq!(recovery.session_version(40), 2);
}
