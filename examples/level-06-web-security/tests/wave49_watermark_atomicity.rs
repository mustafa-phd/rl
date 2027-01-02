#![cfg(test)]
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

#[test]
fn recovery_service_issue_scoped_token_overflow_does_not_poison_watermark() {
    let mut recovery = RecoveryService::try_new().unwrap();

    let long_ttl = u64::MAX - 1_050;
    let ev_valid = recovery
        .issue_email_verify_at(1, "ev-initial", 1_000, long_ttl)
        .unwrap();
    let pr_valid = recovery
        .issue_password_reset_at(2, "pr-initial", 1_000, long_ttl)
        .unwrap();

    // First issuance with overflowing ttl_secs must fail before advancing active watermark.
    let ttl_overflow_ts = u64::MAX - 10;
    assert_eq!(
        recovery
            .issue_email_verify_at(99, "ev-first-overflow", ttl_overflow_ts, 60)
            .unwrap_err(),
        RecoveryError::InvalidTtl
    );
    assert_eq!(
        recovery
            .issue_password_reset_at(99, "pr-first-overflow", ttl_overflow_ts, 60)
            .unwrap_err(),
        RecoveryError::InvalidTtl
    );
    // Re-issuing for an existing user with timestamp fitting ttl_secs=60 but overflowing
    // DEFAULT_USED_TOKEN_TTL_SECS (86_400) must also fail atomically without advancing watermarks.
    let near_max = u64::MAX - 100;
    assert_eq!(
        recovery
            .issue_email_verify_at(1, "ev-reissue-overflow", near_max, 60)
            .unwrap_err(),
        RecoveryError::InvalidTtl
    );
    assert_eq!(
        recovery
            .issue_password_reset_at(2, "pr-reissue-overflow", near_max, 60)
            .unwrap_err(),
        RecoveryError::InvalidTtl
    );

    assert_eq!(recovery.active_email_verifies_watermark(), Some(1_000));
    assert_eq!(recovery.active_password_resets_watermark(), Some(1_000));
    assert_eq!(recovery.used_tokens_watermark(), None);

    // Subsequent completions at normal timestamps continue to succeed.
    assert_eq!(recovery.complete_email_verify_at(ev_valid, 1_020), Ok(1));
    assert_eq!(recovery.complete_password_reset_at(pr_valid, 1_020), Ok(2));
}

#[test]
fn recovery_service_prune_expired_overflow_does_not_poison_watermarks() {
    let mut recovery = RecoveryService::try_new().unwrap();

    let ev = recovery
        .issue_email_verify_at(1, "ev-prune", 1_000, 60)
        .unwrap();
    let pr = recovery
        .issue_password_reset_at(2, "pr-prune", 1_000, 60)
        .unwrap();

    // Overflowing prune timestamps must return 0 without advancing any store watermark.
    assert_eq!(recovery.prune_expired(u64::MAX), 0);
    assert_eq!(recovery.prune_expired(u64::MAX - 100), 0);
    assert_eq!(
        recovery.prune_expired(u64::MAX - DEFAULT_USED_TOKEN_TTL_SECS + 1),
        0
    );

    assert_eq!(recovery.active_email_verifies_watermark(), Some(1_000));
    assert_eq!(recovery.active_password_resets_watermark(), Some(1_000));
    assert_eq!(recovery.used_tokens_watermark(), None);
    assert_eq!(recovery.active_email_verifies_len(), 1);
    assert_eq!(recovery.active_password_resets_len(), 1);

    // Normal completions and later valid prune continue to work.
    assert_eq!(recovery.complete_email_verify_at(ev, 1_020), Ok(1));
    assert_eq!(recovery.complete_password_reset_at(pr, 1_020), Ok(2));
    assert!(recovery.prune_expired(1_020 + DEFAULT_USED_TOKEN_TTL_SECS) >= 2);
    assert_eq!(recovery.used_tokens_len(), 0);
}

#[test]
fn login_rate_limiter_record_failure_checks_ip_policy_before_observing_watermark() {
    // ip_policy has a larger window (300s) and lockout (600s) than account_policy (60s / 120s).
    let mut limiter =
        LoginRateLimiter::try_with_ip_and_account_limits(3, 60, 120, 4, 5, 300, 600, 4).unwrap();

    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.10",
            "alice@example.com",
            AccountPresence::Existing,
            1_000,
        ),
        Ok(())
    );

    // Near-max timestamp fits account_policy (120s) but overflows ip_policy (600s).
    let near_max = u64::MAX - 200;
    assert_eq!(
        limiter.record_failure("alice@example.com", near_max),
        Err(RateLimitError::ClockOverflow)
    );

    // Shared watermark was not latched, so two-layer checks at normal timestamps still work.
    assert_eq!(
        limiter.check_login_allowed(
            "203.0.113.10",
            "alice@example.com",
            AccountPresence::Existing,
            1_010,
        ),
        Ok(())
    );
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.10",
            "alice@example.com",
            AccountPresence::Existing,
            1_010,
        ),
        Ok(())
    );
}
