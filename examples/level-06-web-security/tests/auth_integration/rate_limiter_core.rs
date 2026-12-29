use super::*;

#[test]
fn login_rate_limiter_prunes_expired_and_enforces_entry_cap() {
    let mut limiter = LoginRateLimiter::try_with_max_entries(3, 60, 300, 2).unwrap();
    assert!(limiter.record_failure("u1", 100).is_ok());
    assert!(limiter.record_failure("u2", 110).is_ok());
    assert_eq!(limiter.tracked_keys_len(), 2);

    // At t=200 both u1 and u2 are expired; inserting u3 prunes them
    assert!(limiter.record_failure("u3", 200).is_ok());
    assert_eq!(limiter.tracked_keys_len(), 1);

    // Filling past cap while all slots hold active windows fails closed (no eviction)
    assert!(limiter.record_failure("u4", 205).is_ok());
    assert_eq!(
        limiter.check_allowed("u5", 210),
        Err(RateLimitError::AccountLocked { unlock_at: 260 })
    );
    assert_eq!(
        limiter.record_failure("u5", 210),
        Err(RateLimitError::AccountLocked { unlock_at: 260 })
    );
    assert_eq!(limiter.tracked_keys_len(), 2);

    // Once u3's window expires at t=260, pruning frees its slot for u5
    assert!(limiter.check_allowed("u5", 260).is_ok());
    assert!(limiter.record_failure("u5", 260).is_ok());
    assert_eq!(limiter.tracked_keys_len(), 2);
}

#[test]
fn login_rate_limiter_fails_closed_when_all_slots_are_actively_locked() {
    let mut limiter = LoginRateLimiter::try_with_max_entries(2, 60, 300, 2).unwrap();

    // Lock victim1 until 405
    assert!(limiter.record_failure("victim1", 100).is_ok());
    assert_eq!(
        limiter.record_failure("victim1", 105),
        Err(RateLimitError::AccountLocked { unlock_at: 405 })
    );

    // Lock victim2 until 415
    assert!(limiter.record_failure("victim2", 110).is_ok());
    assert_eq!(
        limiter.record_failure("victim2", 115),
        Err(RateLimitError::AccountLocked { unlock_at: 415 })
    );
    assert_eq!(limiter.tracked_keys_len(), 2);

    // Saturation: new key fails closed in both check_allowed and record_failure
    // with earliest active unlock_at (405) and neither locked victim is evicted
    assert_eq!(
        limiter.check_allowed("attacker", 120),
        Err(RateLimitError::AccountLocked { unlock_at: 405 })
    );
    assert_eq!(
        limiter.record_failure("attacker", 120),
        Err(RateLimitError::AccountLocked { unlock_at: 405 })
    );
    assert_eq!(limiter.tracked_keys_len(), 2);
    assert_eq!(
        limiter.check_allowed("victim1", 120),
        Err(RateLimitError::AccountLocked { unlock_at: 405 })
    );
    assert_eq!(
        limiter.check_allowed("victim2", 120),
        Err(RateLimitError::AccountLocked { unlock_at: 415 })
    );

    // Once victim1's lockout expires at t=405, check_allowed allows untracked keys
    // and prune_expired frees victim1's slot on record_failure
    assert!(limiter.check_allowed("attacker", 405).is_ok());
    assert!(limiter.record_failure("attacker", 405).is_ok());
    assert_eq!(limiter.tracked_keys_len(), 2);
    assert_eq!(
        limiter.check_allowed("victim2", 405),
        Err(RateLimitError::AccountLocked { unlock_at: 415 })
    );

    // Now victim2 is locked until 415 and attacker has an active window until 465;
    // untracked keys must fail closed with the earliest active expiry (415) without evicting attacker
    assert_eq!(
        limiter.check_allowed("another", 406),
        Err(RateLimitError::AccountLocked { unlock_at: 415 })
    );
    assert_eq!(
        limiter.record_failure("another", 406),
        Err(RateLimitError::AccountLocked { unlock_at: 415 })
    );
    assert_eq!(limiter.tracked_keys_len(), 2);
    assert_eq!(
        limiter.check_allowed("victim2", 406),
        Err(RateLimitError::AccountLocked { unlock_at: 415 })
    );

    // Once victim2's lockout expires at t=415, another is admitted without evicting attacker
    assert!(limiter.check_allowed("another", 415).is_ok());
    assert!(limiter.record_failure("another", 415).is_ok());
    assert_eq!(limiter.tracked_keys_len(), 2);
}

#[test]
fn login_rate_limiter_blocks_dummy_account_eviction_attack() {
    let mut limiter = LoginRateLimiter::try_with_max_entries(3, 60, 300, 2).unwrap();

    // Attacker sends 2 failed logins for victim (just below lockout threshold)
    assert!(limiter.record_failure("victim", 100).is_ok());
    assert!(limiter.record_failure("victim", 105).is_ok());

    // Attacker fills the remaining slot with dummy1, then tries dummy2 to evict victim
    assert!(limiter.record_failure("dummy1", 110).is_ok());
    assert_eq!(limiter.tracked_keys_len(), 2);
    assert_eq!(
        limiter.check_allowed("dummy2", 115),
        Err(RateLimitError::AccountLocked { unlock_at: 160 })
    );
    assert_eq!(
        limiter.record_failure("dummy2", 115),
        Err(RateLimitError::AccountLocked { unlock_at: 160 })
    );
    assert_eq!(limiter.tracked_keys_len(), 2);

    // Victim is still tracked and locks out on the 3rd failure even while capacity is full
    assert!(limiter.check_allowed("victim", 120).is_ok());
    assert_eq!(
        limiter.record_failure("victim", 120),
        Err(RateLimitError::AccountLocked { unlock_at: 420 })
    );
    assert_eq!(
        limiter.check_allowed("victim", 121),
        Err(RateLimitError::AccountLocked { unlock_at: 420 })
    );
}

#[test]
fn login_rate_limiter_fails_closed_at_u64_max_without_resetting_counters_and_handles_rollback() {
    let mut limiter =
        LoginRateLimiter::try_with_ip_and_account_limits(3, 60, 120, 4, 5, 60, 120, 4).unwrap();

    // Two failures for alice (one short of lockout).
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.9",
            "alice@example.com",
            AccountPresence::Existing,
            1_000
        ),
        Ok(())
    );
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.9",
            "alice@example.com",
            AccountPresence::Existing,
            1_005
        ),
        Ok(())
    );

    // Overflowing timestamps must fail closed across all entry points without resetting counters.
    assert_eq!(
        limiter.check_login_allowed(
            "203.0.113.9",
            "alice@example.com",
            AccountPresence::Existing,
            u64::MAX
        ),
        Err(RateLimitError::ClockOverflow)
    );
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.9",
            "alice@example.com",
            AccountPresence::Existing,
            u64::MAX
        ),
        Err(RateLimitError::ClockOverflow)
    );
    assert_eq!(
        limiter.record_failure("alice@example.com", u64::MAX - 1),
        Err(RateLimitError::ClockOverflow)
    );

    // The 3rd failure at a valid timestamp must still trigger the lockout (counter was NOT reset).
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.9",
            "alice@example.com",
            AccountPresence::Existing,
            1_010
        ),
        Err(RateLimitError::AccountLocked { unlock_at: 1_130 })
    );
    assert_eq!(
        limiter.check_login_allowed(
            "203.0.113.9",
            "alice@example.com",
            AccountPresence::Existing,
            1_011
        ),
        Err(RateLimitError::AccountLocked { unlock_at: 1_130 })
    );

    // Advancing watermark to 1_130 expires the lockout; stepping back to 1_050 must NOT re-lock it.
    limiter.prune_expired(1_130);
    assert_eq!(
        limiter.check_login_allowed(
            "203.0.113.9",
            "alice@example.com",
            AccountPresence::Existing,
            1_050
        ),
        Ok(())
    );
}

#[test]
fn auth_session_implements_zeroize_on_drop_and_redacts_debug() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<AuthSession<Unauthenticated>>();
    assert_zeroize_on_drop::<AuthSession<PasswordVerified>>();
    assert_zeroize_on_drop::<AuthSession<MfaVerified>>();

    let pwd_verifier = ConstantTimePasswordVerifier::new("correct-horse-battery-staple").unwrap();
    let mfa_verifier = ConstantTimeOtpVerifier::new("482910").unwrap();

    let unauth = AuthSession::new("secret-session-token-42").unwrap();
    let unauth_debug = format!("{unauth:?}");
    assert!(unauth_debug.contains("[REDACTED]"));
    assert!(!unauth_debug.contains("secret-session-token-42"));

    let pwd_ok = unauth
        .verify_password("correct-horse-battery-staple", &pwd_verifier)
        .unwrap();
    let pwd_id = pwd_ok.session_id().to_string();
    let pwd_debug = format!("{pwd_ok:?}");
    assert!(pwd_debug.contains("[REDACTED]"));
    assert!(!pwd_debug.contains("secret-session-token-42"));
    assert!(!pwd_debug.contains(&pwd_id));

    let mfa_ok = pwd_ok.verify_mfa("482910", &mfa_verifier).unwrap();
    let mfa_debug = format!("{mfa_ok:?}");
    assert!(mfa_debug.contains("[REDACTED]"));
    assert!(!mfa_debug.contains("secret-session-token-42"));
    assert!(!mfa_debug.contains(&pwd_id));
    assert!(!mfa_debug.contains(mfa_ok.session_id()));
}

#[test]
fn auth_session_rejects_empty_constructors_and_rotates_on_every_auth_step() {
    use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};

    assert_send_sync::<NonEmptySecret>();
    assert_send_sync::<SessionId>();
    assert_zeroize_on_drop::<NonEmptySecret>();
    assert_zeroize_on_drop::<SessionId>();

    assert_eq!(
        AuthSession::new("").unwrap_err(),
        SessionError::EmptySessionId
    );
    assert_eq!(
        AuthSession::new("   ").unwrap_err(),
        SessionError::EmptySessionId
    );
    assert_eq!(
        ConstantTimePasswordVerifier::new("").unwrap_err(),
        SessionError::EmptySecret
    );
    assert_eq!(
        ConstantTimePasswordVerifier::new(" \t ").unwrap_err(),
        SessionError::EmptySecret
    );
    assert_eq!(
        ConstantTimeOtpVerifier::new("").unwrap_err(),
        SessionError::EmptySecret
    );
    assert_eq!(
        ConstantTimeOtpVerifier::new(" \n ").unwrap_err(),
        SessionError::EmptySecret
    );

    let pwd = ConstantTimePasswordVerifier::new("correct-horse-battery-staple").unwrap();
    let otp = ConstantTimeOtpVerifier::new("482910").unwrap();
    let initial_id = "attacker-planted-cookie-99";

    let pwd_a = AuthSession::new(initial_id)
        .unwrap()
        .verify_password("correct-horse-battery-staple", &pwd)
        .unwrap();
    let pwd_a_id = pwd_a.session_id().to_string();
    let mfa_a = pwd_a.verify_mfa("482910", &otp).unwrap();

    let pwd_b = AuthSession::new(initial_id)
        .unwrap()
        .verify_password("correct-horse-battery-staple", &pwd)
        .unwrap();
    let pwd_b_id = pwd_b.session_id().to_string();
    let mfa_b = pwd_b.verify_mfa("482910", &otp).unwrap();

    for id in [
        &pwd_a_id[..],
        mfa_a.session_id(),
        &pwd_b_id[..],
        mfa_b.session_id(),
    ] {
        assert_eq!(id.len(), 64);
        assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(id, initial_id);
    }
    assert_ne!(pwd_a_id, mfa_a.session_id());
    assert_ne!(pwd_b_id, mfa_b.session_id());
    assert_ne!(pwd_a_id, pwd_b_id);
    assert_ne!(mfa_a.session_id(), mfa_b.session_id());
}
