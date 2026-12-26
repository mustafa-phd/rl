use super::*;

#[test]
fn login_rate_limiter_resists_global_login_dos_from_nonexistent_username_flood() {
    let mut limiter = LoginRateLimiter::try_with_ip_and_account_limits(
        3,   // account max failures
        60,  // account window
        300, // account lockout
        4,   // small account cap to prove non-existent users never fill it
        5,   // IP max failures
        60,  // IP window
        300, // IP lockout
        16,  // small IP cap to prove botnet IP flood never globally locks out legitimate IPs
    )
    .unwrap();

    // Legitimate existing user `alice@example.com` has 1 prior failed attempt
    assert!(
        limiter
            .record_login_failure(
                "203.0.113.10",
                "alice@example.com",
                AccountPresence::Existing,
                1_000
            )
            .is_ok()
    );
    assert_eq!(limiter.tracked_keys_len(), 1);

    // Attacker floods 2,000 non-existent usernames across 500 botnet IPs
    for i in 0..2_000usize {
        let bot_ip = format!("198.51.{}.{}", (i / 250) % 255, i % 250);
        let ghost_user = format!("nonexistent-{i}@example.com");
        let _ =
            limiter.check_login_allowed(&bot_ip, &ghost_user, AccountPresence::NonExistent, 1_005);
        let _ = dummy_credential_work(b"wrong-pass");
        let _ =
            limiter.record_login_failure(&bot_ip, &ghost_user, AccountPresence::NonExistent, 1_005);
    }

    // Account table MUST NOT have allocated a single entry for any non-existent username!
    assert_eq!(limiter.tracked_keys_len(), 1);

    // Legitimate existing user from a legitimate IP is NOT locked out and NOT evicted
    assert!(
        limiter
            .check_login_allowed(
                "203.0.113.10",
                "alice@example.com",
                AccountPresence::Existing,
                1_010
            )
            .is_ok()
    );
    // A brand-new legitimate user from a fresh IP can also log in freely
    assert!(
        limiter
            .check_login_allowed(
                "203.0.113.99",
                "bob@example.com",
                AccountPresence::Existing,
                1_010
            )
            .is_ok()
    );

    // Single-IP flood of non-existent usernames still rate-limits that attacker IP
    let mut ip_blocked = false;
    for i in 0..6 {
        let res = limiter.record_login_failure(
            "192.0.2.55",
            &format!("ghost-single-{i}@example.com"),
            AccountPresence::NonExistent,
            1_015,
        );
        if matches!(res, Err(RateLimitError::IpRateLimited { .. })) {
            ip_blocked = true;
        }
    }
    assert!(ip_blocked);
    assert_eq!(limiter.tracked_keys_len(), 1);
}

#[test]
fn login_rate_limiter_preserves_ip_counter_across_valid_logins() {
    let mut limiter = LoginRateLimiter::try_with_ip_and_account_limits(
        3,   // account max failures
        60,  // account window
        300, // account lockout
        10,  // account max entries
        4,   // IP max failures
        60,  // IP window
        300, // IP lockout
        10,  // IP max entries
    )
    .unwrap();
    let attacker_ip = "203.0.113.50";

    // Attacker accumulates 3 failed attempts from attacker_ip across multiple accounts
    assert!(
        limiter
            .record_login_failure(
                attacker_ip,
                "victim1@example.com",
                AccountPresence::Existing,
                1_000
            )
            .is_ok()
    );
    assert!(
        limiter
            .record_login_failure(
                attacker_ip,
                "victim2@example.com",
                AccountPresence::Existing,
                1_001
            )
            .is_ok()
    );
    assert!(
        limiter
            .record_login_failure(
                attacker_ip,
                "attacker@example.com",
                AccountPresence::Existing,
                1_002
            )
            .is_ok()
    );

    // Attacker performs a valid login on their own account; account record resets, IP counter MUST NOT reset
    limiter.record_login_success(attacker_ip, "attacker@example.com");
    assert_eq!(limiter.tracked_keys_len(), 2);
    assert_eq!(limiter.tracked_ip_keys_len(), 1);

    // Next failure from the same IP hits ip_max_failures (4) and locks the IP
    assert_eq!(
        limiter.record_login_failure(
            attacker_ip,
            "victim3@example.com",
            AccountPresence::Existing,
            1_003
        ),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_303 })
    );
    assert_eq!(
        limiter.check_login_allowed(
            attacker_ip,
            "victim4@example.com",
            AccountPresence::Existing,
            1_004
        ),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_303 })
    );
}

#[test]
fn login_rate_limiter_fails_closed_for_untracked_existing_accounts_when_saturated() {
    let mut limiter = LoginRateLimiter::try_with_ip_and_account_limits(
        3,   // account max failures
        60,  // account window
        300, // account lockout
        2,   // small account table capacity
        10,  // IP max failures
        60,  // IP window
        300, // IP lockout
        10,  // IP max entries
    )
    .unwrap();

    // Saturate the account table with 2 active existing accounts
    assert!(
        limiter
            .record_login_failure(
                "203.0.113.10",
                "acct1@example.com",
                AccountPresence::Existing,
                1_000
            )
            .is_ok()
    );
    assert!(
        limiter
            .record_login_failure(
                "203.0.113.11",
                "acct2@example.com",
                AccountPresence::Existing,
                1_005
            )
            .is_ok()
    );
    assert_eq!(limiter.tracked_keys_len(), 2);

    // Untracked existing account fails closed with AccountLocked while table is saturated
    assert_eq!(
        limiter.check_login_allowed(
            "203.0.113.99",
            "acct3@example.com",
            AccountPresence::Existing,
            1_010
        ),
        Err(RateLimitError::AccountLocked { unlock_at: 1_060 })
    );

    // Non-existent account also receives AccountLocked under saturation on both
    // check_login_allowed and record_login_failure to prevent user enumeration,
    // without inserting into `records`.
    assert_eq!(
        limiter.check_login_allowed(
            "203.0.113.99",
            "ghost@example.com",
            AccountPresence::NonExistent,
            1_010
        ),
        Err(RateLimitError::AccountLocked { unlock_at: 1_060 })
    );
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.99",
            "ghost@example.com",
            AccountPresence::NonExistent,
            1_010
        ),
        Err(RateLimitError::AccountLocked { unlock_at: 1_060 })
    );
    assert_eq!(limiter.tracked_keys_len(), 2);

    // Already-tracked unlocked existing account remains allowed
    assert!(
        limiter
            .check_login_allowed(
                "203.0.113.10",
                "acct1@example.com",
                AccountPresence::Existing,
                1_010
            )
            .is_ok()
    );

    // Once the oldest window expires at t=1060, untracked existing and non-existent
    // accounts are both admitted again
    assert!(
        limiter
            .check_login_allowed(
                "203.0.113.99",
                "acct3@example.com",
                AccountPresence::Existing,
                1_060
            )
            .is_ok()
    );
    assert!(
        limiter
            .check_login_allowed(
                "203.0.113.99",
                "ghost@example.com",
                AccountPresence::NonExistent,
                1_060
            )
            .is_ok()
    );
}

#[test]
fn login_rate_limiter_evicts_unlocked_ips_before_locked_when_lockout_shorter_than_window() {
    // ip_lockout_secs (20) < ip_window_secs (60): locked IP expires sooner (t=1020) than
    // unlocked IP (t=1061), so naive EvictSoonest would evict the locked IP first.
    let mut limiter = LoginRateLimiter::try_with_ip_and_account_limits(
        3,  // account max failures
        60, // account window
        60, // account lockout
        10, // account max entries
        2,  // IP max failures
        60, // IP window
        20, // IP lockout (< IP window)
        2,  // IP max entries
    )
    .unwrap();

    // Lock 203.0.113.10 until t=1020
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.10",
            "ghost-1",
            AccountPresence::NonExistent,
            1_000
        ),
        Ok(())
    );
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.10",
            "ghost-2",
            AccountPresence::NonExistent,
            1_000
        ),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_020 })
    );

    // Fill the second slot with an unlocked IP (window expires at t=1061)
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.20",
            "ghost-3",
            AccountPresence::NonExistent,
            1_001
        ),
        Ok(())
    );
    assert_eq!(limiter.tracked_ip_keys_len(), 2);

    // A third IP arrives at t=1005: must evict unlocked 203.0.113.20, NOT locked 203.0.113.10
    assert_eq!(
        limiter.record_login_failure(
            "203.0.113.30",
            "ghost-4",
            AccountPresence::NonExistent,
            1_005
        ),
        Ok(())
    );
    assert_eq!(limiter.tracked_ip_keys_len(), 2);
    assert_eq!(
        limiter.check_login_allowed(
            "203.0.113.10",
            "alice@example.com",
            AccountPresence::Existing,
            1_006
        ),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_020 })
    );
}

#[test]
fn login_rate_limiter_preserves_locked_ips_during_partial_lockout_flood_and_falls_back_when_all_locked()
 {
    let mut limiter = LoginRateLimiter::try_with_ip_and_account_limits(
        3,  // account max failures
        60, // account window
        60, // account lockout
        10, // account max entries
        2,  // IP max failures
        60, // IP window
        30, // IP lockout
        3,  // IP max entries
    )
    .unwrap();

    // Lock two IPs: ip-a until 1030, ip-b until 1035
    assert!(
        limiter
            .record_login_failure("198.51.100.1", "g1", AccountPresence::NonExistent, 1_000)
            .is_ok()
    );
    assert_eq!(
        limiter.record_login_failure("198.51.100.1", "g2", AccountPresence::NonExistent, 1_000),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_030 })
    );
    assert!(
        limiter
            .record_login_failure("198.51.100.2", "g3", AccountPresence::NonExistent, 1_005)
            .is_ok()
    );
    assert_eq!(
        limiter.record_login_failure("198.51.100.2", "g4", AccountPresence::NonExistent, 1_005),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_035 })
    );

    // Flood 20 single-failure unlocked IPs: the single unlocked slot rotates while both locked IPs stay locked
    for i in 10..30u32 {
        let flood_ip = format!("198.51.100.{i}");
        assert_eq!(
            limiter.record_login_failure(&flood_ip, "ghost", AccountPresence::NonExistent, 1_010),
            Ok(())
        );
    }
    assert_eq!(limiter.tracked_ip_keys_len(), 3);
    assert_eq!(
        limiter.check_login_allowed("198.51.100.1", "alice", AccountPresence::Existing, 1_011),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_030 })
    );
    assert_eq!(
        limiter.check_login_allowed("198.51.100.2", "alice", AccountPresence::Existing, 1_011),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_035 })
    );

    // Now lock the 3rd slot (198.51.100.29) until 1042 so ALL 3 tracked IPs are actively locked
    assert_eq!(
        limiter.record_login_failure(
            "198.51.100.29",
            "ghost",
            AccountPresence::NonExistent,
            1_012
        ),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_042 })
    );

    // When every tracked IP is actively locked, fallback evicts the soonest-expiring locked IP (198.51.100.1)
    assert_eq!(
        limiter.record_login_failure(
            "198.51.100.99",
            "ghost",
            AccountPresence::NonExistent,
            1_013
        ),
        Ok(())
    );
    assert_eq!(limiter.tracked_ip_keys_len(), 3);
    assert!(
        limiter
            .check_login_allowed("198.51.100.1", "alice", AccountPresence::Existing, 1_014)
            .is_ok()
    );
    assert_eq!(
        limiter.check_login_allowed("198.51.100.2", "alice", AccountPresence::Existing, 1_014),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_035 })
    );
    assert_eq!(
        limiter.check_login_allowed("198.51.100.29", "alice", AccountPresence::Existing, 1_014),
        Err(RateLimitError::IpRateLimited { unlock_at: 1_042 })
    );
}

#[test]
fn login_rate_limiter_implements_zeroize_on_drop() {
    rl_test_utils::assert_zeroize_on_drop::<LoginRateLimiter>();
}
