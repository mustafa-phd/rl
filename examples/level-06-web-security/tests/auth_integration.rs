#![forbid(unsafe_code)]

use level_06_web_security::auth::*;

fn strict_hs256_policy(now_unix: u64) -> JwtValidationPolicy<'static> {
    JwtValidationPolicy::strict(
        "https://auth.example.com",
        "api.example.com",
        Some("JWT"),
        now_unix,
        0,
        Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    )
    .with_separate_leeways(0, DEFAULT_JWT_MAX_LEEWAY_SECS)
}

#[test]
fn canonical_email_prevents_case_and_whitespace_prehijacking() {
    let a = CanonicalEmail::parse("  Alice@Company.COM ").unwrap();
    let b = CanonicalEmail::parse("alice@company.com").unwrap();
    assert_eq!(a, b);
    assert_eq!(a.as_str(), "alice@company.com");

    assert_eq!(
        CanonicalEmail::parse("no-at-sign.com"),
        Err(EmailError::InvalidEmail)
    );
    assert_eq!(
        CanonicalEmail::parse("a@b@c.com"),
        Err(EmailError::InvalidEmail)
    );
    assert_eq!(
        CanonicalEmail::parse("a@localhost"),
        Err(EmailError::InvalidEmail)
    );
    assert_eq!(
        CanonicalEmail::parse("a\r\n@company.com"),
        Err(EmailError::InvalidEmail)
    );
}

#[test]
fn jwt_validates_happy_path_and_rejects_attacks() {
    let key = Hs256Key::new(*b"super-strong-jwt-hmac-key-32byte");
    let wrong_key = Hs256Key::new(*b"wrong-jwt-hmac-secret-at-least32");
    let header = SafeJwtHeader::hs256()
        .with_typ("JWT")
        .unwrap()
        .with_kid("key-2026-01")
        .unwrap();
    let claims = JwtClaims {
        sub: "user-42".into(),
        iss: "https://auth.example.com".into(),
        aud: "api.example.com".into(),
        jti: None,
        exp: 2_000,
        nbf: Some(1_000),
        iat: Some(1_000),
    };

    let token = sign_jwt_hs256(&key, &header, &claims).unwrap();
    let verified = validate_jwt_hs256(token.as_str(), &key, &strict_hs256_policy(1_500)).unwrap();
    assert_eq!(verified.sub, "user-42");

    // Expired token
    assert_eq!(
        validate_jwt_hs256(token.as_str(), &key, &strict_hs256_policy(2_000)),
        Err(JwtError::TokenExpired {
            exp: 2_000,
            now: 2_000,
        })
    );
    // Not yet valid
    assert_eq!(
        validate_jwt_hs256(token.as_str(), &key, &strict_hs256_policy(999)),
        Err(JwtError::TokenNotYetValid {
            nbf: 1_000,
            now: 999,
        })
    );
    // Wrong key
    assert_eq!(
        validate_jwt_hs256(token.as_str(), &wrong_key, &strict_hs256_policy(1_500)),
        Err(JwtError::InvalidSignature)
    );

    let header_policy = JwtHeaderPolicy {
        algorithm_policy: AlgorithmPolicy::AllowList(&["HS256"]),
        expected_typ: Some("JWT"),
        allowed_jku_hosts: &[],
        kid_validation: KidValidationMode::EnforceSafeChars,
    };

    // alg: none attack
    let alg_none = JwtHeader {
        alg: "None".into(),
        typ: Some("JWT".into()),
        kid: None,
        jku: None,
        x5u: None,
        crit: None,
    };
    assert_eq!(
        validate_jwt_header(&alg_none, &header_policy),
        Err(JwtError::AlgNoneForbidden("None".into()))
    );

    // kid path traversal
    let bad_kid = JwtHeader {
        alg: "HS256".into(),
        typ: None,
        kid: Some("../../etc/passwd".into()),
        jku: None,
        x5u: None,
        crit: None,
    };
    assert_eq!(
        validate_jwt_header(&bad_kid, &header_policy),
        Err(JwtError::UnsafeKid)
    );

    // untrusted jku URL
    let bad_jku = JwtHeader {
        alg: "HS256".into(),
        typ: None,
        kid: None,
        jku: Some("https://evil.example/jwks.json".into()),
        x5u: None,
        crit: None,
    };
    assert_eq!(
        validate_jwt_header(&bad_jku, &header_policy),
        Err(JwtError::UntrustedKeyUrl)
    );
}

#[test]
fn typestate_mfa_guard_and_rate_limiter_work() {
    use rl_test_utils::assert_send_sync;
    assert_send_sync::<AuthSession<Unauthenticated>>();
    assert_send_sync::<AuthSession<PasswordVerified>>();
    assert_send_sync::<AuthSession<MfaVerified>>();
    assert_eq!(std::mem::size_of::<Unauthenticated>(), 0);
    assert_eq!(std::mem::size_of::<PasswordVerified>(), 0);
    assert_eq!(std::mem::size_of::<MfaVerified>(), 0);
    assert_eq!(
        std::mem::size_of::<AuthSession<MfaVerified>>(),
        std::mem::size_of::<String>()
    );

    let pwd_verifier = ConstantTimePasswordVerifier::new("correct-horse-battery-staple").unwrap();
    let mfa_verifier = ConstantTimeOtpVerifier::new("482910").unwrap();
    assert_eq!(
        format!("{pwd_verifier:?}"),
        "ConstantTimePasswordVerifier([REDACTED])"
    );
    assert_eq!(
        format!("{mfa_verifier:?}"),
        "ConstantTimeOtpVerifier([REDACTED])"
    );

    assert_eq!(
        AuthSession::new("s1")
            .unwrap()
            .verify_password("wrong-password", &pwd_verifier)
            .unwrap_err(),
        SessionError::InvalidCredentials
    );
    let pwd_ok = AuthSession::new("s1")
        .unwrap()
        .verify_password("correct-horse-battery-staple", &pwd_verifier)
        .unwrap();
    assert_ne!(pwd_ok.session_id(), "s1");
    assert_eq!(pwd_ok.session_id().len(), 64);
    assert_eq!(
        pwd_ok.verify_mfa("000000", &mfa_verifier).unwrap_err(),
        SessionError::InvalidMfaCode
    );

    let pwd_s2 = AuthSession::new("s2")
        .unwrap()
        .verify_password("correct-horse-battery-staple", &pwd_verifier)
        .unwrap();
    let pwd_s2_id = pwd_s2.session_id().to_string();
    assert_ne!(pwd_s2_id, "s2");
    assert_eq!(pwd_s2_id.len(), 64);
    assert!(
        pwd_s2_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    let mfa_ok = pwd_s2.verify_mfa("482910", &mfa_verifier).unwrap();
    assert_ne!(mfa_ok.session_id(), "s2");
    assert_ne!(mfa_ok.session_id(), pwd_s2_id);
    assert_eq!(mfa_ok.session_id().len(), 64);
    assert!(
        mfa_ok
            .session_id()
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    let receipt = mfa_ok.perform_privileged_action("export");
    assert_eq!(receipt, "[REDACTED]:export");
    assert!(!receipt.contains(mfa_ok.session_id()));
    assert!(!receipt.contains(&pwd_s2_id));

    assert!(verify_otp_constant_time("482910", "482910"));
    assert!(!verify_otp_constant_time("482910", "482911"));

    let mut limiter = LoginRateLimiter::try_new(3, 60, 300).unwrap();
    assert!(limiter.record_failure("alice", 100).is_ok());
    assert!(limiter.record_failure("alice", 110).is_ok());
    assert_eq!(
        limiter.record_failure("alice", 120),
        Err(RateLimitError::AccountLocked { unlock_at: 420 })
    );
    assert_eq!(
        limiter.check_allowed("alice", 200),
        Err(RateLimitError::AccountLocked { unlock_at: 420 })
    );
    assert!(limiter.check_allowed("alice", 420).is_ok());
}

#[test]
fn jku_url_validator_rejects_authority_smuggling_and_bad_ports() {
    let allowed = [
        token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(
            "auth.example.com",
        )
        .unwrap(),
    ];
    assert!(is_allowed_https_url(
        "https://auth.example.com:443/jwks.json",
        &allowed
    ));
    assert!(is_allowed_https_url(
        "https://auth.example.com?v=1",
        &allowed
    ));
    assert!(is_allowed_https_url_with_ports(
        "https://auth.example.com:8443/jwks.json",
        &["auth.example.com"],
        &[443, 8443]
    ));

    for bad in [
        "https://evil.com?auth.example.com",
        "https://evil.com#auth.example.com",
        "https://auth.example.com:6379/jwks.json",
        "https://auth.example.com:8443/jwks.json",
        "https://auth.example.com:000443/jwks.json",
        "https://auth.example.com:80/jwks.json",
        "https://auth.example.com:notaport/jwks.json",
        "https://auth.example.com:99999/jwks.json",
        "https://auth.example.com:0/jwks.json",
        "https://auth.example.com:/jwks.json",
        "https://auth.example.com:443:80/jwks.json",
        "https://auth.example.com\n/jwks.json",
        "https://auth.example.com /jwks.json",
    ] {
        assert!(
            !is_allowed_https_url(bad, &allowed),
            "expected jku URL to be rejected: {bad}"
        );
    }

    // validate_jwt_header rejects non-443 ports on allowlisted jku/x5u hosts
    let header_policy = JwtHeaderPolicy {
        algorithm_policy: AlgorithmPolicy::AllowList(&["HS256"]),
        expected_typ: Some("JWT"),
        allowed_jku_hosts: &allowed,
        kid_validation: KidValidationMode::EnforceSafeChars,
    };
    let bad_port_header = JwtHeader {
        alg: "HS256".into(),
        typ: Some("JWT".into()),
        kid: None,
        jku: Some("https://auth.example.com:6379/jwks.json".into()),
        x5u: None,
        crit: None,
    };
    assert_eq!(
        validate_jwt_header(&bad_port_header, &header_policy),
        Err(JwtError::UntrustedKeyUrl)
    );
    let ok_port_header = JwtHeader {
        jku: Some("https://auth.example.com:443/jwks.json".into()),
        ..bad_port_header
    };
    assert!(validate_jwt_header(&ok_port_header, &header_policy).is_ok());
}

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
fn canonical_email_rejects_invisible_unicode_and_non_ascii_letters() {
    // Valid RFC-safe local-part and DNS labels succeed
    for valid in [
        "alice+alerts@sub-1.company.com",
        "first.last_01%tag@example.co.uk",
    ] {
        assert!(
            CanonicalEmail::parse(valid).is_ok(),
            "expected valid email for {valid:?}"
        );
    }

    for bad in [
        "alice\u{200B}@company.com",
        "\u{FEFF}alice@company.com",
        "ali\u{200D}ce@company.com",
        "Älice@company.com",
        "alice@compäny.com",
        // Malformed local-part characters and dot placement
        "alice/admin@company.com",
        "alice:pass@company.com",
        "alice?x=1@company.com",
        "alice<script>@company.com",
        "alice;drop@company.com",
        ".alice@company.com",
        "alice.@company.com",
        "a..b@company.com",
        // Malformed DNS domain labels
        "alice@-company.com",
        "alice@company-.com",
        "alice@comp_any.com",
        "alice@company.com/evil",
        "alice@company.com:443",
    ] {
        assert_eq!(
            CanonicalEmail::parse(bad),
            Err(EmailError::InvalidEmail),
            "expected invalid email for {bad:?}"
        );
    }
}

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
fn is_allowed_https_url_with_ports_supports_canonical_ipv6_and_rejects_malformed_entries() {
    // Expanded IPv6 allowlist entry matches compressed & uppercase URLs on allowed ports
    let expanded_ipv6 = vec!["[2001:0db8:0000:0000:0000:0000:0000:0001]".to_string()];
    assert!(is_allowed_https_url_with_ports(
        "https://[2001:db8::1]/jwks.json",
        &expanded_ipv6,
        &[443, 8443]
    ));
    assert!(is_allowed_https_url_with_ports(
        "https://[2001:DB8::1]:443/jwks.json",
        &expanded_ipv6,
        &[443, 8443]
    ));
    assert!(is_allowed_https_url_with_ports(
        "https://[2001:db8::1]:8443/jwks.json",
        &expanded_ipv6,
        &[443, 8443]
    ));
    assert!(!is_allowed_https_url_with_ports(
        "https://[2001:db8::1]:9443/jwks.json",
        &expanded_ipv6,
        &[443, 8443]
    ));
    assert!(!is_allowed_https_url_with_ports(
        "https://[2001:db8::1]:08443/jwks.json",
        &expanded_ipv6,
        &[443, 8443]
    ));

    // Compressed IPv6 allowlist entry matches expanded URL on explicit non-443 port only
    let compressed_ipv6 = vec!["[2001:db8::1]".to_string()];
    assert!(is_allowed_https_url_with_ports(
        "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:8443/jwks.json",
        &compressed_ipv6,
        &[8443]
    ));
    assert!(!is_allowed_https_url_with_ports(
        "https://[2001:db8::1]/jwks.json",
        &compressed_ipv6,
        &[8443]
    ));
    assert!(!is_allowed_https_url_with_ports(
        "https://[2001:db8::1]:443/jwks.json",
        &compressed_ipv6,
        &[8443]
    ));

    // Loopback canonicalization (`[0:0:0:0:0:0:0:1]` <-> `[::1]`)
    assert!(is_allowed_https_url_with_ports(
        "https://[::1]:8443/jwks.json",
        &["[0:0:0:0:0:0:0:1]".to_string()],
        &[8443]
    ));

    // Zero ports are ignored/rejected
    assert!(!is_allowed_https_url_with_ports(
        "https://[2001:db8::1]/jwks.json",
        &compressed_ipv6,
        &[0]
    ));
    assert!(!is_allowed_https_url_with_ports(
        "https://[2001:db8::1]:0/jwks.json",
        &compressed_ipv6,
        &[0, 8443]
    ));
    assert!(is_allowed_https_url_with_ports(
        "https://[2001:db8::1]:8443/jwks.json",
        &compressed_ipv6,
        &[0, 8443]
    ));

    // Malformed allowlist entries (host:port, empty, unbracketed IPv6, non-IPv6 in brackets, bad brackets)
    for (bad_host, probe_url) in [
        ("[2001:db8::1]:443", "https://[2001:db8::1]:443/jwks.json"),
        ("[2001:db8::1]:443", "https://[2001:db8::1]:8443/jwks.json"),
        (
            "auth.example.com:443",
            "https://auth.example.com:443/jwks.json",
        ),
        ("", "https://auth.example.com:443/jwks.json"),
        ("2001:db8::1", "https://[2001:db8::1]:443/jwks.json"),
        ("[not-ipv6]", "https://[not-ipv6]:443/jwks.json"),
        ("[127.0.0.1]", "https://[127.0.0.1]:443/jwks.json"),
        ("[]", "https://[]:443/jwks.json"),
        ("[fe80::1%eth0]", "https://[fe80::1%eth0]:443/jwks.json"),
        ("[2001:db8::1", "https://[2001:db8::1]:443/jwks.json"),
        ("2001:db8::1]", "https://[2001:db8::1]:443/jwks.json"),
        ("[[2001:db8::1]]", "https://[2001:db8::1]:443/jwks.json"),
        ("[2001:db8::1]]", "https://[2001:db8::1]:443/jwks.json"),
        ("[2001:db8::1]extra", "https://[2001:db8::1]:443/jwks.json"),
        (
            "auth[1].example.com",
            "https://auth[1].example.com:443/jwks.json",
        ),
        (
            "auth.example.com]",
            "https://auth.example.com]:443/jwks.json",
        ),
    ] {
        assert!(
            !is_allowed_https_url_with_ports(probe_url, &[bad_host.to_string()], &[443, 8443]),
            "expected malformed allowlist host '{bad_host}' to be rejected for '{probe_url}'"
        );
    }

    // Malformed URL brackets/ports still rejected against a valid IPv6 allowlist
    for bad_url in [
        "https://[2001:db8::1/jwks.json",
        "https://2001:db8::1:8443/jwks.json",
        "https://[2001:db8::1]::8443/jwks.json",
        "https://[2001:db8::1]:8443:443/jwks.json",
        "https://[2001:db8::1]:/jwks.json",
        "https://[2001:db8::1]extra:8443/jwks.json",
    ] {
        assert!(
            !is_allowed_https_url_with_ports(bad_url, &compressed_ipv6, &[443, 8443]),
            "expected malformed URL '{bad_url}' to be rejected"
        );
    }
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
