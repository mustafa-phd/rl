use super::*;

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
    // Case-mismatched issuer must be rejected (Issuer comparison is literal and case-sensitive)
    let wrong_case_iss_claims = JwtClaims {
        iss: "https://AUTH.example.com".into(),
        ..claims.clone()
    };
    let wrong_case_token = sign_jwt_hs256(&key, &header, &wrong_case_iss_claims).unwrap();
    assert_eq!(
        validate_jwt_hs256(wrong_case_token.as_str(), &key, &strict_hs256_policy(1_500)),
        Err(JwtError::InvalidIssuer {
            expected: "https://auth.example.com".into(),
            actual: "https://AUTH.example.com".into(),
        })
    );

    let header_policy = JwtHeaderPolicy::with_allowlist(&["HS256"], Some("JWT"));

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
    let header_policy =
        JwtHeaderPolicy::with_allowlist(&["HS256"], Some("JWT")).with_allowed_jku_hosts(&allowed);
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
