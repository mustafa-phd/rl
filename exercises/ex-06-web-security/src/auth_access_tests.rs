use super::*;

#[test]
fn test_constant_time_eq() {
    let parsed = ex_guard_kit::ParsedSource::parse(include_str!("auth_access.rs"))
        .expect("auth_access.rs must parse cleanly as Rust 2024 source");
    parsed
        .assert_non_exhaustive("src/auth_access.rs", &["AuthError"])
        .expect("حارس #[non_exhaustive] على AuthError");
    parsed
        .assert_newtype_private("src/auth_access.rs", "CanonicalEmail")
        .expect("حارس خصوصية الحقل الداخلي في CanonicalEmail");
    parsed
        .assert_newtype_private("src/auth_access.rs", "Secret")
        .expect("حارس خصوصية الحقل الداخلي في Secret");
    let body = parsed
        .unique_fn_body("src/auth_access.rs", "constant_time_eq")
        .expect("constant_time_eq must have a unique production definition");

    assert!(constant_time_eq(b"hmac-tag-1234", b"hmac-tag-1234"));
    assert!(!constant_time_eq(b"hmac-tag-1234", b"hmac-tag-1235"));
    assert!(!constant_time_eq(b"Xmac-tag-1234", b"hmac-tag-1234"));
    assert!(!constant_time_eq(b"hmac-Xag-1234", b"hmac-tag-1234"));
    assert!(!constant_time_eq(b"short", b"longer"));
    assert!(constant_time_eq(b"", b""));

    assert!(
        !parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
        "constant_time_eq must not use short-circuit equality (`==`, `!=`, `.eq()`, `.cmp()`, `.all()`, `.any()`, helper delegation, or local alias rebindings) on its parameters"
    );
    assert!(
        !body.contains_call("constant_time_eq"),
        "constant_time_eq must not self-recurse"
    );
    assert!(
        body.has_loop(),
        "constant_time_eq must iterate across all bytes in a loop"
    );
    assert!(
        !body.has_loop_early_exit(),
        "constant_time_eq must not use early exit (`return`, `break`, or `?`) inside the comparison loop"
    );
    assert!(
        (body.has_bitwise_op_or_trait_fn("^") || body.has_bitwise_op_or_trait_fn("^="))
            && (body.has_bitwise_op_or_trait_fn("|") || body.has_bitwise_op_or_trait_fn("|="))
            && body.has_call_with_tainted_param_arg(&["black_box"]),
        "constant_time_eq must accumulate differences with bitwise `^` and `|`/`|=` and pass the tainted accumulator through `black_box`"
    );
}

#[test]
fn test_canonical_email() {
    let a = CanonicalEmail::parse("  Alice@Company.COM ").expect("valid email");
    let b = CanonicalEmail::parse("alice@company.com").expect("valid email");
    assert_eq!(a, b);
    assert_eq!(a.as_str(), "alice@company.com");

    for (raw, expected) in [
        (
            "User.Name_1+tag-2%3@Sub-1.Example-2.COM",
            "user.name_1+tag-2%3@sub-1.example-2.com",
        ),
        (
            "123_456+789-0%a.b@99-mail.01-corp.org",
            "123_456+789-0%a.b@99-mail.01-corp.org",
        ),
    ] {
        assert_eq!(
            CanonicalEmail::parse(raw)
                .expect("valid email with allowed non-alphabetic characters should succeed")
                .as_str(),
            expected
        );
    }

    for invalid in [
        "",
        "   ",
        "no-at-sign.com",
        "a@b@c.com",
        "@company.com",
        "alice@",
        "a@localhost",
        "a@.company.com",
        "a@company.com.",
        "a@company..com",
        "a b@company.com",
        "a\r\n@company.com",
        "älice@company.com",
        ".alice@company.com",
        "alice.@company.com",
        "ali..ce@company.com",
        "alice!@company.com",
        "alice$bob@company.com",
        "alice/bob@company.com",
        "alice@-company.com",
        "alice@company-.com",
        "alice@comp_any.com",
        "alice@comp!any.com",
    ] {
        assert_eq!(
            CanonicalEmail::parse(invalid),
            Err(AuthError::InvalidEmail),
            "must reject invalid email: {invalid:?}"
        );
    }

    let too_long_local = format!("{}@company.com", "a".repeat(65));
    assert_eq!(
        CanonicalEmail::parse(&too_long_local),
        Err(AuthError::InvalidEmail)
    );

    let too_long_label = format!("alice@{}.com", "b".repeat(64));
    assert_eq!(
        CanonicalEmail::parse(&too_long_label),
        Err(AuthError::InvalidEmail)
    );

    let max_len_email = format!(
        "{}@{}.{}.{}.com",
        "a".repeat(64),
        "b".repeat(61),
        "c".repeat(61),
        "d".repeat(61)
    );
    assert_eq!(max_len_email.len(), 254);
    assert_eq!(
        CanonicalEmail::parse(&max_len_email)
            .expect("254-byte email with valid <=63-byte RFC 1035 labels should be accepted")
            .as_str(),
        max_len_email
    );

    let too_long_total = format!(
        "{}@{}.{}.{}.com",
        "a".repeat(64),
        "b".repeat(62),
        "c".repeat(61),
        "d".repeat(61)
    );
    assert_eq!(too_long_total.len(), 255);
    assert_eq!(
        CanonicalEmail::parse(&too_long_total),
        Err(AuthError::InvalidEmail)
    );
}

#[test]
fn test_mfa_typestate_session() {
    for blank in ["", " ", "   ", "\t\n"] {
        assert_eq!(
            ConstantTimePasswordVerifier::new(blank).unwrap_err(),
            AuthError::EmptySecret,
            "ConstantTimePasswordVerifier::new must reject blank input {blank:?}"
        );
        assert_eq!(
            ConstantTimeOtpVerifier::new(blank).unwrap_err(),
            AuthError::EmptySecret,
            "ConstantTimeOtpVerifier::new must reject blank input {blank:?}"
        );
        assert_eq!(
            AuthSession::new(blank).unwrap_err(),
            AuthError::EmptySessionId,
            "AuthSession::new must reject blank input {blank:?}"
        );
    }

    let expected_pwd = dynamic_test_secret("pwd");
    let wrong_pwd = format!("{expected_pwd}-wrong");
    let expected_otp = dynamic_test_secret("otp");
    let wrong_otp = format!("{expected_otp}-wrong");

    let raw_pwd_verifier =
        ConstantTimePasswordVerifier::new(&expected_pwd).expect("non-empty password");
    let raw_mfa_verifier = ConstantTimeOtpVerifier::new(&expected_otp).expect("non-empty OTP");

    let pwd_debug = format!("{raw_pwd_verifier:?}");
    assert!(pwd_debug.contains("[REDACTED]"));
    assert!(!pwd_debug.contains(&expected_pwd));

    let mfa_debug = format!("{raw_mfa_verifier:?}");
    assert!(mfa_debug.contains("[REDACTED]"));
    assert!(!mfa_debug.contains(&expected_otp));

    let pwd_verifier = CountingPasswordVerifier::new(&expected_pwd);
    let mfa_verifier = CountingMfaVerifier::new(&expected_otp);

    assert_eq!(
        AuthSession::new("s1")
            .expect("non-empty session id")
            .verify_password(&wrong_pwd, &pwd_verifier)
            .unwrap_err(),
        AuthError::InvalidCredentials
    );
    assert_eq!(
        pwd_verifier.calls(),
        1,
        "verify_password must invoke PasswordVerifier on rejection"
    );
    assert_eq!(mfa_verifier.calls(), 0);

    let pwd_ok = AuthSession::new("s1")
        .expect("non-empty session id")
        .verify_password(&expected_pwd, &pwd_verifier)
        .expect("password should succeed");
    assert_eq!(
        pwd_verifier.calls(),
        2,
        "verify_password must invoke PasswordVerifier on acceptance"
    );
    assert!(!pwd_ok.session_id().trim().is_empty());
    assert_ne!(
        pwd_ok.session_id(),
        "s1",
        "verify_password must rotate session_id immediately (OWASP ASVS V3.2.1)"
    );
    assert!(
        !pwd_ok.session_id().contains("s1"),
        "rotated session_id must not embed the pre-auth session_id"
    );
    assert_eq!(
        pwd_ok.verify_mfa(&wrong_otp, &mfa_verifier).unwrap_err(),
        AuthError::InvalidMfaCode
    );
    assert_eq!(
        mfa_verifier.calls(),
        1,
        "verify_mfa must invoke MfaVerifier on rejection"
    );

    let pwd_s2 = AuthSession::new("s2")
        .expect("non-empty session id")
        .verify_password(&expected_pwd, &pwd_verifier)
        .expect("password should succeed");
    let pwd_s2_id = pwd_s2.session_id().to_string();
    assert!(!pwd_s2_id.trim().is_empty());
    assert_ne!(pwd_s2_id, "s2");
    assert!(!pwd_s2_id.contains("s2"));

    let mfa_ok = pwd_s2
        .verify_mfa(&expected_otp, &mfa_verifier)
        .expect("MFA should succeed");
    assert_eq!(pwd_verifier.calls(), 3);
    assert_eq!(
        mfa_verifier.calls(),
        2,
        "verify_mfa must invoke MfaVerifier on acceptance"
    );

    let pwd_s2_repeat = AuthSession::new("s2")
        .expect("non-empty session id")
        .verify_password(&expected_pwd, &pwd_verifier)
        .expect("repeat password should succeed");
    let pwd_s2_repeat_id = pwd_s2_repeat.session_id().to_string();
    let mfa_repeat = pwd_s2_repeat
        .verify_mfa(&expected_otp, &mfa_verifier)
        .expect("repeat MFA should succeed");

    assert_ne!(
        pwd_s2_id, pwd_s2_repeat_id,
        "repeated verify_password calls must produce distinct session IDs"
    );
    assert_ne!(
        mfa_ok.session_id(),
        mfa_repeat.session_id(),
        "repeated verify_mfa calls must produce distinct session IDs"
    );

    let session_debug = format!("{mfa_ok:?}");
    assert!(session_debug.contains("[REDACTED]"));
    assert!(!session_debug.contains(mfa_ok.session_id()));
    assert!(!session_debug.contains(&pwd_s2_id));
    assert!(!session_debug.contains("s2"));
    assert!(!mfa_ok.session_id().trim().is_empty());
    assert_ne!(mfa_ok.session_id(), "s2");
    assert_ne!(mfa_ok.session_id(), pwd_s2_id);
    assert!(!mfa_ok.session_id().contains("s2"));
    assert!(!mfa_ok.session_id().contains(&pwd_s2_id));
    let receipt = mfa_ok.perform_privileged_action("export");
    assert_eq!(receipt, "[REDACTED]:export");
    assert!(!receipt.contains(mfa_ok.session_id()));
    assert!(!receipt.contains(&pwd_s2_id));
}

#[test]
fn test_authorize_tenant_resource() {
    // Owner in same tenant
    assert!(authorize_tenant_resource(10, 42, Role::Member, 10, 42));
    // Admin in same tenant
    assert!(authorize_tenant_resource(10, 99, Role::Admin, 10, 42));
    // Another member in same tenant (BOLA)
    assert!(!authorize_tenant_resource(10, 43, Role::Member, 10, 42));
    // Admin from another tenant (cross-tenant isolation)
    assert!(!authorize_tenant_resource(20, 99, Role::Admin, 10, 42));
    // Same user ID across different tenants must still be rejected
    assert!(!authorize_tenant_resource(20, 42, Role::Member, 10, 42));
    assert!(!authorize_tenant_resource(20, 42, Role::Admin, 10, 42));
}

#[test]
fn test_secret_redaction() {
    let api_key = Secret::new("sk_live_very_secret_token".to_string());
    assert_eq!(format!("{api_key:?}"), "[REDACTED]");
    assert_eq!(format!("{api_key}"), "[REDACTED]");
    assert_eq!(api_key.expose_secret(), "sk_live_very_secret_token");

    let db_pass = Secret::new("pg_pass_9f8e7d".to_string());
    assert_eq!(format!("{db_pass:?}"), "[REDACTED]");
    assert_eq!(format!("{db_pass}"), "[REDACTED]");
    assert_eq!(db_pass.expose_secret(), "pg_pass_9f8e7d");
}

#[test]
fn test_sanitize_csv_cell() {
    assert_eq!(
        sanitize_csv_cell("=CMD|' /C calc'!A0"),
        "'=CMD|' /C calc'!A0"
    );
    assert_eq!(sanitize_csv_cell("+1+1"), "'+1+1");
    assert_eq!(sanitize_csv_cell("-2+3"), "'-2+3");
    assert_eq!(sanitize_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
    assert_eq!(sanitize_csv_cell("\t=1+1"), "'\t=1+1");
    assert_eq!(sanitize_csv_cell("\r=1+1"), "'\r=1+1");
    assert_eq!(sanitize_csv_cell("\n=1+1"), "'\n=1+1");
    assert_eq!(sanitize_csv_cell("\tnormal"), "'\tnormal");
    assert_eq!(sanitize_csv_cell("\rnormal"), "'\rnormal");
    assert_eq!(sanitize_csv_cell("\nnormal"), "'\nnormal");
    assert_eq!(sanitize_csv_cell(" =1+1"), "' =1+1");
    assert_eq!(sanitize_csv_cell("   -2+3"), "'   -2+3");
    assert_eq!(sanitize_csv_cell(" normal"), " normal");
    assert_eq!(sanitize_csv_cell("normal value"), "normal value");
    assert_eq!(sanitize_csv_cell(""), "");

    // Invisible format/control prefixes (soft hyphen, ALM, BOM, ZWSP, ZWNJ, ZWJ, LRM, RLM,
    // bidi embeddings/overrides/isolates, WJ, NUL, C0 controls) before formulas
    for bypassed in [
        "\u{00AD}=1+1",
        "\u{061C}=1+1",
        "\u{FEFF}=1+1",
        "\u{200B}+1+1",
        "\u{200C}-2+3",
        "\u{200D}@SUM(A1:A2)",
        "\u{200E}=1+1",
        "\u{200F}+1+1",
        "\u{202A}-2+3",
        "\u{202E}=CMD|' /C calc'!A0",
        "\u{2060}=HYPERLINK(\"http://evil\")",
        "\u{2066}=1+1",
        "\u{2069}@SUM(A1:A2)",
        "\0=CMD|' /C calc'!A0",
        "\x01\x02 =1+1",
        "\u{FEFF}\u{200B}\u{202E}  =1+1",
    ] {
        assert_eq!(
            sanitize_csv_cell(bypassed),
            format!("'{bypassed}"),
            "must neutralize invisible/control prefix before formula: {bypassed:?}"
        );
    }
    assert_eq!(sanitize_csv_cell("\u{FEFF}hello"), "\u{FEFF}hello");
    assert_eq!(sanitize_csv_cell("\u{200F}مرحبا"), "\u{200F}مرحبا");
}
