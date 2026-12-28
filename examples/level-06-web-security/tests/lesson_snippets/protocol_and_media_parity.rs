use super::{compile_and_run_l06_std_snippet, extract_l06_rust_block, read_l06_lesson};

#[test]
fn lesson_6_5b_extracted_atomic_debit_cas_behavior() {
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    let b_cas = extract_l06_rust_block(&l05b, "fn try_atomic_debit(");
    assert!(
        b_cas.contains("compare_exchange_weak("),
        "Lesson 6.5b must use compare_exchange_weak for atomic debit"
    );
    compile_and_run_l06_std_snippet(
        "proto_media_l05b_atomic_debit",
        &b_cas,
        r#"
        use std::sync::{Arc, Barrier};
        use std::thread;

        let shared = Arc::new(AtomicU64::new(100));
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (b, bar) = (Arc::clone(&shared), Arc::clone(&barrier));
                thread::spawn(move || {
                    bar.wait();
                    try_atomic_debit(&b, 30)
                })
            })
            .collect();

        let (mut ok, mut err) = (0usize, 0usize);
        for h in handles {
            match h.join().unwrap() {
                Ok(_) => ok += 1,
                Err(_) => err += 1,
            }
        }
        assert_eq!((ok, err, shared.load(Ordering::Acquire)), (3, 5, 10));
        "#,
    );
}

#[test]
fn lesson_6_5c_webhook_verifier_hmac_length_prefix_and_markdown_parity() {
    use hmac::{KeyInit, Mac};
    use level_06_web_security::protocol::{WebhookError, WebhookVerifier};
    use token_primitives::{HmacSha256, hex_encode};

    let secret = [0x3Cu8; 32];
    let verifier = WebhookVerifier::try_new(secret.to_vec()).expect("valid 32-byte secret");
    let ts = 1_760_000_000i64;
    let body = br#"{"event":"invoice.paid","amount":500}"#;

    let mut mac = HmacSha256::new_from_slice(&secret).expect("valid HMAC key");
    mac.update(&ts.to_be_bytes());
    mac.update(&(5u64).to_be_bytes());
    mac.update(b"evt_1");
    mac.update(&(body.len() as u64).to_be_bytes());
    mac.update(body);
    let expected_hex = hex_encode(&mac.finalize().into_bytes());

    let verifier_hex = verifier.sign(ts, "evt_1", body).expect("sign must succeed");
    assert_eq!(verifier_hex, expected_hex);
    assert_eq!(
        verifier.verify(ts + 20, ts, "evt_1", body, &expected_hex),
        Ok(())
    );
    assert_eq!(
        verifier.verify(ts + 25, ts, "evt_1", body, &expected_hex),
        Err(WebhookError::ReplayedNonce)
    );
    assert_eq!(
        verifier.verify(ts + 26, ts, "evt_forged", body, &expected_hex),
        Err(WebhookError::InvalidSignature)
    );
    assert_eq!(
        verifier.verify(ts + 400, ts, "evt_2", body, &expected_hex),
        Err(WebhookError::StaleTimestamp)
    );
    assert_eq!(verifier.sign(ts, "", body), Err(WebhookError::EmptyNonce));

    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    assert!(
        l05c.contains("WebhookVerifier")
            && l05c.contains("WebhookError::ReplayedNonce")
            && l05c.contains("examples/level-06-web-security/src/protocol/webhook.rs"),
        "Lesson 6.5c must reference WebhookVerifier, ReplayedNonce, and protocol/webhook.rs"
    );
}

#[test]
fn lesson_6_6_extracted_caa_critical_flag_behavior() {
    let l06 = read_l06_lesson("06-infrastructure-dos-and-patch-bypass.md");
    let b_caa = extract_l06_rust_block(&l06, "fn is_ca_authorized(");
    assert!(
        b_caa.contains("flags & 0x80 != 0"),
        "Lesson 6.6 is_ca_authorized must check RFC 8659 Issuer Critical Flag"
    );
    compile_and_run_l06_std_snippet(
        "proto_media_l06_caa_critical_flag",
        &b_caa,
        r#"
        assert!(is_ca_authorized("letsencrypt.org", &[]));
        assert!(is_ca_authorized(
            "letsencrypt.org",
            &[(0x80, "iodef", "mailto:sec@example.com"), (0x80, "issuewild", ";")]
        ));
        assert!(!is_ca_authorized("letsencrypt.org", &[(0, "issue", ";")]));
        assert!(is_ca_authorized(
            "LETSENCRYPT.ORG",
            &[(0x80, "issue", "letsencrypt.org; validationmethods=dns-01")]
        ));
        assert!(!is_ca_authorized(
            "rogue-ca.example",
            &[(0x80, "issue", "letsencrypt.org")]
        ));
        assert!(!is_ca_authorized(
            "letsencrypt.org",
            &[(0, "issue", "letsencrypt.org"), (0x80, "futureext", "strict=1")]
        ));
        assert!(!is_ca_authorized(
            "letsencrypt.org",
            &[(0x81, "futureext", "strict=1"), (0, "issue", "letsencrypt.org")]
        ));
        assert!(is_ca_authorized(
            "letsencrypt.org",
            &[(0, "issue", "letsencrypt.org"), (0x00, "futureext", "hint=1")]
        ));
        "#,
    );
    assert!(
        l06.contains("issuewild") && l06.contains("rfc8659"),
        "Lesson 6.6 must document issuewild and RFC 8659"
    );
}

#[test]
fn lesson_6_1_to_6_1c_markdown_and_api_parity() {
    let l61 = read_l06_lesson("01-authentication-identity-and-ato.md");
    assert!(
        l61.contains("verify_otp_constant_time") && l61.contains("subtle::ConstantTimeEq"),
        "Lesson 6.1 must teach constant-time OTP verification with subtle::ConstantTimeEq"
    );
    assert!(
        l61.contains("src/auth.rs"),
        "Lesson 6.1 must link companion crate src/auth.rs"
    );

    let l61b = read_l06_lesson("01b-passkeys-argon2id-and-mfa-hardening.md");
    assert!(
        !l61b.contains("record_totp_slot")
            && !l61b.contains("OtpWindowTracker")
            && !l61b.contains("record_slot"),
        "Lesson 6.1b must not reference nonexistent TOTP helper symbols"
    );

    let l61c = read_l06_lesson("01c-account-recovery-and-enterprise-identity.md");
    assert!(
        !l61c.contains("CorsCredentialsMode") && !l61c.contains("split_jwt_parts"),
        "Lesson 6.1c must not prematurely introduce CorsCredentialsMode or split_jwt_parts"
    );
}

#[test]
fn lesson_6_2_extracted_jpeg_entropy_scanner_and_crate_exif_stripper_parity() {
    use level_06_web_security::injection::strip_jpeg_exif_metadata;

    let l02 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    let b_scan = extract_l06_rust_block(&l02, "fn scan_jpeg_entropy(");
    compile_and_run_l06_std_snippet(
        "proto_media_l02_scan_jpeg_entropy",
        &b_scan,
        r#"
        let entropy = [0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xFF, 0xD9];
        assert_eq!(scan_jpeg_entropy(&entropy, 0), Ok(7));
        assert!(scan_jpeg_entropy(&[0x12, 0x34, 0xFF], 0).is_err());
        "#,
    );

    let real_jpeg = [
        0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x0A, b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', 0xFF, 0xC0,
        0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0x01, 0xFF, 0xDA,
        0x00, 0x04, 0x01, 0x00, 0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xFF, 0xD9,
    ];
    let stripped =
        strip_jpeg_exif_metadata(&real_jpeg).expect("companion crate must strip real JPEG");
    assert!(!stripped.windows(4).any(|w| w == b"Exif"));
    assert!(strip_jpeg_exif_metadata(&[0xFF, 0xD8, 0xFF, 0xD9, b'X']).is_err());
}

#[test]
fn lesson_6_3_extracted_csrf_guard_and_cors_delegation_parity() {
    use authority_primitives::CorsCredentialsMode;
    use level_06_web_security::csrf::{
        CsrfError, CsrfTokenManager, validate_cors_policy_with_mode,
    };

    let l03 = read_l06_lesson("03-csrf-clickjacking-cors-and-cswsh.md");
    let b_guard = extract_l06_rust_block(&l03, "struct CsrfGuard");
    compile_and_run_l06_std_snippet(
        "proto_media_l03_csrf_guard",
        &b_guard,
        r#"
        let g = CsrfGuard::new("https://app.example.com", StubHmac);
        assert_ne!(g.issue("a|b", "c").unwrap(), g.issue("a", "b|c").unwrap());
        assert_eq!(g.issue("", "n1"), Err(CsrfIssueError::EmptySessionId));
        assert_eq!(g.issue("s1", "a.b"), Err(CsrfIssueError::InvalidNonce));
        "#,
    );

    let secret_bytes = b"k_prod_32byte_csrf_hmac_secret!!".to_vec();
    let manager = CsrfTokenManager::try_new(secret_bytes).unwrap();
    let valid = manager.issue_token("sess-victim").unwrap();
    assert_eq!(
        manager.verify_double_submit("sess-victim", valid.as_str(), valid.as_str()),
        Ok(())
    );
    assert_eq!(
        manager.verify_double_submit("sess-other", valid.as_str(), valid.as_str()),
        Err(CsrfError::InvalidSignature)
    );
    assert_eq!(
        validate_cors_policy_with_mode("*", CorsCredentialsMode::AllowCredentials),
        Err(CsrfError::InsecureCorsWildcardWithCredentials)
    );
    assert!(validate_cors_policy_with_mode("*", CorsCredentialsMode::DisallowCredentials).is_ok());
}
