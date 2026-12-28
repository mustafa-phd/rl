use super::{
    compile_and_run_l06_cargo_snippet, compile_and_run_l06_lib_consumer,
    compile_and_run_l06_std_snippet, extract_l06_rust_block, read_l06_lesson,
};

#[test]
fn extracted_l64_image_pixel_cap_rejects_overflow_dimensions_via_checked_mul() {
    let l04 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");

    let png_block = extract_l06_rust_block(&l04, "fn check_png_ihdr(");
    assert!(
        png_block.contains("checked_mul("),
        "Lesson 6.4 check_png_ihdr must use checked_mul"
    );
    compile_and_run_l06_std_snippet(
        "extracted_l64_png_pixel_cap",
        &png_block,
        r#"
        assert_eq!(
            check_png_ihdr(&build_test_png(65_536, 65_536), MAX_IMAGE_PIXELS),
            Err(PngValidationError::PixelLimitExceeded)
        );
        assert_eq!(
            check_png_ihdr(&build_test_png(u32::MAX, u32::MAX), MAX_IMAGE_PIXELS),
            Err(PngValidationError::PixelLimitExceeded)
        );
        assert_eq!(
            check_png_ihdr(&build_test_png(0, 100), MAX_IMAGE_PIXELS),
            Err(PngValidationError::ZeroDimensions)
        );
        assert_eq!(
            check_png_ihdr(&build_test_png(1_920, 1_080), MAX_IMAGE_PIXELS),
            Ok((1_920, 1_080))
        );
        "#,
    );

    let jpeg_block = extract_l06_rust_block(&l04, "pub fn jpeg_sof_dims(");
    assert!(
        jpeg_block.contains("checked_mul("),
        "Lesson 6.4 jpeg_sof_dims must use checked_mul"
    );
    compile_and_run_l06_lib_consumer(
        "extracted_l64_jpeg_pixel_cap",
        &jpeg_block,
        r#"
        use l06_snippet::{JpegSofError, jpeg_sof_dims};
        let huge_jpeg = [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
        ];
        assert_eq!(jpeg_sof_dims(&huge_jpeg), Err(JpegSofError::PixelLimitExceeded));
        let ok_jpeg = [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x10, 0x00, 0x20, 0x01,
        ];
        assert_eq!(jpeg_sof_dims(&ok_jpeg), Ok((32, 16)));
        let truncated_sof = [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x10, 0x00, 0x20,
        ];
        assert_eq!(jpeg_sof_dims(&truncated_sof), Err(JpegSofError::TruncatedSof));
        "#,
    );
}

#[test]
fn extracted_l65_chunked_parser_rejects_signed_whitespace_and_prefixed_sizes() {
    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");

    let chunked_block = extract_l06_rust_block(&l05, "struct ChunkedBodyIter");
    compile_and_run_l06_std_snippet(
        "extracted_l65_chunked_body_iter",
        &chunked_block,
        r#"
        for bad in [
            b"+4\r\nRust\r\n0\r\n\r\n".as_slice(),
            b"-4\r\nRust\r\n0\r\n\r\n".as_slice(),
            b" 4\r\nRust\r\n0\r\n\r\n".as_slice(),
            b"0x4\r\nRust\r\n0\r\n\r\n".as_slice(),
        ] {
            assert!(
                ChunkedBodyIter::new(bad, 1024).next_chunk().is_err(),
                "ChunkedBodyIter must reject malformed size {:?}",
                std::str::from_utf8(bad)
            );
        }
        "#,
    );

    let strict_size_block = extract_l06_rust_block(&l05, "fn parse_strict_chunk_size(");
    compile_and_run_l06_std_snippet(
        "extracted_l65_parse_strict_chunk_size",
        &strict_size_block,
        r#"
        for bad in ["+4", "-4", " 4", "0x4", ""] {
            assert!(parse_strict_chunk_size(bad).is_err(), "must reject {bad:?}");
        }
        assert_eq!(parse_strict_chunk_size("4"), Ok(4));
        "#,
    );
}

#[test]
fn extracted_l65b_cache_protection_and_utf8_query_normalization() {
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");

    let cache_block = extract_l06_rust_block(&l05b, "fn check_cache_deception(");
    compile_and_run_l06_std_snippet(
        "extracted_l65b_cache_deception",
        &cache_block,
        r#"
        let protected = ["/account", "/admin"];
        for attack in [
            "/account/x%2ecss",
            "/account/%2e%2e/admin",
            "/account/%2e%2e/admin.css",
        ] {
            assert!(
                check_cache_deception(attack, &protected).is_err(),
                "check_cache_deception must reject {attack}"
            );
        }
        assert_eq!(
            check_cache_deception("/accountant/logo.css", &protected),
            Ok("/accountant/logo.css".to_string())
        );
        "#,
    );

    let query_block = extract_l06_rust_block(&l05b, "fn canonicalize_query_full(");
    compile_and_run_l06_std_snippet(
        "extracted_l65b_utf8_query_normalization",
        &query_block,
        r#"
        let raw_arabic = canonicalize_query_full("/search", Some("q=أمن Rust&utm=1"), &["q"]).unwrap();
        let pct_arabic =
            canonicalize_query_full("/search", Some("q=%D8%A3%D9%85%D9%86%20Rust"), &["q"]).unwrap();
        assert_eq!(raw_arabic, "/search?q=أمن%20Rust");
        assert_eq!(pct_arabic, "/search?q=أمن%20Rust");
        assert!(!raw_arabic.contains("%25"), "must not double-encode UTF-8 query");
        assert!(!pct_arabic.contains("%25"), "must not double-encode percent-encoded Arabic query");
        assert!(canonicalize_query_full("/search", Some("q=%25D8%25A3"), &["q"]).is_err());
        "#,
    );
}

#[test]
fn extracted_l65c_graphql_depth_31_and_internal_webhook_hmac() {
    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");

    let gql_block = extract_l06_rust_block(&l05c, "fn preflight_depth(");
    compile_and_run_l06_std_snippet(
        "extracted_l65c_graphql_depth_31",
        &gql_block,
        r#"
        let depth_31 = format!("query {{ {}id{} }}", "nested { ".repeat(30), " }".repeat(30));
        assert!(
            preflight_depth(&depth_31, 4096, 3).is_err(),
            "preflight_depth must reject depth-31 query when max_depth = 3"
        );
        assert_eq!(preflight_depth("query { user { id } }", 4096, 3), Ok(2));
        "#,
    );

    let webhook_block = extract_l06_rust_block(&l05c, "struct HmacSha256Verifier");
    assert!(
        webhook_block.contains("HmacSha256::new_from_slice(&self.secret)"),
        "Lesson 6.5c HmacSha256Verifier must compute expected HMAC internally from stored secret"
    );
    compile_and_run_l06_cargo_snippet(
        "extracted_l65c_webhook_hmac",
        &webhook_block,
        r##"
        assert_eq!(
            HmacSha256Verifier::new(b"too_short".to_vec()).err(),
            Some(WebhookVerifyError::InvalidSecret)
        );
        let secret = b"whsec_internal_secret_key_32byte".to_vec();
        let verifier = HmacSha256Verifier::new(secret.clone()).unwrap();
        let body = br#"{"event":"invoice.paid","amount":9900}"#;
        let valid_sig = verifier
            .sign_framed(&frame_webhook_payload(1_000, "evt-live-1", body))
            .unwrap();

        let mut guard = WebhookGuard::new(verifier, 300, 2);
        // Forged signature rejected even with valid timestamp & fresh nonce
        assert_eq!(
            guard.verify_webhook(1_010, 1_000, "evt-forged", body, &[0xAA; 32]),
            Err(WebhookVerifyError::InvalidSignature)
        );
        // Tampered body with valid signature for different payload rejected
        assert_eq!(
            guard.verify_webhook(1_010, 1_000, "evt-live-1", b"{}", &valid_sig),
            Err(WebhookVerifyError::InvalidSignature)
        );
        // Valid signature accepted once, forged sig on seen nonce returns InvalidSignature (not ReplayedNonce)
        assert_eq!(guard.verify_webhook(1_000, 1_000, "evt-live-1", body, &valid_sig), Ok(()));
        assert_eq!(
            guard.verify_webhook(1_010, 1_000, "evt-live-1", body, &[0xAA; 32]),
            Err(WebhookVerifyError::InvalidSignature)
        );
        assert_eq!(
            guard.verify_webhook(1_300, 1_000, "evt-live-1", body, &valid_sig),
            Err(WebhookVerifyError::ReplayedNonce)
        );
        // Future-skewed replay (now=700, then now=1200 for ts=1000) must remain blocked
        let verifier2 = HmacSha256Verifier::new(secret).unwrap();
        let sig2 = verifier2
            .sign_framed(&frame_webhook_payload(1_000, "evt-skew-2", body))
            .unwrap();
        assert_eq!(guard.verify_webhook(700, 1_000, "evt-skew-2", body, &sig2), Ok(()));
        assert_eq!(
            guard.verify_webhook(1_200, 1_000, "evt-skew-2", body, &sig2),
            Err(WebhookVerifyError::ReplayedNonce)
        );
        // Capacity limit fails closed when seen_nonces is full
        let sig3 = verifier2
            .sign_framed(&frame_webhook_payload(1_000, "evt-cap-3", body))
            .unwrap();
        assert_eq!(
            guard.verify_webhook(1_050, 1_000, "evt-cap-3", body, &sig3),
            Err(WebhookVerifyError::NonceStoreFull)
        );
        "##,
        "hmac = \"0.13\"\nsha2 = \"0.11\"\nsubtle = \"2.6\"",
    );
}

#[test]
fn extracted_l66_route_classification_and_l61_to_l62_issuer_and_webauthn_rules() {
    // 1) Lesson 6.6: decode/normalize path before public classification
    let l06 = read_l06_lesson("06-infrastructure-dos-and-patch-bypass.md");
    let route_block = extract_l06_rust_block(&l06, "fn classify_route(");
    compile_and_run_l06_std_snippet(
        "extracted_l66_classify_route",
        &route_block,
        r#"
        for bypass in [
            "/%6detrics",
            "/%4detrics",
            "/health/%2e%2e/metrics",
            "/health/.%2e/metrics",
            "/ｍｅｔｒｉｃｓ",
        ] {
            assert_ne!(
                classify_route(bypass),
                RouteClass::Public,
                "{bypass} must NOT be classified as RouteClass::Public"
            );
        }
        assert_eq!(classify_route("/health"), RouteClass::Public);
        "#,
    );

    // 2) Issuer literal case-sensitive matching across 6.1, 6.1c, and 6.2
    let l01 = read_l06_lesson("01-authentication-identity-and-ato.md");
    let subj_block = extract_l06_rust_block(&l01, "struct CanonicalSubjectId");
    compile_and_run_l06_std_snippet(
        "extracted_l61_issuer_case_sensitive",
        &subj_block,
        r#"
        let lower = CanonicalSubjectId::parse("https://idp.corp.example#usr_42").unwrap();
        let mixed = CanonicalSubjectId::parse("https://IdP.Corp.Example#usr_42").unwrap();
        assert_ne!(lower, mixed, "Issuer matching must be literal and case-sensitive");
        assert_eq!(lower.as_str(), "https://idp.corp.example#usr_42");
        assert_eq!(mixed.as_str(), "https://IdP.Corp.Example#usr_42");
        "#,
    );

    let l02 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    let issuer_block = extract_l06_rust_block(&l02, "struct AuthIssuer {");
    compile_and_run_l06_std_snippet(
        "extracted_l62_issuer_case_sensitive",
        &issuer_block,
        r#"
        let mut iss = AuthIssuer::try_new().unwrap();
        iss.register("tok-Case-1", 1, 7, 5_000);
        assert_eq!(iss.verify_at("tok-Case-1", 1_000), Ok((1, 7)));
        assert_eq!(iss.verify_at("tok-case-1", 1_000), Err(SessionLookupError::UnknownToken));
        "#,
    );

    let l01c = read_l06_lesson("01c-account-recovery-and-enterprise-identity.md");
    assert!(
        l01c.contains("حرفيًا وبحساسية لحالة الأحرف (`==`)"),
        "Lesson 6.1c must mandate literal case-sensitive `iss` matching"
    );

    // 3) Lesson 6.1b: WebAuthn sign_count 0 -> 0 accepted (including DeviceBound), non-zero regression freezes
    let l01b = read_l06_lesson("01b-passkeys-argon2id-and-mfa-hardening.md");
    let cc_block = extract_l06_rust_block(&l01b, "fn check_counter(");
    compile_and_run_l06_std_snippet(
        "extracted_l61b_check_counter_zero_to_zero",
        &cc_block,
        r#"
        let mut c0 = 0u32;
        let mut s0 = PasskeyStatus::Active;
        assert_eq!(check_counter(&mut c0, &mut s0, 0), Ok(()));
        assert_eq!(s0, PasskeyStatus::Active);
        let mut c1 = 5u32;
        let mut s1 = PasskeyStatus::Active;
        assert_eq!(check_counter(&mut c1, &mut s1, 5), Err(CounterError::ClonedKeySuspected));
        assert_eq!(s1, PasskeyStatus::Frozen);
        assert_eq!(check_counter(&mut c1, &mut s1, 6), Err(CounterError::AlreadyFrozen));
        "#,
    );

    let cg_block = extract_l06_rust_block(&l01b, "pub mod counter_guard");
    compile_and_run_l06_lib_consumer(
        "extracted_l61b_counter_guard_device_bound_zero_to_zero",
        &cg_block,
        r#"
        use l06_snippet::counter_guard::{CounterGuard, CounterGuardError, PasskeyStatus, SyncState};
        let mut dev_zero = CounterGuard::try_new(0, SyncState::DeviceBound).unwrap();
        assert_eq!(dev_zero.check_counter(0), Ok(()));
        assert_eq!(dev_zero.state(), (SyncState::DeviceBound, PasskeyStatus::Active(0)));

        let mut synced_zero = CounterGuard::try_new(0, SyncState::Synced).unwrap();
        assert_eq!(synced_zero.check_counter(0), Ok(()));
        assert_eq!(synced_zero.state(), (SyncState::Synced, PasskeyStatus::Active(0)));

        let mut dev_nonzero = CounterGuard::try_new(3, SyncState::DeviceBound).unwrap();
        assert_eq!(dev_nonzero.check_counter(4), Ok(()));
        assert_eq!(dev_nonzero.check_counter(4), Err(CounterGuardError::ClonedKeyDetected));
        assert_eq!(dev_nonzero.state(), (SyncState::DeviceBound, PasskeyStatus::Frozen));
        assert_eq!(dev_nonzero.check_counter(5), Err(CounterGuardError::KeyFrozen));
        "#,
    );
}
