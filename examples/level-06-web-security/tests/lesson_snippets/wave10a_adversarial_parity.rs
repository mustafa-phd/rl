use std::net::IpAddr;

use level_06_web_security::{
    injection::{strip_jpeg_exif_metadata, validate_image_upload},
    protocol::{
        CacheKeyPolicy, CacheKeyRequest, GraphQlGuardPolicy, WebhookError, WebhookVerifier,
        canonicalize_cache_key, check_graphql_budget, is_safe_ssrf_ip, parse_http1_framing,
        validate_h2_downgrade_headers, validate_pinned_webhook_target,
    },
};

use super::{
    assert_l06_std_snippet_compile_fails, compile_and_run_l06_lib_consumer,
    compile_and_run_l06_std_snippet, extract_l06_rust_block, read_l06_lesson,
};

fn assert_wave10a_auth_and_media_regressions() {
    // 1) Lesson 6.1: auth_flow::ServerAuthStore encapsulation + no plaintext sha256: prefix
    let l01 = read_l06_lesson("01-authentication-identity-and-ato.md");
    assert!(!l01.contains("format!(\"sha256:"));
    let b_auth_flow = extract_l06_rust_block(&l01, "mod auth_flow");
    compile_and_run_l06_std_snippet(
        "wave10a_l01_auth_flow",
        &b_auth_flow,
        r#"
        let s = auth_flow::ServerAuthStore::for_server();
        assert!(s.issue_primary("sess-1", b"wrong!", "sess-2".into()).is_none());
        assert!(s.issue_primary("sess-1", b"s3cr3t", "sess-1".into()).is_none());
        let p = s.issue_primary("sess-1", b"s3cr3t", "sess-2".into()).unwrap();
        assert!(s.upgrade_to_step_up(p, b"000000", "sess-3".into()).is_none());
        let p2 = s.issue_primary("sess-1", b"s3cr3t", "sess-2".into()).unwrap();
        let up = s.upgrade_to_step_up(p2, b"482910", "sess-3".into()).unwrap();
        assert_eq!(auth_flow::perform_key_rotation(&up), "signing key rotated");
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "wave10a_l01_forge_server_auth_store",
        &b_auth_flow,
        r#"let _s = auth_flow::ServerAuthStore { expected_password: *b"000000", expected_otp: *b"000000" };"#,
    );

    // 2) Lesson 6.1c: no plaintext sha256: prefix; RememberMeStore delegation
    let l01c = read_l06_lesson("01c-account-recovery-and-enterprise-identity.md");
    assert!(!l01c.contains("format!(\"sha256:"));
    assert!(
        l01c.contains("level_06_web_security::modern_auth::{RememberMeError, RememberMeStore}")
    );

    // 3) Lesson 6.2: strip_jpeg_exif_metadata delegation (EXIF stripped, SOF0 preserved)
    let l02 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    let b_strip = extract_l06_rust_block(&l02, "strip_jpeg_exif_metadata");
    assert!(
        b_strip.contains("level_06_web_security::injection")
            && b_strip.contains("strip_jpeg_exif_metadata")
    );
    let jpeg_with_exif = [
        0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0, 0, 0xFF, 0xC0, 0x00, 0x0B,
        0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01,
        0x00, 0x00, 0x3F, 0x00, 0x12, 0xFF, 0xD9,
    ];
    let stripped = strip_jpeg_exif_metadata(&jpeg_with_exif).expect("valid JPEG must strip");
    assert!(!stripped.windows(4).any(|w| w == b"Exif"));
    assert!(stripped.windows(2).any(|w| w == [0xFF, 0xC0]));

    // 4) Lesson 6.4: jpeg_sof_dims handles 0xFF fill bytes + RST0; PNG bad CRC rejected
    let l04 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    let b_sof = extract_l06_rust_block(&l04, "pub fn jpeg_sof_dims(");
    compile_and_run_l06_lib_consumer(
        "wave10a_l04_jpeg_sof_guards",
        &b_sof,
        r#"
        use l06_snippet::{JpegSofError, jpeg_sof_dims};
        let valid = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x10, 0x00, 0x20, 0x01];
        let fill_rst = [0xFF, 0xD8, 0xFF, 0xFF, 0xD0, 0xFF, 0x01, 0xFF, 0xFF, 0xC2, 0x00, 0x08, 0x08, 0x00, 0x10, 0x00, 0x20, 0x01];
        let app0_sof0 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x10, 0x00, 0x20, 0x01];
        assert_eq!(jpeg_sof_dims(&valid), Ok((32, 16)));
        assert_eq!(jpeg_sof_dims(&fill_rst), Ok((32, 16)));
        assert_eq!(jpeg_sof_dims(&app0_sof0), Ok((32, 16)));
        assert_eq!(
            jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x10, 0x00, 0x20]),
            Err(JpegSofError::TruncatedSof)
        );
        assert!(jpeg_sof_dims(&[0xFF, 0xD8, 0x00, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x10, 0x00, 0x20, 0x01]).is_err());
        assert!(jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0x00, 0x00, 0x02]).is_err());
        assert!(jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x05, 0, 0, 0]).is_err());
        "#,
    );
    let jpeg_with_fill_and_rst = [
        0xFF, 0xD8, 0xFF, 0xFF, 0xD0, 0xFF, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x20,
        0x01, 0x01, 0x11, 0x00, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12,
        0xFF, 0xD9,
    ];
    assert!(validate_image_upload(&jpeg_with_fill_and_rst, 4096).is_ok());
    let mut bad_crc_png = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0,
        0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0xEF,
    ];
    bad_crc_png.extend_from_slice(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]);
    assert!(validate_image_upload(&bad_crc_png, 4096).is_err());
}

fn assert_wave10a_protocol_regressions() {
    for blocked in ["::1", "100.64.0.1", "224.0.0.1", "fe80::1", "fc00::1"] {
        assert!(!is_safe_ssrf_ip(blocked.parse::<IpAddr>().unwrap()));
    }
    for bad_url in [
        "https://0x7f000001/cb",
        "https://0177.0.0.1/cb",
        "https://[::1]/cb",
        "https://sub.localhost/cb",
    ] {
        assert!(
            validate_pinned_webhook_target(bad_url, "93.184.216.34:443".parse().unwrap()).is_err(),
            "must reject {bad_url}"
        );
    }
    assert!(parse_http1_framing("POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n").is_err());
    assert!(parse_http1_framing("POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n").is_err());
    assert!(parse_http1_framing("POST / HTTP/1.1\r\nX-Fold: a\r\n b\r\n\r\n").is_err());
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", "a.example"),
                ("host", "b.example"),
            ],
            0,
        )
        .is_err()
    );

    let pol = CacheKeyPolicy::untrusted_edge(&["lang"], &["/account"]);
    for bad_path in ["/docs/%252e%252e/secret", "/account/profile.css"] {
        let req = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "app.example",
            path: bad_path,
            query: None,
            body_len: 0,
            headers: &[],
        };
        assert!(canonicalize_cache_key(&req, &pol).is_err());
    }

    let verifier = WebhookVerifier::try_with_config(vec![0xAB; 32], 300, 16).unwrap();
    let sig = verifier.sign(1_000, "n1", b"{}").unwrap();
    assert!(verifier.verify(1_050, 1_000, "n1", b"{}", &sig).is_ok());
    assert_eq!(
        verifier
            .verify(1_050, 1_000, "n1", b"{}", &sig)
            .unwrap_err(),
        WebhookError::ReplayedNonce
    );
    assert_eq!(
        verifier
            .verify(1_050, 1_000, "n2", b"{}", "ok")
            .unwrap_err(),
        WebhookError::MalformedSignature
    );

    let gql_pol = GraphQlGuardPolicy::production()
        .try_with_max_depth(3)
        .unwrap()
        .try_with_max_aliases(1)
        .unwrap();
    let ok_doc = "query { u(s: \"a\\\"b\", b: \"\"\" \" \"\"\") { id } # }\n}";
    assert_eq!(
        check_graphql_budget(ok_doc, &gql_pol)
            .unwrap()
            .max_depth_seen,
        2
    );
    assert!(check_graphql_budget("query { a: u { id } b: u { id } }", &gql_pol).is_err());
    assert!(check_graphql_budget("query { __schema { types { name } } }", &gql_pol).is_err());
}

#[test]
fn wave10a_all_11_pr1127_regressions_and_step_up_store_fail_closed() {
    assert_wave10a_auth_and_media_regressions();
    assert_wave10a_protocol_regressions();
}

#[test]
fn wave10a_resealed_level6_inline_snippets_reject_bypasses() {
    // 1) Lesson 6.5c: can_read requires sealed authz::verify() + &authz::ActorContext
    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    let b_can_read = extract_l06_rust_block(&l05c, "pub fn can_read(");
    compile_and_run_l06_std_snippet(
        "reseal_l05c_can_read_runtime",
        &b_can_read,
        r#"
        let adm = authz::verify("tok_admin_live").unwrap();
        let mem = authz::verify("tok_member_9").unwrap();
        assert!(authz::verify("forged").is_none());
        assert_eq!(
            authz::can_read(&mem, Some(authz::FieldAuthzPolicy::Public), 8),
            authz::FieldAccessDecision::Allow
        );
        assert_eq!(
            authz::can_read(&adm, Some(authz::FieldAuthzPolicy::AdminOnly), 9),
            authz::FieldAccessDecision::Allow
        );
        assert_eq!(
            authz::can_read(&mem, Some(authz::FieldAuthzPolicy::AdminOnly), 9),
            authz::FieldAccessDecision::Deny
        );
        assert_eq!(
            authz::can_read(&mem, Some(authz::FieldAuthzPolicy::OwnerOrAdmin), 9),
            authz::FieldAccessDecision::Allow
        );
        assert_eq!(
            authz::can_read(&mem, Some(authz::FieldAuthzPolicy::OwnerOrAdmin), 8),
            authz::FieldAccessDecision::Deny
        );
        assert_eq!(
            authz::can_read(&adm, None, 1),
            authz::FieldAccessDecision::Deny
        );
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "reseal_l05c_forge_actor_context",
        &b_can_read,
        r#"let _forged = authz::ActorContext { user_id: 1, role: authz::Role::Admin };"#,
    );

    // 2) Lesson 6.7: HardenedRelease sealed in mod release_proofs
    let l07 = read_l06_lesson("07-owasp-2020-2026-matrix-and-rust-defenses.md");
    let b_release = extract_l06_rust_block(&l07, "mod release_proofs");
    assert_l06_std_snippet_compile_fails(
        "reseal_l07_forge_tenant_proof",
        &b_release,
        r#"let _forged = release_proofs::TenantProof { tenant_id: 0 };"#,
    );
    assert_l06_std_snippet_compile_fails(
        "reseal_l07_raw_primitives_bypass",
        &b_release,
        r#"let _ = release_proofs::HardenedRelease::approve(7u64, &"a".repeat(64), 1000u32);"#,
    );

    assert_wave10a_resealed_l05_to_l05b();
}

fn assert_wave10a_resealed_l05_to_l05b() {
    // 3) Lesson 6.5: parse_authority rejects leading '+' and non-digit ports
    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    let b_auth = extract_l06_rust_block(&l05, "fn parse_authority(");
    compile_and_run_l06_std_snippet(
        "reseal_l05_parse_authority_plus_port",
        &b_auth,
        r#"
        assert!(parse_authority("api.example.com:+443").is_none());
        assert!(parse_authority("api.example.com:-443").is_none());
        assert!(parse_authority("api.example.com:443").is_some());
        "#,
    );

    // 4) Lesson 6.1c: DeviceTokenVault uses std::hint::black_box and revokes all user sessions on theft
    let l01c = read_l06_lesson("01c-account-recovery-and-enterprise-identity.md");
    let b_vault = extract_l06_rust_block(&l01c, "struct DeviceTokenVault");
    assert!(b_vault.contains("std::hint::black_box"));
    compile_and_run_l06_std_snippet(
        "reseal_l01c_vault_black_box_and_errors",
        &b_vault,
        r#"
        let mut v = DeviceTokenVault::new();
        assert_eq!(v.register_device(42, "s1", "v1"), Ok(()));
        assert_eq!(v.register_device(42, "s2", "other"), Ok(()));
        assert_eq!(v.rotate_or_revoke("s1", "v1", ""), Err(VaultError::InvalidInput));
        assert_eq!(v.rotate_or_revoke("s1", "v1", "v1"), Err(VaultError::ValidatorReused));
        assert_eq!(v.rotate_or_revoke("s1", "v1", "v2"), Ok(42));
        assert_eq!(v.rotate_or_revoke("s1", "v1", "v3"), Err(VaultError::TheftDetected(42)));
        assert_eq!(
            v.rotate_or_revoke("s2", "other", "v4"),
            Err(VaultError::InvalidInput),
            "theft must revoke all sessions for compromised user"
        );
        "#,
    );

    // 5) Lesson 6.5b: Checkout enforces no-stacking/50% cap and u128 widening
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    let b_subtotal = extract_l06_rust_block(&l05b, "fn compute_subtotal_cents(");
    compile_and_run_l06_std_snippet(
        "reseal_l05b_subtotal_nonzero_and_overflow",
        &b_subtotal,
        r#"
        assert_eq!(
            compute_subtotal_cents(u64::MAX, NonZeroU32::new(2).unwrap(), Currency::Usd, Currency::Usd),
            Err(LineError::PriceOverflow)
        );
        "#,
    );
    let b_checkout = extract_l06_rust_block(&l05b, "struct Checkout");
    assert!(b_checkout.contains("u128::from"));
    compile_and_run_l06_std_snippet(
        "reseal_l05b_checkout_cap_and_u128",
        &b_checkout,
        r#"
        let mut big = Checkout { subtotal_cents: u64::MAX, discount: None };
        assert!(big.apply_discount(AppliedDiscount::Percent(51)).is_err());
        assert!(big.apply_discount(AppliedDiscount::Percent(50)).is_ok());
        assert!(big.apply_discount(AppliedDiscount::Percent(10)).is_err());
        let expected = u64::MAX - ((u128::from(u64::MAX) * 50) / 100) as u64;
        assert_eq!(big.payable_cents(), expected);
        assert!(big.payable_cents() < u64::MAX);
        "#,
    );
}
