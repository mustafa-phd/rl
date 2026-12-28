use std::net::IpAddr;
use std::path::Path;

use level_06_web_security::{
    injection::{strip_jpeg_exif_metadata, validate_image_upload},
    protocol::{
        CacheKeyPolicy, CacheKeyRequest, GraphQlGuardPolicy, WebhookError, WebhookVerifier,
        canonicalize_cache_key, check_graphql_budget, is_safe_ssrf_ip, parse_http1_framing,
        validate_h2_downgrade_headers, validate_pinned_webhook_target,
    },
};

use super::{
    assert_l06_std_snippet_compile_fails, compile_and_run_l06_std_snippet, extract_l06_rust_block,
};

fn assert_wave10a_auth_and_media_regressions(level_dir: &Path) {
    // 1) Lesson 6.1: StepUpStore server-side secret encapsulation + no plaintext sha256: prefix
    let l01 =
        std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md")).unwrap();
    assert!(!l01.contains("format!(\"sha256:"));
    let b_step_up = extract_l06_rust_block(&l01, "mod step_up");
    compile_and_run_l06_std_snippet(
        "wave10a_l01_step_up_store",
        &b_step_up,
        r#"
        let store = step_up::StepUpStore::for_server();
        assert!(store.verify_and_rotate("sess-1", b"482910", "sess-2").is_some());
        assert!(store.verify_and_rotate("sess-1", b"000000", "sess-2").is_none());
        assert!(store.verify_and_rotate("sess-1", b"482910", "sess-1").is_none());
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "wave10a_l01_forge_step_up_store",
        &b_step_up,
        r#"let _s = step_up::StepUpStore { otp: b"forged" };"#,
    );

    // 2) Lesson 6.1c: no plaintext sha256: prefix; RememberMeStore delegation
    let l01c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    assert!(!l01c.contains("format!(\"sha256:"));
    assert!(
        l01c.contains("level_06_web_security::modern_auth::{RememberMeError, RememberMeStore}")
    );

    // 3) Lesson 6.2: strip_app1 delegates to strip_jpeg_exif_metadata (EXIF stripped, SOF0 preserved)
    let l02 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .unwrap();
    let b_strip = extract_l06_rust_block(&l02, "strip_jpeg_exif_metadata");
    assert!(
        b_strip.contains("level_06_web_security::injection")
            && b_strip.contains("strip_jpeg_exif_metadata")
    );
    let jpeg_with_exif = [
        0xFF, 0xD8, // SOI
        0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0, 0, // APP1 EXIF
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
        0x00, // SOF0 1x1
        0xFF, 0xD9, // EOI
    ];
    let stripped = strip_jpeg_exif_metadata(&jpeg_with_exif).expect("valid JPEG must strip");
    assert!(!stripped.windows(4).any(|w| w == b"Exif"));
    assert!(stripped.windows(2).any(|w| w == [0xFF, 0xC0]));

    // 4) Lesson 6.4: parse_jpeg_sof handles 0xFF fill bytes + RST0; PNG bad CRC rejected
    let l04 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .unwrap();
    let b_sof = extract_l06_rust_block(&l04, "fn parse_jpeg_sof(");
    compile_and_run_l06_std_snippet(
        "wave10a_l04_jpeg_sof_guards",
        &b_sof,
        r#"
        let valid = [0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x10, 0x00, 0x20];
        let fill_rst = [0xFF, 0xD8, 0xFF, 0xFF, 0xD0, 0xFF, 0x01, 0xFF, 0xFF, 0xC2, 0x00, 0x07, 0x08, 0x00, 0x10, 0x00, 0x20];
        let app0_sof0 = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x10, 0x00, 0x20];
        assert_eq!(parse_jpeg_sof(&valid), Ok((32, 16)));
        assert_eq!(parse_jpeg_sof(&fill_rst), Ok((32, 16)));
        assert_eq!(parse_jpeg_sof(&app0_sof0), Ok((32, 16)));
        assert!(parse_jpeg_sof(&[0xFF, 0xD8, 0x00, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x10, 0x00, 0x20]).is_err());
        assert!(parse_jpeg_sof(&[0xFF, 0xD8, 0xFF, 0x00, 0x00, 0x02]).is_err());
        assert!(parse_jpeg_sof(&[0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x05, 0, 0, 0]).is_err());
        "#,
    );
    let jpeg_with_fill_and_rst = [
        0xFF, 0xD8, 0xFF, 0xFF, 0xD0, 0xFF, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x20,
        0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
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
    // 5-8) Lesson 6.5: SSRF IPv6/CGNAT/Multicast, pinned webhook target, HTTP/1.1 framing, HTTP/2 downgrade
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
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", "a.example"),
                ("X-Upper", "1"),
            ],
            0,
        )
        .is_err()
    );

    // 9) Lesson 6.5b: Cache deception (%252e double-encoded traversal & /account/profile.css)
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
        assert!(
            canonicalize_cache_key(&req, &pol).is_err(),
            "must reject {bad_path}"
        );
    }

    // 10) Lesson 6.5c: WebhookVerifier rejects "ok" stub, replay, and stale timestamp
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
    assert_eq!(
        verifier
            .verify(2_000, 1_000, "n3", b"{}", &sig)
            .unwrap_err(),
        WebhookError::StaleTimestamp
    );

    // 11) Lesson 6.5c: GraphQL budget handles escapes, block strings, aliases, and introspection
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
    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");
    assert_wave10a_auth_and_media_regressions(&level_dir);
    assert_wave10a_protocol_regressions();
}

#[test]
fn wave10a_resealed_level6_inline_snippets_reject_bypasses() {
    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1) Lesson 6.5c: can_read requires sealed authz::verify() + &authz::ActorContext
    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
    let b_can_read = extract_l06_rust_block(&l05c, "pub fn can_read(");
    compile_and_run_l06_std_snippet(
        "reseal_l05c_can_read_runtime",
        &b_can_read,
        r#"
        let adm = authz::verify("adm").unwrap();
        let mem = authz::verify("mem").unwrap();
        assert!(authz::verify("forged").is_none());
        assert!(authz::can_read(&mem, Some(authz::FieldAuthzPolicy::Public), 8));
        assert!(authz::can_read(&adm, Some(authz::FieldAuthzPolicy::AdminOnly), 9));
        assert!(!authz::can_read(&mem, Some(authz::FieldAuthzPolicy::AdminOnly), 9));
        assert!(authz::can_read(&mem, Some(authz::FieldAuthzPolicy::OwnerOrAdmin), 9));
        assert!(!authz::can_read(&mem, Some(authz::FieldAuthzPolicy::OwnerOrAdmin), 8));
        assert!(!authz::can_read(&adm, None, 1));
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "reseal_l05c_forge_actor_context",
        &b_can_read,
        r#"let _forged = authz::ActorContext((1, Some(authz::Role::Admin)));"#,
    );
    assert_l06_std_snippet_compile_fails(
        "reseal_l05c_raw_role_bypass",
        &b_can_read,
        r#"let _ = authz::can_read(1, authz::Role::Admin, Some(authz::FieldAuthzPolicy::AdminOnly), 9);"#,
    );

    // 2) Lesson 6.7: HardenedRelease sealed in mod container_proof with typed TenantId, Sha256Digest, NonRootContainer
    let l07 =
        std::fs::read_to_string(level_dir.join("07-owasp-2020-2026-matrix-and-rust-defenses.md"))
            .unwrap();
    let b_verify = extract_l06_rust_block(&l07, "pub fn verify_proofs");
    compile_and_run_l06_std_snippet(
        "reseal_l07_verify_proofs_runtime",
        &b_verify,
        r#"
        let hex64 = "a".repeat(64);
        assert!(container_proof::verify_proofs(0, &hex64, 1000, container_proof::RootFsPolicy::ReadOnly).is_none());
        assert!(container_proof::verify_proofs(7, "short", 1000, container_proof::RootFsPolicy::ReadOnly).is_none());
        assert!(container_proof::verify_proofs(7, &hex64, 0, container_proof::RootFsPolicy::ReadOnly).is_none());
        assert!(container_proof::verify_proofs(7, &hex64, 1000, container_proof::RootFsPolicy::Writable).is_none());
        assert!(container_proof::verify_proofs(7, &hex64, 1000, container_proof::RootFsPolicy::ReadOnly).is_some());
        "#,
    );
    let b_release = extract_l06_rust_block(&l07, "pub struct HardenedRelease");
    assert_l06_std_snippet_compile_fails(
        "reseal_l07_forge_hardened_release",
        &b_release,
        r#"let _forged = container_proof::HardenedRelease(());"#,
    );
    assert_l06_std_snippet_compile_fails(
        "reseal_l07_raw_primitives_bypass",
        &b_release,
        r#"let _ = container_proof::HardenedRelease::approve(7u64, &"a".repeat(64), 1000u32);"#,
    );
    assert_wave10a_resealed_l05_to_l05b(&level_dir);
}

fn assert_wave10a_resealed_l05_to_l05b(level_dir: &Path) {
    // 3) Lesson 6.5: parse_authority rejects leading '+' and non-digit ports
    let l05 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .unwrap();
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

    // 4) Lesson 6.1c: rot uses std::hint::black_box and returns "dup" / "theft" with revocation
    let l01c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    let b_rot = extract_l06_rust_block(&l01c, "fn rot(");
    assert!(b_rot.contains("std::hint::black_box"));
    compile_and_run_l06_std_snippet(
        "reseal_l01c_rot_black_box_and_errors",
        &b_rot,
        r#"
        let mut db = HashMap::new();
        let h1 = db.hasher().hash_one("v1");
        let h2 = db.hasher().hash_one("other");
        db.insert("s1", (42, h1));
        db.insert("s2", (42, h2));
        assert_eq!(rot(&mut db, ["s1", "v1", ""]), Err("bad"));
        assert_eq!(rot(&mut db, ["s1", "v1", "v1"]), Err("dup"));
        assert_eq!(rot(&mut db, ["s1", "v1", "v2"]), Ok(42));
        assert_eq!(rot(&mut db, ["s1", "v1", "v3"]), Err("theft"));
        assert!(db.is_empty(), "theft must revoke all sessions for compromised user");
        "#,
    );

    // 5) Lesson 6.1: verifiers::OtpCheck constructed via sealed lookup_verifiers only
    let l01 =
        std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md")).unwrap();
    let b_verifiers = extract_l06_rust_block(&l01, "mod verifiers");
    compile_and_run_l06_std_snippet(
        "reseal_l01_verifiers_lookup",
        &b_verifiers,
        r#"
        let chk = verifiers::lookup_verifiers("alice").unwrap();
        assert!(chk.verify(b"482910"));
        assert!(!chk.verify(b"000000"));
        assert!(verifiers::lookup_verifiers("mallory").is_none());
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "reseal_l01_forge_otp_check",
        &b_verifiers,
        r#"let _forged = verifiers::OtpCheck(*b"000000");"#,
    );
    let b_sealed_verifier = extract_l06_rust_block(&l01, "mod sealed_verifier");
    compile_and_run_l06_std_snippet(
        "reseal_l01_sealed_verifier_trait",
        &b_sealed_verifier,
        r#"
        assert!(sealed_verifier::StepUpVerifier::verify(&sealed_verifier::SAMPLE, b"482910"));
        assert!(!sealed_verifier::StepUpVerifier::verify(&sealed_verifier::SAMPLE, b"000000"));
        "#,
    );

    // 6) Lesson 6.5b: Checkout::apply enforces no-stacking/50% cap and payable uses u128 widening
    let l05b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .unwrap();
    let b_checkout = extract_l06_rust_block(&l05b, "struct Checkout");
    compile_and_run_l06_std_snippet(
        "reseal_l05b_checkout_cap_and_stacking",
        &b_checkout,
        r#"
        let mut big = Checkout(u64::MAX, None);
        assert_eq!(big.0, u64::MAX);
        assert_eq!(big.apply(AppliedDiscount::Pct(51)), Err("cap"));
        assert!(big.apply(AppliedDiscount::Pct(50)).is_ok());
        assert_eq!(big.apply(AppliedDiscount::Pct(10)), Err("stacking"));
        let mut loy = Checkout(100, None);
        assert!(loy.apply(AppliedDiscount::LoyaltyCents(10)).is_ok());
        assert!(matches!(loy.1, Some(AppliedDiscount::LoyaltyCents(10))));
        "#,
    );
    let b_payable = extract_l06_rust_block(&l05b, "fn payable(");
    assert!(b_payable.contains("u128::from") && !b_payable.contains("saturating_mul("));
    compile_and_run_l06_std_snippet(
        "reseal_l05b_checkout_u128_widening",
        &b_payable,
        r#"
        let expected = u64::MAX - ((u128::from(u64::MAX) * 50) / 100) as u64;
        assert_eq!(payable(u64::MAX, Some(AppliedDiscount::Pct(50))), expected);
        assert!(payable(u64::MAX, Some(AppliedDiscount::Pct(50))) < u64::MAX);
        "#,
    );
}
