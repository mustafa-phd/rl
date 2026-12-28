use super::*;

fn assert_wave9i_graphql_and_protocol_guards() {
    // 1) Lesson 6.5c: GraphQL preflight_depth + skip_graphql_string lex block strings and fail closed
    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    let b_preflight = extract_l06_rust_block(&l05c, "fn preflight_depth(");
    compile_and_run_l06_std_snippet(
        "wave9i_l05c_preflight_depth",
        &b_preflight,
        r##"
        let bypass = "query { a(s: \"\"\" \" \"\"\") { b { c { d { e } } } } }";
        assert!(preflight_depth(bypass, 512, 1).is_err());
        let escaped = "query { a(s: \"\"\" \\\"\"\" { { { \"\"\") { id } }";
        assert_eq!(preflight_depth(escaped, 512, 3), Ok(2));
        assert!(preflight_depth("query { a(s: \"\"\"unterminated", 512, 3).is_err());
        assert!(preflight_depth("query { a(s: \"unterminated", 512, 3).is_err());
        assert!(preflight_depth("#comment\r{a{b}}\n", 512, 1).is_err());
        "##,
    );

    // 2) Lesson 6.5: check_h1_framing enforces OWS-only, ctrl rejection, u64 CL
    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    let b_h1 = extract_l06_rust_block(&l05, "fn check_h1_framing(");
    compile_and_run_l06_std_snippet(
        "wave9i_l05_check_h1_framing",
        &b_h1,
        r#"
        assert!(check_h1_framing(&[("Transfer-Encoding", " \tchunked\t ")]).is_ok());
        assert!(check_h1_framing(&[("Transfer-Encoding", "chunked\r\n")]).is_err());
        assert!(check_h1_framing(&[("Transfer-Encoding", "\x0bchunked")]).is_err());
        assert!(check_h1_framing(&[("Transfer-Encoding", "\u{00a0}chunked")]).is_err());
        assert!(check_h1_framing(&[("X-Custom", "bad\x00val")]).is_err());
        assert!(check_h1_framing(&[("X-Custom", "bad\x7fval")]).is_err());
        assert!(check_h1_framing(&[("Content-Length", "18446744073709551616")]).is_err());
        assert!(check_h1_framing(&[("Content-Length", "")]).is_err());
        assert!(check_h1_framing(&[("Content-Length", " \t42\t ")]).is_ok());
        "#,
    );

    // 3) Lesson 6.5: parse_authority validates RFC 1035 DNS labels
    let b_auth = extract_l06_rust_block(&l05, "fn parse_authority(");
    compile_and_run_l06_std_snippet(
        "wave9i_l05_parse_authority",
        &b_auth,
        r#"
        assert!(parse_authority("-evil.com").is_none());
        assert!(parse_authority("evil-.com").is_none());
        assert!(parse_authority("evil;com").is_none());
        assert!(parse_authority("foo[1].com").is_none());
        assert!(parse_authority("a..b.com").is_none());
        assert!(parse_authority("0x7f000001").is_none());
        assert!(parse_authority("api.ex.com:080").is_none());
        assert!(parse_authority("api.example.com:443").is_some());
        "#,
    );
}

fn assert_wave9i_auth_jpeg_and_parity_guards() {
    // 4) Lesson 6.2: sealed tenant_vault::AuthIssuer & access_control::StaticIssuer
    let l02 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    let b_tenant = extract_l06_rust_block(&l02, "pub mod tenant_vault");
    assert!(
        !b_tenant.contains("pub fn actor("),
        "Lesson 6.2 tenant_vault must not expose unauthenticated pub fn actor(tid)"
    );
    compile_and_run_l06_lib_consumer(
        "wave9i_l02_tenant_scoped_member",
        &b_tenant,
        r#"
        use l06_snippet::tenant_vault::{ISSUER, TenantScoped};
        assert!(ISSUER.verify("forged").is_none());
        let member = ISSUER.verify("tok-member-1").unwrap();
        assert_eq!(TenantScoped::new(1, 99).access(&member), Some(&99));
        assert_eq!(TenantScoped::new(2, 99).access(&member), None);
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "wave9i_l02_forge_tenant_actor",
        &b_tenant,
        "let _forged = tenant_vault::Actor { tenant_id: 1, role: tenant_vault::Role::Admin };",
    );
    assert_l06_std_snippet_compile_fails(
        "wave9i_l02_forge_auth_issuer_tuple",
        &b_tenant,
        "let _forged = tenant_vault::AuthIssuer(());",
    );

    let b_ac = extract_l06_rust_block(&l02, "pub mod access_control");
    assert_l06_std_snippet_compile_fails(
        "wave9i_l02_forge_static_issuer_tuple",
        &b_ac,
        "let _forged = access_control::StaticIssuer(());",
    );

    // 5) Lesson 6.4: jpeg_sof_dims fails closed on truncated SOF0 and non-0xFF markers
    let l04 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    let b_jpeg = extract_l06_rust_block(&l04, "pub fn jpeg_sof_dims(");
    compile_and_run_l06_lib_consumer(
        "wave9i_l04_jpeg_sof_dims",
        &b_jpeg,
        r#"
        use l06_snippet::{JpegSofError, jpeg_sof_dims};
        let truncated_then_valid = [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x04, 0x08, 0x00,
            0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x06, 0x01,
        ];
        let fill_and_rst = [
            0xFF, 0xD8, 0xFF, 0xFF, 0x01, 0xFF, 0xD0,
            0xFF, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x06, 0x01,
        ];
        let app0_then_sof2 = [
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00,
            0xFF, 0xC2, 0x00, 0x08, 0x08, 0x00, 0x05, 0x00, 0x08, 0x01,
        ];
        let forged_non_ff = [0xFF, 0xD8, 0x00, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x06, 0x01];
        assert_eq!(jpeg_sof_dims(&truncated_then_valid), Err(JpegSofError::TruncatedSof));
        assert!(jpeg_sof_dims(&forged_non_ff).is_err());
        assert_eq!(
            jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6]),
            Err(JpegSofError::TruncatedSof)
        );
        assert_eq!(jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1]), Ok((6, 4)));
        assert_eq!(jpeg_sof_dims(&fill_and_rst), Ok((6, 4)));
        assert_eq!(jpeg_sof_dims(&app0_then_sof2), Ok((8, 5)));
        "#,
    );
    let b_validate_upload = extract_l06_rust_block(&l04, "pub fn validate_upload(");
    assert!(
        b_validate_upload.contains("validate_image_upload_with_limits("),
        "Lesson 6.4 validate_upload must delegate to validate_image_upload_with_limits"
    );
}

#[test]
fn wave9i_all_six_level_06_bypass_classes_fail_closed_from_live_markdown() {
    assert_wave9i_graphql_and_protocol_guards();
    assert_wave9i_auth_jpeg_and_parity_guards();
}

#[test]
fn level_06_security_regression_guards_for_remediated_snippets() {
    use level_06_web_security::injection::{
        ImageFormat, InjectionError, validate_image_upload, validate_image_upload_with_limits,
    };

    // 1) Upload validation: reject 4-byte PNG prefix, zero dims; accept valid JPEG APP0+SOF
    assert!(validate_image_upload(b"\x89PNG\x00\x00\x00\x00", 1024).is_err());
    let zero_dim_png = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0,
        0, 0, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(validate_image_upload(&zero_dim_png, 1024).is_err());
    let valid_jpeg_with_app0 = [
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04,
        0x00, 0x06, 0x01, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12, 0xFF,
        0xD9,
    ];
    assert_eq!(
        validate_image_upload(&valid_jpeg_with_app0, 1024),
        Ok(ImageFormat::Jpeg)
    );
    assert_eq!(
        validate_image_upload_with_limits(&valid_jpeg_with_app0, 1024, 24),
        Ok(ImageFormat::Jpeg)
    );
    assert_eq!(
        validate_image_upload_with_limits(&valid_jpeg_with_app0, 1024, 23),
        Err(InjectionError::ImageDimensionsExceeded)
    );

    // 2) Sealed PaidOrder / ShippedOrder in Lesson 6.5b
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    let b_order_flow = extract_l06_rust_block(&l05b, "mod order_flow");
    assert_l06_std_snippet_compile_fails(
        "remediated_l05b_forge_paid_order",
        &b_order_flow,
        r#"let _forged = order_flow::PaidOrder { order_id: 1, receipt_id: "FORGED".into() };"#,
    );
    assert_l06_std_snippet_compile_fails(
        "remediated_l05b_forge_shipped_order",
        &b_order_flow,
        r#"let _forged = order_flow::ShippedOrder { order_id: 1, receipt_id: "FORGED".into() };"#,
    );

    // 3) Constant-time OTP in Lesson 6.1
    let l01 = read_l06_lesson("01-authentication-identity-and-ato.md");
    let b_otp = extract_l06_rust_block(&l01, "pub mod sealed_verifier");
    assert!(b_otp.contains("black_box("));
    compile_and_run_l06_lib_consumer(
        "remediated_l01_otp_verify",
        &b_otp,
        r#"
        use l06_snippet::sealed_verifier::{StepUpVerifier, lookup_verifier};
        let v = lookup_verifier("alice").unwrap();
        assert!(v.verify(b"482910"));
        assert!(!v.verify(b"482911"));
        assert!(!v.verify(b"48291"));
        "#,
    );

    // 4) Sealed CounterGuard in Lesson 6.1b: external construction/mutation fails to compile
    let l01b = read_l06_lesson("01b-passkeys-argon2id-and-mfa-hardening.md");
    let b_cg = extract_l06_rust_block(&l01b, "pub mod counter_guard");
    assert_l06_std_snippet_compile_fails(
        "remediated_l01b_forge_counter_guard",
        &b_cg,
        r#"
        let _forged = counter_guard::CounterGuard {
            sync_state: counter_guard::SyncState::Synced,
            status: counter_guard::PasskeyStatus::Active(0),
        };
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "remediated_l01b_mutate_counter_guard_status",
        &b_cg,
        r#"
        let mut g = counter_guard::CounterGuard::try_new(1, counter_guard::SyncState::DeviceBound).unwrap();
        g.status = counter_guard::PasskeyStatus::Active(0);
        "#,
    );
}
