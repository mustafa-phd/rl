use super::*;
use std::path::Path;

fn assert_wave9i_graphql_and_protocol_guards(level_dir: &Path) {
    // 1) Lesson 6.5c: GraphQL preflight_depth + scan_gql_str lex triple-quoted block strings and fail closed
    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
    let b_scan = extract_l06_rust_block(&l05c, "fn scan_gql_str(");
    let b_preflight = format!(
        "{b_scan}\n{}",
        extract_l06_rust_block(&l05c, "fn preflight_depth(")
    );
    compile_and_run_l06_std_snippet(
        "wave9i_l05c_preflight_depth",
        &b_preflight,
        r##"
        let bypass = "query { a(s: \"\"\" \" \"\"\") { b { c { d { e } } } } }";
        assert!(preflight_depth(bypass, 512, 1, scan_gql_str).is_err());
        let escaped = "query { a(s: \"\"\" \\\"\"\" { { { \"\"\") { id } }";
        assert_eq!(preflight_depth(escaped, 512, 3, scan_gql_str), Ok(2));
        assert!(preflight_depth("query { a(s: \"\"\"unterminated", 512, 3, scan_gql_str).is_err());
        assert!(preflight_depth("query { a(s: \"unterminated", 512, 3, scan_gql_str).is_err());
        assert!(preflight_depth("#comment\r{a{b}}\n", 512, 1, scan_gql_str).is_err());
        "##,
    );

    // 2) Lesson 6.5: check_h1_framing & check_smuggling_headers enforce OWS-only, ctrl rejection, u64 CL
    let l05 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .unwrap();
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

    let b_smug = extract_l06_rust_block(&l05, "fn check_smuggling_headers(");
    compile_and_run_l06_std_snippet(
        "wave9i_l05_check_smuggling_headers",
        &b_smug,
        r#"
        assert!(check_smuggling_headers(&[("Transfer-Encoding", " \tchunked\t ")]).is_ok());
        assert!(check_smuggling_headers(&[("Transfer-Encoding", "chunked\r\n")]).is_err());
        assert!(check_smuggling_headers(&[("Transfer-Encoding", "\x0bchunked")]).is_err());
        assert!(check_smuggling_headers(&[("Transfer-Encoding", "\u{00a0}chunked")]).is_err());
        assert!(check_smuggling_headers(&[("X-Custom", "bad\x00val")]).is_err());
        assert!(check_smuggling_headers(&[("Content-Length", "18446744073709551616")]).is_err());
        "#,
    );

    // 3) Lesson 6.5 Appendix 2: parse_authority validates RFC 1035 DNS labels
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

fn assert_wave9i_auth_jpeg_and_parity_guards(level_dir: &Path) {
    // 4) Lesson 6.2: sealed vault::AuthIssuer & vault::StaticIssuer + TenantScoped::get
    let l02 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .unwrap();
    let b_auth_issuer = extract_l06_rust_block(&l02, "pub struct AuthIssuer(");
    compile_and_run_l06_std_snippet(
        "wave9i_l02_auth_issuer_verify",
        &b_auth_issuer,
        r#"
        let issuer = vault::ISSUER;
        assert!(issuer.verify("m").is_some());
        assert!(issuer.verify("a").is_some());
        assert!(issuer.verify("forged").is_none());
        "#,
    );
    let b_tenant_scoped = extract_l06_rust_block(&l02, "mod tenant_vault");
    assert!(
        !b_tenant_scoped.contains("pub fn actor("),
        "Lesson 6.2 tenant_vault must not expose unauthenticated pub fn actor(tid)"
    );
    compile_and_run_l06_std_snippet(
        "wave9i_l02_tenant_scoped_member",
        &b_tenant_scoped,
        r#"
        assert!(tenant_vault::verify_token("forged").is_none());
        let member = tenant_vault::verify_token("t1").unwrap();
        let same_tenant = tenant_vault::TenantScoped::new(1, 99);
        let other_tenant = tenant_vault::TenantScoped::new(2, 99);
        assert_eq!(same_tenant.get(&member), Some(&99));
        assert_eq!(other_tenant.get(&member), None);
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "wave9i_l02_forge_tenant_actor",
        &b_tenant_scoped,
        "let _forged = tenant_vault::Actor(1);",
    );
    assert_l06_std_snippet_compile_fails(
        "wave9i_l02_forge_auth_issuer_unit",
        &b_auth_issuer,
        "let _forged = vault::AuthIssuer;",
    );
    assert_l06_std_snippet_compile_fails(
        "wave9i_l02_forge_auth_issuer_tuple",
        &b_auth_issuer,
        "let _forged = vault::AuthIssuer(());",
    );

    let b_static_issuer = format!(
        "pub mod vault {{\n{}\n}}",
        extract_l06_rust_block(&l02, "pub struct StaticIssuer(")
    );
    assert_l06_std_snippet_compile_fails(
        "wave9i_l02_forge_static_issuer_unit",
        &b_static_issuer,
        "let _forged = vault::StaticIssuer;",
    );
    assert_l06_std_snippet_compile_fails(
        "wave9i_l02_forge_static_issuer_tuple",
        &b_static_issuer,
        "let _forged = vault::StaticIssuer(());",
    );

    // 5) Lesson 6.1: authenticated sess::issue_primary rejects unauthenticated calls
    let l01 =
        std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md")).unwrap();
    let b_sess = extract_l06_rust_block(&l01, "pub fn issue_primary(");
    compile_and_run_l06_std_snippet(
        "wave9i_l01_sess_issue_primary",
        &b_sess,
        r#"
        assert!(sess::issue_primary("sess-1", b"wrong", "sess-2".into()).is_none());
        assert!(sess::issue_primary("sess-1", b"", "sess-2".into()).is_none());
        assert!(sess::issue_primary("sess-1", b"s3cr3t", "   ".into()).is_none());
        assert!(sess::issue_primary("sess-1", b"s3cr3t", "sess-1".into()).is_none());
        assert!(sess::issue_primary("sess-1", b"s3cr3t", "sess-2".into()).is_some());
        "#,
    );

    // 6) Lesson 6.4: jpeg_sof_dims, scan_jpeg_sof, and parse_jpeg_sof fail closed on truncated SOF0
    let l04 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .unwrap();
    for (tag, needle) in [
        ("wave9i_l04_jpeg_sof_dims", "fn jpeg_sof_dims("),
        ("wave9i_l04_scan_jpeg_sof", "fn scan_jpeg_sof("),
        ("wave9i_l04_parse_jpeg_sof", "fn parse_jpeg_sof("),
    ] {
        let block = extract_l06_rust_block(&l04, needle);
        let fn_name = needle.trim_start_matches("fn ").trim_end_matches('(');
        let asserts = format!(
            r#"
            let truncated_then_valid = [
                0xFF, 0xD8,
                0xFF, 0xC0, 0x00, 0x04, 0x08, 0x00,
                0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
            ];
            let fill_and_rst = [
                0xFF, 0xD8, 0xFF, 0xFF, 0x01, 0xFF, 0xD0,
                0xFF, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
            ];
            let app0_then_sof2 = [
                0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00,
                0xFF, 0xC2, 0x00, 0x07, 0x08, 0x00, 0x05, 0x00, 0x08,
            ];
            let forged_non_ff = [0xFF, 0xD8, 0x00, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06];
            assert!({fn_name}(&truncated_then_valid).is_err());
            assert!({fn_name}(&forged_non_ff).is_err());
            assert_eq!({fn_name}(&[0xFF, 0xD8, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6]), Ok((6, 4)));
            assert_eq!({fn_name}(&fill_and_rst), Ok((6, 4)));
            assert_eq!({fn_name}(&app0_then_sof2), Ok((8, 5)));
            "#
        );
        compile_and_run_l06_std_snippet(tag, &block, &asserts);
    }
    let b_validate_upload = extract_l06_rust_block(&l04, "fn validate_upload(");
    assert!(
        b_validate_upload.contains("validate_image_upload_with_limits(")
            && !b_validate_upload.contains("let jpeg_sof_dims = |")
            && !b_validate_upload.contains(r#"b"\x89PNG""#),
        "Lesson 6.4 validate_upload must delegate to validate_image_upload_with_limits without closure shadowing or 4-byte PNG prefix"
    );
    assert_wave9i_l01c_to_l06_parity_guards(level_dir);
}

fn assert_wave9i_l01c_to_l06_parity_guards(level_dir: &Path) {
    // 7) Lesson 6.1c, 6.5b, 6.6 parity checks
    let l01c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    let b_rot = extract_l06_rust_block(&l01c, "fn rot(");
    compile_and_run_l06_std_snippet(
        "wave9i_l01c_rot",
        &b_rot,
        r#"
        assert!(!is_cookie_part("a:b") && !is_cookie_part("a;b") && !is_cookie_part("a,b") && !is_cookie_part("a\"b") && !is_cookie_part("a\\b"));
        assert_eq!(rot(&mut HashMap::new(), ["a", "b", "c"]), Err("bad"));
        "#,
    );
    let b_rem = extract_l06_rust_block(&l01c, "RememberMeStore");
    assert!(
        b_rem.contains("level_06_web_security::modern_auth::{RememberMeError, RememberMeStore}")
    );

    let l05b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .unwrap();
    let b_query = extract_l06_rust_block(&l05b, "fn canonicalize_query_full(");
    assert!(b_query.contains("allow: &[&str]"));
    compile_and_run_l06_std_snippet("wave9i_l05b_query", &b_query, "");

    let l06 = std::fs::read_to_string(level_dir.join("06-infrastructure-dos-and-patch-bypass.md"))
        .unwrap();
    let b_classify = extract_l06_rust_block(&l06, "fn classify_route(");
    assert_eq!(b_classify.matches("decode_ascii_path(").count(), 1);
    assert!(!b_classify.contains(".unwrap_err()"));
    compile_and_run_l06_std_snippet("wave9i_l06_classify_route", &b_classify, "");
}

#[test]
fn wave9i_all_six_level_06_bypass_classes_fail_closed_from_live_markdown() {
    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");
    assert_wave9i_graphql_and_protocol_guards(&level_dir);
    assert_wave9i_auth_jpeg_and_parity_guards(&level_dir);
}

#[test]
fn level_06_security_regression_guards_for_remediated_snippets() {
    use level_06_web_security::injection::{
        ImageFormat, InjectionError, validate_image_upload, validate_image_upload_with_limits,
    };

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1) Upload validation: reject 4-byte PNG prefix, bad IHDR, zero dims; accept valid JPEG APP0+SOF
    assert!(validate_image_upload(b"\x89PNG\x00\x00\x00\x00", 1024).is_err());
    let zero_dim_png = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0,
        0, 0, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(validate_image_upload(&zero_dim_png, 1024).is_err());
    let valid_jpeg_with_app0 = [
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04,
        0x00, 0x06, 0x01, 0xFF, 0xD9,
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

    // 2) Sealed PaidOrder in Lesson 6.5b: forging PaidOrder/ShippedOrder fails to compile; valid pay->ship succeeds
    let l05b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .unwrap();
    let b_order_flow = extract_l06_rust_block(&l05b, "pub mod order_flow");
    assert_l06_std_snippet_compile_fails(
        "remediated_l05b_forge_paid_order",
        &b_order_flow,
        r#"let _forged = order_flow::PaidOrder(1, "FORGED".into());"#,
    );
    assert_l06_std_snippet_compile_fails(
        "remediated_l05b_forge_shipped_order",
        &b_order_flow,
        r#"let _forged = order_flow::ShippedOrder(1, "FORGED".into());"#,
    );
    compile_and_run_l06_std_snippet(
        "remediated_l05b_valid_order_flow",
        &b_order_flow,
        r#"
        assert!(order_flow::PendingOrder(42, 0).pay("RCP-42").is_none());
        assert!(order_flow::PendingOrder(42, 100).pay("  ").is_none());
        let _shipped: order_flow::ShippedOrder =
            order_flow::PendingOrder(42, 100).pay("RCP-42").unwrap().ship();
        "#,
    );

    // 3) Constant-time OTP and session rotation in Lesson 6.1
    let l01 =
        std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md")).unwrap();
    let b_otp = extract_l06_rust_block(&l01, "mod sealed_verifier");
    assert!(
        b_otp.contains("black_box(") && !b_otp.contains("== b\"482910\""),
        "Lesson 6.1 sealed_verifier must use constant-time comparison with black_box"
    );
    compile_and_run_l06_std_snippet(
        "remediated_l01_otp_verify",
        &b_otp,
        r#"
        assert!(sealed_verifier::StepUpVerifier::verify(&sealed_verifier::SAMPLE, b"482910"));
        assert!(!sealed_verifier::StepUpVerifier::verify(&sealed_verifier::SAMPLE, b"482911"));
        assert!(!sealed_verifier::StepUpVerifier::verify(&sealed_verifier::SAMPLE, b"48291"));
        "#,
    );
    let b_sess = extract_l06_rust_block(&l01, "pub fn issue_primary(");
    compile_and_run_l06_std_snippet(
        "remediated_l01_session_rotation",
        &b_sess,
        r#"
        assert!(sess::issue_primary("sid-1", b"s3cr3t", "sid-1".into()).is_none());
        assert!(sess::issue_primary("sid-1", b"s3cr3t", "   ".into()).is_none());
        assert!(sess::issue_primary("sid-1", b"wrong!", "sid-2".into()).is_none());
        assert!(sess::issue_primary("sid-1", b"s3cr3t", "sid-2".into()).is_some());
        "#,
    );

    // 4) Sealed CounterGuard in Lesson 6.1b: external construction/mutation fails to compile; valid runtime checks pass
    let l01b =
        std::fs::read_to_string(level_dir.join("01b-passkeys-argon2id-and-mfa-hardening.md"))
            .unwrap();
    let b_counter_new = extract_l06_rust_block(&l01b, "pub fn try_new(");
    assert_l06_std_snippet_compile_fails(
        "remediated_l01b_forge_counter_guard_new",
        &b_counter_new,
        r#"
        let _forged = counter_guard::CounterGuard {
            last: 0,
            sync: counter_guard::SyncState::Synced,
            status: counter_guard::PasskeyStatus::Active,
        };
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "remediated_l01b_mutate_counter_guard_status",
        &b_counter_new,
        r#"
        let mut g = counter_guard::try_new(1, counter_guard::SyncState::DeviceBound).unwrap();
        g.status = counter_guard::PasskeyStatus::Active;
        "#,
    );
    compile_and_run_l06_std_snippet(
        "remediated_l01b_counter_guard_try_new_runtime",
        &b_counter_new,
        r#"
        assert!(counter_guard::try_new(5, counter_guard::SyncState::Synced).is_err());
        let _synced = counter_guard::try_new(0, counter_guard::SyncState::Synced).unwrap();
        let _dev = counter_guard::try_new(10, counter_guard::SyncState::DeviceBound).unwrap();
        let _frozen = counter_guard::PasskeyStatus::Frozen;
        "#,
    );
    let b_counter_check =
        extract_l06_rust_block(&l01b, "pub fn check_counter(st: &mut PasskeyStatus");
    compile_and_run_l06_std_snippet(
        "remediated_l01b_counter_guard_check_runtime",
        &b_counter_check,
        r#"
        let mut s = PasskeyStatus::Active(0);
        assert_eq!(check_counter(&mut s, true, 0), Ok(()));
        let mut d = PasskeyStatus::Active(1);
        assert_eq!(check_counter(&mut d, false, 2), Ok(()));
        assert_eq!(check_counter(&mut d, false, 2), Err("cloned"));
        assert_eq!(check_counter(&mut d, false, 3), Err("frozen"));
        "#,
    );
}
