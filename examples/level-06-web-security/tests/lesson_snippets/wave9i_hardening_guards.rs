use super::*;
use std::path::Path;

fn assert_wave9i_graphql_and_protocol_guards(level_dir: &Path) {
    // 1) Lesson 6.5c: GraphQL preflight_depth lexes triple-quoted block strings and fails closed
    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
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
        let issuer = vault::AuthIssuer::from_store();
        assert!(issuer.verify("m").is_some());
        assert!(issuer.verify("a").is_some());
        assert!(issuer.verify("forged").is_none());
        "#,
    );
    let b_tenant_scoped = extract_l06_rust_block(&l02, "mod tenant_vault");
    compile_and_run_l06_std_snippet(
        "wave9i_l02_tenant_scoped_member",
        &b_tenant_scoped,
        r#"
        let member = tenant_vault::actor(1);
        let same_tenant = tenant_vault::TenantScoped::new(1, 99);
        let other_tenant = tenant_vault::TenantScoped::new(2, 99);
        assert_eq!(same_tenant.get(&member), Some(&99));
        assert_eq!(other_tenant.get(&member), None);
        "#,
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

    let b_static_issuer = extract_l06_rust_block(&l02, "pub struct StaticIssuer(");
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
        assert!(sess::issue_primary(b"wrong", "sess-2".into()).is_none());
        assert!(sess::issue_primary(b"", "sess-2".into()).is_none());
        assert!(sess::issue_primary(b"s3cr3t", "   ".into()).is_none());
        assert!(sess::issue_primary(b"s3cr3t", "sess-2".into()).is_some());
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
    compile_and_run_l06_std_snippet(
        "wave9i_l04_validate_upload_paths_and_formats",
        &b_validate_upload,
        r#"
        let jpg = [0xFF, 0xD8, 0xFF, 0xC0, 0, 7, 8, 0, 1, 0, 1];
        assert!(validate_upload("a/b.jpg", &jpg, 64, 4).is_err());
        assert!(validate_upload(r"a\b.jpg", &jpg, 64, 4).is_err());
        assert!(validate_upload("../a.jpg", &jpg, 64, 4).is_err());
        assert_eq!(validate_upload("ok.jpg", &jpg, 64, 4), Ok(("image/jpeg", "attachment", "nosniff")));
        let png = [
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A,
            0, 0, 0, 13, b'I', b'H', b'D', b'R',
            0, 0, 0, 2, 0, 0, 0, 2,
        ];
        assert_eq!(validate_upload("ok.png", &png, 64, 4), Ok(("image/png", "attachment", "nosniff")));
        "#,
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
