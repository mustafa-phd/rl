use super::{
    assert_l06_std_snippet_compile_fails, compile_and_run_l06_lib_consumer,
    compile_and_run_l06_std_snippet, extract_l06_rust_block, read_l06_lesson,
};

fn assert_extracted_bypass_01_to_04() {
    // 1) GraphQL standalone CR (\r) comment termination (Lesson 6.5c)
    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    let b_gql = extract_l06_rust_block(&l05c, "fn preflight_depth(");
    compile_and_run_l06_std_snippet(
        "seven_bypass_01_l05c_graphql_cr",
        &b_gql,
        r#"
        assert!(preflight_depth("query { #x\r a1: __schema { types { name } }\n }", 256, 2).is_err());
        assert_eq!(preflight_depth("query { #x\r user { id }\n }", 256, 3), Ok(2));
        "#,
    );

    // 2) Encapsulated order_flow::ShippedOrder (Lesson 6.5b)
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    let b_order = extract_l06_rust_block(&l05b, "mod order_flow");
    compile_and_run_l06_std_snippet(
        "seven_bypass_02_l05b_order_flow",
        &b_order,
        r#"
        let s = order_flow::PendingOrder::new(42, 2500).pay("r1").unwrap().ship();
        assert_eq!(s.summary(), (42, "r1"));
        assert!(order_flow::PendingOrder::new(42, 0).pay("r1").is_none());
        assert!(order_flow::PendingOrder::new(42, 2500).pay("   ").is_none());
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "seven_bypass_02_l05b_forge_shipped",
        &b_order,
        r#"let _forged = order_flow::ShippedOrder { order_id: 1, receipt_id: "x".into() };"#,
    );

    // 3) HTTP/1.1 RFC 9110 tchar header name validation (Lesson 6.5)
    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    let b_h1 = extract_l06_rust_block(&l05, "fn check_h1_framing(");
    compile_and_run_l06_std_snippet(
        "seven_bypass_03_l05_check_h1_framing",
        &b_h1,
        r#"
        assert!(check_h1_framing(&[("", "1")]).is_err());
        assert!(check_h1_framing(&[("Transfer-Encoding ", "chunked")]).is_err());
        assert!(check_h1_framing(&[("X Bad", "1")]).is_err());
        assert!(check_h1_framing(&[("X:Bad", "1")]).is_err());
        assert!(check_h1_framing(&[("X-Ok", "a\x00b")]).is_err());
        assert!(check_h1_framing(&[("X-Ok", "a\x7fb")]).is_err());
        assert!(check_h1_framing(&[("Content-Length", "5"), ("Transfer-Encoding", "chunked")]).is_err());
        assert!(check_h1_framing(&[("Content-Length", "5"), ("Content-Length", "5")]).is_err());
        assert!(check_h1_framing(&[("Content-Length", "+5")]).is_err());
        assert!(check_h1_framing(&[("Transfer-Encoding", "gzip")]).is_err());
        assert!(check_h1_framing(&[("X-Custom_1!#$%&'*+-.^_`|~", "ok"), ("Content-Length", " \t42\t ")]).is_ok());
        assert!(check_h1_framing(&[("Transfer-Encoding", " \tchunked\t ")]).is_ok());
        "#,
    );

    // 4) TSV mid-cell breakout (Lesson 6.2)
    let l02 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    let b_tsv = extract_l06_rust_block(&l02, "pub fn classify_tsv_cell(");
    compile_and_run_l06_lib_consumer(
        "seven_bypass_04_l02_classify_tsv_cell",
        &b_tsv,
        r#"
        use l06_snippet::{CellRisk, classify_tsv_cell};
        assert_eq!(classify_tsv_cell("ok\t=CMD|x"), CellRisk::ControlBreakout('\t'));
        assert_eq!(classify_tsv_cell("ok\n=1+1"), CellRisk::ControlBreakout('\n'));
        assert_eq!(classify_tsv_cell("ok\r=1+1"), CellRisk::ControlBreakout('\r'));
        assert_eq!(classify_tsv_cell("\u{FEFF}=1+1"), CellRisk::FormulaPrefix('='));
        assert_eq!(classify_tsv_cell("\u{200F}مرحبا"), CellRisk::Safe);
        "#,
    );
}

fn assert_extracted_bypass_05_to_08() {
    // 5) CSRF empty session_id rejection (Lesson 6.3)
    let l03 = read_l06_lesson("03-csrf-clickjacking-cors-and-cswsh.md");
    let b_csrf = extract_l06_rust_block(&l03, "fn verify_csrf(");
    compile_and_run_l06_std_snippet(
        "seven_bypass_05_l03_verify_csrf",
        &b_csrf,
        r#"
        let sign = |sid: &str, n: &str| format!("{}:{sid}:{}:{n}", sid.len(), n.len());
        let eq = |a: &[u8], b: &[u8]| a == b;
        let empty_tok = format!("n1.{}", sign("", "n1"));
        assert!(!verify_csrf("", &empty_tok, &empty_tok, sign, eq));
        "#,
    );

    // 6) RFC 6265 cookie-octet (excluding ':') in DeviceTokenVault (Lesson 6.1c)
    let l01c = read_l06_lesson("01c-account-recovery-and-enterprise-identity.md");
    let b_vault = extract_l06_rust_block(&l01c, "struct DeviceTokenVault");
    compile_and_run_l06_std_snippet(
        "seven_bypass_06_l01c_vault",
        &b_vault,
        r#"
        let mut v = DeviceTokenVault::new();
        assert_eq!(v.register_device(42, "s", "v1"), Ok(()));
        assert_eq!(v.rotate_or_revoke("s", "v1", "a:b"), Err(VaultError::InvalidInput));
        assert_eq!(v.rotate_or_revoke("s", "v1", "a;b"), Err(VaultError::InvalidInput));
        assert_eq!(v.rotate_or_revoke("s:1", "v1", "v2"), Err(VaultError::InvalidInput));
        assert_eq!(v.rotate_or_revoke("s", "v1;x", "v2"), Err(VaultError::InvalidInput));
        assert_eq!(v.rotate_or_revoke("s", "v1", "v2"), Ok(42));
        "#,
    );

    // 7) JPEG SOF marker & zero-length segment hardening (Lesson 6.4)
    let l04 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    let b_jpeg = extract_l06_rust_block(&l04, "pub fn jpeg_sof_dims(");
    compile_and_run_l06_lib_consumer(
        "seven_bypass_07_l04_jpeg_sof_dims",
        &b_jpeg,
        r#"
        use l06_snippet::{JpegSofError, jpeg_sof_dims};
        let stuffed_zero = [0xFF, 0xD8, 0xFF, 0x00, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1];
        let nested_soi = [0xFF, 0xD8, 0xFF, 0xD8, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1];
        let zero_len = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1];
        let truncated_sof = [0xFF, 0xD8, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6];
        let valid_rst = [0xFF, 0xD8, 0xFF, 0xD0, 0xFF, 0xC0, 0, 8, 8, 0, 4, 0, 6, 1];
        assert_eq!(jpeg_sof_dims(&stuffed_zero), Err(JpegSofError::InvalidMarker));
        assert_eq!(jpeg_sof_dims(&nested_soi), Err(JpegSofError::InvalidMarker));
        assert_eq!(jpeg_sof_dims(&zero_len), Err(JpegSofError::InvalidSegmentLength));
        assert_eq!(jpeg_sof_dims(&truncated_sof), Err(JpegSofError::TruncatedSof));
        assert_eq!(jpeg_sof_dims(&valid_rst), Ok((6, 4)));
        "#,
    );

    // 8) Double-encoding rejection in canonicalize_query_full (Lesson 6.5b)
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    let b_query = extract_l06_rust_block(&l05b, "fn canonicalize_query_full(");
    compile_and_run_l06_std_snippet(
        "seven_bypass_08_l05b_query_double_enc",
        &b_query,
        r#"
        assert!(canonicalize_query_full("/d", Some("lang=a%2520b"), &["lang"]).is_err());
        assert_eq!(
            canonicalize_query_full("/d", Some("lang=a%20b&utm=1"), &["lang"]),
            Ok("/d?lang=a%20b".into())
        );
        "#,
    );
}

#[test]
fn lesson_6_red_team_regression_guards_all_seven_bypass_classes() {
    assert_extracted_bypass_01_to_04();
    assert_extracted_bypass_05_to_08();
}
