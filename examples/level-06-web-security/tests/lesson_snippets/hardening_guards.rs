use super::{
    compile_and_run_l06_lib_consumer, compile_and_run_l06_std_snippet, extract_l06_rust_block,
    read_l06_lesson,
};
use authority_primitives::is_safe_ssrf_ip;
use std::net::IpAddr;

fn assert_hardening_l64_jpeg_sof() {
    let l64 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    let block = extract_l06_rust_block(&l64, "pub fn jpeg_sof_dims(");
    compile_and_run_l06_lib_consumer(
        "hardening_l64_jpeg_sof_dims",
        &block,
        r#"
        use l06_snippet::{JpegSofError, jpeg_sof_dims};
        assert!(jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xFF, 0xE0]).is_err());
        let with_standalone = [
            0xFF, 0xD8, 0xFF, 0x01, 0xFF, 0xD0, 0xFF, 0xD7,
            0xFF, 0xC2, 0x00, 0x08, 0x08, 0x00, 0x09, 0x00, 0x0B, 0x01,
        ];
        assert_eq!(jpeg_sof_dims(&with_standalone), Ok((11, 9)));
        for sof in [0xC5u8, 0xC7, 0xC9, 0xCB, 0xCD, 0xCF] {
            let frame = [
                0xFF, 0xD8, 0xFF, sof, 0x00, 0x08, 0x08, 0x00, 0x03, 0x00, 0x05, 0x01,
            ];
            assert_eq!(jpeg_sof_dims(&frame), Ok((5, 3)));
        }
        let truncated_sof = [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
        ];
        assert_eq!(jpeg_sof_dims(&truncated_sof), Err(JpegSofError::TruncatedSof));
        let sof_after_sos = [
            0xFF, 0xD8, 0xFF, 0xDA, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x06, 0x01,
        ];
        assert_eq!(jpeg_sof_dims(&sof_after_sos), Err(JpegSofError::InvalidMarker));
        let sof_after_eoi = [
            0xFF, 0xD8, 0xFF, 0xD9, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04, 0x00, 0x06, 0x01,
        ];
        assert_eq!(jpeg_sof_dims(&sof_after_eoi), Err(JpegSofError::InvalidMarker));
        "#,
    );
}

fn assert_hardening_l65_ssrf_and_h2() {
    for blocked in [
        "192.88.99.1",
        "2002::1",
        "2001::1",
        "2001:db8::1",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:192.88.99.1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(!is_safe_ssrf_ip(ip), "SSRF guard must block {blocked}");
    }
    assert!(is_safe_ssrf_ip("93.184.216.34".parse().unwrap()));
    assert!(is_safe_ssrf_ip("2606:2800:220:1::1".parse().unwrap()));

    let l65 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    let b_pin = extract_l06_rust_block(&l65, "struct PinnedPublicEndpoint {");
    compile_and_run_l06_std_snippet(
        "hardening_l65_pinned_endpoint",
        &b_pin,
        r#"
        let pub_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let priv_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert!(PinnedPublicEndpoint::try_new("api.example.com", pub_addr, |_| true).is_some());
        assert!(PinnedPublicEndpoint::try_new("user@evil.com", pub_addr, |_| true).is_none());
        assert!(PinnedPublicEndpoint::try_new("api.example.com", priv_addr, |ip| !ip.is_loopback()).is_none());
        "#,
    );

    let b_h2 = extract_l06_rust_block(&l65, "fn is_safe_h2_pair(");
    compile_and_run_l06_std_snippet(
        "hardening_l65_h2_tchar_and_ctl",
        &b_h2,
        r#"
        assert!(!is_safe_h2_pair("host:evil.com", "x"));
        assert!(!is_safe_h2_pair("x-bad-\u{00e9}", "1"));
        assert!(!is_safe_h2_pair("x-ok", "bad\r\nval"));
        assert!(!is_safe_h2_pair("connection", "keep-alive"));
        assert!(is_safe_h2_pair("x-ok", "value"));
        "#,
    );
}

fn assert_hardening_l65c_graphql_and_l66_route() {
    let l65c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    let b_gql = extract_l06_rust_block(&l65c, "fn preflight_depth(");
    compile_and_run_l06_std_snippet(
        "hardening_l65c_graphql_block_strings",
        &b_gql,
        r##"
        assert_eq!(
            preflight_depth("query { note(s: \"\"\" { { { \\\"\"\" still string\"\"\") { id } }", 512, 3),
            Ok(2)
        );
        assert!(
            preflight_depth("query { note(s: \"\"\" \\\"\"\" safe\"\"\") { a { b { c { d } } } } }", 512, 3)
                .is_err()
        );
        "##,
    );
    assert!(
        l65c.contains("Role::Admin") && !l65c.contains("pub admin: bool"),
        "Lesson 6.5c must use typed Role enum in ActorContext"
    );

    let l66 = read_l06_lesson("06-infrastructure-dos-and-patch-bypass.md");
    let b_route = extract_l06_rust_block(&l66, "fn classify_route(");
    compile_and_run_l06_std_snippet(
        "hardening_l66_classify_route",
        &b_route,
        r#"
        assert_eq!(classify_route("/metrics?a=1"), RouteClass::Internal);
        assert_eq!(classify_route("/metrics#x"), RouteClass::Internal);
        assert_eq!(classify_route("/%6detrics"), RouteClass::Internal);
        assert_eq!(classify_route("/%6detrics/prometheus"), RouteClass::Internal);
        assert_eq!(classify_route("/metrics%20"), RouteClass::Rejected);
        assert_eq!(classify_route("/metrics "), RouteClass::Rejected);
        assert_eq!(classify_route("/public/ok?a=1"), RouteClass::Public);
        "#,
    );
    assert!(
        l66.contains("split(['?', '#'])"),
        "Lesson 6.6 must strip query/fragment via split(['?', '#']) in classify_route"
    );
}

#[tokio::test]
async fn level_06_hardening_load_shed_behavioral_guard() {
    let app = super::l66_hardened_upload_router::hardened_upload_router();
    super::axum_and_core_parity::assert_hardened_upload_router_sheds_load_503(&app).await;
}

#[test]
fn level_06_hardening_regression_guards() {
    assert_hardening_l64_jpeg_sof();
    assert_hardening_l65_ssrf_and_h2();
    assert_hardening_l65c_graphql_and_l66_route();
}
