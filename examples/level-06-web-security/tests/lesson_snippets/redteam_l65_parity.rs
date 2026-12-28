use super::{compile_and_run_l06_std_snippet, extract_l06_rust_block, read_l06_lesson};
use level_06_web_security::protocol::{is_safe_ssrf_ip, validate_h2_downgrade_headers};
use std::net::IpAddr;

fn assert_l65_h2_downgrade_basic_parity() {
    assert!(
        validate_h2_downgrade_headers(
            &[(":authority", "api.example.com"), ("content-length", "+5")],
            5
        )
        .is_err()
    );
    assert!(validate_h2_downgrade_headers(&[(":authority", "api.example.com")], 5).is_err());
    assert!(validate_h2_downgrade_headers(&[(":authority", "evil@api.example.com")], 0).is_err());
    assert!(validate_h2_downgrade_headers(&[("host", "api.example.com:0443")], 0).is_err());
    assert!(
        validate_h2_downgrade_headers(
            &[
                ("host", "api.example.com"),
                (":authority", "api.example.com")
            ],
            0
        )
        .is_err()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":authority", "api.example.com"),
                ("host", "evil.example.com"),
            ],
            0
        )
        .is_err()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "API.Example.com:443"),
                (":path", "/pay"),
                ("host", "api.example.com:443"),
                ("content-length", "5"),
            ],
            5
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "[2001:0db8::0001]:443"),
                (":path", "/"),
                ("host", "[2001:db8::1]:443"),
            ],
            0
        )
        .is_ok()
    );
}

fn assert_l65_h2_rfc9113_edge_cases() {
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "OPTIONS"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "*"),
            ],
            0
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
            ],
            0
        )
        .is_ok()
    );
    for bad_rfc9113 in [
        &[
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "/"),
        ][..],
        &[
            (":method", "GET"),
            (":authority", "api.example.com"),
            (":path", "/"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "no-leading-slash"),
        ][..],
        &[(":method", "CONNECT"), ("host", "proxy.example.com:443")][..],
        &[
            (":method", "CONNECT"),
            (":authority", "proxy.example.com:443"),
            (":path", "/"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "ftp"),
            (":authority", "api.example.com"),
            (":path", "/file"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "/pay#frag"),
        ][..],
    ] {
        assert!(
            validate_h2_downgrade_headers(bad_rfc9113, 0).is_err(),
            "RFC 9113 validator must reject {bad_rfc9113:?}"
        );
    }
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
            ],
            5
        )
        .is_err()
    );
}

#[test]
fn lesson_6_5_extracted_ssrf_and_http_framing_redteam_parity() {
    for blocked in [
        "0.0.0.0",
        "100.64.0.1",
        "::ffff:0.0.0.0",
        "::ffff:100.64.0.1",
        "2002::1",
        "2001::1",
        "2001:db8::1",
        "3fff::1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(!is_safe_ssrf_ip(ip), "companion crate must block {blocked}");
    }

    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    let b_h1 = extract_l06_rust_block(&l05, "fn check_h1_framing(");
    compile_and_run_l06_std_snippet(
        "redteam_l65_check_h1_framing",
        &b_h1,
        r#"
        assert!(check_h1_framing(&[("X_Custom", "ok"), ("Content-Length", "4")]).is_ok());
        assert!(check_h1_framing(&[("X-Val", "bad\x00byte")]).is_err());
        assert!(check_h1_framing(&[("Content-Length", "4"), ("Transfer-Encoding", "chunked")]).is_err());
        assert!(check_h1_framing(&[("Content-Length", "+4")]).is_err());
        assert!(check_h1_framing(&[("Transfer-Encoding ", "chunked")]).is_err());
        "#,
    );

    assert_l65_h2_downgrade_basic_parity();
    assert_l65_h2_rfc9113_edge_cases();
    assert!(
        l05.contains("fn is_public_ipv4(") && l05.contains("fn parse_authority("),
        "Lesson 6.5 must define is_public_ipv4 and parse_authority"
    );
}

#[test]
fn lesson_6_5b_extracted_cache_csv_and_checkout_redteam_parity() {
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");

    let b_cache = extract_l06_rust_block(&l05b, "fn check_cache_deception(");
    compile_and_run_l06_std_snippet(
        "redteam_l65b_check_cache_deception",
        &b_cache,
        r#"
        let protected = ["/account", "/admin"];
        assert!(check_cache_deception("/account/x%2ecss", &protected).is_err());
        assert!(check_cache_deception("/account/%2e%2e/admin", &protected).is_err());
        assert!(check_cache_deception("/account/%2e%2e/admin.css", &protected).is_err());
        assert!(check_cache_deception("/account/%252e%252e/x.css", &protected).is_err());
        assert_eq!(
            check_cache_deception("/accountant/logo.css", &protected),
            Ok("/accountant/logo.css".into())
        );
        "#,
    );

    let b_query = extract_l06_rust_block(&l05b, "fn canonicalize_query_full(");
    compile_and_run_l06_std_snippet(
        "redteam_l65b_canonicalize_query_full",
        &b_query,
        r#"
        assert_eq!(
            canonicalize_query_full("/docs", Some("lang=ar%26page%3d2"), &["lang"]),
            Ok("/docs?lang=ar%26page%3D2".into())
        );
        assert_eq!(
            canonicalize_query_full("/search", Some("q=أمن Rust"), &["q"]),
            Ok("/search?q=أمن%20Rust".into())
        );
        "#,
    );

    let b_csv = extract_l06_rust_block(&l05b, "fn split_quoted_csv(");
    compile_and_run_l06_std_snippet(
        "redteam_l65b_split_quoted_csv",
        &b_csv,
        r##"
        assert!(split_quoted_csv("no-store, ").is_err());
        assert!(split_quoted_csv("no-store, café").is_err());
        assert_eq!(
            split_quoted_csv(r#"no-cache="X-Foo, no-store", private"#).unwrap(),
            vec![r#"no-cache="X-Foo, no-store""#, "private"]
        );
        "##,
    );
}
