use super::{
    compile_and_run_l06_cargo_snippet, compile_and_run_l06_std_snippet, extract_l06_rust_block,
    read_l06_lesson,
};

#[test]
fn lesson_6_5c_extracted_webhook_guard_rejects_boundary_and_future_skew_replay() {
    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    let b_wh = extract_l06_rust_block(&l05c, "struct WebhookGuard");
    compile_and_run_l06_cargo_snippet(
        "h2_wh_l05c_webhook_guard",
        &b_wh,
        r##"
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        use subtle::ConstantTimeEq;

        struct TestHmacVerifier(Vec<u8>);
        impl TestHmacVerifier {
            fn sign(&self, msg: &[u8]) -> Vec<u8> {
                let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).unwrap();
                mac.update(msg);
                mac.finalize().into_bytes().to_vec()
            }
        }
        impl MacVerifier for TestHmacVerifier {
            fn verify_mac(&self, message: &[u8], provided_signature: &[u8]) -> bool {
                bool::from(self.sign(message).as_slice().ct_eq(provided_signature))
            }
        }

        let secret = b"whsec_boundary_and_skew_32_bytes".to_vec();
        let verifier = TestHmacVerifier(secret.clone());
        let body = b"{}";
        let s1 = verifier.sign(&frame_webhook_payload(1_000, "evt_1", body));
        let s2 = verifier.sign(&frame_webhook_payload(1_000, "evt_2", body));
        let s3 = verifier.sign(&frame_webhook_payload(1_000, "evt_3", body));

        let mut g = WebhookGuard::new(verifier, 300, 2);
        // 1) Unskewed 2x replay at exact boundary now == ts + window_secs (1300) must fail
        assert_eq!(g.verify_webhook(1_000, 1_000, "evt_1", body, &s1), Ok(()));
        // Forged signature on an already-seen nonce must return InvalidSignature (no pre-MAC replay oracle)
        assert_eq!(
            g.verify_webhook(1_010, 1_000, "evt_1", body, &[0xFF; 32]),
            Err(WebhookVerifyError::InvalidSignature)
        );
        assert_eq!(
            g.verify_webhook(1_300, 1_000, "evt_1", body, &s1),
            Err(WebhookVerifyError::ReplayedNonce)
        );

        // 2) Future-skewed 2x and 3x replay (now = 700, 1000, 1300 for ts = 1000) must fail
        assert_eq!(g.verify_webhook(700, 1_000, "evt_2", body, &s2), Ok(()));
        assert_eq!(
            g.verify_webhook(1_000, 1_000, "evt_2", body, &s2),
            Err(WebhookVerifyError::ReplayedNonce)
        );
        assert_eq!(
            g.verify_webhook(1_300, 1_000, "evt_2", body, &s2),
            Err(WebhookVerifyError::ReplayedNonce)
        );

        // 3) Capacity limit fails closed when seen_nonces is full
        assert_eq!(
            g.verify_webhook(1_000, 1_000, "evt_3", body, &s3),
            Err(WebhookVerifyError::NonceStoreFull)
        );
        "##,
        "hmac = \"0.13\"\nsha2 = \"0.11\"\nsubtle = \"2.6\"",
    );

    assert!(
        l05c.contains("WebhookVerifier") && l05c.contains("ReplayedNonce"),
        "Lesson 6.5c must reference WebhookVerifier and ReplayedNonce"
    );
}

#[test]
fn lesson_6_5c_extracted_preflight_depth_and_redirect_reject_bypass_vectors() {
    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");

    let b_depth = extract_l06_rust_block(&l05c, "fn preflight_depth(");
    compile_and_run_l06_std_snippet(
        "h2_wh_l05c_preflight_depth",
        &b_depth,
        r##"
        assert_eq!(preflight_depth(r#"query { u(n: "{a}") { id } }"#, 256, 3), Ok(2));
        assert!(preflight_depth(r#"query { u(n: "\"") { a { b { c { d } } } } }"#, 256, 3).is_err());
        assert!(preflight_depth(r#"query { u(n: "\\") { a { b { c { d } } } } }"#, 256, 3).is_err());
        assert!(preflight_depth("# \"\n{ a { b { c { d { e } } } } }", 256, 3).is_err());
        assert!(preflight_depth("# x\r{ a { b { c { d } } } }\n", 256, 3).is_err());
        "##,
    );

    let b_redir = extract_l06_rust_block(&l05c, "fn safe_redirect_path(");
    compile_and_run_l06_std_snippet(
        "h2_wh_l05c_safe_redirect_path",
        &b_redir,
        r#"
        assert_eq!(safe_redirect_path("/dashboard"), Some("/dashboard"));
        assert!(safe_redirect_path("/%0a/evil.com").is_none());
        assert!(safe_redirect_path("/%0d%0aSet-Cookie:a=b").is_none());
        assert!(safe_redirect_path("/%5cevil.com").is_none());
        assert!(safe_redirect_path("/%09evil.com").is_none());
        "#,
    );
}

#[test]
fn lesson_6_5_extracted_is_safe_h2_pair_and_parse_authority_behavior() {
    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");

    let b_h2 = extract_l06_rust_block(&l05, "fn is_safe_h2_pair(");
    compile_and_run_l06_std_snippet(
        "h2_wh_l05_is_safe_h2_pair",
        &b_h2,
        r#"
        assert!(is_safe_h2_pair(":path", "/orders"));
        assert!(!is_safe_h2_pair("x\r\ny", "1"));
        assert!(!is_safe_h2_pair("X-Upper", "1"));
        assert!(!is_safe_h2_pair(":", "1"));
        assert!(!is_safe_h2_pair("keep-alive", "timeout=5"));
        assert!(!is_safe_h2_pair("proxy-connection", "keep-alive"));
        assert!(!is_safe_h2_pair("te", "chunked"));
        "#,
    );

    let b_auth = extract_l06_rust_block(&l05, "fn parse_authority(");
    compile_and_run_l06_std_snippet(
        "h2_wh_l05_parse_authority",
        &b_auth,
        r#"
        assert!(parse_authority("api.example.com:443").is_some());
        for bad in [".", "-evil.com", "0x7f000001", "api.example.com:+443", "api.example.com:080"] {
            assert!(parse_authority(bad).is_none(), "must reject {bad}");
        }
        "#,
    );

    assert!(
        l05.contains("validate_h2_downgrade_headers") && l05.contains("Ipv6Addr"),
        "Lesson 6.5 must delegate HTTP/2 downgrade validation to validate_h2_downgrade_headers and handle Ipv6Addr"
    );
}

#[test]
fn lesson_6_5_extracted_is_public_ip_aligns_with_companion_crate() {
    use authority_primitives::is_safe_ssrf_ip;
    use std::net::IpAddr;

    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    let b_ip = extract_l06_rust_block(&l05, "fn is_public_ip(");
    compile_and_run_l06_std_snippet(
        "h2_wh_l05_is_public_ip",
        &b_ip,
        r#"
        for blocked in [
            "192.0.2.1",
            "198.18.0.1",
            "192.0.0.1",
            "192.88.99.1",
            "100.64.0.1",
            "224.0.0.1",
            "3fff::1",
            "2001:db8::1",
            "2002::1",
            "2001::1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_ip(ip), "extracted is_public_ip must reject {blocked}");
        }
        for ok in ["93.184.216.34", "2606:4700:4700::1111"] {
            let ip: IpAddr = ok.parse().unwrap();
            assert!(is_public_ip(ip), "extracted is_public_ip must allow {ok}");
        }
        "#,
    );

    for ip_str in ["192.0.2.1", "198.18.0.1", "3fff::1", "2001:2::1"] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(!is_safe_ssrf_ip(ip));
        assert!(!level_06_web_security::protocol::is_safe_ssrf_ip(ip));
    }
}
