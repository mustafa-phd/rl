use hmac::{Hmac, KeyInit, Mac};
use level_06_web_security::protocol::{
    GraphQlGuardPolicy, WebhookError, WebhookVerifier, check_graphql_budget,
};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use token_primitives::{HmacSha256, hex_encode};

use super::*;

const L65C_HMAC_VERIFIER_SRC: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l65c_hmac_sha256_verifier.rs"));
const L65C_CAN_READ_RAW: &str = include_str!(concat!(env!("OUT_DIR"), "/l65c_can_read_raw.rs"));
const L66_CAA_SRC: &str = include_str!(concat!(env!("OUT_DIR"), "/l66_is_ca_authorized.rs"));
const L67_RELEASE_PROOFS_RAW: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l67_release_proofs_raw.rs"));

#[test]
fn l65c_webhooks_graphql_and_redirect_security_invariants() {
    use l65c_webhook_guard::{
        MacVerifier, WebhookGuard, WebhookVerifyError, frame_webhook_payload,
    };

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
    let tv = TestHmacVerifier(secret.clone());
    let body = b"{}";
    let s1 = tv.sign(&frame_webhook_payload(1_000, "evt_1", body));
    let s2 = tv.sign(&frame_webhook_payload(1_000, "evt_2", body));
    let s3 = tv.sign(&frame_webhook_payload(1_000, "evt_3", body));
    let mut g = WebhookGuard::new(tv, 300, 2);
    assert_eq!(g.verify_webhook(1_000, 1_000, "evt_1", body, &s1), Ok(()));
    assert_eq!(
        g.verify_webhook(1_010, 1_000, "evt_1", body, &[0xFF; 32]),
        Err(WebhookVerifyError::InvalidSignature)
    );
    assert_eq!(
        g.verify_webhook(1_300, 1_000, "evt_1", body, &s1),
        Err(WebhookVerifyError::ReplayedNonce)
    );
    assert_eq!(g.verify_webhook(700, 1_000, "evt_2", body, &s2), Ok(()));
    assert_eq!(
        g.verify_webhook(1_000, 1_000, "evt_2", body, &s2),
        Err(WebhookVerifyError::ReplayedNonce)
    );
    assert_eq!(
        g.verify_webhook(1_300, 1_000, "evt_2", body, &s2),
        Err(WebhookVerifyError::ReplayedNonce)
    );
    assert_eq!(
        g.verify_webhook(1_000, 1_000, "evt_3", body, &s3),
        Err(WebhookVerifyError::NonceStoreFull)
    );

    assert!(L65C_HMAC_VERIFIER_SRC.contains("HmacSha256::new_from_slice(&self.secret)"));
    {
        use l65c_hmac_sha256_verifier::{
            HmacSha256 as SnipHmac, HmacSha256Verifier, MacVerifier as SnipMac,
            frame_webhook_payload as snip_frame,
        };
        assert!(HmacSha256Verifier::new(b"too_short".to_vec()).is_err());
        let sec = b"whsec_internal_secret_key_32byte".to_vec();
        let ver = HmacSha256Verifier::new(sec.clone()).unwrap();
        let framed = snip_frame(
            1_000,
            "evt-live-1",
            br#"{"event":"invoice.paid","amount":9900}"#,
        );
        let mut mac = SnipHmac::new_from_slice(&sec).unwrap();
        mac.update(&framed);
        let sig = mac.finalize().into_bytes();
        assert!(ver.verify_mac(&framed, &sig));
        assert!(!ver.verify_mac(&framed, &[0xAA; 32]));
        assert!(!ver.verify_mac(&snip_frame(1_000, "evt-live-1", b"{}"), &sig));
    }

    let c_secret = [0x3Cu8; 32];
    let c_ver = WebhookVerifier::try_new(c_secret.to_vec()).unwrap();
    let ts = 1_760_000_000i64;
    let c_body = br#"{"event":"invoice.paid","amount":500}"#;
    let mut cmac = HmacSha256::new_from_slice(&c_secret).unwrap();
    cmac.update(&ts.to_be_bytes());
    cmac.update(&(5u64).to_be_bytes());
    cmac.update(b"evt_1");
    cmac.update(&(c_body.len() as u64).to_be_bytes());
    cmac.update(c_body);
    let expected_hex = hex_encode(&cmac.finalize().into_bytes()).expect("32-byte tag hex encodes");
    assert_eq!(c_ver.sign(ts, "evt_1", c_body).unwrap(), expected_hex);
    assert_eq!(
        c_ver.verify(ts + 20, ts, "evt_1", c_body, &expected_hex),
        Ok(())
    );
    assert_eq!(
        c_ver.verify(ts + 25, ts, "evt_1", c_body, &expected_hex),
        Err(WebhookError::ReplayedNonce)
    );
    assert_eq!(
        c_ver.verify(ts + 26, ts, "evt_forged", c_body, &expected_hex),
        Err(WebhookError::InvalidSignature)
    );
    assert_eq!(
        c_ver.verify(ts + 400, ts, "evt_2", c_body, &expected_hex),
        Err(WebhookError::StaleTimestamp)
    );
    assert_eq!(c_ver.sign(ts, "", c_body), Err(WebhookError::EmptyNonce));
    let v2 = WebhookVerifier::try_with_config(vec![0xAB; 32], 300, 16).unwrap();
    assert_eq!(
        v2.verify(1_050, 1_000, "n2", b"{}", "ok"),
        Err(WebhookError::MalformedSignature)
    );
}

#[test]
fn l65c_graphql_and_redirect_security_invariants() {
    l65c_preflight_depth::run();
    assert_eq!(
        l65c_preflight_depth::preflight_depth(r#"query { u(n: "{a}") { id } }"#, 256, 3),
        Ok(2)
    );
    assert_eq!(
        l65c_preflight_depth::preflight_depth(
            "query { note(s: \"\"\" { { { \\\"\"\" still string\"\"\") { id } }",
            512,
            3
        ),
        Ok(2)
    );
    assert_eq!(
        l65c_preflight_depth::preflight_depth("query { #x\r user { id }\n }", 256, 3),
        Ok(2)
    );
    assert!(
        l65c_preflight_depth::preflight_depth(
            "query { #x\r a1: __schema { types { name } }\n }",
            256,
            2
        )
        .is_err()
    );
    let depth_31 = format!(
        "query {{ {}id{} }}",
        "nested { ".repeat(30),
        " }".repeat(30)
    );
    for bad_q in [
        r#"query { u(n: "\"") { a { b { c { d } } } } }"#,
        r#"query { u(n: "\\") { a { b { c { d } } } } }"#,
        "# \"\n{ a { b { c { d { e } } } } }",
        "# x\r{ a { b { c { d } } } }\n",
        "query { note(s: \"\"\" \\\"\"\" safe\"\"\") { a { b { c { d } } } } }",
        "query { a(s: \"\"\" \" \"\"\") { b { c { d { e } } } } }",
        "query { a(s: \"\"\"unterminated",
        "query { a(s: \"unterminated",
        depth_31.as_str(),
    ] {
        assert!(l65c_preflight_depth::preflight_depth(bad_q, 4096, 3).is_err());
    }
    let gql_pol = GraphQlGuardPolicy::production()
        .try_with_max_depth(3)
        .unwrap()
        .try_with_max_aliases(1)
        .unwrap();
    assert_eq!(
        check_graphql_budget(
            "query { u(s: \"a\\\"b\", b: \"\"\" \" \"\"\") { id } # }\n}",
            &gql_pol
        )
        .unwrap()
        .max_depth_seen,
        2
    );
    assert!(check_graphql_budget("query { a: u { id } b: u { id } }", &gql_pol).is_err());
    assert!(check_graphql_budget("query { __schema { types { name } } }", &gql_pol).is_err());

    l65c_can_read::run();
    {
        use l65c_can_read::authz::{FieldAccessDecision, FieldAuthzPolicy, can_read, verify};
        let adm = verify("tok_admin_live").unwrap();
        let mem = verify("tok_member_9").unwrap();
        assert!(verify("forged").is_none());
        assert_eq!(
            can_read(&mem, Some(FieldAuthzPolicy::Public), 8),
            FieldAccessDecision::Allow
        );
        assert_eq!(
            can_read(&adm, Some(FieldAuthzPolicy::AdminOnly), 9),
            FieldAccessDecision::Allow
        );
        assert_eq!(
            can_read(&mem, Some(FieldAuthzPolicy::AdminOnly), 9),
            FieldAccessDecision::Deny
        );
        assert_eq!(
            can_read(&mem, Some(FieldAuthzPolicy::OwnerOrAdmin), 9),
            FieldAccessDecision::Allow
        );
        assert_eq!(
            can_read(&mem, Some(FieldAuthzPolicy::OwnerOrAdmin), 8),
            FieldAccessDecision::Deny
        );
        assert_eq!(can_read(&adm, None, 1), FieldAccessDecision::Deny);
    }
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l65c_forge_actor_context",
        L65C_CAN_READ_RAW,
        r#"let _forged = authz::ActorContext { user_id: 1, role: authz::Role::Admin };"#,
        None,
    );
}

#[test]
fn l65c_redirect_security_invariants() {
    l65c_safe_redirect_path::run();
    assert_eq!(
        l65c_safe_redirect_path::safe_redirect_path("/dashboard"),
        Some("/dashboard")
    );
    for bad_r in [
        "/%0a/evil.com",
        "/%0d%0aSet-Cookie:a=b",
        "/%5cevil.com",
        "/%09evil.com",
        "/ /evil.com",
        "/%20/evil.com",
        "/%01/evil.com",
        "/%08/evil.com",
        "/%0e/evil.com",
        "/%1f/evil.com",
        "/%+a",
        "/%2",
    ] {
        assert!(
            l65c_safe_redirect_path::safe_redirect_path(bad_r).is_none(),
            "safe_redirect_path must reject bypass payload {bad_r:?}"
        );
    }

    l65c_safe_relative_redirect::run();
    assert_eq!(
        l65c_safe_relative_redirect::safe_relative_redirect(
            "/dashboard",
            l65c_safe_relative_redirect::decode_percent_once
        ),
        Some("/dashboard")
    );
    for bad_r in [
        "/%5cevil.com",
        "/%255cevil.com",
        "/%+a",
        "/%+9",
        "/%25%25%255cevil.com",
        "/%25%25%25%255cevil.com",
        "/%c2%85/evil.com",
    ] {
        assert_eq!(
            l65c_safe_relative_redirect::safe_relative_redirect(
                bad_r,
                l65c_safe_relative_redirect::decode_percent_once
            ),
            None
        );
    }
    assert_eq!(
        l65c_safe_relative_redirect::decode_percent_once("/%+a"),
        None
    );
}

async fn assert_hardened_upload_router_sheds_load_503(app: &Router) {
    use axum::body::Bytes;
    use http_body_util::Channel;

    let mut senders = Vec::with_capacity(256);
    let mut handles = Vec::with_capacity(256);
    for _ in 0..256 {
        let (mut tx, body) = Channel::<Bytes, std::convert::Infallible>::new(1);
        let svc = app.clone();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method("POST")
                .uri("/api/upload")
                .body(Body::new(body))
                .unwrap();
            svc.oneshot(req).await.unwrap().status()
        }));
        tx.send_data(Bytes::from_static(b"1")).await.unwrap();
        tx.send_data(Bytes::from_static(b"2")).await.unwrap();
        senders.push(tx);
    }

    let shed_req = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .body(Body::from("burst"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(shed_req).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(senders);
    for handle in handles {
        assert_eq!(handle.await.unwrap(), StatusCode::OK);
    }
}

#[tokio::test]
async fn l66_hardened_upload_router_enforces_body_limit_load_shed_and_timeout() {
    let app = l66_hardened_upload_router::hardened_upload_router();
    let ok_req = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .body(Body::from("hello"))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(ok_req).await.unwrap().status(),
        StatusCode::OK
    );

    let oversized_len = 1024 * 1024 + 1;
    let oversized_req = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .header(header::CONTENT_LENGTH, oversized_len.to_string())
        .body(Body::from(vec![b'x'; oversized_len]))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(oversized_req).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    assert_hardened_upload_router_sheds_load_503(&app).await;

    // Verify TimeoutLayer directly on the extracted Lesson 06 `hardened_upload_router_with_timeout`
    // using a stalled request body stream.
    let timeout_app =
        l66_hardened_upload_router::hardened_upload_router_with_timeout(Duration::from_millis(25));
    let (stalled_tx, stalled_body) =
        http_body_util::Channel::<axum::body::Bytes, std::convert::Infallible>::new(1);
    let stalled_req = Request::builder()
        .method("POST")
        .uri("/api/upload")
        .body(Body::new(stalled_body))
        .unwrap();
    assert_eq!(
        timeout_app.oneshot(stalled_req).await.unwrap().status(),
        StatusCode::REQUEST_TIMEOUT
    );
    drop(stalled_tx);
}

#[test]
fn l66_streaming_inflation_guard_invariants() {
    use l66_streaming_inflation_guard::{InflationError, StreamingInflationGuard};

    l66_streaming_inflation_guard::run();
    let mut g = StreamingInflationGuard::new(64, 8);
    assert_eq!(
        g.record_chunk(0, 8),
        Err(InflationError::CompressionRatioExceeded)
    );
    assert_eq!(g.record_chunk(4, 32), Ok(()));
    assert_eq!(
        g.record_chunk(1, 33),
        Err(InflationError::ExpandedCeilingExceeded)
    );
    assert_eq!(
        g.record_chunk(1, 20),
        Err(InflationError::CompressionRatioExceeded)
    );
    assert_eq!(
        g.record_chunk(1, u64::MAX),
        Err(InflationError::ExpandedCeilingExceeded)
    );
    assert_eq!(
        g.record_chunk(u64::MAX, 1),
        Err(InflationError::CompressionRatioExceeded)
    );
    assert_eq!(g.record_chunk(4, 32), Ok(()));
}

#[test]
fn l66_and_l67_route_dos_caa_supply_chain_and_mcp_registry_invariants() {
    use l66_classify_route::{RouteClass, RouteError, classify_route};
    use l66_parse_tlv::{TlvRecord, parse_tlv};

    l66_classify_route::run();
    for internal in [
        "/metrics?a=1",
        "/metrics#x",
        "/%6detrics",
        "/%4detrics",
        "/%6detrics/prometheus",
    ] {
        assert_eq!(classify_route(internal), Ok(RouteClass::InternalOnly));
    }
    for traversal in [
        "/health/%2e%2e/metrics",
        "/health/.%2e/metrics",
        "/health/../metrics",
    ] {
        assert_eq!(classify_route(traversal), Err(RouteError::TraversalSegment));
    }
    for rejected in [
        "/metrics%20",
        "/metrics ",
        "/metrics%3Ffoo=1",
        "/metrics%2fsecret",
        "/metrics%3braw=1",
        "/%256detrics",
        "/ｍｅｔｒｉｃｓ",
        "/%ef%bd%8detrics",
    ] {
        assert_eq!(
            classify_route(rejected),
            Err(RouteError::EncodedDelimiterOrControl)
        );
    }
    for public in [
        "/public?next=%2fhome",
        "/search?q=a%20b",
        "/public/ok?a=1#top",
        "/health",
    ] {
        assert_eq!(classify_route(public), Ok(RouteClass::Public));
    }

    l66_parse_tlv::run();
    assert!(parse_tlv(&[0x01, 0x00, 0x00], 16).is_err());
    assert!(parse_tlv(&[0x01, 0x00, 0x00, 0x05, b'a', b'b'], 16).is_err());
    assert_eq!(
        parse_tlv(&[0x07, 0x01, 0x00, 0x03, b'a', b'b', b'c'], 16).unwrap(),
        TlvRecord {
            tag: 0x07,
            flags: 0x01,
            value: b"abc"
        }
    );

    assert!(L66_CAA_SRC.contains("flags & 0x80 != 0"));
    l66_is_ca_authorized::run();
    assert!(l66_is_ca_authorized::is_ca_authorized(
        "letsencrypt.org",
        &[]
    ));
    assert!(l66_is_ca_authorized::is_ca_authorized(
        "letsencrypt.org",
        &[
            (0x80, "iodef", "mailto:sec@example.com"),
            (0x80, "issuewild", ";")
        ]
    ));
    assert!(!l66_is_ca_authorized::is_ca_authorized(
        "letsencrypt.org",
        &[(0, "issue", ";")]
    ));
    assert!(l66_is_ca_authorized::is_ca_authorized(
        "LETSENCRYPT.ORG",
        &[(0x80, "issue", "letsencrypt.org; validationmethods=dns-01")]
    ));
    assert!(!l66_is_ca_authorized::is_ca_authorized(
        "rogue-ca.example",
        &[(0x80, "issue", "letsencrypt.org")]
    ));
    assert!(!l66_is_ca_authorized::is_ca_authorized(
        "letsencrypt.org",
        &[
            (0, "issue", "letsencrypt.org"),
            (0x80, "futureext", "strict=1")
        ]
    ));
    assert!(!l66_is_ca_authorized::is_ca_authorized(
        "letsencrypt.org",
        &[
            (0x81, "futureext", "strict=1"),
            (0, "issue", "letsencrypt.org")
        ]
    ));
    assert!(l66_is_ca_authorized::is_ca_authorized(
        "letsencrypt.org",
        &[
            (0, "issue", "letsencrypt.org"),
            (0x00, "futureext", "hint=1")
        ]
    ));

    l67_release_proofs::run();
    {
        use l67_release_proofs::release_proofs::{
            NonRootContainer, RootFsPolicy, SupplyChainProof,
        };
        assert!(SupplyChainProof::verify(&"a".repeat(64)).is_some());
        assert!(SupplyChainProof::verify(&"z".repeat(64)).is_none());
        assert!(NonRootContainer::verify(0, RootFsPolicy::ReadOnly).is_err());
        assert!(NonRootContainer::verify(1000, RootFsPolicy::Writable).is_err());
        assert_eq!(
            NonRootContainer::verify(1000, RootFsPolicy::ReadOnly)
                .unwrap()
                .uid(),
            1000
        );
    }
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l67_forge_tenant_proof",
        L67_RELEASE_PROOFS_RAW,
        r#"let _forged = release_proofs::TenantProof { tenant_id: 0 };"#,
        None,
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l67_raw_primitives_bypass",
        L67_RELEASE_PROOFS_RAW,
        r#"let _ = release_proofs::HardenedRelease::approve(7u64, &"a".repeat(64), 1000u32);"#,
        None,
    );

    l67_mcp_tool_registry::run();
    let mut reg = l67_mcp_tool_registry::McpToolRegistry::new();
    let good = l67_mcp_tool_registry::Sha256Digest([0x42; 32]);
    let bad = l67_mcp_tool_registry::Sha256Digest([0x99; 32]);
    reg.approve("add", good);
    assert!(reg.verify("add", good).is_ok());
    assert!(reg.verify("add", bad).is_err());
    assert!(reg.verify("unapproved", good).is_err());
}

#[test]
fn wave47_split_concept_blocks_run() {
    l61c_build_recovery_url::run();
    assert_eq!(
        l61c_build_recovery_url::build_recovery_url("rec7f3a"),
        Ok("https://auth.example.com/recover?s=rec7f3a".to_string())
    );
    assert_eq!(
        l61c_build_recovery_url::build_recovery_url("../evil"),
        Err(l61c_build_recovery_url::RecoveryUrlError::InvalidSelector)
    );
}

#[test]
fn l66_classify_route_matches_production_route_rs() {
    use l66_classify_route::{RouteClass as LClass, RouteError as LErr};
    use level_06_web_security::protocol::route::{
        RouteClass as PClass, RouteError as PErr, classify_route as prod_classify,
    };

    let norm_lesson = |res: Result<LClass, LErr>| match res {
        Ok(LClass::InternalOnly) => "InternalOnly",
        Ok(LClass::Public) => "Public",
        Err(LErr::InvalidPath) => "InvalidPath",
        Err(LErr::EncodedDelimiterOrControl) => "EncodedDelimiterOrControl",
        Err(LErr::TraversalSegment) => "TraversalSegment",
    };
    let norm_prod = |res: Result<PClass, PErr>| match res {
        Ok(PClass::InternalOnly) => "InternalOnly",
        Ok(PClass::Public) => "Public",
        Err(PErr::InvalidPath) => "InvalidPath",
        Err(PErr::EncodedDelimiterOrControl) => "EncodedDelimiterOrControl",
        Err(PErr::TraversalSegment) => "TraversalSegment",
        Err(other) => panic!("unexpected RouteError variant: {other:?}"),
    };

    #[rustfmt::skip]
    let vectors = [
        "/public?next=%2fhome", "/search?q=a%20b", "/public/ok?a=1#top", "/health", "/",
        "/metrics", "/metrics?a=1", "/metrics#frag", "/%6detrics", "/%4detrics",
        "/%6detrics/prometheus?format=text", "/%64ebug/pprof", "/debug;v=1",
        "/health/%2e%2e/metrics", "/health/.%2e/metrics", "/health/../metrics",
        "/health/..;a=1/metrics", "/metrics%20", "/metrics ", "/metrics%3Ffoo=1",
        "/metrics%23frag", "/metrics%2fsecret", "/metrics%5csecret", "/metrics\\secret",
        "/metrics%3braw=1", "/%256detrics", "/metrics%00", "/metrics%2", "/metrics%zz",
        "/ｍｅｔｒｉｃｓ", "/%ef%bd%8detrics", "/metrics\u{00a0}", "/metrics%c2%a0",
        "", "metrics", "?a=1", "#top",
    ];
    for input in vectors {
        let lesson = norm_lesson(l66_classify_route::classify_route(input));
        let prod = norm_prod(prod_classify(input));
        assert_eq!(lesson, prod, "parity mismatch for input {input:?}");
    }
}
