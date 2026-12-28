use super::*;

#[test]
fn lesson_6_5c_extracted_redirect_fourth_decode_and_graphql_policies_parity() {
    let l05c = read_l06_lesson("05c-routing-webhooks-and-graphql-security.md");
    let b_redir = extract_l06_rust_block(&l05c, "fn safe_relative_redirect(");
    compile_and_run_l06_std_snippet(
        "redteam_l65c_safe_relative_redirect",
        &b_redir,
        r#"
        fn dec_once(input: &str) -> Option<(String, bool)> {
            let (b, mut out, mut ch, mut i) =
                (input.as_bytes(), Vec::with_capacity(input.len()), false, 0);
            while i < b.len() {
                if b[i] == b'%' {
                    out.push(u8::from_str_radix(input.get(i + 1..i + 3)?, 16).ok()?);
                    ch = true;
                    i += 3;
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            Some((String::from_utf8(out).ok()?, ch))
        }
        assert_eq!(safe_relative_redirect("/dashboard", dec_once), Some("/dashboard"));
        assert_eq!(safe_relative_redirect("/%25%25%255cevil.com", dec_once), None);
        assert_eq!(safe_relative_redirect("/%5cevil.com", dec_once), None);
        assert_eq!(safe_relative_redirect("/%c2%85/evil.com", dec_once), None);
        "#,
    );

    assert!(
        l05c.contains("IntrospectionPolicy")
            && l05c.contains("FieldSuggestionPolicy")
            && l05c.contains("safe_relative_redirect"),
        "Lesson 6.5c must document GraphQL policies and safe_relative_redirect"
    );
}

#[test]
fn lesson_6_6_extracted_classify_route_encoded_bypass_redteam_parity() {
    let l06 = read_l06_lesson("06-infrastructure-dos-and-patch-bypass.md");
    let b_route = extract_l06_rust_block(&l06, "fn classify_route(");
    compile_and_run_l06_std_snippet(
        "redteam_l66_classify_route_bypasses",
        &b_route,
        r#"
        for payload in [
            "/metrics%3Ffoo=1",
            "/health/%2e%2e/metrics",
            "/metrics%2fsecret",
            "/metrics%3braw=1",
        ] {
            assert_eq!(classify_route(payload), RouteClass::Rejected, "must reject {payload}");
        }
        assert_eq!(classify_route("/%6detrics"), RouteClass::Internal);
        assert_eq!(classify_route("/%4detrics"), RouteClass::Internal);
        assert_eq!(classify_route("/health"), RouteClass::Public);
        "#,
    );
}

#[test]
fn lesson_6_7_extracted_supply_chain_and_mcp_registry_parity() {
    let l07 = read_l06_lesson("07-owasp-2020-2026-matrix-and-rust-defenses.md");
    assert!(!l07.contains(".leak()"), "Lesson 6.7 must not call .leak()");

    let b_rel = extract_l06_rust_block(&l07, "mod release_proofs");
    compile_and_run_l06_std_snippet(
        "redteam_l67_supply_chain_proof",
        &b_rel,
        r#"
        assert!(SupplyChainProof::verify(&"a".repeat(64)).is_some());
        assert!(SupplyChainProof::verify(&"z".repeat(64)).is_none());
        assert!(NonRootContainer::verify(0, RootFsPolicy::ReadOnly).is_err());
        assert!(NonRootContainer::verify(1000, RootFsPolicy::Writable).is_err());
        "#,
    );

    let b_mcp = extract_l06_rust_block(&l07, "struct McpToolRegistry");
    compile_and_run_l06_std_snippet(
        "redteam_l67_mcp_registry",
        &b_mcp,
        r#"
        let mut reg = McpToolRegistry::new();
        let good = Sha256Digest([0x42; 32]);
        let bad = Sha256Digest([0x99; 32]);
        reg.approve("add", good);
        assert!(reg.verify("add", good).is_ok());
        assert!(reg.verify("add", bad).is_err());
        assert!(reg.verify("unapproved", good).is_err());
        "#,
    );
}

#[test]
fn level_06_rebuilt_lessons_security_and_factual_regressions() {
    let l61 = read_l06_lesson("01-authentication-identity-and-ato.md");
    assert!(!l61.contains("rust,ignore"));
    assert!(l61.contains("StepUpVerifier") && l61.contains("ServerAuthStore"));
    assert!(!l61.contains("pass_primary(self, ok: bool"));
    assert!(!l61.contains("elevate(self, ok: bool"));

    let l61c = read_l06_lesson("01c-account-recovery-and-enterprise-identity.md");
    assert!(!l61c.contains("rust,ignore"));
    assert!(l61c.contains("CVE-2026-55075") && l61c.contains("email_verified"));
    assert!(l61c.contains("RememberMeStore") && l61c.contains("is_cookie_octet_part"));

    let l62 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    assert!(!l62.contains("rust,ignore"));
    assert!(l62.contains("E0451") && l62.contains("TenantScoped"));

    let l63 = read_l06_lesson("03-csrf-clickjacking-cors-and-cswsh.md");
    assert!(!l63.contains("rust,ignore"));
    assert!(!l63.contains("CVE-2026-28363") && !l63.contains("ClawJacked"));

    let l64 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    assert!(!l64.contains("rust,ignore"));
    assert!(l64.contains("libsql::params!") && l64.contains("?1"));
    assert!(l64.contains("escape_js_string") && l64.contains("sanitize_user_html"));
}

#[tokio::test]
async fn lesson_6_3_transfer_cookie_auth_and_strict_cors_layer_parity() {
    use axum::http::{HeaderMap, HeaderValue, Method};
    use tower_http::cors::CorsLayer;

    async fn transfer(h: HeaderMap) -> StatusCode {
        if h.get("cookie").is_none() {
            return StatusCode::UNAUTHORIZED;
        }
        let get = |k| h.get(k).and_then(|v| v.to_str().ok());
        match (get("sec-fetch-site"), get("origin")) {
            (Some("same-origin"), None | Some("https://app.example.com"))
            | (Some("none") | None, Some("https://app.example.com")) => StatusCode::OK,
            _ => StatusCode::FORBIDDEN,
        }
    }

    let cors = CorsLayer::new()
        .allow_origin("https://app.example.com".parse::<HeaderValue>().unwrap())
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::HeaderName::from_static("x-csrf-token"),
        ])
        .allow_credentials(true);

    let app = Router::new().route("/transfer", post(transfer)).layer(cors);

    let no_cookie = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("sec-fetch-site", "same-origin")
        .header("origin", "https://app.example.com")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(no_cookie).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let cross_site = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("cookie", "sid=victim-1")
        .header("sec-fetch-site", "cross-site")
        .header("origin", "https://evil.example")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(cross_site).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let valid = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header("cookie", "sid=victim-1")
        .header("sec-fetch-site", "same-origin")
        .header("origin", "https://app.example.com")
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.oneshot(valid).await.unwrap().status(), StatusCode::OK);
}

#[test]
fn lesson_6_1_to_6_7_gate1_security_and_pedagogy_parity() {
    let l61 = read_l06_lesson("01-authentication-identity-and-ato.md");
    let b_verifiers = extract_l06_rust_block(&l61, "pub mod sealed_verifier");
    compile_and_run_l06_lib_consumer(
        "redteam_l61_verifiers_lookup",
        &b_verifiers,
        r#"
        use l06_snippet::sealed_verifier::{StepUpVerifier, lookup_verifier};
        let chk = lookup_verifier("alice").unwrap();
        assert!(chk.verify(b"482910"));
        assert!(!chk.verify(b"000000"));
        assert!(lookup_verifier("mallory").is_none());
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "redteam_l61_forge_otp_check",
        &b_verifiers,
        r#"let _forged = sealed_verifier::OtpCheck(*b"482910");"#,
    );

    let l62 = read_l06_lesson("02-authorization-idor-and-data-exposure.md");
    assert!(l62.contains("Role::Admin") && l62.contains("is_admin()"));

    let l63 = read_l06_lesson("03-csrf-clickjacking-cors-and-cswsh.md");
    let b_fetch = extract_l06_rust_block(&l63, "fn allow_mutating_fetch(");
    compile_and_run_l06_std_snippet(
        "redteam_l63_allow_mutating_fetch",
        &b_fetch,
        r#"
        assert!(allow_mutating_fetch(Some("same-origin"), None, "https://app.example.com"));
        assert!(!allow_mutating_fetch(Some("cross-site"), Some("https://evil.example"), "https://app.example.com"));
        "#,
    );

    let l65 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    assert!(!l65.contains("مراجعة سريعة لصياغة Rust"));
    assert!(
        l65.contains("validate_pinned_webhook_target")
            && l65.contains("validate_h2_downgrade_headers")
    );

    let l65b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    assert!(!l65b.contains("impl IntoResponse") && !l65b.contains("response::IntoResponse"));

    let l67 = read_l06_lesson("07-owasp-2020-2026-matrix-and-rust-defenses.md");
    assert!(!l67.contains("؟\n---") && !l67.contains("---\n\n---"));
}
