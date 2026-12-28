use super::*;

#[test]
fn lesson_6_5c_redirect_fourth_decode_and_graphql_policies_parity() {
    use std::path::Path;

    fn decode_once(input: &str) -> Option<(String, bool)> {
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

    fn is_safe_layer(s: &str) -> bool {
        s.starts_with('/')
            && !s.starts_with("//")
            && !s
                .chars()
                .any(|c| c == '\\' || c.is_control() || (c.is_whitespace() && c != ' '))
            && !s
                .chars()
                .nth(1)
                .is_some_and(|c| c == '/' || c == '\\' || c.is_control() || c.is_whitespace())
    }

    fn safe_relative_redirect(next: &str) -> Option<&str> {
        if !is_safe_layer(next) {
            return None;
        }
        let mut cur = next.to_string();
        for _ in 0..4 {
            let (decoded, ch) = decode_once(&cur)?;
            if !ch {
                return Some(next);
            }
            if !is_safe_layer(&decoded) {
                return None;
            }
            cur = decoded;
        }
        (!decode_once(&cur)?.1).then_some(next)
    }

    assert_eq!(safe_relative_redirect("/dashboard"), Some("/dashboard"));
    assert_eq!(safe_relative_redirect("/%25%25%255cevil.com"), None);
    assert_eq!(safe_relative_redirect("/%5cevil.com"), None);
    assert_eq!(safe_relative_redirect("/%c2%85/evil.com"), None);

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.5c must exist");
    assert!(
        lesson_src.contains("IntrospectionPolicy")
            && lesson_src.contains("FieldSuggestionPolicy")
            && lesson_src.contains("safe_relative_redirect"),
        "Lesson 6.5c must document GraphQL policies and safe_relative_redirect"
    );
}

#[test]
fn lesson_6_6_classify_route_encoded_bypass_redteam_parity() {
    use std::path::Path;

    #[derive(Debug, PartialEq, Eq)]
    enum RejectReason {
        TraversalSegment,
        EncodedDelimiter,
    }
    #[derive(Debug, PartialEq, Eq)]
    enum RouteDecision {
        Public,
        Internal,
        Rejected(RejectReason),
    }

    fn classify_route(norm_path: &str) -> RouteDecision {
        let lower = norm_path.to_ascii_lowercase();
        let blocked = ["%25", "%00", "%3f", "%2e%2e", "%2f", "%5c", "%3b"];
        if blocked.iter().any(|pat| lower.contains(pat)) {
            return RouteDecision::Rejected(RejectReason::EncodedDelimiter);
        }
        let mut segs = Vec::new();
        for part in lower.split(['/', '\\']) {
            match part.split(';').next().unwrap_or("") {
                "" | "." => {}
                ".." => return RouteDecision::Rejected(RejectReason::TraversalSegment),
                clean => segs.push(clean),
            }
        }
        if segs
            .first()
            .is_some_and(|&s| s == "metrics" || s == "debug")
        {
            RouteDecision::Internal
        } else {
            RouteDecision::Public
        }
    }

    for payload in [
        "/metrics%3Ffoo=1",
        "/health/%2e%2e/metrics",
        "/metrics%2fsecret",
        "/metrics%3braw=1",
    ] {
        assert_eq!(
            classify_route(payload),
            RouteDecision::Rejected(RejectReason::EncodedDelimiter),
            "classify_route must reject {payload}"
        );
    }

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/06-infrastructure-dos-and-patch-bypass.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.6 must exist");
    assert!(
        lesson_src.contains("%2e%2e")
            && lesson_src.contains("%2f")
            && lesson_src.contains("%3b")
            && lesson_src.contains("to_ascii_lowercase()"),
        "Lesson 6.6 classify_route must match %3f case-insensitively and block %2e%2e/%2f/%3b"
    );
}

#[test]
fn lesson_6_7_supply_chain_and_mcp_registry_parity() {
    use std::collections::HashMap;
    use std::path::Path;

    struct SupplyChainProof(String);
    impl SupplyChainProof {
        fn verify(sha: &str) -> Result<Self, &'static str> {
            let valid_hex = sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit());
            valid_hex
                .then(|| Self(sha.to_string()))
                .ok_or("A03: bad SHA-256 hex digest")
        }
    }

    let proof = SupplyChainProof::verify(&"a".repeat(64)).expect("valid 64-hex SHA-256");
    assert_eq!(proof.0.len(), 64);
    assert!(SupplyChainProof::verify(&"z".repeat(64)).is_err());

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Sha256Digest([u8; 32]);

    struct McpToolRegistry {
        pinned_digests: HashMap<String, Sha256Digest>,
    }
    impl McpToolRegistry {
        fn approve_tool(&mut self, name: &str, digest: Sha256Digest) {
            self.pinned_digests.insert(name.to_string(), digest);
        }
        fn verify_before_invoke(
            &self,
            name: &str,
            current: Sha256Digest,
        ) -> Result<(), &'static str> {
            let pinned = self
                .pinned_digests
                .get(name)
                .ok_or("MCP blocked: unapproved tool")?;
            if *pinned != current {
                return Err("MCP Rug Pull detected");
            }
            Ok(())
        }
    }

    let mut reg = McpToolRegistry {
        pinned_digests: HashMap::new(),
    };
    let good = Sha256Digest([0x42; 32]);
    let bad = Sha256Digest([0x99; 32]);
    reg.approve_tool("add", good);
    assert!(reg.verify_before_invoke("add", good).is_ok());
    assert!(reg.verify_before_invoke("add", bad).is_err());

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md");
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.7 must exist");
    assert!(
        !lesson_src.contains(".leak()"),
        "Lesson 6.7 must not call .leak()"
    );
    assert!(
        lesson_src.contains("is_ascii_hexdigit()")
            && lesson_src.contains("HashMap<String, Sha256Digest>"),
        "Lesson 6.7 must validate hex digests and wire Sha256Digest into McpToolRegistry"
    );
}

#[test]
fn level_06_rebuilt_lessons_security_and_factual_regressions() {
    use std::path::Path;

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    // 1) Lesson 6.1: sealed verifiers, no raw-bool pass_primary/elevate bypass, no rust,ignore
    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(!l61.contains("rust,ignore"));
    assert!(l61.contains("PrimaryVerifier") && l61.contains("StepUpVerifier"));
    assert!(!l61.contains("pass_primary(self, ok: bool"));
    assert!(!l61.contains("elevate(self, ok: bool"));

    // 2) Lesson 6.1c: accurate CVE-2026-55075 root cause + full DeviceTokenVault assertions
    let l61c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .expect("Lesson 6.1c must exist");
    assert!(!l61c.contains("rust,ignore"));
    assert!(l61c.contains("CVE-2026-55075"));
    assert!(l61c.contains("email_verified"));
    assert!(
        l61c.contains("0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E")
            && l61c.contains("is_cookie_part")
            && l61c.contains("RememberMeStore"),
        "Lesson 6.1c must enforce strict RFC cookie-octet allowlist and delegate remember-me storage to RememberMeStore"
    );

    // 3) Lesson 6.2: sealed Actor + E0451 forgery proof, no rust,ignore
    let l62 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .expect("Lesson 6.2 must exist");
    assert!(!l62.contains("rust,ignore"));
    assert!(l62.contains("E0451"));
    assert!(l62.contains("TenantScoped"));

    // 4) Lesson 6.3: no false CVE-2026-28363 / ClawJacked attribution, no rust,ignore
    let l63 = std::fs::read_to_string(level_dir.join("03-csrf-clickjacking-cors-and-cswsh.md"))
        .expect("Lesson 6.3 must exist");
    assert!(!l63.contains("rust,ignore"));
    assert!(!l63.contains("CVE-2026-28363"));
    assert!(!l63.contains("ClawJacked"));

    // 5) Lesson 6.4: runnable parameterized SQL (libsql::params! + ?1) + HTML escaping, no rust,ignore
    let l64 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .expect("Lesson 6.4 must exist");
    assert!(!l64.contains("rust,ignore"));
    assert!(
        l64.contains("libsql::params!") && l64.contains("?1") && l64.contains("' OR '1'='1"),
        "Lesson 6.4 must demonstrate real libsql parameterized SQL with ?1 and ' OR '1'='1"
    );
    assert!(l64.contains("escape_html_text") && l64.contains("&amp;") && l64.contains("&#x27;"));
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

    fn strict_cors_layer() -> CorsLayer {
        CorsLayer::new()
            .allow_origin("https://app.example.com".parse::<HeaderValue>().unwrap())
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
            .allow_headers([
                header::CONTENT_TYPE,
                header::HeaderName::from_static("x-csrf-token"),
            ])
            .allow_credentials(true)
    }

    let app = Router::new()
        .route("/transfer", post(transfer))
        .layer(strict_cors_layer());

    // 1. Missing cookie -> 401 Unauthorized even with same-origin headers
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

    // 2. Cross-site with cookie -> 403 Forbidden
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

    // 3. Same-origin with cookie -> 200 OK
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

fn validate_gate1_graphql_query(
    doc: &str,
    max_depth: usize,
    max_aliases: usize,
) -> Result<(usize, usize), &'static str> {
    if doc.contains("__schema") || doc.contains("__type") {
        return Err("GraphQL introspection blocked in production");
    }
    let (mut depth, mut peak, mut aliases, mut paren_depth) = (0usize, 0usize, 0usize, 0usize);
    let (mut in_str, mut escaped) = (false, false);
    for (i, b) in doc.bytes().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.checked_sub(1).ok_or("unbalanced parens")?,
            b'{' => {
                depth += 1;
                peak = peak.max(depth);
            }
            b'}' => depth = depth.checked_sub(1).ok_or("unbalanced braces")?,
            b':' if paren_depth == 0
                && doc.as_bytes()[..i]
                    .iter()
                    .rev()
                    .find(|c| !c.is_ascii_whitespace())
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') =>
            {
                aliases += 1;
            }
            _ => {}
        }
    }
    if in_str || depth != 0 || paren_depth != 0 {
        return Err("unclosed GraphQL selection");
    }
    if peak > max_depth {
        return Err("GraphQL query depth exceeded");
    }
    if aliases > max_aliases {
        return Err("GraphQL alias batching limit exceeded");
    }
    Ok((peak, aliases))
}

#[test]
fn lesson_6_1_to_6_7_gate1_security_and_pedagogy_parity() {
    use std::path::Path;
    use subtle::ConstantTimeEq;

    // 1) Lesson 6.1 subtle OTP verification + sealed step_up rotation invariants
    fn verify_otp_ct(expected: &[u8], provided: &[u8]) -> bool {
        expected.len() == provided.len() && bool::from(expected.ct_eq(provided))
    }
    assert!(verify_otp_ct(b"482910", b"482910"));
    assert!(!verify_otp_ct(b"482910", b"482911"));

    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");

    let l61 = std::fs::read_to_string(level_dir.join("01-authentication-identity-and-ato.md"))
        .expect("Lesson 6.1 must exist");
    assert!(
        !l61.contains("pub struct PwdCheck<'a>(pub")
            && !l61.contains("pub struct OtpCheck<'a>(pub"),
        "Lesson 6.1 must not expose public fields on PwdCheck or OtpCheck"
    );
    assert!(
        l61.contains("verifiers::lookup_verifiers")
            && l61.contains("StepUpStore")
            && l61.contains("next != old"),
        "Lesson 6.1 must seal verifiers behind verifiers::lookup_verifiers and enforce strict token rotation"
    );
    let b_verifiers = extract_l06_rust_block(&l61, "mod verifiers");
    compile_and_run_l06_std_snippet(
        "redteam_l61_verifiers_lookup",
        &b_verifiers,
        r#"
        let chk = verifiers::lookup_verifiers("alice").unwrap();
        assert!(chk.verify(b"482910"));
        assert!(!chk.verify(b"000000"));
        assert!(verifiers::lookup_verifiers("mallory").is_none());
        "#,
    );
    assert_l06_std_snippet_compile_fails(
        "redteam_l61_forge_otp_check",
        &b_verifiers,
        r#"let _forged = verifiers::OtpCheck(*b"482910");"#,
    );
    assert!(
        l61.contains("#[test]\nfn verify_otp_ct_checks_equality_in_constant_time()"),
        "Lesson 6.1 subtle external block must wrap assert! inside #[test]"
    );

    // 2) Lesson 6.2 vault Role::Admin parity
    let l62 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .expect("Lesson 6.2 must exist");
    assert!(
        l62.contains("Role::Admin") && l62.contains("is_admin()"),
        "Lesson 6.2 mod vault must implement tenant-scoped Role::Admin matching prose"
    );

    // 3) Lesson 6.3 cookie auth + nonce validation
    let l63 = std::fs::read_to_string(level_dir.join("03-csrf-clickjacking-cors-and-cswsh.md"))
        .expect("Lesson 6.3 must exist");
    assert!(
        (l63.contains("if h.get(\"cookie\").is_none()")
            || l63.contains(
                "let Some(_) = h.get(\"cookie\") else { return StatusCode::UNAUTHORIZED; }"
            ))
            && (l63.contains("nonce.is_empty() || nonce.contains('.')")
                || l63.contains("!nonce.is_empty() && !nonce.contains('.')")
                || l63.contains("!n.is_empty() && !n.contains('.')")),
        "Lesson 6.3 must enforce cookie auth in /transfer and reject empty/dot nonces"
    );

    // 4) Lesson 6.5 SSRF, Teredo, url = "2", no legacy heading, and H2 Phase-4 checks
    let l65 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .expect("Lesson 6.5 must exist");
    assert!(
        !l65.contains("مراجعة سريعة لصياغة Rust"),
        "Lesson 6.5 must not retain the legacy syntax-refresher heading"
    );
    assert!(
        l65.contains(r#"url = "2""#),
        "Lesson 6.5 reqwest external block must declare url = \"2\""
    );
    assert!(
        l65.contains("validate_pinned_webhook_target")
            && (l65.contains("s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8)")
                || l65.contains("s[0]==0x2001 && (matches!(s[1], 0|0x0db8")
                || l65.contains("s[0] == 0x2001")
                || l65.contains("a == 0x2001 && (matches!(b, 0 | 0x0db8")),
        "Lesson 6.5 must delegate pinned webhook validation and block Teredo (2001::/32) bypasses"
    );
    assert!(
        l65.contains("validate_h2_downgrade_headers"),
        "Lesson 6.5 must delegate HTTP/2 downgrade validation to validate_h2_downgrade_headers"
    );

    // 5) Lesson 6.5b no premature impl IntoResponse
    let l65b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .expect("Lesson 6.5b must exist");
    assert!(
        !l65b.contains("impl IntoResponse") && !l65b.contains("response::IntoResponse"),
        "Lesson 6.5b must not use impl IntoResponse before Lesson 6.5c introduces impl Trait"
    );

    // 6) Lesson 6.5c GraphQL paren_depth + escaped string parsing
    assert_eq!(
        validate_gate1_graphql_query(
            "query { user(id: 7, active: true, limit: 10) { name } }",
            3,
            2
        ),
        Ok((2, 0))
    );
    assert_eq!(
        validate_gate1_graphql_query(r#"mutation { a1: v(c: "a\"b\\") { ok } }"#, 3, 2),
        Ok((2, 1))
    );
    assert!(validate_gate1_graphql_query("query { user(id: 7 { name } }", 3, 2).is_err());
    assert!(validate_gate1_graphql_query("query { user(id: 7)) { name } }", 3, 2).is_err());
    assert!(
        validate_gate1_graphql_query(r#"query { user(c: "unclosed) { name } }"#, 3, 2).is_err()
    );

    let l65c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .expect("Lesson 6.5c must exist");
    assert!(
        l65c.contains("paren_depth")
            && !l65c.contains(r#"ends_with("(c")"#)
            && !l65c.contains(r#"ends_with("(id")"#),
        "Lesson 6.5c must track paren_depth instead of hardcoding (c/(id"
    );

    // 7) Lesson 6.7 clean horizontal dividers (no Setext heading, no duplicate ---)
    let l67 =
        std::fs::read_to_string(level_dir.join("07-owasp-2020-2026-matrix-and-rust-defenses.md"))
            .expect("Lesson 6.7 must exist");
    assert!(
        !l67.contains("؟\n---"),
        "Lesson 6.7 must have a blank line before --- to avoid Setext heading"
    );
    assert!(
        !l67.contains("---\n\n---"),
        "Lesson 6.7 must not contain duplicate --- horizontal dividers"
    );
}
