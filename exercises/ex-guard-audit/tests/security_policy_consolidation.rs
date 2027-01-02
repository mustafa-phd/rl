//! Integration tests for consolidated security policy rules in `ex-guard-audit`.

#![cfg(test)]
use ex_guard_audit::{
    AuditContext, CfgTestPolicy, ParsedSource, audit_auth_boundary,
    audit_auth_extractor_encapsulation, audit_fn_length_budget, audit_guard_hygiene_extra,
    audit_hardcoded_past_and_router, audit_plaintext_and_ssrf, audit_session_auth_drift,
};

fn parse(src: &str) -> ParsedSource {
    ParsedSource::parse(src).expect("valid Rust test snippet")
}

#[test]
fn fn_length_budget_enforces_150_line_cap_across_fns_methods_and_tests() {
    let body_150: String = (0..148)
        .map(|i| format!("    let _x{i} = {i};\n"))
        .collect();
    let ok_src = format!("pub fn ok_150() {{\n{body_150}}}\n");
    let parsed_ok = parse(&ok_src);
    let ctx_ok = AuditContext::with_cfg(&parsed_ok, CfgTestPolicy::SkipTests);
    assert!(audit_fn_length_budget(&ctx_ok).is_empty());

    let body_155: String = (0..153)
        .map(|i| format!("    let _x{i} = {i};\n"))
        .collect();
    let bad_src = format!(
        "pub fn too_long_free() {{\n{body_155}}}\n\
         struct S;\n\
         impl S {{ fn too_long_method(&self) {{\n{body_155}}} }}\n\
         #[cfg(test)]\nmod tests {{ #[test] fn too_long_test() {{\n{body_155}}} }}\n"
    );
    let parsed_bad =
        ParsedSource::parse_preserving_tests(&bad_src).expect("valid Rust test snippet");
    let ctx_bad = AuditContext::with_cfg(&parsed_bad, CfgTestPolicy::SkipTests);
    let findings = audit_fn_length_budget(&ctx_bad);
    assert_eq!(findings.len(), 3, "expected 3 oversized fns: {findings:?}");
    for f in &findings {
        assert_eq!(f.audit, "fn_length_budget");
        assert_eq!(f.kind, "fn_exceeds_max_lines");
        assert!(f.detail.contains("guard-fn-length-budget lint:"));
    }
}

#[test]
fn auth_extractor_unifies_extra_security_structs_and_pending_order_ast_exception() {
    let bad = r#"
        pub struct WebhookVerifier { pub secret: [u8; 32] }
        pub struct PendingOrder(pub u64, pub u64);
    "#;
    let parsed = parse(bad);
    let ctx = AuditContext::new(&parsed);
    let findings = audit_auth_extractor_encapsulation(&ctx);
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|f| f.audit == "auth_extractor"));

    let exempt = r#"
        pub mod order_flow {
            pub struct PendingOrder(pub u64, pub u64);
            pub struct PaidOrder(u64);
            pub struct ShippedOrder(u64);
            impl PendingOrder {
                pub fn pay(self, _token: u64) -> Option<PaidOrder> {
                    if self.1 > 0 { Some(PaidOrder(self.0)) } else { None }
                }
            }
        }
    "#;
    let parsed_ex = parse(exempt);
    let ctx_ex = AuditContext::new(&parsed_ex);
    assert!(audit_auth_extractor_encapsulation(&ctx_ex).is_empty());
}

#[test]
fn session_auth_unifies_extra_bool_fns_without_duplicating_auth_boundary() {
    let src = r#"
        pub struct Session;
        pub fn login(ok: bool) -> bool { ok }
        pub fn authenticate(s: Session, ok: bool) -> Session { let _ = ok; s }
    "#;
    let parsed = parse(src);
    let ctx = AuditContext::new(&parsed);
    let sess = audit_session_auth_drift(&ctx);
    let boundary = audit_auth_boundary(&ctx);

    assert!(
        boundary
            .iter()
            .all(|f| f.kind != "extra_auth_raw_bool_param")
    );
    assert!(sess.iter().all(|f| f.audit == "session_auth"));
    let login_hits: Vec<_> = sess.iter().filter(|f| f.item_name == "login").collect();
    assert_eq!(login_hits.len(), 1);
    assert_eq!(login_hits[0].kind, "extra_auth_raw_bool_param");
    let auth_hits: Vec<_> = sess
        .iter()
        .filter(|f| f.item_name == "authenticate")
        .collect();
    assert_eq!(auth_hits.len(), 1);
    assert_eq!(auth_hits[0].kind, "auth_raw_bool_transition");
}

#[test]
fn plaintext_and_ssrf_emits_direct_ssrf_and_h2_diagnostics_without_packed_summary() {
    let ssrf_src = r#"
        pub fn validate_pinned_webhook_target(_url: &str) -> Result<(), ()> {
            Ok(())
        }
        pub fn validate_h2_request(headers: &[(&str, &str)]) -> bool {
            headers.iter().any(|(k, _)| *k == ":method" || *k == ":authority")
        }
    "#;
    let parsed = parse(ssrf_src);
    let ctx = AuditContext::new(&parsed);
    let findings = audit_plaintext_and_ssrf(&ctx);
    assert!(findings.iter().all(|f| f.kind != "ssrf_summary"));
    let kinds: Vec<&str> = findings.iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&"ssrf_missing_numeric_ip_guard"));
    assert!(kinds.contains(&"ssrf_missing_legacy_ipv4_guard"));
    assert!(kinds.contains(&"ssrf_missing_localhost_subdomain_guard"));
    assert!(kinds.contains(&"ssrf_missing_port_pin_parity"));
    assert!(kinds.contains(&"h2_downgrade_missing_tchar"));
    assert!(kinds.contains(&"h2_downgrade_missing_authority_parse"));
    for f in &findings {
        if f.kind.starts_with("ssrf_") || f.kind.starts_with("h2_downgrade_") {
            assert!(
                f.detail.starts_with("security-drift lint:"),
                "expected final diagnostic in detail, got: {}",
                f.detail
            );
        }
    }
}

#[test]
fn ast_detects_service_builder_concurrency_limit_and_redaction_helpers() {
    let sb_src = r#"
        fn build_server(router: Router) {
            let _svc = ServiceBuilder::new()
                .layer(ConcurrencyLimitLayer::new(64))
                .service(router);
        }
    "#;
    let parsed_sb = parse(sb_src);
    let ctx_sb = AuditContext::new(&parsed_sb);
    let sb_findings = audit_hardcoded_past_and_router(&ctx_sb);
    assert!(
        sb_findings
            .iter()
            .any(|f| f.kind == "server_wide_service_builder_concurrency_limit")
    );

    let redact_src = r#"
        fn skip_json_ws(b: &[u8]) -> usize { b.len() }
        fn match_auth_scheme(s: &str) -> bool { !s.is_empty() }
        fn scan_json_value_end(b: &[u8]) -> usize {
            match b[0] {
                b'{' | b'[' => 1,
                _ => 0,
            }
        }
    "#;
    let parsed_r = parse(redact_src);
    let ctx_r = AuditContext::new(&parsed_r);
    let r_kinds: Vec<&str> = audit_guard_hygiene_extra(&ctx_r)
        .iter()
        .map(|f| f.kind)
        .collect();
    assert!(r_kinds.contains(&"has_skip_json_ws"));
    assert!(r_kinds.contains(&"has_match_auth_scheme"));
    assert!(r_kinds.contains(&"has_scan_json_value_end_lbracket"));
}
