//! الاختبارات الذاتية الشاملة لحزمة `ex-guard-audit` (`harness = false`).

#![forbid(unsafe_code)]

use ex_ast_core::ParsedSource;
use ex_guard_audit::{
    audit_app_state_and_order_by, audit_mac_verifier_ct, audit_transport_typestate,
};

mod guard_audit;

fn test_wave38a_order_by_lexical_bindings() {
    for (label, src) in [
        (
            "SCREAMING_SNAKE_CASE fn parameter",
            r#"
                fn query(SORT_COL: &str) -> String {
                    let mut sql = String::from("SELECT * FROM items ORDER BY ");
                    sql.push_str(SORT_COL);
                    sql
                }
            "#,
        ),
        (
            "SCREAMING_SNAKE_CASE method parameter",
            r#"
                struct Repo;
                impl Repo {
                    fn query(&self, SORT_COL: &str) -> String {
                        let mut sql = String::from("SELECT * FROM items ORDER BY ");
                        sql += SORT_COL;
                        sql
                    }
                }
            "#,
        ),
        (
            "SCREAMING_SNAKE_CASE trait default method parameter",
            r#"
                trait Queryable {
                    fn query(&self, SORT_COL: &str) -> String {
                        String::from("SELECT * FROM items ORDER BY ") + SORT_COL
                    }
                }
            "#,
        ),
        (
            "SCREAMING_SNAKE_CASE let local",
            r#"
                fn query(user: &str) -> String {
                    let SORT_COL = user;
                    let mut sql = String::from("SELECT * FROM items ORDER BY ");
                    sql.push_str(SORT_COL);
                    sql
                }
            "#,
        ),
        (
            "local shadowing file-level const",
            r#"
                const DEFAULT_SORT: &str = "id";
                fn query(user: &str) -> String {
                    let DEFAULT_SORT = user;
                    let mut sql = String::from("SELECT * FROM items ORDER BY ");
                    sql.push_str(DEFAULT_SORT);
                    sql
                }
            "#,
        ),
        (
            "SCREAMING_SNAKE_CASE match arm binding",
            r#"
                fn query(opt: Option<&str>) -> String {
                    let mut sql = String::from("SELECT * FROM items ORDER BY ");
                    match opt {
                        Some(SORT_COL) => sql.push_str(SORT_COL),
                        None => sql.push_str("id"),
                    }
                    sql
                }
            "#,
        ),
        (
            "SCREAMING_SNAKE_CASE if let binding",
            r#"
                fn query(opt: Option<&str>) -> String {
                    let mut sql = String::from("SELECT * FROM items ORDER BY ");
                    if let Some(SORT_COL) = opt {
                        sql.push_str(SORT_COL);
                    }
                    sql
                }
            "#,
        ),
        (
            "SCREAMING_SNAKE_CASE for loop binding",
            r#"
                fn query(cols: &[&str]) -> String {
                    let mut sql = String::from("SELECT * FROM items ORDER BY ");
                    for SORT_COL in cols {
                        sql.push_str(SORT_COL);
                    }
                    sql
                }
            "#,
        ),
        (
            "SCREAMING_SNAKE_CASE closure input binding",
            r#"
                fn query(user: &str) -> String {
                    let build = |SORT_COL: &str| {
                        let mut sql = String::from("SELECT * FROM items ORDER BY ");
                        sql.push_str(SORT_COL);
                        sql
                    };
                    build(user)
                }
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse order_by negative case");
        let findings = audit_app_state_and_order_by(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            findings.iter().any(|f| f.kind == "order_by_string_concat"),
            "{label}: expected order_by_string_concat finding, got {findings:?}"
        );
    }

    let safe_src = r#"
        const DEFAULT_SORT: &str = "id ASC";
        fn query_const() -> String {
            const LOCAL_SORT: &str = "created_at DESC";
            let mut sql = String::from("SELECT * FROM items ORDER BY ");
            sql.push_str(DEFAULT_SORT);
            sql.push_str(", ");
            sql.push_str(LOCAL_SORT);
            sql.push_str(concat!(", ", "name"));
            sql
        }
    "#;
    let parsed_safe = ParsedSource::parse(safe_src).expect("parse safe order_by");
    let safe_findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed_safe).with_skip_cfg_test(true),
    );
    assert!(
        !safe_findings
            .iter()
            .any(|f| f.kind == "order_by_string_concat"),
        "true consts and literals must not be flagged: {safe_findings:?}"
    );
}

fn test_wave38a_mac_verifier_bool_then() {
    let lazy_then_src = r#"
        pub fn verify_mac_lazy_then(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
            ct_eq(a, b).then(|| ct_eq(c, d)).unwrap_or(false)
        }
    "#;
    let parsed = ParsedSource::parse(lazy_then_src).expect("parse lazy then");
    let findings = audit_mac_verifier_ct(&ex_guard_audit::AuditContext::new(&parsed));
    let hit = findings
        .iter()
        .find(|f| f.kind == "mac_verifier_short_circuit_ct");
    assert!(
        hit.is_some(),
        "bool::then short-circuiting must be flagged with mac_verifier_short_circuit_ct: {findings:?}"
    );
    assert!(
        hit.expect("finding").detail.contains("then"),
        "diagnostic detail must mention `then`"
    );

    let eager_then_some_src = r#"
        pub fn verify_mac_eager_then_some(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
            ct_eq(a, b).then_some(ct_eq(c, d)).unwrap_or(false)
        }
        pub fn verify_mac_choice(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
            (constant_time_eq_choice(a, b) & constant_time_eq_choice(c, d)).into()
        }
    "#;
    let parsed_ok = ParsedSource::parse(eager_then_some_src).expect("parse eager then_some");
    let ok_findings = audit_mac_verifier_ct(&ex_guard_audit::AuditContext::new(&parsed_ok));
    assert!(
        ok_findings.is_empty(),
        "eager bool::then_some and bitwise Choice must not be flagged: {ok_findings:?}"
    );
}

fn test_transport_typestate_ast_guards() {
    let readonly_src = r#"
        pub struct QuicConnection { peer_addr: u32 }
        impl QuicConnection {
            pub fn matches_peer(&self, expected: u32) -> bool {
                self.peer_addr == expected && self.peer_addr != 0
            }
            #[cfg(test)]
            pub fn test_override_peer(&mut self, addr: u32) {
                self.peer_addr = addr;
            }
        }
    "#;
    let parsed_ok = ParsedSource::parse(readonly_src).expect("parse readonly quic");
    assert!(
        audit_transport_typestate(
            &ex_guard_audit::AuditContext::new(&parsed_ok).with_skip_cfg_test(true)
        )
        .is_empty(),
        "read-only peer_addr == and #[cfg(test)] must pass"
    );

    for (label, src) in [
        (
            "complete_path_migration missing param",
            "impl QuicConnection { pub fn complete_path_migration(&mut self, a: u32) {} }",
        ),
        (
            "borrowed &QuicPathMigration<PathChallenged>",
            "impl QuicConnection { pub fn complete_path_migration(&mut self, m: &QuicPathMigration<PathChallenged>) {} }",
        ),
        (
            "mut borrowed &mut QuicPathMigration<PathChallenged>",
            "impl QuicConnection { pub fn complete_path_migration(&mut self, m: &mut QuicPathMigration<PathChallenged>) {} }",
        ),
        (
            "wrapped Option<QuicPathMigration<PathChallenged>>",
            "impl QuicConnection { pub fn complete_path_migration(&mut self, m: Option<QuicPathMigration<PathChallenged>>) {} }",
        ),
        (
            "wrong state QuicPathMigration<PathValidated>",
            "impl QuicConnection { pub fn complete_path_migration(&mut self, m: QuicPathMigration<PathValidated>) {} }",
        ),
        (
            "std::mem::replace bypass",
            "impl QuicConnection { pub fn swap_peer(&mut self, a: u32) { let _ = std::mem::replace(&mut self.peer_addr, a); } }",
        ),
        (
            "std::mem::swap bypass",
            "impl QuicConnection { pub fn swap_peer(&mut self, mut a: u32) { std::mem::swap(&mut self.peer_addr, &mut a); } }",
        ),
        (
            "&mut self.peer_addr alias bypass",
            "impl QuicConnection { pub fn alias_peer(&mut self, a: u32) { let p = &mut self.peer_addr; *p = a; } }",
        ),
        (
            "transitive private helper bypass",
            "impl QuicConnection { pub fn sneaky(&mut self, a: u32) { self.h1(a); } fn h1(&mut self, a: u32) { Self::h2(self, a); } fn h2(&mut self, a: u32) { self.peer_addr = a; } }",
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse adversarial quic case");
        let findings = audit_transport_typestate(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            !findings.is_empty(),
            "{label}: expected transport_typestate finding, got none"
        );
    }
}

fn test_rust2024_boolean_cfg_attr_test_spans() {
    for (label, src) in [
        (
            "cfg_attr(true, test)",
            "#[cfg_attr(true, test)]\nfn hidden_test() {\n    assert_eq!(1, 1);\n}\n",
        ),
        (
            "cfg_attr(not(false), test)",
            "#[cfg_attr(not(false), test)]\nfn hidden_test() {\n    assert_eq!(1, 1);\n}\n",
        ),
        (
            "cfg_attr(all(true, not(false)), test)",
            "#[cfg_attr(all(true, not(false)), test)]\nfn hidden_test() {\n    assert_eq!(1, 1);\n}\n",
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse boolean cfg_attr sample");
        let insp = ex_guard_audit::inspect_exercise_ast(src, &parsed);
        assert!(
            !insp.cfg_test_spans.is_empty(),
            "{label}: expected non-empty cfg_test_spans"
        );
        assert!(
            insp.inline_cfg_test_lines >= 3,
            "{label}: expected >= 3 inline_cfg_test_lines, got {}",
            insp.inline_cfg_test_lines
        );
        assert!(insp.has_test_attr, "{label}: expected has_test_attr=true");
    }

    let disabled_src = "#[cfg_attr(false, test)]\nfn not_a_test() {\n    let _ = 1;\n}\n";
    let disabled_parsed = ParsedSource::parse(disabled_src).expect("parse cfg_attr(false)");
    let disabled_insp = ex_guard_audit::inspect_exercise_ast(disabled_src, &disabled_parsed);
    assert!(
        disabled_insp.cfg_test_spans.is_empty(),
        "cfg_attr(false, test) must not be counted as active test span"
    );
    assert_eq!(
        disabled_insp.inline_cfg_test_lines, 0,
        "cfg_attr(false, test) must count 0 inline_cfg_test_lines"
    );
}

fn test_hardened_ast_security_rules() {
    use ex_guard_audit::{
        AuditContext, audit_app_state_and_order_by, audit_discarded_audit_log,
        audit_from_request_parts_raw_headers, audit_session_auth_drift,
    };

    // 1) raw_headers: concat! literal folding, module-level static header names, and unverified .issuer().
    let rh_bad = r#"
        static HDR_ROLE: &str = "x-role";
        impl FromRequestParts<S> for BadExtractor {
            async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, ()> {
                let _ = parts.headers.get(concat!("x-", "user-id"));
                let _ = parts.headers.get(HDR_ROLE);
                let _ = unverified.issuer();
                Ok(Self)
            }
        }
    "#;
    let rh_parsed = ParsedSource::parse(rh_bad).expect("parse raw_headers adversarial");
    let rh_findings = audit_from_request_parts_raw_headers(
        &AuditContext::new(&rh_parsed).with_skip_cfg_test(true),
    );
    assert_eq!(
        rh_findings.len(),
        1,
        "expected 1 finding, got: {rh_findings:?}"
    );
    assert!(
        rh_findings[0].detail.contains("x-role") && rh_findings[0].detail.contains("x-user-id"),
        "expected both x-role and x-user-id in finding detail, got: {rh_findings:?}"
    );

    // 2) audit_log_rule: local bindings -> drop(r) / _ = r, .is_ok();, .is_err();, empty wildcard match.
    let al_bad = r#"
        pub fn discards() {
            let r1 = append_audit_log("e1");
            drop(r1);
            let r2 = append_audit_log("e2");
            _ = r2;
            append_audit_log("e3").is_ok();
            append_audit_log("e4").is_err();
            match append_audit_log("e5") { _ => {} }
        }
    "#;
    let al_parsed = ParsedSource::parse(al_bad).expect("parse audit_log adversarial");
    let al_findings =
        audit_discarded_audit_log(&AuditContext::new(&al_parsed).with_skip_cfg_test(true));
    assert_eq!(
        al_findings.len(),
        5,
        "expected 5 audit_log discard findings, got: {al_findings:?}"
    );

    // 3) order_by: format!("{base}{col}"), [base, col].concat(), insert_str, unverified multi-segment const path.
    let ob_bad = r#"
        pub fn ob_bypasses(col: &str) -> Vec<String> {
            let base = "SELECT * FROM items ORDER BY ";
            let q1 = format!("{base}{col}");
            let q2 = [base, col].concat();
            let mut q3 = String::from("SELECT * FROM items ORDER BY ");
            q3.insert_str(q3.len(), col);
            let mut q4 = String::from("SELECT * FROM items ORDER BY ");
            q4.push_str(other_mod::USER_COL);
            vec![q1, q2, q3, q4]
        }
    "#;
    let ob_parsed = ParsedSource::parse(ob_bad).expect("parse order_by adversarial");
    let ob_findings =
        audit_app_state_and_order_by(&AuditContext::new(&ob_parsed).with_skip_cfg_test(true));
    assert!(
        ob_findings.len() >= 4,
        "expected >= 4 order_by findings, got: {ob_findings:?}"
    );

    // 4) session_and_provenance: tuple-destructured params and Fields::Unnamed RefCell<Vec<String>>.
    let sp_bad = r#"
        use std::cell::RefCell;
        pub struct TupleSession(RefCell<Vec<String>>);
        pub fn authenticate_session((_req, mfa_ok): (Request, bool)) -> Session {
            let _ = mfa_ok;
            todo!()
        }
    "#;
    let sp_parsed = ParsedSource::parse(sp_bad).expect("parse session_and_provenance adversarial");
    let sp_findings =
        audit_session_auth_drift(&AuditContext::new(&sp_parsed).with_skip_cfg_test(true));
    assert!(
        sp_findings
            .iter()
            .any(|f| f.kind == "session_refcell_audit_log")
            && sp_findings
                .iter()
                .any(|f| f.item_name == "authenticate_session"),
        "expected both tuple RefCell<Vec<String>> and tuple-destructured bool findings, got: {sp_findings:?}"
    );
}

fn main() {
    guard_audit::run_all();
    test_wave38a_order_by_lexical_bindings();
    test_wave38a_mac_verifier_bool_then();
    test_transport_typestate_ast_guards();
    test_rust2024_boolean_cfg_attr_test_spans();
    test_hardened_ast_security_rules();
    println!("ex-guard-audit self-tests: all groups passed.");
}
