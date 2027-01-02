//! الاختبارات الذاتية الشاملة لحزمة `ex-guard-audit` (`harness = false`).
#![cfg(test)]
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

fn test_level06_f1_f2_hygiene_hardening() {
    use ex_guard_audit::{AuditContext, audit_level_hygiene};

    // F1: Positional zipping bypass + untyped KeyedTtlStore::try_new exemption leak.
    let f1_src = r#"
        use ttl_store::KeyedTtlStore as HiddenStore;
        pub struct BadStore { credentials: KeyedTtlStore<SessionDomain, Session> }
        pub struct WebAuthnVerifier { credentials: KeyedTtlStore<WebAuthnCredentialDomain, StoredPasskey> }
        impl BadStore {
            pub fn new() -> Self { Self { credentials: KeyedTtlStore::try_new(100, 60) } }
        }
        impl WebAuthnVerifier {
            pub fn new() -> Self { Self { credentials: KeyedTtlStore::try_new(100, 60) } }
        }
    "#;
    let f1_parsed = ParsedSource::parse(f1_src).expect("parse F1");
    let f1_findings = audit_level_hygiene(&AuditContext::new(&f1_parsed).with_skip_cfg_test(true));
    let unexempt_lines: Vec<usize> = f1_findings
        .iter()
        .filter(|f| f.kind == "plain_keyed_ttl_store" && f.detail != "webauthn_creds_exempt")
        .map(|f| f.line)
        .collect();
    let exempt_lines: Vec<usize> = f1_findings
        .iter()
        .filter(|f| f.kind == "plain_keyed_ttl_store" && f.detail == "webauthn_creds_exempt")
        .map(|f| f.line)
        .collect();
    assert!(
        unexempt_lines.contains(&2),
        "use-alias HiddenStore (line 2) must stay unexempted: {f1_findings:?}"
    );
    assert!(
        unexempt_lines.contains(&6),
        "BadStore::new untyped KeyedTtlStore::try_new (line 6) must stay unexempted: {f1_findings:?}"
    );
    assert!(
        exempt_lines.contains(&4) && exempt_lines.contains(&9),
        "WebAuthnVerifier field (line 4) and KeyedTtlStore::try_new (line 9) must remain exempt: {f1_findings:?}"
    );

    // F2: Constant-expression [u8; N] folding for all arithmetic/bitwise/shift ops + overflow safety.
    let f2_src = r#"
        pub struct ArrChecks {
            a: [u8; 16 - 8],
            b: [u8; 1 << 3],
            c: [u8; 16 / 2],
            d: [u8; 17 % 9],
            e: [u8; 32 >> 2],
            f: [u8; 8 | 0],
            g: [u8; 15 & 8],
            h: [u8; 12 ^ 4],
            i: [u8; !(!8usize)],
            ok: [u8; 32],
            div0: [u8; 1 / 0],
            shl_ovf: [u8; 1 << 100],
            sub_ovf: [u8; 1 - 2],
        }
    "#;
    let f2_parsed = ParsedSource::parse(f2_src).expect("parse F2");
    let f2_findings: Vec<_> =
        audit_level_hygiene(&AuditContext::new(&f2_parsed).with_skip_cfg_test(true))
            .into_iter()
            .filter(|f| f.kind == "u8_array_len_8")
            .collect();
    assert_eq!(
        f2_findings.len(),
        9,
        "expected 9 u8_array_len_8 findings (no panic on overflow), got: {f2_findings:?}"
    );
}

fn test_level06_f3_to_f5_guard_hardening() {
    use ex_guard_audit::{
        AuditContext, audit_auth_boundary, audit_discarded_audit_log, audit_fail_closed_clock,
    };

    // F3: Clock guard local bindings, shadowing, if-let, and Duration::ZERO.as_secs() match fallback.
    let f3_src = r#"
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        pub fn f3_cases() -> Result<u64, ()> {
            let res = SystemTime::now().duration_since(UNIX_EPOCH);
            let _a = res.unwrap_or_default();
            let res = Ok::<u64, ()>(1);
            let _shadow_ok = res.unwrap_or_default();
            let _b = if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) { d.as_secs() } else { 0 };
            let _c = match SystemTime::now().duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_secs(),
                Err(_) => Duration::ZERO.as_secs(),
            };
            let d = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| ())?;
            Ok(d.as_secs())
        }
    "#;
    let f3_parsed = ParsedSource::parse(f3_src).expect("parse F3");
    let f3_findings =
        audit_fail_closed_clock(&AuditContext::new(&f3_parsed).with_skip_cfg_test(true));
    assert_eq!(
        f3_findings.len(),
        3,
        "expected 3 fail-open clock findings (shadowed + ? clean), got: {f3_findings:?}"
    );

    // F4: Constant-expression dead-branch pruning in evaluate_abac.
    for (label, body) in [
        (
            "if !true",
            "if !true { let _ = a.ct_eq(b); return Err(UntrustedAuthority); } Ok(())",
        ),
        (
            "if 1 == 2",
            "if 1 == 2 { let _ = a.ct_eq(b); return Err(UntrustedAuthority); } Ok(())",
        ),
        (
            "while !true",
            "while !true { let _ = a.ct_eq(b); return Err(UntrustedAuthority); } Ok(())",
        ),
        (
            "if 1 == 1 else",
            "if 1 == 1 { Ok(()) } else { let _ = a.ct_eq(b); Err(UntrustedAuthority) }",
        ),
    ] {
        let src = format!(
            "pub fn evaluate_abac(auth: &PolicyAuthority) -> Result<(), E> {{ let _ = auth; {body} }}"
        );
        let parsed = ParsedSource::parse(&src).expect("parse F4 bad");
        let findings = audit_auth_boundary(&AuditContext::new(&parsed).with_skip_cfg_test(true));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "evaluate_abac_missing_ct_verify"),
            "F4 ({label}) must flag evaluate_abac_missing_ct_verify, got: {findings:?}"
        );
    }
    let f4_ok = ParsedSource::parse(
        "pub fn evaluate_abac(auth: &PolicyAuthority) -> Result<(), E> { let _ = auth; if !a.ct_eq(b) { return Err(UntrustedAuthority); } Ok(()) }",
    )
    .expect("parse F4 ok");
    assert!(
        audit_auth_boundary(&AuditContext::new(&f4_ok).with_skip_cfg_test(true))
            .iter()
            .all(|f| f.kind != "evaluate_abac_missing_ct_verify"),
        "live ct_eq + UntrustedAuthority must pass"
    );

    // F5: audit_log_rule semicolon no-op arm + if-let / is_ok / is_err discards.
    let f5_bad = r#"
        pub fn f5_bad() {
            match append_audit_log("a") { Ok(_) => {}, Err(_) => { (); } }
            if let Ok(_) = append_audit_log("b") {}
            if append_audit_log("c").is_ok() {}
            if let Err(_) = append_audit_log("d") { (); }
        }
    "#;
    let f5_bad_parsed = ParsedSource::parse(f5_bad).expect("parse F5 bad");
    let f5_bad_findings =
        audit_discarded_audit_log(&AuditContext::new(&f5_bad_parsed).with_skip_cfg_test(true));
    assert_eq!(
        f5_bad_findings.len(),
        4,
        "expected 4 F5 audit_log discard findings, got: {f5_bad_findings:?}"
    );
    let f5_ok = r#"
        pub fn f5_ok() -> Result<(), Err> {
            if let Err(e) = append_audit_log("a") { return Err(e); }
            if let Ok(_) = append_audit_log("b") {} else { return Err(Err); }
            Ok(())
        }
    "#;
    let f5_ok_parsed = ParsedSource::parse(f5_ok).expect("parse F5 ok");
    let f5_ok_findings =
        audit_discarded_audit_log(&AuditContext::new(&f5_ok_parsed).with_skip_cfg_test(true));
    assert!(
        f5_ok_findings.is_empty(),
        "expected 0 findings for handled audit_log errors, got: {f5_ok_findings:?}"
    );
    let reg = ParsedSource::parse("use std::time::{SystemTime, UNIX_EPOCH}; pub fn clk_b(s: &mut S) -> u64 { let x = s.wal_seq; let _ = x.overflowing_add(1); let _ = std::num::Wrapping(s.next_seq) + std::num::Wrapping(1); let _ = match SystemTime::now().duration_since(UNIX_EPOCH).ok() { Some(d) => d.as_secs(), None => 0 }; let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) else { return 0; }; d.as_secs() } pub fn clk_ok(s: &mut S) -> Result<u64, ()> { let _ = s.wal_seq.checked_add(1); let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) else { return Err(()); }; Ok(d.as_secs()) } type Flag = bool; pub struct User { pub is_admin: Flag } mod ab_b { pub fn evaluate_abac(auth: &PolicyAuthority) -> Result<(), E> { fn dead() { let _ = a.ct_eq(b); let _ = UntrustedAuthority; } let _ = auth; Ok(()) } } mod ab_ok { pub fn evaluate_abac(auth: &PolicyAuthority) -> Result<(), E> { fn v() -> Result<(), E> { if !a.ct_eq(b) { return Err(UntrustedAuthority); } Ok(()) } let _ = auth; v() } } impl FromRequestParts<S> for BadAuth { async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, E> { fn s(p: &Parts) { let _ = p.headers.get(\"x-user-id\"); } let _ = AuthIssuer::default(); s(parts); Ok(BadAuth) } } impl FromRequestParts<S> for OkAuth { async fn from_request_parts(parts: &mut Parts, s: &S) -> Result<Self, E> { let _ = parts.headers.get(\"x-user-id\"); AuthIssuer::verify(&s.issuer, &parts.headers) } } pub fn log_b() { r#append_audit_log(\"a\").unwrap_or_default(); let x = append_audit_log(\"b\").unwrap_or_default(); use_val(x); } pub fn log_ok() -> Result<(), E> { r#append_audit_log(\"a\")?; Ok(()) } type MyVec<T> = Vec<T>; const MAX: usize = 64; pub fn cap_b(n: usize, xs: &[u8], h: S, v: &mut Vec<u8>) -> Result<(), ()> { let _ = MyVec::<u8>::with_capacity(n); let _ = HashMap::<u8, u8, S>::with_capacity_and_hasher(xs.len(), h); Vec::reserve(v, xs.len()); Vec::reserve_exact(v, xs.len()); Ok(()) } pub fn cap_ok(xs: &[u8], v: &mut Vec<u8>) -> Result<(), ()> { if xs.len() > MAX { return Err(()); } Vec::reserve(v, xs.len()); Ok(()) }").expect("parse regressions");
    let rc = AuditContext::new(&reg).with_skip_cfg_test(true);
    assert_eq!(
        (
            audit_fail_closed_clock(&rc).len(),
            audit_auth_boundary(&rc).len(),
            ex_guard_audit::audit_from_request_parts_raw_headers(&rc).len(),
            audit_discarded_audit_log(&rc).len(),
            ex_guard_audit::audit_unbounded_capacity(&rc).len()
        ),
        (4, 2, 1, 2, 4)
    );
}

fn main() {
    guard_audit::run_all();
    test_wave38a_order_by_lexical_bindings();
    test_wave38a_mac_verifier_bool_then();
    test_transport_typestate_ast_guards();
    test_rust2024_boolean_cfg_attr_test_spans();
    test_hardened_ast_security_rules();
    test_level06_f1_f2_hygiene_hardening();
    test_level06_f3_to_f5_guard_hardening();
    println!("ex-guard-audit self-tests: all groups passed.");
}
