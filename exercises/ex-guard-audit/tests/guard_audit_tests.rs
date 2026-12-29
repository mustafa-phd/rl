//! الاختبارات الذاتية الشاملة لحزمة `ex-guard-audit` (`harness = false`).

#![forbid(unsafe_code)]

use ex_ast_core::ParsedSource;
use ex_guard_audit::{audit_app_state_and_order_by, audit_mac_verifier_ct};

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
        let findings = audit_app_state_and_order_by(&parsed);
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
    let safe_findings = audit_app_state_and_order_by(&parsed_safe);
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
    let findings = audit_mac_verifier_ct(&parsed);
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
    let ok_findings = audit_mac_verifier_ct(&parsed_ok);
    assert!(
        ok_findings.is_empty(),
        "eager bool::then_some and bitwise Choice must not be flagged: {ok_findings:?}"
    );
}

fn main() {
    guard_audit::run_all();
    test_wave38a_order_by_lexical_bindings();
    test_wave38a_mac_verifier_bool_then();
    println!("ex-guard-audit self-tests: all groups passed.");
}
