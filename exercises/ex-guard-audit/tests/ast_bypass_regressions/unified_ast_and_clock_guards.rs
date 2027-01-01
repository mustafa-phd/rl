use ex_guard_audit::{
    AuditContext, CfgTestPolicy, ParsedSource, audit_app_state_and_order_by, audit_auth_boundary,
    audit_fail_closed_clock, audit_hardcoded_past_and_router, audit_level_hygiene,
    audit_mac_verifier_ct, audit_monotonic_counter_arithmetic, audit_newtype_privacy,
    audit_non_clone_secret, inspect_exercise_ast,
};

#[test]
fn nested_item_todo_fails_stub_macro_finder_and_prunes_cfg_test() {
    let nested_stub = r#"
pub fn compute(x: u32) -> u32 {
    fn hidden_helper(v: u32) -> u32 {
        todo!("hidden stub")
    }
    hidden_helper(x)
}
"#;
    let parsed = ParsedSource::parse(nested_stub).expect("parse nested stub");
    let info = inspect_exercise_ast(nested_stub, &parsed);
    assert!(
        info.todo_free_fns.iter().any(|name| name == "compute"),
        "nested todo!() inside private inner fn must flag compute as stub: {:?}",
        info.todo_free_fns
    );

    let cfg_test_nested = r#"
pub fn compute_clean(x: u32) -> u32 {
    #[cfg(test)]
    fn test_only_helper() {
        todo!("test only")
    }
    x + 1
}
"#;
    let parsed_clean = ParsedSource::parse(cfg_test_nested).expect("parse cfg_test nested");
    let info_clean = inspect_exercise_ast(cfg_test_nested, &parsed_clean);
    assert!(
        !info_clean
            .todo_free_fns
            .iter()
            .any(|name| name == "compute_clean"),
        "#[cfg(test)] nested fn must be pruned and not trigger false positive: {:?}",
        info_clean.todo_free_fns
    );
}

#[test]
fn mac_verifier_ct_catches_nested_item_and_stmt_macro_short_circuit() {
    let nested_fn_bypass = r#"
pub fn verify_hmac(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
    fn inner(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
        ct_eq(a, b) && ct_eq(c, d)
    }
    inner(a, b, c, d)
}
"#;
    let parsed = ParsedSource::parse(nested_fn_bypass).expect("parse nested mac bypass");
    let findings = audit_mac_verifier_ct(&AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "mac_verifier_short_circuit_ct"),
        "nested fn ct_eq(a, b) && ct_eq(c, d) must fail mac_verifier_ct: {findings:?}"
    );

    let stmt_macro_bypass = r#"
pub fn verify_tag(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
    assert!(ct_eq(a, b) && ct_eq(c, d));
    true
}
"#;
    let parsed_mac = ParsedSource::parse(stmt_macro_bypass).expect("parse stmt macro mac bypass");
    let findings_mac = audit_mac_verifier_ct(&AuditContext::new(&parsed_mac));
    assert!(
        findings_mac
            .iter()
            .any(|f| f.kind == "mac_verifier_short_circuit_ct"),
        "Stmt::Macro ct_eq(a, b) && ct_eq(c, d) must fail mac_verifier_ct: {findings_mac:?}"
    );

    let cfg_test_safe = r#"
pub fn verify_mac(a: &[u8], b: &[u8]) -> bool {
    #[cfg(test)]
    fn test_only(x: &[u8], y: &[u8]) -> bool {
        ct_eq(x, y) && ct_eq(x, y)
    }
    ct_eq(a, b)
}
"#;
    let parsed_safe = ParsedSource::parse(cfg_test_safe).expect("parse cfg_test mac safe");
    let findings_safe = audit_mac_verifier_ct(&AuditContext::new(&parsed_safe));
    assert!(
        findings_safe.is_empty(),
        "#[cfg(test)] nested helper must not trigger mac_verifier_ct: {findings_safe:?}"
    );
}

#[test]
fn order_by_catches_write_and_writeln_buffer_taint_and_nested_items() {
    let cases = [
        (
            "stmt-position write! on tainted ORDER BY buffer",
            r#"
use std::fmt::Write;
pub fn build(col: &str) -> String {
    let mut sql = String::from("SELECT * FROM items ORDER BY ");
    write!(&mut sql, "{}", col);
    sql
}
"#,
        ),
        (
            "expr-position writeln! on tainted ORDER BY buffer",
            r#"
use std::fmt::Write;
pub fn build(col: &str) -> String {
    let mut sql = String::from("SELECT * FROM items ORDER BY ");
    let _ = writeln!(&mut sql, "{col}");
    sql
}
"#,
        ),
        (
            "nested fn appending dynamic column to ORDER BY buffer",
            r#"
use std::fmt::Write;
pub fn outer(col: &str) -> String {
    fn inner(col: &str) -> String {
        let mut sql = String::from("SELECT * FROM items ORDER BY ");
        write!(&mut sql, "{}", col);
        sql
    }
    inner(col)
}
"#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse order_by case");
        let findings = audit_app_state_and_order_by(&AuditContext::new(&parsed));
        assert!(
            findings.iter().any(|f| f.kind == "order_by_string_concat"),
            "{label}: expected order_by_string_concat finding, got {findings:?}"
        );
    }

    let safe_static = r#"
use std::fmt::Write;
pub fn build_static() -> String {
    let mut sql = String::from("SELECT * FROM items ORDER BY ");
    write!(&mut sql, "created_at DESC");
    sql
}
"#;
    let parsed_safe = ParsedSource::parse(safe_static).expect("parse safe static write");
    let safe_findings = audit_app_state_and_order_by(&AuditContext::new(&parsed_safe));
    assert!(
        !safe_findings
            .iter()
            .any(|f| f.kind == "order_by_string_concat"),
        "static write! to ORDER BY buffer must pass: {safe_findings:?}"
    );
}

#[test]
fn cfg_attr_derives_detected_across_all_four_security_audits() {
    // 1. auth_boundary: PolicyAuthority with cfg_attr(all(), derive(Clone, Copy))
    let auth_src = r#"
#[cfg_attr(all(), derive(Clone, Copy))]
pub struct PolicyAuthority;
"#;
    let auth_parsed = ParsedSource::parse(auth_src).expect("parse auth_boundary");
    let auth_findings = audit_auth_boundary(&AuditContext::new(&auth_parsed));
    assert!(
        auth_findings
            .iter()
            .any(|f| f.kind == "policy_authority_copy_clone_derive"),
        "cfg_attr derive(Clone, Copy) on PolicyAuthority must fail: {auth_findings:?}"
    );

    // 2. level_hygiene_helpers: RateLimitedVault with cfg_attr(all(), derive(ZeroizeOnDrop)) passes,
    // while cfg_attr(feature = "z", derive(ZeroizeOnDrop)) (not MustHold) fails.
    let lh_ok = r#"
#[cfg_attr(all(), derive(ZeroizeOnDrop))]
pub struct RateLimitedVault { inner: u8 }
"#;
    let lh_ok_parsed = ParsedSource::parse(lh_ok).expect("parse lh_ok");
    let lh_ok_findings = audit_level_hygiene(&AuditContext::new(&lh_ok_parsed));
    assert!(
        !lh_ok_findings
            .iter()
            .any(|f| f.kind == "level11_missing_zeroize_on_drop"),
        "cfg_attr(all(), derive(ZeroizeOnDrop)) must satisfy MustHold: {lh_ok_findings:?}"
    );

    let lh_weak = r#"
#[cfg_attr(feature = "optional_zeroize", derive(ZeroizeOnDrop))]
pub struct RateLimitedVault { inner: u8 }
"#;
    let lh_weak_parsed = ParsedSource::parse(lh_weak).expect("parse lh_weak");
    let lh_weak_findings = audit_level_hygiene(&AuditContext::new(&lh_weak_parsed));
    assert!(
        lh_weak_findings
            .iter()
            .any(|f| f.kind == "level11_missing_zeroize_on_drop"),
        "feature-gated ZeroizeOnDrop must NOT satisfy MustHold: {lh_weak_findings:?}"
    );

    // 3. session_and_provenance: DTO struct with cfg_attr(all(), derive(Serialize)) is exempt
    let dto_ok = r#"
#[cfg_attr(all(), derive(Serialize))]
pub struct WirePayload { pub body: String }
"#;
    let dto_ok_parsed = ParsedSource::parse(dto_ok).expect("parse dto_ok");
    let dto_ok_findings = audit_newtype_privacy(&AuditContext::new(&dto_ok_parsed));
    assert!(
        dto_ok_findings.is_empty(),
        "cfg_attr(all(), derive(Serialize)) must exempt DTO struct: {dto_ok_findings:?}"
    );

    // 4. non_clone_secret: cfg_attr(all(), derive(ZeroizeOnDrop, Clone)) fails
    let ncs_src = r#"
#[cfg_attr(all(), derive(ZeroizeOnDrop))]
#[cfg_attr(all(), derive(Clone))]
pub struct SecretKey([u8; 32]);
"#;
    let ncs_parsed = ParsedSource::parse(ncs_src).expect("parse ncs");
    let ncs_findings = audit_non_clone_secret(&AuditContext::new(&ncs_parsed));
    assert!(
        ncs_findings.iter().any(|f| f.kind == "non_clone_secret"),
        "cfg_attr(all(), derive(ZeroizeOnDrop)) + cfg_attr(all(), derive(Clone)) must fail: {ncs_findings:?}"
    );
}

#[test]
fn clock_guards_and_past_and_hygiene_catch_map_or_else_ufcs_and_raw_idents() {
    let cases = [
        (
            "map_or_else zero fallback",
            r#"
use std::time::{SystemTime, UNIX_EPOCH};
pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or_else(|_| 0, |d| d.as_secs())
}
"#,
        ),
        (
            "UFCS SystemTime::duration_since with map_or_else",
            r#"
use std::time::{Duration, SystemTime, UNIX_EPOCH};
pub fn now_dur() -> Duration {
    SystemTime::duration_since(&SystemTime::now(), UNIX_EPOCH).map_or_else(|_| Duration::ZERO, |d| d)
}
"#,
        ),
        (
            "UFCS SystemTime::elapsed with unwrap_or_default",
            r#"
use std::time::{Duration, SystemTime, UNIX_EPOCH};
pub fn elapsed_dur() -> Duration {
    SystemTime::elapsed(&UNIX_EPOCH).unwrap_or_default()
}
"#,
        ),
        (
            "raw ident r#duration_since with unwrap_or_default",
            r#"
use std::time::{Duration, SystemTime, UNIX_EPOCH};
pub fn raw_now() -> Duration {
    SystemTime::now().r#duration_since(UNIX_EPOCH).unwrap_or_default()
}
"#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse clock bypass");
        let clock_findings = audit_fail_closed_clock(&AuditContext::new(&parsed));
        assert!(
            clock_findings
                .iter()
                .any(|f| f.kind == "fail_open_duration_since"),
            "{label}: expected fail_open_duration_since in audit_fail_closed_clock, got {clock_findings:?}"
        );
        let past_findings = audit_hardcoded_past_and_router(&AuditContext::new(&parsed));
        assert!(
            past_findings
                .iter()
                .any(|f| f.kind == "unix_epoch_fail_open_zero"),
            "{label}: expected unix_epoch_fail_open_zero in audit_hardcoded_past_and_router, got {past_findings:?}"
        );
    }
}

#[test]
fn monotonic_counter_guard_rejects_saturating_and_wrapping_add_and_skips_cfg_test() {
    let violations = [
        (
            "wal_seq",
            "pub fn f(s: &mut S) { s.wal_seq = s.wal_seq.saturating_add(1); }",
        ),
        (
            "next_lease_token",
            "pub fn f(s: &mut S) { s.next_lease_token = s.next_lease_token.wrapping_add(1); }",
        ),
        (
            "ack_seq",
            "pub fn f(s: &mut S) { s.ack_seq = s.ack_seq.saturating_add(1); }",
        ),
        (
            "next_seq",
            "pub fn f(s: &mut S) { s.next_seq = s.next_seq.wrapping_add(1); }",
        ),
        (
            "current_term",
            "pub fn f(s: &mut S) { s.current_term = s.current_term.saturating_add(1); }",
        ),
        (
            "wal_seq",
            "pub fn f(s: &mut S) { s.wal_seq = u64::wrapping_add(s.wal_seq, 1); }",
        ),
        (
            "next_seq",
            "pub fn f(r#next_seq: u64) -> u64 { r#next_seq.r#saturating_add(1) }",
        ),
    ];

    for (expected_field, src) in violations {
        let parsed = ParsedSource::parse(src).expect("parse counter violation");
        let ctx = AuditContext::new(&parsed).with_cfg_policy(CfgTestPolicy::SkipTests);
        let direct = audit_monotonic_counter_arithmetic(&ctx);
        assert!(
            direct
                .iter()
                .any(|f| f.kind == "forbidden_monotonic_counter_add"
                    && f.item_name == expected_field),
            "expected direct finding for {expected_field}, got {direct:?}"
        );
        let via_clock = audit_fail_closed_clock(&ctx);
        assert!(
            via_clock
                .iter()
                .any(|f| f.kind == "forbidden_monotonic_counter_add"
                    && f.item_name == expected_field),
            "expected fail_closed_clock finding for {expected_field}, got {via_clock:?}"
        );
    }

    let clean_and_cfg_test = r#"
pub fn safe_advance(s: &mut S) -> Result<u64, ()> {
    let _ = s.retry_count.saturating_add(1);
    s.wal_seq.try_next().map_err(|_| ())
}

#[cfg(test)]
mod tests {
    pub fn test_only(s: &mut S) {
        s.wal_seq = s.wal_seq.saturating_add(1);
        s.current_term = s.current_term.wrapping_add(1);
    }
}
"#;
    let parsed_clean =
        ParsedSource::parse_preserving_tests(clean_and_cfg_test).expect("parse clean source");
    let prod_ctx = AuditContext::new(&parsed_clean).with_cfg_policy(CfgTestPolicy::SkipTests);
    assert!(
        audit_monotonic_counter_arithmetic(&prod_ctx).is_empty(),
        "clean code and #[cfg(test)] must produce no findings in prod mode"
    );
    let all_ctx = AuditContext::new(&parsed_clean).with_cfg_policy(CfgTestPolicy::IncludeTests);
    assert_eq!(
        audit_monotonic_counter_arithmetic(&all_ctx).len(),
        2,
        "IncludeAll mode must see the two #[cfg(test)] counter violations"
    );
}
