//! اختبارات الانحدار للموجة 28C (Seat 94): قواعد `syn` 2 AST الأربعة الجديدة لمنع ضغط الشيفرة.

use std::collections::HashSet;

use ex_guard_audit::{ParsedSource, audit_anti_golfing};

#[test]
fn rule_a_rejects_single_line_bool_let_else_guards() {
    let cases = [
        r#"
pub fn guard_true(cond: bool) -> Result<(), &'static str> {
    let true = cond else { return Err("nope"); };
    Ok(())
}
"#,
        r#"
pub fn guard_false(cond: bool) {
    let false = cond else { return; };
}
"#,
        r#"
pub fn guard_compressed_else(a: bool, b: bool) -> Result<(), &'static str> {
    let true = (a && b)
    else { return Err("compressed"); };
    Ok(())
}
"#,
    ];

    for (idx, src) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "anti_golfing_bool_let_else"),
            "case {idx} must trigger anti_golfing_bool_let_else, got: {findings:?}"
        );
    }
}

#[test]
fn rule_b_rejects_then_some_guard_chains() {
    let cases = [
        r#"
pub fn negated_then_some(cond: bool) -> Option<u32> {
    (!cond).then_some(1)
}
"#,
        r#"
pub fn double_negated_then_some(a: bool, b: bool) -> Option<u32> {
    (!(a && b)).then_some(42)
}
"#,
        r#"
pub fn unit_ok_or(cond: bool) -> Result<(), &'static str> {
    cond.then_some(()).ok_or("failed")
}
"#,
        r#"
pub fn unit_ok_or_else(cond: bool) -> Result<(), String> {
    cond.then_some(()).ok_or_else(|| "failed".to_owned())
}
"#,
        r#"
pub fn unit_try(cond: bool) -> Option<()> {
    cond.then_some(())?;
    Some(())
}
"#,
    ];

    for (idx, src) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "anti_golfing_then_some_guard"),
            "case {idx} must trigger anti_golfing_then_some_guard, got: {findings:?}"
        );
    }
}

#[test]
fn rule_c_rejects_single_line_for_and_semicolon_packed_closures() {
    let for_src = r#"
pub fn compact_for(items: &[u32]) -> u32 {
    let mut sum = 0;
    for x in items { sum += x; }
    sum
}
"#;
    let parsed_for = ParsedSource::parse(for_src).expect("parse");
    let for_findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed_for));
    assert!(
        for_findings
            .iter()
            .any(|f| f.kind == "anti_golfing_single_line_for"),
        "single-line for loop must trigger anti_golfing_single_line_for, got: {for_findings:?}"
    );

    let closure_cases = [
        r#"
pub fn semi_closure(items: &[u32]) {
    let f = |x: u32| { let _ = x; };
    f(items.len() as u32);
}
"#,
        r#"
pub fn multi_stmt_closure() -> u32 {
    let f = |x: u32| { let y = x + 1; y * 2 };
    f(3)
}
"#,
    ];
    for (idx, src) in closure_cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "anti_golfing_semicolon_closure"),
            "closure case {idx} must trigger anti_golfing_semicolon_closure, got: {findings:?}"
        );
    }
}

#[test]
fn rule_d_rejects_tuple_literal_packing_regardless_of_mut_count() {
    let cases = [
        r#"
pub fn tuple_lit_immutable() -> i32 {
    let (a, b) = (1, 2);
    a + b
}
"#,
        r#"
pub fn tuple_lit_single_mut() -> i32 {
    let (mut a, b) = (0, 2);
    a += b;
    a
}
"#,
        r#"
pub fn tuple_lit_muts() -> i32 {
    let (mut a, mut b) = (0, 0);
    a += 1;
    b += 2;
    a + b
}
"#,
        r#"
pub fn tuple_three_with_two_muts() -> i32 {
    let (mut a, b, mut c) = (1, 2, 3);
    a += b;
    c += b;
    a + c
}
"#,
        r#"
pub fn tuple_typed_lit() -> i32 {
    let (a, b): (i32, i32) = (1, 2);
    a + b
}
"#,
    ];

    for (idx, src) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "anti_golfing_tuple_literal_packing"),
            "case {idx} must trigger anti_golfing_tuple_literal_packing, got: {findings:?}"
        );
    }
}

#[test]
fn hardened_rules_reject_single_arm_match_while_mutating_if_and_chained_assert() {
    let cases: [(&str, &str); 9] = [
        (
            "anti_golfing_single_line_match",
            r#"
pub fn single_arm_match_hack(pin: &mut Vec<bool>) {
    match pin { p => assert!(p.is_empty()) }
}
"#,
        ),
        (
            "anti_golfing_single_line_while",
            r#"
pub fn single_line_while_spin(flag: &std::sync::atomic::AtomicBool) {
    while flag.load(std::sync::atomic::Ordering::Relaxed) { std::hint::spin_loop(); }
}
"#,
        ),
        (
            "anti_golfing_compressed_if_else",
            r#"
pub fn single_line_mutating_if_semi(s: &[u32], idx: usize, best: &mut u32) {
    if s[idx] > *best { *best = s[idx]; }
}
"#,
        ),
        (
            "anti_golfing_compressed_if_else",
            r#"
pub fn single_line_mutating_if_no_semi(cond: bool, count: &mut u32) {
    if cond { *count += 1 }
}
"#,
        ),
        (
            "anti_golfing_compressed_if_else",
            r#"
pub fn single_line_side_effect_if(cond: bool, v: &mut Vec<u32>) {
    if cond { v.push(1) }
}
"#,
        ),
        (
            "anti_golfing_compressed_if_else",
            r#"
pub fn single_line_mutating_if_else(cond: bool, x: &mut u32) {
    if cond { *x = 1 } else { *x = 2 }
}
"#,
        ),
        (
            "anti_golfing_chained_assert",
            r#"
pub fn chained_assert_three(a: bool, b: bool, c: bool) {
    assert!(!a && b && c);
}
"#,
        ),
        (
            "anti_golfing_chained_assert",
            r#"
pub fn chained_debug_assert_with_msg(a: bool, b: bool, c: bool) {
    debug_assert!(a && b && c, "all three must hold");
}
"#,
        ),
        (
            "anti_golfing_chained_assert",
            r#"
pub fn chained_assert_parenthesized(a: bool, b: bool, c: bool) {
    assert!((a && b) && c);
}
"#,
        ),
    ];

    for (idx, (expected_kind, src)) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings.iter().any(|f| f.kind == *expected_kind),
            "case {idx} must trigger {expected_kind}, got: {findings:?}"
        );
    }
}

#[test]
fn wave28c_rules_accept_idiomatic_rust_patterns() {
    let idiomatic = r#"
pub fn idiomatic_all(
    cond: bool,
    port: u16,
    opt: Option<u32>,
    items: &[u32],
) -> Result<u32, &'static str> {
    if !cond {
        return Err("invalid");
    }
    let Some(base) = opt else {
        return Err("missing");
    };
    let valid_port = (port >= 1024).then_some(port).ok_or("bad port")?;
    let maybe_val = cond.then_some(42u32);
    let (tx, rx) = mpsc_channel();
    let (mut sender, mut receiver) = mpsc_channel();
    let (left, right) = items.split_at(items.len() / 2);
    let (sum, overflow) = tx.overflowing_add(rx);
    sender += sum + u32::from(overflow) + left.len() as u32 + right.len() as u32;
    receiver += 1;

    let mut total = base + u32::from(valid_port) + maybe_val.unwrap_or(0) + sender + receiver;
    let choice = if cond { 1 } else { 2 };
    total += choice;
    if total > 10 {
        total -= 1;
    }
    let matched = match total {
        v => v + 1,
    };
    total = matched;
    for item in items {
        let valid = if *item == 0 { continue } else { *item };
        total += valid;
    }
    while total > 100 {
        total -= 10;
    }
    assert!(cond && port >= 1024);
    debug_assert!(cond && port >= 1024, "a && b && c");
    assert!(
        cond && port >= 1024 && total > 0
    );

    let inc = |x: u32| x + 1;
    let blk_expr = |x: u32| { x + 2 };
    let multiline_closure = |x: u32| {
        let doubled = x * 2;
        doubled + 1
    };

    Ok(inc(total) + blk_expr(1) + multiline_closure(2))
}

fn mpsc_channel() -> (u32, u32) {
    (1, 2)
}
"#;
    let parsed = ParsedSource::parse(idiomatic).expect("parse");
    let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
    assert!(
        findings.is_empty(),
        "idiomatic Rust must not trigger Wave 28C anti-golfing rules, got: {findings:?}"
    );
}

#[test]
fn wave28c_combined_snippet_reports_all_five_new_kinds() {
    let combined = r#"
pub fn all_new_violations(cond: bool, items: &[u32]) -> Result<u32, &'static str> {
    let true = cond else { return Err("a"); };
    cond.then_some(()).ok_or("b")?;
    let (mut a, mut b) = (0u32, 0u32);
    for x in items { a += *x; }
    let f = |v: u32| { b += v; };
    f(a);
    Ok(a + b)
}
"#;
    let parsed = ParsedSource::parse(combined).expect("parse");
    let findings = audit_anti_golfing(&ex_guard_audit::AuditContext::new(&parsed));
    let kinds: HashSet<&str> = findings.iter().map(|f| f.kind).collect();
    for expected in [
        "anti_golfing_bool_let_else",
        "anti_golfing_then_some_guard",
        "anti_golfing_single_line_for",
        "anti_golfing_semicolon_closure",
        "anti_golfing_tuple_literal_packing",
    ] {
        assert!(
            kinds.contains(expected),
            "expected `{expected}` in findings, got: {findings:?}"
        );
    }
}
