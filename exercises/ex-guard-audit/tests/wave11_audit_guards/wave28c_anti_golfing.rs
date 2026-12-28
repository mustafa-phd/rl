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
        let findings = audit_anti_golfing(&parsed);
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
        let findings = audit_anti_golfing(&parsed);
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
    let for_findings = audit_anti_golfing(&parsed_for);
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
        let findings = audit_anti_golfing(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "anti_golfing_semicolon_closure"),
            "closure case {idx} must trigger anti_golfing_semicolon_closure, got: {findings:?}"
        );
    }
}

#[test]
fn rule_d_rejects_multi_mut_tuple_initializers() {
    let cases = [
        r#"
pub fn tuple_lit_muts() -> i32 {
    let (mut a, mut b) = (0, 0);
    a += 1;
    b += 2;
    a + b
}
"#,
        r#"
pub fn tuple_call_muts() -> i32 {
    let (mut x, mut y) = make_pair();
    x += 1;
    y += 1;
    x + y
}
fn make_pair() -> (i32, i32) {
    (1, 2)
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
    ];

    for (idx, src) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_anti_golfing(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "anti_golfing_multi_mut_tuple"),
            "case {idx} must trigger anti_golfing_multi_mut_tuple, got: {findings:?}"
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
    let (tx, rx) = channel();
    let (mut sender, receiver) = channel();
    sender += tx + rx + receiver;

    let mut total = base + u32::from(valid_port) + maybe_val.unwrap_or(0) + sender;
    for item in items {
        total += *item;
    }

    let inc = |x: u32| x + 1;
    let blk_expr = |x: u32| { x + 2 };
    let multiline_closure = |x: u32| {
        let doubled = x * 2;
        doubled + 1
    };

    Ok(inc(total) + blk_expr(1) + multiline_closure(2))
}

fn channel() -> (u32, u32) {
    (1, 2)
}
"#;
    let parsed = ParsedSource::parse(idiomatic).expect("parse");
    let findings = audit_anti_golfing(&parsed);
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
    let findings = audit_anti_golfing(&parsed);
    let kinds: HashSet<&str> = findings.iter().map(|f| f.kind).collect();
    for expected in [
        "anti_golfing_bool_let_else",
        "anti_golfing_then_some_guard",
        "anti_golfing_single_line_for",
        "anti_golfing_semicolon_closure",
        "anti_golfing_multi_mut_tuple",
    ] {
        assert!(
            kinds.contains(expected),
            "expected `{expected}` in findings, got: {findings:?}"
        );
    }
}
