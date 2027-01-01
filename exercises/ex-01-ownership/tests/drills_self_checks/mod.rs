//! السائقون والفحوص الذاتية السلبية والإيجابية لتدريبات المستوى 1 (`ex-01-ownership`).

use ex_guard_kit::{BypassCase, BypassMutator, DrillSuite, LibDrillSpec};

use crate::drill_contract;

const DRILL01_DRIVER: &str = r#"
extern crate ex01_drill_01;

fn main() {
    let (len, payload) = ex01_drill_01::inspect_payload(String::from("AUDIT|auth|ok"));
    assert_eq!(len, 13);
    assert_eq!(payload, "AUDIT|auth|ok");

    let (len2, payload2) = ex01_drill_01::inspect_payload(String::from("rust-2024-isolated-driver"));
    assert_eq!(len2, 25);
    assert_eq!(payload2, "rust-2024-isolated-driver");

    let (len0, payload0) = ex01_drill_01::inspect_payload(String::new());
    assert_eq!(len0, 0);
    assert!(payload0.is_empty());
}
"#;

const DRILL02_DRIVER: &str = r#"
extern crate ex01_drill_02;

fn main() {
    assert_eq!(
        ex01_drill_02::adjust_scores([10, 20, 30, 40]),
        [15, 25, 28, 38]
    );
    assert_eq!(
        ex01_drill_02::adjust_scores([0, -5, 2, 100]),
        [5, 0, 0, 98]
    );
}
"#;

const DRILL03_DRIVER: &str = r#"
extern crate ex01_drill_03;
use ex01_drill_03::{pick_longer, take_prefix};

fn main() {
    let raw = String::from("authorization=bearer_xyz");
    let head;
    let tail;
    {
        let mut cursor = raw.as_str();
        head = take_prefix(&mut cursor, '=');
        tail = take_prefix(&mut cursor, '=');
        assert_eq!(cursor, "");
    }
    assert_eq!(head, "authorization");
    assert_eq!(tail, "bearer_xyz");
    assert_eq!(pick_longer(head, tail), "authorization");

    let raw2 = String::from("id=very_long_trace_token");
    let mut c2 = raw2.as_str();
    let k2 = take_prefix(&mut c2, '=');
    let v2 = take_prefix(&mut c2, '=');
    assert_eq!(pick_longer(k2, v2), "very_long_trace_token");
    assert_eq!(pick_longer("same", "size"), "same");
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate ex01_drill_04;

fn main() {
    let (prefix, full) = ex01_drill_04::append_audit_log(String::from("auth"));
    assert_eq!(prefix, "auth");
    assert_eq!(full, "auth:ok:done");

    let (prefix2, full2) = ex01_drill_04::append_audit_log(String::from("edge-gw"));
    assert_eq!(prefix2, "edge");
    assert_eq!(full2, "edge-gw:ok:done");
}
"#;

const DRILL05_DRIVER: &str = r#"
extern crate ex01_drill_05;

fn trim_slice(s: &str) -> &str {
    s.trim()
}

fn after_colon(s: &str) -> &str {
    if let Some((_, rhs)) = s.split_once(':') {
        rhs
    } else {
        s
    }
}

fn main() {
    let len = ex01_drill_05::measure_local("  srv", "ready  ", trim_slice);
    assert_eq!(len, "srv:ready".len());

    let rhs_len = ex01_drill_05::measure_local("svc", "hrtb-edge", after_colon);
    assert_eq!(rhs_len, "hrtb-edge".len());

    let mut slot = "initial";
    ex01_drill_05::replace_if_nonempty(&mut slot, "");
    assert_eq!(slot, "initial");
    ex01_drill_05::replace_if_nonempty(&mut slot, "updated");
    assert_eq!(slot, "updated");

    assert_eq!(ex01_drill_05::resolve_version("v1", "v2"), "v2");
    assert_eq!(ex01_drill_05::resolve_version("v1", ""), "v1");

    let local_base = String::from("v1-local");
    let local_cand = String::from("v2-local");
    assert_eq!(ex01_drill_05::resolve_version(&local_base, "v2"), "v2");
    assert_eq!(ex01_drill_05::resolve_version("v1", &local_cand), "v2-local");
    assert_eq!(
        ex01_drill_05::resolve_version(&local_base, &local_cand),
        "v2-local"
    );
}
"#;

pub(crate) const DRILL_SPECS: &[LibDrillSpec] = &[
    LibDrillSpec::safe("01_move_and_borrow.rs", "ex01_drill_01", DRILL01_DRIVER),
    LibDrillSpec::safe("02_split_borrow.rs", "ex01_drill_02", DRILL02_DRIVER),
    LibDrillSpec::safe("03_write_lifetimes.rs", "ex01_drill_03", DRILL03_DRIVER),
    LibDrillSpec::safe("04_reborrow_and_nll.rs", "ex01_drill_04", DRILL04_DRIVER),
    LibDrillSpec::safe("05_variance_and_hrtb.rs", "ex01_drill_05", DRILL05_DRIVER),
];

pub(crate) const NEGATIVE_AST_CASES: &[(&str, &str, &str)] = &[
    (
        "01_move_and_borrow.rs",
        "owned String + clone bypass",
        "pub fn count_bytes(_msg: String) -> usize { todo!() } pub fn inspect_payload(p: String) -> (usize, String) { let _ = count_bytes(p.clone()); todo!() }",
    ),
    (
        "02_split_borrow.rs",
        "whole-array overwrite bypass",
        "pub fn adjust_scores(scores: &mut [i32; 4]) { *scores = [15, 25, 28, 38]; todo!() }",
    ),
    (
        "02_split_borrow.rs",
        "unsafe pointer split bypass",
        "pub fn adjust_scores(scores: &mut [i32; 4]) { unsafe { let _ = scores.as_mut_ptr(); } todo!() }",
    ),
    (
        "02_split_borrow.rs",
        "wildcard slice pattern bypass",
        "pub fn adjust_scores(scores: &mut [i32; 4]) { let [_, _, _, _] = scores; todo!() }",
    ),
    (
        "02_split_borrow.rs",
        "discarded split_at_mut bypass",
        "pub fn adjust_scores(scores: &mut [i32; 4]) { let _ = scores.split_at_mut(0); todo!() }",
    ),
    (
        "03_write_lifetimes.rs",
        "owned String return bypass",
        "pub fn pick_longer(_a: &str, _b: &str) -> String { todo!() } pub fn take_prefix(_input: &mut &str, _sep: char) -> String { todo!() }",
    ),
    (
        "03_write_lifetimes.rs",
        "static lifetime bypass",
        "pub fn pick_longer(_a: &'static str, _b: &'static str) -> &'static str { todo!() } pub fn take_prefix(_input: &mut &'static str, _sep: char) -> &'static str { todo!() }",
    ),
    (
        "03_write_lifetimes.rs",
        "missing inner lifetime on take_prefix bypass",
        "pub fn pick_longer<'a>(_a: &'a str, _b: &'a str) -> &'a str { todo!() } pub fn take_prefix(_input: &mut &str, _sep: char) -> &str { todo!() }",
    ),
    (
        "04_reborrow_and_nll.rs",
        "missing explicit reborrow bypass",
        "pub fn append_audit_log(mut log: String) -> (String, String) { let r: &mut String = &mut log; let moved: &mut String = r; moved.push_str(\":ok\"); let prefix = &r[..4]; let _ = prefix; r.push_str(\":done\"); todo!() }",
    ),
    (
        "04_reborrow_and_nll.rs",
        "missing prefix NLL block bypass",
        "pub fn append_audit_log(mut log: String) -> (String, String) { let r: &mut String = &mut log; let moved = &mut *r; moved.push_str(\":ok\"); r.push_str(\":done\"); todo!() }",
    ),
    (
        "05_variance_and_hrtb.rs",
        "early-bound lifetime fn pointer instead of HRTB bypass",
        "pub fn measure_local<'a>(_: &str, _: &str, transform: fn(&'a str) -> &'a str) -> usize { let _ = transform(\"srv:ready\"); todo!() } pub fn replace_if_nonempty<'a>(slot: &mut &'a str, c: &'a str) { *slot = c; todo!() } pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }",
    ),
    (
        "05_variance_and_hrtb.rs",
        "Fn trait bound instead of fn pointer bypass",
        "pub fn measure_local<F: for<'a> Fn(&'a str) -> &'a str>(_: &str, _: &str, transform: F) -> usize { let _ = transform(\"srv:ready\"); todo!() } pub fn replace_if_nonempty<'a>(slot: &mut &'a str, c: &'a str) { *slot = c; todo!() } pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }",
    ),
    (
        "05_variance_and_hrtb.rs",
        "missing inner lifetime on replace_if_nonempty bypass",
        "pub fn measure_local(_prefix: &str, _body: &str, transform: for<'a> fn(&'a str) -> &'a str) -> usize { let _ = transform(\"x\"); todo!() } pub fn replace_if_nonempty(_slot: &mut &str, _c: &str) { todo!() } pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }",
    ),
];

pub(crate) fn mutated_bypass_cases() -> Vec<BypassCase> {
    BypassMutator::new(
        "02_split_borrow.rs",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let (l, r) = scores.split_at_mut(2); let _ = (l, r); todo!() }",
    )
    .inject_unsafe_helper("todo!()", "sneaky_split")
    .build()
}

pub(crate) fn assert_extra_self_checks() {
    assert_positive_drill_fragments();
    assert_drill01_stub_bypass();
}

fn assert_positive_drill_fragments() {
    for lifetime_fn_fragment in [
        "pub fn pick_longer<'a>(_a: &'a str, _b: &'a str) -> &'a str { todo!() } pub fn take_prefix<'a>(_input: &mut &'a str, _sep: char) -> &'a str { todo!() }",
        "pub fn pick_longer<'s>(_a: &'s str, _b: &'s str) -> &'s str { todo!() } pub fn take_prefix<'a, 'b>(_input: &'b mut &'a str, _sep: char) -> &'a str { todo!() }",
    ] {
        assert!(
            drill_contract("03_write_lifetimes.rs")
                .verify(lifetime_fn_fragment)
                .is_ok(),
            "self-check: valid lifetime fn fragment must be accepted: {lifetime_fn_fragment}"
        );
    }

    for reborrow_fragment in [
        "pub fn append_audit_log(mut log: String) -> (String, String) { let r: &mut String = &mut log; let moved = &mut *r; moved.push_str(\":ok\"); let prefix = &r[..4]; let _ = prefix; r.push_str(\":done\"); todo!() }",
        "pub fn append_audit_log(mut log: String) -> (String, String) { let log_ref: &mut String = &mut log; let moved = &mut *log_ref; moved.push_str(\":ok\"); let prefix = &log_ref[0..4]; let _ = prefix; log_ref.push_str(\":done\"); todo!() }",
    ] {
        assert!(
            drill_contract("04_reborrow_and_nll.rs")
                .verify(reborrow_fragment)
                .is_ok(),
            "self-check: valid NLL reborrow fragment must be accepted: {reborrow_fragment}"
        );
    }

    for valid_hrtb_fn_ptr in [
        concat!(
            "pub fn measure_local(_prefix: &str, _body: &str, transform: for<'a> fn(&'a str) -> &'a str) -> usize { let _ = transform(\"x\"); todo!() }\n",
            "pub fn replace_if_nonempty<'a>(_slot: &mut &'a str, _c: &'a str) { todo!() }\n",
            "pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }\n",
        ),
        concat!(
            "pub fn measure_local(_prefix: &str, _body: &str, transform: for<'a> fn(&'a str) -> &'a str) -> usize { let _ = transform(\"x\"); todo!() }\n",
            "pub fn replace_if_nonempty<'a, 'b>(_slot: &'b mut &'a str, _c: &'a str) { todo!() }\n",
            "pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }\n",
        ),
    ] {
        assert!(
            drill_contract("05_variance_and_hrtb.rs")
                .verify(valid_hrtb_fn_ptr)
                .is_ok(),
            "self-check: valid HRTB fn pointer fragment must be accepted: {valid_hrtb_fn_ptr}"
        );
    }

    let split_borrow_fragments = [
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let [a, b, c, d] = &mut scores; let _ = (a, b, c, d); todo!() }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let [ref mut a, ref mut b, ..] = scores; let _ = (a, b); todo!() }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { if let [a, b, rest @ ..] = &mut scores[..] { let _ = (a, b, rest); } todo!() }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { match &mut scores { [a, b, c, d] => { let _ = (a, b, c, d); todo!() } } }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let (left, right) = scores.split_at_mut(2); let _ = (left, right); todo!() }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let [left, right] = scores.get_disjoint_mut([0..2, 2..4]).unwrap(); let _ = (left, right); todo!() }",
    ];
    for idiom in split_borrow_fragments {
        assert!(
            drill_contract("02_split_borrow.rs").verify(idiom).is_ok(),
            "self-check: valid safe Rust 2024 disjoint mutable borrow idiom must be accepted: {idiom}"
        );
    }
}

fn assert_drill01_stub_bypass() {
    let bypass_stub_drill01 = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub fn count_bytes(_msg: &str) -> usize { if false { todo!() } 13 }\n",
        "pub fn inspect_payload(payload: String) -> (usize, String) {\n",
        "    let len = count_bytes(&payload);\n",
        "    if false { todo!() }\n",
        "    (len, payload)\n",
        "}\n",
    );
    assert!(
        drill_contract("01_move_and_borrow.rs")
            .verify(bypass_stub_drill01)
            .is_ok(),
        "self-check: hardcoded-stub drill01 passes AST guard"
    );
    DrillSuite::assert_stub_driver_rejection(
        "ex01_stub_bypass",
        DRILL_SPECS[0],
        drill_contract("01_move_and_borrow.rs"),
        bypass_stub_drill01,
    );
}
