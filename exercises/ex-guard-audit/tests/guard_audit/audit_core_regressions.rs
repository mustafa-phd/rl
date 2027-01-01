use ex_guard_audit::{
    ParsedSource, audit_blocking_in_async, audit_constant_time_helpers, audit_newtype_privacy,
    inspect_exercise_ast,
};

pub fn run() {
    test_ct_helpers_reject_cfg_false_and_cfg_test_bypasses();
    test_ct_helpers_reject_subpat_black_box_shadowing();
    test_ct_helpers_reject_const_expr_dead_branch();
    test_ct_helpers_reject_subpat_if_let_dead_branch();
    test_compound_cfg_kani_detection();
    test_async_blocking_scans_async_closures_and_nested_items();
    test_newtype_privacy_audit();
    test_ct_closures_unwrap_ref_cast_and_wrapper_callees();
}

fn test_ct_helpers_reject_cfg_false_and_cfg_test_bypasses() {
    let cfg_false_src = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let mut acc = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                acc |= x ^ y;
            }
            #[cfg(false)]
            {
                let _ = std::hint::black_box(acc);
            }
            acc == 0
        }
        "#,
    )
    .expect("parse cfg_false_src");
    let findings = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&cfg_false_src));
    assert!(
        findings.iter().any(|f| f.kind == "ct_eq_unhardened"),
        "#[cfg(false)] black_box inside ct_eq must be pruned and flagged: {findings:?}"
    );

    let cfg_test_src = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let mut acc = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                acc |= x ^ y;
            }
            #[cfg(test)]
            {
                let _ = std::hint::black_box(acc);
            }
            acc == 0
        }
        "#,
    )
    .expect("parse cfg_test_src");
    let findings = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&cfg_test_src));
    assert!(
        findings.iter().any(|f| f.kind == "ct_eq_unhardened"),
        "#[cfg(test)] black_box inside ct_eq must be pruned and flagged: {findings:?}"
    );
}

fn test_ct_helpers_reject_subpat_black_box_shadowing() {
    let src = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let alias @ black_box = |x: u8| x;
            let _ = alias;
            let mut acc = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                acc |= x ^ y;
            }
            black_box(acc) == 0
        }
        "#,
    )
    .expect("parse subpat shadow");
    let findings = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&src));
    assert!(
        findings.iter().any(|f| f.kind == "ct_eq_unhardened"),
        "`let alias @ black_box = ...` shadowing must invalidate fake black_box call: {findings:?}"
    );
}

fn test_ct_helpers_reject_const_expr_dead_branch() {
    let src = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let mut acc = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                acc |= x ^ y;
            }
            if 1 == 2 {
                let _ = std::hint::black_box(acc);
            }
            acc == 0
        }
        "#,
    )
    .expect("parse const expr dead branch");
    let findings = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&src));
    assert!(
        findings.iter().any(|f| f.kind == "ct_eq_unhardened"),
        "`if 1 == 2 {{ black_box(acc); }}` dead branch must be pruned and flagged: {findings:?}"
    );
}

fn test_ct_helpers_reject_subpat_if_let_dead_branch() {
    let src = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let mut acc = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                acc |= x ^ y;
            }
            if let x @ false = true {
                let _ = (x, std::hint::black_box(acc));
            }
            acc == 0
        }
        "#,
    )
    .expect("parse subpat if let");
    let findings = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&src));
    assert!(
        findings.iter().any(|f| f.kind == "ct_eq_unhardened"),
        "`if let x @ false = true {{ black_box(acc); }}` dead branch must be pruned and flagged: {findings:?}"
    );
}

fn test_compound_cfg_kani_detection() {
    let all_kani = r#"
#[cfg(all(kani, unix))]
mod kani_proofs {
    fn proof_one() {
        let _ = 1;
    }
}
pub fn prod_fn() -> u32 { 42 }
"#;
    let parsed_all = ParsedSource::parse(all_kani).expect("parse all_kani");
    let insp_all = inspect_exercise_ast(all_kani, &parsed_all);
    assert!(
        !insp_all.cfg_test_spans.is_empty(),
        "#[cfg(all(kani, unix))] must be recognized as cfg(kani) span"
    );

    let any_kani = r#"
#[cfg(any(kani, feature = "verify"))]
mod kani_proofs {
    fn proof_two() {
        let _ = 2;
    }
}
pub fn prod_fn() -> u32 { 42 }
"#;
    let parsed_any = ParsedSource::parse(any_kani).expect("parse any_kani");
    let insp_any = inspect_exercise_ast(any_kani, &parsed_any);
    assert!(
        !insp_any.cfg_test_spans.is_empty(),
        "#[cfg(any(kani, feature = \"verify\"))] must be recognized as cfg(kani) span"
    );

    let not_kani = r#"
#[cfg(not(kani))]
pub fn prod_only() -> u32 { 7 }
"#;
    let parsed_not = ParsedSource::parse(not_kani).expect("parse not_kani");
    let insp_not = inspect_exercise_ast(not_kani, &parsed_not);
    assert!(
        insp_not.cfg_test_spans.is_empty(),
        "#[cfg(not(kani))] must NOT be treated as a cfg(kani) span"
    );
}

fn test_async_blocking_scans_async_closures_and_nested_items() {
    // 1) Rust 2024 `async || { ... }` closure inside a sync function
    let async_closure_src = ParsedSource::parse(
        r#"
        pub fn make_worker() {
            let _f = async || {
                let _ = std::fs::read("secret.bin");
            };
        }
        "#,
    )
    .expect("parse async closure");
    let findings = audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(&async_closure_src).with_skip_cfg_test(true),
    );
    assert!(
        findings.iter().any(|f| f.kind == "blocking_in_async"),
        "async closure calling std::fs::read must be flagged: {findings:?}"
    );

    // 2) Nested `async fn` inside an `if` block
    let nested_item_src = ParsedSource::parse(
        r#"
        pub fn outer(flag: bool) {
            if flag {
                async fn hidden_blocker() {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                let _ = hidden_blocker();
            }
        }
        "#,
    )
    .expect("parse nested item");
    let findings = audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(&nested_item_src).with_skip_cfg_test(true),
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "blocking_in_async" && f.item_name == "hidden_blocker"),
        "nested async fn inside block must be audited and flagged: {findings:?}"
    );

    // 3) Nested `#[cfg(test)] async fn` inside a block must respect `skip_cfg_test = true`
    let nested_cfg_test_src = ParsedSource::parse_preserving_tests(
        r#"
        pub fn outer(flag: bool) {
            if flag {
                #[cfg(test)]
                async fn test_only_helper() {
                    let _ = std::fs::read("fixture.bin");
                }
            }
        }
        "#,
    )
    .expect("parse nested cfg(test) item");
    assert!(
        audit_blocking_in_async(
            &ex_guard_audit::AuditContext::new(&nested_cfg_test_src).with_skip_cfg_test(true)
        )
        .is_empty(),
        "nested #[cfg(test)] async fn must be skipped when skip_cfg_test = true"
    );
    assert!(
        !audit_blocking_in_async(
            &ex_guard_audit::AuditContext::new(&nested_cfg_test_src).with_skip_cfg_test(false)
        )
        .is_empty(),
        "nested #[cfg(test)] async fn must be audited when skip_cfg_test = false"
    );
}

fn test_newtype_privacy_audit() {
    let bad_src = ParsedSource::parse(
        r#"
        pub struct ExposedPub(pub String);
        pub struct ExposedCrate(pub(crate) u64);
        pub struct ExposedSuper(pub(super) [u8; 16]);
        "#,
    )
    .expect("parse exposed newtypes");
    let findings = audit_newtype_privacy(
        &ex_guard_audit::AuditContext::new(&bad_src).with_skip_cfg_test(true),
    );
    assert_eq!(
        findings.len(),
        3,
        "all 3 exposed public single-field tuple structs must be flagged: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .all(|f| { f.audit == "newtype_privacy" && f.kind == "public_newtype_field" })
    );

    let good_src = ParsedSource::parse_preserving_tests(
        r#"
        pub struct PrivateNewtype(String);
        struct InternalTuple(pub String);
        pub struct PublicPair(pub u8, pub u8);
        pub struct NamedStruct { pub x: u8, pub y: u8 }
        #[cfg(test)]
        pub struct TestOnlyNewtype(pub String);
        "#,
    )
    .expect("parse valid structs");
    let good_findings = audit_newtype_privacy(
        &ex_guard_audit::AuditContext::new(&good_src).with_skip_cfg_test(true),
    );
    assert!(
        good_findings.is_empty(),
        "private newtypes, private structs, multi-field tuples, multi-field named structs, and #[cfg(test)] structs must pass: {good_findings:?}"
    );
}

fn test_ct_closures_unwrap_ref_cast_and_wrapper_callees() {
    let cases = [
        (
            "reference-wrapped closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp = &|x: &[u8], y: &[u8]| {
                    let mut acc = 0u8;
                    for (&l, &r) in x.iter().zip(y.iter()) { acc |= l ^ r; }
                    acc == 0
                };
                cmp(a, b)
            }
            "#,
        ),
        (
            "cast-wrapped closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp = (|x: &[u8], y: &[u8]| {
                    let mut acc = 0u8;
                    for (&l, &r) in x.iter().zip(y.iter()) { acc |= l ^ r; }
                    acc == 0
                }) as fn(&[u8], &[u8]) -> bool;
                cmp(a, b)
            }
            "#,
        ),
        (
            "Some-wrapped closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp = Some(|x: &[u8], y: &[u8]| {
                    let mut acc = 0u8;
                    for (&l, &r) in x.iter().zip(y.iter()) { acc |= l ^ r; }
                    acc == 0
                });
                cmp.unwrap()(a, b)
            }
            "#,
        ),
        (
            "Ok-wrapped closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp: Result<_, ()> = Ok(|x: &[u8], y: &[u8]| {
                    let mut acc = 0u8;
                    for (&l, &r) in x.iter().zip(y.iter()) { acc |= l ^ r; }
                    acc == 0
                });
                cmp.unwrap()(a, b)
            }
            "#,
        ),
        (
            "Box::new-wrapped closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp = Box::new(|x: &[u8], y: &[u8]| {
                    let mut acc = 0u8;
                    for (&l, &r) in x.iter().zip(y.iter()) { acc |= l ^ r; }
                    acc == 0
                });
                cmp(a, b)
            }
            "#,
        ),
    ];

    for (label, src) in cases {
        let parsed = ParsedSource::parse(src).expect("parse wrapped ct closure");
        let findings = audit_constant_time_helpers(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            findings.iter().any(|f| f.kind == "ct_eq_unhardened"),
            "{label} must be unwrapped and flagged as ct_eq_unhardened: {findings:?}"
        );
    }
}
