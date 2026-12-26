use ex_guard_kit::{
    ParsedSource, VerifierAuditKind, audit_parsed_verifiers, audit_safety_comments_cfg_agnostic,
    check_safety_comments_cfg_agnostic,
};

fn test_unified_visit_taint_and_secret_flow() {
    // 1) syn::visit::Visit descent in TaintAnalyzer across Repeat/Struct/Range/Async/Await
    let visit_taint_bypasses = [
        (
            "Expr::Repeat",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let arr = [a == b; 1];
                arr[0]
            }
            "#,
        ),
        (
            "Expr::Struct",
            r#"
            struct Wrap { ok: bool }
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let w = Wrap { ok: a == b };
                w.ok
            }
            "#,
        ),
        (
            "Expr::Range",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let r = 0..((a == b) as usize);
                r.end == 1
            }
            "#,
        ),
        (
            "Expr::Async + Expr::Await",
            r#"
            async fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let fut = async { a == b };
                fut.await
            }
            "#,
        ),
    ];
    for (label, src) in visit_taint_bypasses {
        let parsed = ParsedSource::parse(src).expect("visit taint bypass");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
            "TaintAnalyzer Visit descent must catch `{label}`"
        );
    }

    // 2) syn::visit::Visit descent in SecretArgFlowAnalyzer across Repeat/Struct/Range/Async
    let flow_visit_cases = [
        ("Repeat", "fn f(s: &[u8]) { let _ = [sink(s); 1]; }"),
        (
            "Struct",
            "struct W { v: bool } fn f(s: &[u8]) { let _ = W { v: sink(s) }; }",
        ),
        ("Range", "fn f(s: &[u8]) { let _ = 0..(sink(s) as usize); }"),
        (
            "Async",
            "async fn f(s: &[u8]) { let _ = async { sink(s) }.await; }",
        ),
    ];
    for (label, src) in flow_visit_cases {
        let parsed = ParsedSource::parse(src).expect("flow visit case");
        let body = parsed.fn_body("f").expect("f body");
        assert!(
            body.has_call_with_tainted_arg(&["sink"], &["s"], &[], &[]),
            "SecretArgFlowAnalyzer Visit descent must detect flow inside `{label}`"
        );
    }

    // 3) use aliases, local fn-pointer bindings, and block-wrapped closures
    let alias_fnptr_closure_cases = [
        (
            "use PartialEq as PE",
            r#"
            use core::cmp::PartialEq as PE;
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                PE::eq(a, b)
            }
            "#,
        ),
        (
            "local fn pointer binding",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp = PartialEq::eq;
                cmp(&a, &b)
            }
            "#,
        ),
        (
            "block-wrapped closure in iter().all",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                a.iter().zip(b.iter()).all({ |(&x, &y)| x == y })
            }
            "#,
        ),
    ];
    for (label, src) in alias_fnptr_closure_cases {
        let parsed = ParsedSource::parse(src).expect("alias/fnptr/closure case");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
            "TaintAnalyzer must catch `{label}`"
        );
    }
}

fn test_unified_shadowed_ct_eq_and_accumulator_loops() {
    // 4) Same-file shadowed `safe_ct_calls` (`fn ct_eq { a == b }`) vs canonical ct_eq
    let shadowed_ct_eq = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }
        fn verify(x: &[u8], y: &[u8]) -> bool { ct_eq(x, y) }
        "#,
    )
    .expect("shadowed ct_eq");
    assert!(
        shadowed_ct_eq.fn_params_have_short_circuit_with_helpers(
            &shadowed_ct_eq.fn_body("verify").unwrap(),
            &["ct_eq"]
        ),
        "same-file shadowed fn ct_eq using == must be rejected even when in safe_ct_calls"
    );

    let canonical_ct_eq = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            std::hint::black_box(diff) == 0
        }
        fn verify(x: &[u8], y: &[u8]) -> bool { ct_eq(x, y) }
        "#,
    )
    .expect("canonical ct_eq");
    assert!(
        !canonical_ct_eq.fn_params_have_short_circuit_with_helpers(
            &canonical_ct_eq.fn_body("verify").unwrap(),
            &["ct_eq"]
        ),
        "delegation to canonical constant-time same-file ct_eq must pass"
    );

    // 5) BitwiseAccumulator in if/match: allowed outside loops, rejected inside loops
    let acc_if_outside_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            if std::hint::black_box(diff) != 0 { false } else { true }
        }
        "#,
    )
    .expect("acc if outside loop");
    assert!(
        !acc_if_outside_loop
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "BitwiseAccumulator in top-level if after loop must be allowed"
    );

    let acc_match_outside_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            match std::hint::black_box(diff) {
                0 => true,
                _ => false,
            }
        }
        "#,
    )
    .expect("acc match outside loop");
    assert!(
        !acc_match_outside_loop
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "BitwiseAccumulator in top-level match after loop must be allowed"
    );

    let acc_if_inside_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
                if diff != 0 {
                    diff |= 1;
                }
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .expect("acc if inside loop");
    assert!(
        acc_if_inside_loop
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "BitwiseAccumulator branching inside a loop must be rejected"
    );
}

fn test_unified_branchless_select_arity_and_shadowing() {
    // 6) Source-aware branchless integer select: exact arity & shadow checks
    let select_bad_cases = [
        (
            "shadowed fn black_box",
            r#"
            fn black_box(x: u8) -> u8 { if x == 1 { 1 } else { 0 } }
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(black_box(c & 1));
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "shadowed mod hint",
            r#"
            mod hint { pub fn black_box(x: u8) -> u8 { x } }
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(hint::black_box(c & 1));
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "non-std use alias as black_box",
            r#"
            use crate::sneaky as black_box;
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(black_box(c & 1));
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "shadowed trait BitOr",
            r#"
            trait BitOr { fn bitor(self, rhs: u8) -> u8; }
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(std::hint::black_box(c & 1));
                BitOr::bitor(a & m, b & !m)
            }
            "#,
        ),
        (
            "wrong arity on u8::wrapping_neg",
            r#"
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = u8::wrapping_neg(std::hint::black_box(c & 1), a);
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "wrong arity on method wrapping_sub",
            r#"
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub();
                (a & m) | (b & !m)
            }
            "#,
        ),
    ];
    for (label, src) in select_bad_cases {
        let parsed = ParsedSource::parse(src).expect("select bad case");
        let body = parsed.fn_body("ct_select").expect("ct_select body");
        assert!(
            !body.is_branchless_integer_select_in_source(&parsed),
            "branchless select must reject `{label}`"
        );
    }

    let select_good_std_imports = ParsedSource::parse(
        r#"
        use std::hint::black_box;
        use core::ops::BitOr;
        fn ct_select(c: u8, a: u8, b: u8) -> u8 {
            let m = 0u8.wrapping_sub(black_box(c & 1));
            BitOr::bitor(a & m, b & !m)
        }
        "#,
    )
    .expect("select good std imports");
    assert!(
        select_good_std_imports
            .fn_body("ct_select")
            .unwrap()
            .is_branchless_integer_select_in_source(&select_good_std_imports),
        "branchless select with standard std::hint::black_box and core::ops::BitOr must pass"
    );
}

fn test_unified_sealed_reexport_and_cfg_agnostic_safety() {
    // 7) Sealed module re-export leaks
    let sealed_leak_cases = [
        (
            "pub use sealed as exposed",
            "mod sealed { pub trait Sealed {} } pub use sealed as exposed; pub trait TokenVerifier: sealed::Sealed {}",
        ),
        (
            "pub use self::sealed",
            "mod sealed { pub trait Sealed {} } pub use self::sealed; pub trait TokenVerifier: sealed::Sealed {}",
        ),
        (
            "pub use sealed::{self}",
            "mod sealed { pub trait Sealed {} } pub use sealed::{self}; pub trait TokenVerifier: sealed::Sealed {}",
        ),
    ];
    for (label, src) in sealed_leak_cases {
        let parsed = ParsedSource::parse(src).expect("sealed leak case");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.iter().any(|f| {
                f.kind == VerifierAuditKind::UnsealedVerifierTrait && f.item_name == "TokenVerifier"
            }),
            "sealed module re-export `{label}` must be flagged: {findings:?}"
        );
    }

    // 8) Cfg-agnostic safety auditing (API + CLI --mode safety + --stdin-safety)
    let cfg_test_unsafe_src = "\
#[cfg(test)]
mod tests {
    fn helper(p: *const u8) -> u8 {
        unsafe { *p }
    }
}
";
    let preserved =
        ParsedSource::parse_preserving_tests(cfg_test_unsafe_src).expect("parse_preserving_tests");
    assert!(
        preserved.fn_body("helper").is_some(),
        "parse_preserving_tests must preserve #[cfg(test)] items"
    );
    let cfg_findings =
        audit_safety_comments_cfg_agnostic(cfg_test_unsafe_src).expect("cfg-agnostic audit");
    assert_eq!(
        cfg_findings.len(),
        1,
        "expected 1 finding: {cfg_findings:?}"
    );
    assert_eq!(cfg_findings[0].line, 4);
    assert!(
        check_safety_comments_cfg_agnostic(cfg_test_unsafe_src).is_err(),
        "check_safety_comments_cfg_agnostic must reject undocumented #[cfg(test)] unsafe"
    );

    let cfg_test_documented = "\
#[cfg(test)]
mod tests {
    fn helper(p: *const u8) -> u8 {
        // SAFETY: test pointer comes from a live local binding.
        unsafe { *p }
    }
}
";
    assert!(
        check_safety_comments_cfg_agnostic(cfg_test_documented).is_ok(),
        "documented #[cfg(test)] unsafe must pass cfg-agnostic safety check"
    );
}

fn test_aliased_and_glob_file_inclusion_directives() {
    let contract =
        ex_guard_kit::DrillContract::new("aliased_include_drill.rs").require_pub_fn("entry");

    let forbidden_cases = [
        (
            "aliased core::include",
            r#"
            use core::include as inc;
            pub fn entry() { inc!("payload.rs"); }
            "#,
        ),
        (
            "aliased std::include_str",
            r#"
            use std::include_str as s;
            pub fn entry() -> &'static str { s!("payload.txt") }
            "#,
        ),
        (
            "aliased core::include_bytes",
            r#"
            use core::include_bytes as b;
            pub fn entry() -> &'static [u8] { b!("payload.bin") }
            "#,
        ),
        (
            "nested use tree importing include",
            r#"
            use core::{mem, include as inc};
            pub fn entry() { let _ = mem::size_of::<u8>(); inc!("payload.rs"); }
            "#,
        ),
        (
            "core::* glob import",
            r#"
            use core::*;
            pub fn entry() {}
            "#,
        ),
        (
            "std::* glob import",
            r#"
            use std::*;
            pub fn entry() {}
            "#,
        ),
    ];

    for (label, src) in forbidden_cases {
        let parsed = ParsedSource::parse(src).expect("parse forbidden case");
        assert!(
            parsed.forbidden_file_inclusion_directive().is_some(),
            "forbidden_file_inclusion_directive must reject `{label}`"
        );
        assert!(
            contract.verify(src).is_err(),
            "DrillContract::verify must reject `{label}`"
        );
    }

    let valid_src = r#"
        use core::mem;
        pub fn entry() -> usize { mem::size_of::<u32>() }
    "#;
    let parsed_valid = ParsedSource::parse(valid_src).expect("parse valid");
    assert!(
        parsed_valid.forbidden_file_inclusion_directive().is_none(),
        "valid core::mem import must not trigger forbidden_file_inclusion_directive"
    );
    assert!(
        contract.verify(valid_src).is_ok(),
        "valid drill file without file-inclusion imports must pass"
    );
}

pub(super) fn run() {
    test_unified_visit_taint_and_secret_flow();
    test_unified_shadowed_ct_eq_and_accumulator_loops();
    test_unified_branchless_select_arity_and_shadowing();
    test_unified_sealed_reexport_and_cfg_agnostic_safety();
    test_aliased_and_glob_file_inclusion_directives();
}
