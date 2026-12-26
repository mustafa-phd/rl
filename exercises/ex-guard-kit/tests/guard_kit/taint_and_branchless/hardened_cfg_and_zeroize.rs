#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};

fn test_hardened_recursive_kleene_cfg_attr() {
    // 1) Recursive Kleene 3-valued cfg_attr evaluation
    let cfg_attr_prod_split = r#"
#[cfg_attr(true, cfg(not(test)))]
pub fn split_fn() {}
"#;
    assert!(
        ParsedSource::parse(cfg_attr_prod_split).is_err(),
        "#[cfg_attr(true, cfg(not(test)))] must be rejected as a prod/test split"
    );

    let cfg_attr_nested_split = r#"
#[cfg_attr(true, cfg_attr(all(), cfg(not(test))))]
pub fn nested_split_fn() {}
"#;
    assert!(
        ParsedSource::parse(cfg_attr_nested_split).is_err(),
        "nested #[cfg_attr(true, cfg_attr(all(), cfg(not(test))))] must be rejected"
    );

    let cfg_attr_test_false_split = r#"
#[cfg_attr(test, cfg(false))]
pub fn test_false_split() {}
"#;
    assert!(
        ParsedSource::parse(cfg_attr_test_false_split).is_err(),
        "#[cfg_attr(test, cfg(false))] is equivalent to cfg(not(test)) and must be rejected"
    );

    let cfg_attr_decoy = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    #[cfg_attr(true, cfg(false))]
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    #[cfg_attr(true, cfg_attr(all(), cfg(false)))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let parsed_decoy = ParsedSource::parse(cfg_attr_decoy).expect("cfg_attr decoy parses");
    let decoy_body = parsed_decoy
        .fn_body("zeroize_bytes")
        .expect("zeroize_bytes");
    assert!(
        !decoy_body.has_volatile_zeroize_in_loop("buf"),
        "#[cfg_attr(true, cfg(false))] decoy loop must be stripped"
    );
    assert!(
        !decoy_body.has_compiler_fence_seq_cst(),
        "nested #[cfg_attr(true, cfg_attr(all(), cfg(false)))] decoy fence must be stripped"
    );

    let cfg_attr_false_outer_kept = r#"
#[cfg_attr(false, cfg(false))]
pub fn kept_fn() -> u32 { 7 }
"#;
    let parsed_kept =
        ParsedSource::parse(cfg_attr_false_outer_kept).expect("false outer cfg_attr kept");
    assert!(
        parsed_kept.fn_body("kept_fn").is_some(),
        "#[cfg_attr(false, cfg(false))] does not emit cfg(false) and must be kept"
    );

    for (label, src) in [
        (
            "unknown outer cfg_attr emitting cfg(not(test))",
            "#[cfg_attr(unix, cfg(not(test)))]\npub fn f() {}",
        ),
        (
            "unknown outer cfg_attr emitting cfg(false)",
            "#[cfg_attr(unix, cfg(false))]\npub fn f() {}",
        ),
        (
            "unknown outer cfg_attr emitting cfg(test)",
            "#[cfg_attr(unix, cfg(test))]\npub fn f() {}",
        ),
        (
            "nested unknown outer cfg_attr emitting cfg(false)",
            "#[cfg_attr(unix, cfg_attr(true, cfg(false)))]\npub fn f() {}",
        ),
    ] {
        assert!(
            ParsedSource::parse(src).is_err(),
            "{label} must fail closed"
        );
    }
}

fn test_hardened_container_and_indirect_call_taint() {
    // 2) Container-aware closure & fn-pointer taint propagation + fail-closed indirect calls
    let indirect_and_closure_bypasses = [
        (
            "tuple-field indirect fn call (f.0)(a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = (<[u8]>::eq, 0u8);
                (f.0)(a, b)
            }
            "#,
        ),
        (
            "array-indexed indirect fn call [<[u8]>::eq][0](a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                [<[u8]>::eq][0](a, b)
            }
            "#,
        ),
        (
            "rebound closure let g = f; g(a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let g = f;
                g(a, b)
            }
            "#,
        ),
        (
            "nested block rebound closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                {
                    let g = f;
                    g(a, b)
                }
            }
            "#,
        ),
        (
            "tuple-stored closure extracted via destructuring",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let pair = (|x: &[u8], y: &[u8]| x == y, 0u8);
                let (g, _) = pair;
                g(a, b)
            }
            "#,
        ),
        (
            "array-stored closure extracted via index",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let arr = [f];
                let g = arr[0];
                g(a, b)
            }
            "#,
        ),
        (
            "struct-stored fn pointer extracted via field",
            r#"
            struct Holder { cmp: fn(&[u8], &[u8]) -> bool }
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let h = Holder { cmp: <[u8]>::eq };
                let g = h.cmp;
                g(a, b)
            }
            "#,
        ),
        (
            "reference-stored closure invoked via deref",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let r = &f;
                (*r)(a, b)
            }
            "#,
        ),
        (
            "reassigned local closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let mut g = |_: &[u8], _: &[u8]| false;
                g = f;
                g(a, b)
            }
            "#,
        ),
    ];
    for (label, src) in indirect_and_closure_bypasses {
        let parsed = ParsedSource::parse(src).expect("bypass snippet parses");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "bypass `{label}` must be rejected by taint analysis"
        );
    }
}

fn test_hardened_volatile_zeroize_loops() {
    // 3) Buffer-bound volatile zeroize loops & non-volatile buf writes
    let empty_range_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            for _ in 0..0 {
                unsafe { core::ptr::write_volatile(buf.as_mut_ptr(), 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("empty range zeroize parses");
    assert!(
        !empty_range_zeroize
            .fn_body("zeroize_bytes")
            .unwrap()
            .has_volatile_zeroize_in_loop("buf"),
        "for _ in 0..0 volatile loop must fail has_volatile_zeroize_in_loop"
    );

    let const_range_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            for _ in 0..1 {
                unsafe { core::ptr::write_volatile(buf.as_mut_ptr(), 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("const range zeroize parses");
    assert!(
        !const_range_zeroize
            .fn_body("zeroize_bytes")
            .unwrap()
            .has_volatile_zeroize_in_loop("buf"),
        "unbound 0..1 volatile loop must fail has_volatile_zeroize_in_loop"
    );

    let non_volatile_plus_volatile = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = 0;
            }
            for b in buf.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("mixed non-volatile zeroize parses");
    assert!(
        non_volatile_plus_volatile
            .fn_body("zeroize_bytes")
            .unwrap()
            .has_non_volatile_write_to_buf("buf"),
        "non-volatile *b = 0 write must be detected by has_non_volatile_write_to_buf"
    );

    let valid_len_bound_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let n = buf.len();
            let ptr = buf.as_mut_ptr();
            for i in 0..n {
                unsafe { core::ptr::write_volatile(ptr.add(i), 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("len-bound zeroize parses");
    let valid_len_body = valid_len_bound_zeroize.fn_body("zeroize_bytes").unwrap();
    assert!(
        valid_len_body.has_volatile_zeroize_in_loop("buf")
            && !valid_len_body.has_non_volatile_write_to_buf("buf"),
        "valid len-bound volatile zeroize loop must pass"
    );

    let valid_while_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let mut i = 0usize;
            while i < buf.len() {
                unsafe { core::ptr::write_volatile(buf.as_mut_ptr().add(i), 0); }
                i += 1;
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("while zeroize parses");
    let valid_while_body = valid_while_zeroize.fn_body("zeroize_bytes").unwrap();
    assert!(
        valid_while_body.has_volatile_zeroize_in_loop("buf")
            && !valid_while_body.has_non_volatile_write_to_buf("buf"),
        "valid while-loop volatile zeroize must pass"
    );
}

fn test_hardened_where_sealed_and_ufcs_slice_len() {
    // 4) Rust 2024 where-clause trait sealing
    let where_sealed_ok = r#"
mod sealed {
    pub trait Sealed {}
}
pub trait TokenVerifier
where
    Self: sealed::Sealed,
{
    fn verify(&self, token: &[u8]) -> bool;
}
"#;
    assert!(
        check_verifier_sealing(where_sealed_ok).is_ok(),
        "valid Rust 2024 `where Self: sealed::Sealed` verifier trait must pass"
    );

    let where_sealed_leaked = r#"
mod sealed {
    pub trait Sealed {}
}
pub use sealed::Sealed;
pub trait TokenVerifier
where
    Self: sealed::Sealed,
{
    fn verify(&self, token: &[u8]) -> bool;
}
"#;
    let leaked_findings = audit_verifier_sealing(where_sealed_leaked).expect("leaked parses");
    assert!(
        leaked_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
        "where-clause Sealed trait with public re-export must be flagged"
    );

    let where_sealed_wrong_ty = r#"
mod sealed {
    pub trait Sealed {}
}
pub trait TokenVerifier<T>
where
    T: sealed::Sealed,
{
    fn verify(&self, token: &T) -> bool;
}
"#;
    let wrong_ty_findings = audit_verifier_sealing(where_sealed_wrong_ty).expect("wrong ty parses");
    assert!(
        wrong_ty_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
        "`where T: sealed::Sealed` does not seal Self and must be flagged"
    );

    // 5) UFCS slice length exemption (<[u8]>::len(a) and <[u8]>::is_empty(a))
    let ufcs_len_safe = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if <[u8]>::len(a) != <[u8]>::len(b) {
                return false;
            }
            if <[u8]>::is_empty(a) {
                return true;
            }
            let mut diff = 0u8;
            for i in 0..<[u8]>::len(a) {
                diff |= a[i] ^ b[i];
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .expect("UFCS slice len parses");
    assert!(
        !ufcs_len_safe
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "UFCS `<[u8]>::len(a)` and `<[u8]>::is_empty(a)` must be exempted from secret taint"
    );

    let ufcs_other_call_unsafe = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if <[u8]>::eq(a, b) {
                return true;
            }
            false
        }
        "#,
    )
    .expect("UFCS eq parses");
    assert!(
        ufcs_other_call_unsafe
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "UFCS `<[u8]>::eq(a, b)` must remain rejected"
    );
}

pub(super) fn run() {
    test_hardened_recursive_kleene_cfg_attr();
    test_hardened_container_and_indirect_call_taint();
    test_hardened_volatile_zeroize_loops();
    test_hardened_where_sealed_and_ufcs_slice_len();
}
