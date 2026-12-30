use ex_ast_core::ParsedSource;

mod trampoline_enclosing_generics {
    use ex_guard_audit::{
        CfgTestPolicy, ParsedSource, audit_safe_unsafe_fn_trampolines_for_parsed,
    };

    #[test]
    fn catches_unsafe_fn_bound_on_enclosing_impl_generics() {
        let src = r#"
            pub struct Runner<F>(F);
            impl<F: Fn(unsafe fn())> Runner<F> {
                pub fn run(&self, f: unsafe fn()) {
                    (self.0)(f);
                }
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings =
            audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::IncludeTests);
        assert!(
            !findings.is_empty(),
            "expected trampoline finding for unsafe fn param in generic impl"
        );
    }

    #[test]
    fn catches_unsafe_fn_bound_on_enclosing_trait_generics() {
        let src = r#"
            pub trait Invoker<F> {
                fn invoke(&self, f: unsafe fn()) {
                    let _ = f;
                }
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings =
            audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::IncludeTests);
        assert!(
            !findings.is_empty(),
            "expected trampoline finding for unsafe fn param in generic trait"
        );
    }

    #[test]
    fn accepts_safe_fn_without_unsafe_fn_pointer() {
        let src = r#"
            pub struct Runner<F>(F);
            impl<F: Fn(u32) -> u32> Runner<F> {
                pub fn run(&self, x: u32) -> u32 {
                    (self.0)(x)
                }
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings =
            audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::IncludeTests);
        assert!(
            findings.is_empty(),
            "unexpected findings for safe generic impl: {findings:?}"
        );
    }
}

mod compiler_fence_and_diverging_preconds {
    use ex_ast_core::ParsedSource;

    #[test]
    fn rejects_acquire_aliased_as_seq_cst() {
        let src = r#"
            use core::sync::atomic::{compiler_fence, Ordering::Acquire as SeqCst};
            pub fn wipe() {
                compiler_fence(SeqCst);
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let body = parsed.fn_body("wipe").expect("wipe");
        assert!(
            !body.has_compiler_fence_seq_cst_in_source(&parsed),
            "Acquire aliased as SeqCst must be rejected"
        );
    }

    #[test]
    fn rejects_const_shadowing_seq_cst() {
        let src = r#"
            use core::sync::atomic::{compiler_fence, Ordering};
            const SeqCst: Ordering = Ordering::Acquire;
            pub fn wipe() {
                compiler_fence(SeqCst);
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let body = parsed.fn_body("wipe").expect("wipe");
        assert!(
            !body.has_compiler_fence_seq_cst_in_source(&parsed),
            "const SeqCst = Acquire must be rejected"
        );
    }

    #[test]
    fn rejects_let_shadowing_seq_cst() {
        let src = r#"
            use core::sync::atomic::{compiler_fence, Ordering};
            pub fn wipe() {
                let SeqCst = Ordering::Acquire;
                compiler_fence(SeqCst);
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let body = parsed.fn_body("wipe").expect("wipe");
        assert!(
            !body.has_compiler_fence_seq_cst_in_source(&parsed),
            "local let SeqCst = Acquire must be rejected"
        );
    }

    #[test]
    fn accepts_idiomatic_ordering_alias_and_unrelated_const() {
        let src = r#"
            use core::sync::atomic::{compiler_fence, Ordering as O};
            const ZERO: u8 = 0;
            pub fn wipe(x: &mut u8) {
                *x = ZERO;
                compiler_fence(O::SeqCst);
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let body = parsed.fn_body("wipe").expect("wipe");
        assert!(
            body.has_compiler_fence_seq_cst_in_source(&parsed),
            "idiomatic Ordering as O with O::SeqCst must be accepted"
        );
    }

    #[test]
    fn rejects_shadowed_err_none_exit_abort_in_diverging_preconds() {
        let cases = [
            (
                "fn Err shadow",
                r#"
                    #[allow(non_snake_case)]
                    fn Err<T>(v: T) -> Result<T, ()> { Ok(v) }
                    pub fn guarded(bad: bool) -> Result<(), ()> {
                        if bad { return Err(()); }
                        target();
                        Ok(())
                    }
                "#,
            ),
            (
                "use Ok as Err alias",
                r#"
                    use core::result::Result::Ok as Err;
                    pub fn guarded(bad: bool) -> Result<(), ()> {
                        if bad { return Err(()); }
                        target();
                        Ok(())
                    }
                "#,
            ),
            (
                "const None shadow",
                r#"
                    #[allow(non_upper_case_globals)]
                    const None: Option<u32> = Some(1);
                    pub fn guarded(bad: bool) -> Option<u32> {
                        if bad { return None; }
                        target();
                        Some(0)
                    }
                "#,
            ),
            (
                "fn exit shadow",
                r#"
                    fn exit(_code: i32) {}
                    pub fn guarded(bad: bool) {
                        if bad { exit(1); }
                        target();
                    }
                "#,
            ),
            (
                "fn abort shadow",
                r#"
                    fn abort() {}
                    pub fn guarded(bad: bool) {
                        if bad { abort(); }
                        target();
                    }
                "#,
            ),
            (
                "custom MyEnum::Err",
                r#"
                    enum MyEnum { Err(u8) }
                    pub fn guarded(bad: bool) -> MyEnum {
                        if bad { return MyEnum::Err(1); }
                        target();
                        MyEnum::Err(0)
                    }
                "#,
            ),
            (
                "local let exit shadow",
                r#"
                    pub fn guarded(bad: bool) {
                        let exit = |_code: i32| {};
                        if bad { exit(1); }
                        target();
                    }
                "#,
            ),
        ];

        for (label, src) in cases {
            let parsed = ParsedSource::parse(src).expect("parse");
            let body = parsed.fn_body("guarded").expect("guarded");
            assert!(
                !body.has_only_diverging_preconditions_in_source(&parsed, "target"),
                "bypass `{label}` must be rejected as a diverging precondition"
            );
        }
    }

    #[test]
    fn accepts_genuine_diverging_preconditions() {
        let cases = [
            (
                "std Err",
                r#"
                    pub fn guarded(bad: bool) -> Result<(), ()> {
                        if bad { return Err(()); }
                        target();
                        Ok(())
                    }
                "#,
            ),
            (
                "std None",
                r#"
                    pub fn guarded(bad: bool) -> Option<u32> {
                        if bad { return None; }
                        target();
                        Some(1)
                    }
                "#,
            ),
            (
                "std::process::exit",
                r#"
                    pub fn guarded(bad: bool) {
                        if bad { std::process::exit(1); }
                        target();
                    }
                "#,
            ),
            (
                "std::process::abort",
                r#"
                    pub fn guarded(bad: bool) {
                        if bad { std::process::abort(); }
                        target();
                    }
                "#,
            ),
        ];

        for (label, src) in cases {
            let parsed = ParsedSource::parse(src).expect("parse");
            let body = parsed.fn_body("guarded").expect("guarded");
            assert!(
                body.has_only_diverging_preconditions_in_source(&parsed, "target"),
                "idiomatic `{label}` must be accepted as a diverging precondition"
            );
        }
    }
}

#[test]
fn parsed_source_caches_local_type_resolver() {
    let src = r#"
        type MyPtr = *mut u8;
        pub fn f(p: MyPtr) { let _ = p; }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let r1 = parsed.local_type_resolver() as *const _;
    let r2 = parsed.local_type_resolver() as *const _;
    assert_eq!(r1, r2, "local_type_resolver must be cached in OnceLock");
}
