//! الاختبارات الذاتية الأساسية والنظافة البنيوية لحزمة `ex-ast-core` (`harness = false`).

#![cfg(test)]
#![forbid(unsafe_code)]

#[path = "common/hygiene_support.rs"]
mod hygiene_support;

use std::path::{Path, PathBuf};

use ex_ast_core::ParsedSource;

fn crate_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn test_core_parse_and_enum_inject() {
    let enum_src = "#[non_exhaustive]\npub enum Status { Ok, Err }\n";
    let enum_parsed = ParsedSource::parse(enum_src).expect("enum parses");
    let injected = enum_parsed
        .inject_enum_variant(enum_src, "Status", "__Canary")
        .expect("inject_enum_variant must succeed");
    assert!(injected.contains("__Canary"));
}

fn test_hygiene() {
    let src_dir = crate_src_dir();
    let ast_dir = src_dir.join("ast");

    hygiene_support::assert_src_file_line_budget(&src_dir, 600);
    hygiene_support::assert_file_line_budget(
        &ast_dir.join("mod.rs"),
        60,
        "src/ast/mod.rs must remain a thin facade",
    );
    hygiene_support::assert_visit_impl_budget(&src_dir, 10);
    hygiene_support::assert_no_forbidden_patterns_in_dir(&src_dir, &["parse_terminated.parse2"]);
    hygiene_support::assert_no_forbidden_patterns_in_dir(
        &ast_dir,
        &[".to_token_stream().to_string()", "strip_ws"],
    );
    hygiene_support::assert_no_forbidden_patterns_in_dir(
        &ast_dir.join("cfg"),
        &[".tokens.clone()"],
    );
    hygiene_support::assert_no_forbidden_patterns_in_file(
        &ast_dir.join("attrs.rs"),
        &[".tokens.clone()"],
    );
    hygiene_support::assert_forbid_unsafe_code_preserved(&[src_dir.join("lib.rs")]);
}

#[cfg(feature = "taint")]
fn test_diverging_preconds_macros_and_lazy_ops() {
    let src = r#"
        macro_rules! skip_if {
            ($cond:expr, $body:block) => {
                if !$cond { $body }
            };
        }
        fn write_reg(reg: *mut u32, val: u32, skip: bool) {
            skip_if!(skip, {
                unsafe { core::ptr::write_volatile(reg, val); }
            });
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let f = parsed.fn_body("write_reg").expect("fn write_reg");
    assert!(
        !f.has_only_diverging_preconditions_in_source(&parsed, "write_volatile"),
        "skip_if! wrapping volatile write in Stmt::Macro must be rejected"
    );

    let bad = r#"
        fn write_reg(reg: *mut u32, val: u32) {
            external_skip!(unsafe { core::ptr::write_volatile(reg, val); });
        }
    "#;
    let parsed_bad = ParsedSource::parse(bad).expect("parse bad");
    assert!(
        !parsed_bad
            .fn_body("write_reg")
            .expect("fn")
            .has_only_diverging_preconditions_in_source(&parsed_bad, "write_volatile")
    );

    let ok = r#"
        fn write_reg(reg: *mut u32, val: u32) {
            assert!(!reg.is_null());
            unsafe { core::ptr::write_volatile(reg, val); }
        }
    "#;
    let parsed_ok = ParsedSource::parse(ok).expect("parse ok");
    assert!(
        parsed_ok
            .fn_body("write_reg")
            .expect("fn")
            .has_only_diverging_preconditions_in_source(&parsed_ok, "write_volatile")
    );

    // Track 1: lazy &&/|| RHS containing required callee must be rejected
    let lazy_and = r#"
        fn write_reg(reg: *mut u32, val: u32, ready: bool) -> bool {
            ready && { unsafe { core::ptr::write_volatile(reg, val); } true }
        }
    "#;
    let parsed_and = ParsedSource::parse(lazy_and).expect("parse lazy_and");
    assert!(
        !parsed_and
            .fn_body("write_reg")
            .expect("fn")
            .has_only_diverging_preconditions_in_source(&parsed_and, "write_volatile"),
        "lazy && RHS volatile write must be rejected"
    );

    let lazy_or = r#"
        fn write_reg(reg: *mut u32, val: u32, skip: bool) -> bool {
            skip || { unsafe { core::ptr::write_volatile(reg, val); } true }
        }
    "#;
    let parsed_or = ParsedSource::parse(lazy_or).expect("parse lazy_or");
    assert!(
        !parsed_or
            .fn_body("write_reg")
            .expect("fn")
            .has_only_diverging_preconditions_in_source(&parsed_or, "write_volatile"),
        "lazy || RHS volatile write must be rejected"
    );
}

#[cfg(feature = "taint")]
fn test_diverging_preconds_return_guards() {
    // Track 1: non-error value return / bare return / Ok / Some must NOT count as diverging guards
    for (label, src) in [
        (
            "value_return",
            r#"
            fn f(worker_id: u64, reg: *mut u32, val: u32) -> u64 {
                if worker_id <= u16::MAX as u64 { return worker_id; }
                unsafe { core::ptr::write_volatile(reg, val); }
                worker_id
            }
            "#,
        ),
        (
            "bare_return",
            r#"
            fn f(skip: bool, reg: *mut u32, val: u32) {
                if skip { return; }
                unsafe { core::ptr::write_volatile(reg, val); }
            }
            "#,
        ),
        (
            "return_ok",
            r#"
            fn f(skip: bool, reg: *mut u32, val: u32) -> Result<(), &'static str> {
                if skip { return Ok(()); }
                unsafe { core::ptr::write_volatile(reg, val); }
                Ok(())
            }
            "#,
        ),
        (
            "return_some",
            r#"
            fn f(skip: bool, reg: *mut u32, val: u32) -> Option<u32> {
                if skip { return Some(0); }
                unsafe { core::ptr::write_volatile(reg, val); }
                Some(val)
            }
            "#,
        ),
    ] {
        let p = ParsedSource::parse(src).expect("parse non-error return");
        assert!(
            !p.fn_body("f")
                .expect("fn")
                .has_only_diverging_preconditions_in_source(&p, "write_volatile"),
            "{label} must be rejected as non-diverging guard"
        );
    }

    // Track 1: Err(...) and None returns remain valid diverging error guards
    for (label, src) in [
        (
            "return_err",
            r#"
            fn f(reg: *mut u32, val: u32) -> Result<(), &'static str> {
                if reg.is_null() { return Err("null"); }
                unsafe { core::ptr::write_volatile(reg, val); }
                Ok(())
            }
            "#,
        ),
        (
            "return_none",
            r#"
            fn f(reg: *mut u32, val: u32) -> Option<()> {
                if reg.is_null() { return None; }
                unsafe { core::ptr::write_volatile(reg, val); }
                Some(())
            }
            "#,
        ),
    ] {
        let p = ParsedSource::parse(src).expect("parse err/none return");
        assert!(
            p.fn_body("f")
                .expect("fn")
                .has_only_diverging_preconditions_in_source(&p, "write_volatile"),
            "{label} must be accepted as valid diverging error guard"
        );
    }
}

#[cfg(feature = "taint")]
fn test_diverging_preconds() {
    test_diverging_preconds_macros_and_lazy_ops();
    test_diverging_preconds_return_guards();
}

fn assert_macro_and_arith_checks(parsed: &ParsedSource) {
    let panic_macros = &["panic", "unreachable", "assert", "assert_eq", "assert_ne"];

    assert!(
        parsed
            .fn_body("macro_panic")
            .unwrap()
            .contains_any_macro_call(panic_macros)
    );
    assert!(
        parsed
            .fn_body("macro_unreachable")
            .unwrap()
            .contains_any_macro_call(panic_macros)
    );
    assert!(
        parsed
            .fn_body("macro_assert_eq")
            .unwrap()
            .contains_any_macro_call(panic_macros)
    );
    assert!(
        !parsed
            .fn_body("macro_clean")
            .unwrap()
            .contains_any_macro_call(panic_macros)
    );
    assert!(
        !parsed
            .fn_body("macro_panic")
            .unwrap()
            .contains_any_macro_call(&[])
    );

    assert!(
        parsed
            .fn_body("arith_rem")
            .unwrap()
            .has_unchecked_arith_op()
    );
    assert!(
        parsed
            .fn_body("arith_rem_assign")
            .unwrap()
            .has_unchecked_arith_op()
    );
    assert!(
        !parsed
            .fn_body("arith_checked")
            .unwrap()
            .has_unchecked_arith_op()
    );
}

fn assert_cast_and_callable_index_checks(parsed: &ParsedSource) {
    assert!(
        parsed
            .fn_body("cast_plain")
            .unwrap()
            .has_as_cast_to("usize")
    );
    assert!(
        parsed
            .fn_body("cast_core_prim")
            .unwrap()
            .has_as_cast_to("usize")
    );
    assert!(
        parsed
            .fn_body("cast_std_prim")
            .unwrap()
            .has_as_cast_to("usize")
    );
    assert!(
        parsed
            .fn_body("cast_use_alias")
            .unwrap()
            .has_as_cast_to_in_source(parsed, "usize")
    );
    assert!(
        parsed
            .fn_body("cast_type_alias")
            .unwrap()
            .has_as_cast_to_in_source(parsed, "usize")
    );
    assert!(
        parsed
            .fn_body("cast_chained_alias")
            .unwrap()
            .has_as_cast_to_in_source(parsed, "usize")
    );
    assert!(
        !parsed
            .fn_body("cast_other")
            .unwrap()
            .has_as_cast_to_in_source(parsed, "usize")
    );

    let holder_impl = parsed
        .inherent_impls("Holder")
        .into_iter()
        .next()
        .expect("Holder impl");
    assert!(!holder_impl.has_as_cast_to("usize"));
    assert!(holder_impl.has_as_cast_to_in_source(parsed, "usize"));

    let index = parsed.callable_index();
    assert!(!index.is_empty());
    assert_eq!(parsed.callables_named("nested_live").count(), 1);
    assert_eq!(parsed.callables_named("deeply_nested").count(), 1);
    assert_eq!(parsed.callables_named("trait_default").count(), 2);
    assert_eq!(parsed.callables_named("nested_dead").count(), 0);
    assert_eq!(parsed.callables_named("test_only_helper").count(), 0);
}

fn test_macro_arith_cast_and_callable_index() {
    let src = r#"
        use core::primitive::usize as U;
        type Idx = usize;
        type ChainedIdx = U;

        pub fn macro_panic() { panic!("boom"); }
        pub fn macro_unreachable() { unreachable!(); }
        pub fn macro_assert_eq(a: u8, b: u8) { assert_eq!(a, b); }
        pub fn macro_clean(x: u8) -> u8 { x.wrapping_add(1) }

        pub fn arith_rem(a: u64, b: u64) -> u64 { a % b }
        pub fn arith_rem_assign(mut a: u64, b: u64) -> u64 { a %= b; a }
        pub fn arith_checked(a: u64, b: u64) -> Option<u64> { a.checked_rem(b) }

        pub fn cast_plain(x: u64) -> usize { x as usize }
        pub fn cast_core_prim(x: u64) -> usize { x as core::primitive::usize }
        pub fn cast_std_prim(x: u64) -> usize { x as std::primitive::usize }
        pub fn cast_use_alias(x: u64) -> usize { x as U }
        pub fn cast_type_alias(x: u64) -> usize { x as Idx }
        pub fn cast_chained_alias(x: u64) -> usize { x as ChainedIdx }
        pub fn cast_other(x: u64) -> u32 { x as u32 }

        pub struct Holder;
        impl Holder {
            pub fn cast_method(x: u64) -> usize { x as Idx }
            fn private_method(&self) {}
        }
        pub trait HelperTrait {
            fn trait_default(&self) {
                fn deeply_nested() {}
                deeply_nested();
            }
        }
        impl HelperTrait for Holder {
            fn trait_default(&self) {}
        }
        pub fn outer_with_nested() {
            fn nested_live() {}
            if false {
                fn nested_dead() {}
                nested_dead();
            }
            nested_live();
        }
        #[cfg(test)]
        fn test_only_helper() {}
    "#;
    let parsed = ParsedSource::parse(src).expect("parse sample");
    assert_macro_and_arith_checks(&parsed);
    assert_cast_and_callable_index_checks(&parsed);
}

#[cfg(feature = "taint")]
fn test_bound_closure_reachability_and_alias_provenance() {
    use ex_ast_core::ast::walker::WalkAction;
    use ex_ast_core::ast::{ReachableEvent, walk_reachable_block};

    let count_calls = |src: &str, fn_name: &str, target: &str| -> usize {
        let parsed = ParsedSource::parse(src).expect("parse closure sample");
        let body = parsed.fn_body(fn_name).expect("fn body");
        let mut hits = 0usize;
        walk_reachable_block(body.block(), 0, |ev, _| {
            if let ReachableEvent::Expr(syn::Expr::Call(ec)) = ev
                && let syn::Expr::Path(ep) = ec.func.as_ref()
                && ep.path.segments.last().is_some_and(|s| s.ident == target)
            {
                hits += 1;
            }
            WalkAction::Continue
        });
        hits
    };

    assert_eq!(
        count_calls(
            "fn f(a: u8, b: u8) { let c = || leaky(a, b); c(); }",
            "f",
            "leaky"
        ),
        1,
        "invoked bound closure must be visited"
    );
    assert_eq!(
        count_calls(
            "fn f(a: u8, b: u8) { let _dead = || leaky(a, b); }",
            "f",
            "leaky"
        ),
        0,
        "uncalled dead closure must stay pruned"
    );
    assert_eq!(
        count_calls(
            "fn f(a: u8) { let c = || leaky(a); { let c = || safe(a); c(); } }",
            "f",
            "leaky"
        ),
        0,
        "shadowed inner closure must not visit outer closure"
    );
    assert_eq!(
        count_calls(
            "fn f(a: u8) { let mut c = || safe(a); c = || leaky(a); c(); }",
            "f",
            "leaky"
        ),
        1,
        "reassigned closure binding must visit new closure body"
    );
    assert_eq!(
        count_calls(
            "fn f(a: u8) { let c = || leaky(a); std::thread::spawn(c); }",
            "f",
            "leaky"
        ),
        1,
        "bound closure passed to eager primitive must be visited"
    );
    assert_eq!(
        count_calls(
            "fn f() { let c = || { c(); leaky(); }; c(); c(); }",
            "f",
            "leaky"
        ),
        1,
        "self-referential or repeated closure invocation must terminate without infinite recursion"
    );
    assert_eq!(
        count_calls(
            "fn f(a: u8) { let c = Box::new(|| leaky(a)); c(); }",
            "f",
            "leaky"
        ),
        1,
        "invoked wrapped Box::new closure must be visited"
    );
    let helper_src = r#"
    pub trait Runner {
        fn default_step(&self) -> usize {
            fn inner_helper() -> usize { 42 }
            inner_helper()
        }
    }
    "#;
    let helper_parsed = ParsedSource::parse(helper_src).expect("parse trait default + nested fn");
    let cidx = helper_parsed.callable_index();
    assert!(
        cidx.resolve_by_name(helper_parsed.file(), "default_step")
            .any(|c| c.is_private_helper()),
        "TraitDefaultMethod must be classified as private helper"
    );
    assert!(
        cidx.resolve_by_name(helper_parsed.file(), "inner_helper")
            .any(|c| c.is_private_helper()),
        "NestedFn must be classified as private helper"
    );

    for (label, src) in [
        (
            "type alias to usize",
            r#"
            type Addr = usize;
            pub struct Ptr(*const u8);
            impl Ptr {
                pub fn bad(self) -> usize {
                    let _ = self.0.addr();
                    let _ = self.0.with_addr(0);
                    self.0 as Addr
                }
            }
            "#,
        ),
        (
            "use alias to usize",
            r#"
            use core::primitive::usize as U;
            pub struct Ptr(*const u8);
            impl Ptr {
                pub fn bad(self) -> usize {
                    let _ = self.0.addr();
                    let _ = self.0.with_addr(0);
                    self.0 as U
                }
            }
            "#,
        ),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse provenance alias bypass");
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            parsed.assert_strict_provenance("Ptr");
        }));
        assert!(res.is_err(), "assert_strict_provenance must reject {label}");
    }
}

fn test_shift_arith_and_zeroize_drop_subslice() {
    let src = "fn a(x: u64) -> u64 { x << 1 } fn b(x: u64) -> u64 { x >> 1 } \
        fn c(mut x: u64) -> u64 { x <<= 1; x } fn d(mut x: u64) -> u64 { x >>= 1; x } \
        fn ok(x: u64) -> Option<u64> { x.checked_shl(1)?.checked_shr(1) }";
    let parsed = ParsedSource::parse(src).expect("parse shift checks");
    for name in ["a", "b", "c", "d"] {
        assert!(parsed.fn_body(name).unwrap().has_unchecked_arith_op());
    }
    assert!(!parsed.fn_body("ok").unwrap().has_unchecked_arith_op());

    #[cfg(feature = "taint")]
    for (body, expected) in [
        ("zeroize_bytes(&mut self.0);", true),
        ("zeroize_bytes(&mut self.0[..]);", true),
        ("zeroize_bytes(&mut self.0[..0]);", false),
        ("zeroize_bytes(&mut self.0[..1]);", false),
        ("zeroize_bytes(&mut self.0[1..]);", false),
        ("let s = &mut self.0[0..0]; zeroize_bytes(s);", false),
    ] {
        let s =
            format!("struct S([u8; 32]); impl Drop for S {{ fn drop(&mut self) {{ {body} }} }}");
        let p = ParsedSource::parse(&s).expect("parse drop subslice case");
        assert_eq!(
            p.drop_impl_body("S")
                .unwrap()
                .has_zeroize_drop_on_self("zeroize_bytes"),
            expected,
            "unexpected result for {body}"
        );
    }
}

fn main() {
    test_core_parse_and_enum_inject();
    test_macro_arith_cast_and_callable_index();
    test_shift_arith_and_zeroize_drop_subslice();
    #[cfg(feature = "taint")]
    {
        test_diverging_preconds();
        test_bound_closure_reachability_and_alias_provenance();
    }
    test_hygiene();
    println!("ex-ast-core self-tests: all groups passed.");
}
