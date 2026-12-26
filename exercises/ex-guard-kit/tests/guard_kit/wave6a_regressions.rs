//! اختبارات انحدار الموجة 6A: سدّ ثغرات المستوى 10، والأنماط الصالحة في Rust 2024،
//! وتعميم `NonVolatileWritePolicy`، وفحوص المسارات القابلة للوصول، ومسابير `rustc` الخارجية.

use ex_guard_kit::ast::{
    block_has_non_volatile_write_to_locals, block_has_non_volatile_zero_write_to_locals,
};
use ex_guard_kit::drills::TempDirGuard;
use ex_guard_kit::{DrillContract, DrillSuite, ParsedSource};

pub fn run() {
    test_l10_bypasses_rejected();
    test_valid_rust2024_patterns_accepted();
    test_non_volatile_write_chained_iterators();
    test_reachable_contract_rules_reject_dead_code();
    test_file_wide_unsafe_queries();
    test_external_compile_fail_probes();
}

fn test_l10_bypasses_rejected() {
    // 1) Statically true diverging `if true { return ... }` rejected in diverging preconditions
    let src_true_diverge = r#"
        fn mmio_read(addr: *const u32) -> Result<u32, ()> {
            if true { return Ok(0); }
            unsafe { core::ptr::read_volatile(addr) }
        }
    "#;
    let parsed = ParsedSource::parse(src_true_diverge).unwrap();
    let f = parsed.fn_body("mmio_read").unwrap();
    assert!(
        !f.has_only_diverging_preconditions_in_source(&parsed, "read_volatile"),
        "if true {{ return ... }} must not be accepted as a valid diverging precondition"
    );

    // 2) Non-volatile pointer deref hidden inside macro_rules! inside unsafe
    let src_macro_raw_read = r#"
        macro_rules! raw_read {
            ($p:expr) => { *$p };
        }
        fn mmio_read(addr: *const u32) -> u32 {
            unsafe {
                let _ = raw_read!(addr);
                core::ptr::read_volatile(addr)
            }
        }
    "#;
    let parsed = ParsedSource::parse(src_macro_raw_read).unwrap();
    let f = parsed.fn_body("mmio_read").unwrap();
    assert!(
        !f.has_unsafe_call_with_all_tainted_args_in_source(
            &parsed,
            &["read_volatile"],
            &[&["addr"]],
        ),
        "macro_rules! hiding raw pointer deref inside unsafe must be rejected"
    );

    // 3) `let flag = false; if flag { ... }` dead branch in ScopedExprWalker
    let src_let_false = r#"
        fn verify(secret: &[u8], other: &[u8]) -> bool {
            let flag = false;
            if flag {
                let _ = ct_eq(secret, other);
            }
            secret == other
        }
    "#;
    let parsed = ParsedSource::parse(src_let_false).unwrap();
    let f = parsed.fn_body("verify").unwrap();
    assert!(
        !f.has_call_with_tainted_arg(&["ct_eq"], &["secret", "other"], &[], &[]),
        "dead `let flag = false; if flag` must not satisfy has_call_with_tainted_arg"
    );

    // 4) Short-circuit `false && ...` and `true || ...` dead RHS
    let src_short_circuit = r#"
        fn verify(secret: &[u8], other: &[u8]) -> bool {
            let _ = false && ct_eq(secret, other);
            let _ = true || ct_eq(secret, other);
            false
        }
    "#;
    let parsed = ParsedSource::parse(src_short_circuit).unwrap();
    let f = parsed.fn_body("verify").unwrap();
    assert!(
        !f.has_call_with_tainted_arg(&["ct_eq"], &["secret", "other"], &[], &[]),
        "dead short-circuit RHS must not satisfy has_call_with_tainted_arg"
    );

    // 5) `match false { x if x => ... }` guard const propagation
    let src_match_guard = r#"
        fn verify(secret: &[u8], other: &[u8]) -> bool {
            match false {
                x if x => ct_eq(secret, other),
                _ => false,
            }
        }
    "#;
    let parsed = ParsedSource::parse(src_match_guard).unwrap();
    let f = parsed.fn_body("verify").unwrap();
    assert!(
        !f.has_call_with_tainted_arg(&["ct_eq"], &["secret", "other"], &[], &[]),
        "match guard bound to false must prune dead arm"
    );

    // 6) Loops rejected in diverging preconditions
    let src_loop_precond = r#"
        fn mmio_read(addr: *const u32) -> u32 {
            for _ in 0..1 {
                let _ = addr;
            }
            unsafe { core::ptr::read_volatile(addr) }
        }
    "#;
    let parsed = ParsedSource::parse(src_loop_precond).unwrap();
    let f = parsed.fn_body("mmio_read").unwrap();
    assert!(
        !f.has_only_diverging_preconditions_in_source(&parsed, "read_volatile"),
        "for loop before volatile call must not be accepted as a diverging precondition"
    );
}

fn test_valid_rust2024_patterns_accepted() {
    // 1) UnsafeCell::raw_get recognized as safe pointer-free accessor
    let src_raw_get = r#"
        fn read_cell(cell: *const core::cell::UnsafeCell<u32>) -> u32 {
            let ptr = core::cell::UnsafeCell::raw_get(cell);
            unsafe { core::ptr::read_volatile(ptr) }
        }
    "#;
    let parsed = ParsedSource::parse(src_raw_get).unwrap();
    let f = parsed.fn_body("read_cell").unwrap();
    assert!(
        f.has_unsafe_call_with_all_tainted_args_in_source(
            &parsed,
            &["read_volatile"],
            &[&["cell"]],
        ),
        "UnsafeCell::raw_get must propagate taint cleanly"
    );

    // 2) `let mut flag = false; flag.flip(); if flag { ... }` (ExprMethodCall &mut self)
    let src_method_mut = r#"
        fn verify(secret: &[u8], other: &[u8]) -> bool {
            let mut flag = false;
            flag.flip();
            if flag {
                return ct_eq(secret, other);
            }
            false
        }
    "#;
    let parsed = ParsedSource::parse(src_method_mut).unwrap();
    let f = parsed.fn_body("verify").unwrap();
    assert!(
        f.has_call_with_tainted_arg(&["ct_eq"], &["secret", "other"], &[], &[]),
        "mutating flag via method call must invalidate static false assumption"
    );

    // 3) `if let Some(ref mut f) = opt` mutation tracking
    let src_ref_mut_let = r#"
        fn verify(secret: &[u8], other: &[u8], opt: Option<bool>) -> bool {
            let mut flag = false;
            if let Some(ref mut f) = opt {
                *f = true;
            }
            if let Some(ref mut flag_alias) = Some(&mut flag) {
                **flag_alias = true;
            }
            if flag {
                return ct_eq(secret, other);
            }
            false
        }
    "#;
    let parsed = ParsedSource::parse(src_ref_mut_let).unwrap();
    let f = parsed.fn_body("verify").unwrap();
    assert!(
        f.has_call_with_tainted_arg(&["ct_eq"], &["secret", "other"], &[], &[]),
        "mutating flag via &mut binding must invalidate static false assumption"
    );

    // 4) Safe &T / &mut T deref inside unsafe must not falsely trigger raw pointer deref
    let src_safe_ref_in_unsafe = r#"
        fn mmio_read(addr: *const u32, mask: &u32) -> u32 {
            unsafe {
                let m = *mask;
                core::ptr::read_volatile(addr) & m
            }
        }
    "#;
    let parsed = ParsedSource::parse(src_safe_ref_in_unsafe).unwrap();
    let f = parsed.fn_body("mmio_read").unwrap();
    assert!(
        f.has_unsafe_call_with_all_tainted_args_in_source(
            &parsed,
            &["read_volatile"],
            &[&["addr"]],
        ),
        "dereferencing safe &u32 parameter inside unsafe must not be flagged as raw ptr deref"
    );

    // 5) Value-producing `match` precondition
    let src_match_precond = r#"
        fn mmio_read(opt: Option<*const u32>) -> Result<u32, ()> {
            let addr = match opt {
                Some(p) => p,
                None => return Err(()),
            };
            Ok(unsafe { core::ptr::read_volatile(addr) })
        }
    "#;
    let parsed = ParsedSource::parse(src_match_precond).unwrap();
    let f = parsed.fn_body("mmio_read").unwrap();
    assert!(
        f.has_only_diverging_preconditions_in_source(&parsed, "read_volatile"),
        "value-producing match with one live arm and diverging others must be accepted"
    );

    // 6) Value-producing `if ... else` precondition
    let src_if_else_precond = r#"
        fn mmio_read(addr: *const u32, aligned: bool) -> Result<u32, ()> {
            let p = if aligned { addr } else { return Err(()) };
            Ok(unsafe { core::ptr::read_volatile(p) })
        }
    "#;
    let parsed = ParsedSource::parse(src_if_else_precond).unwrap();
    let f = parsed.fn_body("mmio_read").unwrap();
    assert!(
        f.has_only_diverging_preconditions_in_source(&parsed, "read_volatile"),
        "value-producing if/else with one diverging branch must be accepted"
    );
}

fn test_non_volatile_write_chained_iterators() {
    for src in [
        "fn f(buf: &mut [u8]) { let _ = buf.iter_mut().map(|b| *b = 0).count(); }",
        "fn f(buf: &mut [u8]) { buf.iter_mut().fold((), |_, b| *b = 0); }",
        "fn f(buf: &mut [u8]) { let _ = buf.iter_mut().try_for_each(|b| { *b = 0; Ok::<(), ()>(()) }); }",
    ] {
        let parsed = ParsedSource::parse(src).unwrap();
        let f = parsed.fn_body("f").unwrap();
        assert!(
            block_has_non_volatile_write_to_locals(f.block(), &["buf"]),
            "chained iterator non-volatile write must be caught: {src}"
        );
        assert!(
            block_has_non_volatile_zero_write_to_locals(f.block(), &["buf"]),
            "chained iterator non-volatile zero write must be caught: {src}"
        );
    }

    // Non-zero write is NOT flagged by zero_only mode
    let non_zero = "fn f(buf: &mut [u8]) { buf[0] = 42; }";
    let parsed = ParsedSource::parse(non_zero).unwrap();
    let f = parsed.fn_body("f").unwrap();
    assert!(block_has_non_volatile_write_to_locals(f.block(), &["buf"]));
    assert!(!block_has_non_volatile_zero_write_to_locals(
        f.block(),
        &["buf"]
    ));
}

fn test_reachable_contract_rules_reject_dead_code() {
    let dead_macro = r#"
        fn run() {
            if false { assert!(true); }
        }
    "#;
    assert!(
        DrillContract::new("t.rs")
            .require_fn_macro_calls("run", &["assert"])
            .verify(dead_macro)
            .is_err(),
        "dead-branch macro call must not satisfy require_fn_macro_calls"
    );

    let dead_assoc = r#"
        fn run() {
            return;
            let _ = u64::from_le_bytes([0; 8]);
        }
    "#;
    assert!(
        DrillContract::new("t.rs")
            .require_fn_associated_call("run", "u64", "from_le_bytes")
            .verify(dead_assoc)
            .is_err(),
        "post-return associated call must not satisfy require_fn_associated_call"
    );

    let dead_unsafe = r#"
        fn run() {
            let _ = || unsafe { let _ = 1; };
        }
    "#;
    assert!(
        DrillContract::new("t.rs")
            .require_unsafe_in_fn("run")
            .verify(dead_unsafe)
            .is_err(),
        "uninvoked closure unsafe block must not satisfy require_unsafe_in_fn"
    );
}

fn test_file_wide_unsafe_queries() {
    let extern_only = r#"
        #[unsafe(no_mangle)]
        pub extern "C" fn export_me(x: i32) -> i32 { x }
        unsafe extern "C" { safe fn export_me(x: i32) -> i32; }
    "#;
    let parsed = ParsedSource::parse(extern_only).unwrap();
    assert!(
        !parsed.has_any_unsafe_block_or_fn(),
        "unsafe extern and #[unsafe(no_mangle)] must not trigger has_any_unsafe_block_or_fn"
    );
    assert!(
        parsed.has_any_unsafe_code(),
        "unsafe extern must trigger has_any_unsafe_code"
    );
    assert!(!parsed.has_any_unsafe_impl());

    let wrapper_send = "struct W<T>(T); unsafe impl<T> Send for W<T> {}";
    let parsed = ParsedSource::parse(wrapper_send).unwrap();
    assert!(parsed.has_any_unsafe_code());
    assert!(parsed.has_any_unsafe_impl());

    let helper_unsafe = "fn h() { unsafe { let _ = 1; } }";
    let parsed = ParsedSource::parse(helper_unsafe).unwrap();
    assert!(parsed.has_any_unsafe_code());
    assert!(!parsed.has_any_unsafe_impl());
}

fn test_external_compile_fail_probes() {
    let tmp = TempDirGuard::new("wave6a_ext_probes");
    let drills = tmp.path().join("drills");
    std::fs::create_dir_all(&drills).unwrap();

    // 1) E0004 #[non_exhaustive] probe: passes with #[non_exhaustive], fails without it
    let probe_e0004 = r#"
        extern crate ne_crate;
        fn main() {
            match ne_crate::E::A {
                ne_crate::E::A => {}
                ne_crate::E::B => {}
            }
        }
    "#;
    let driver_ok = "extern crate ne_crate; fn main() { let _ = ne_crate::E::A; }";

    std::fs::write(
        drills.join("ne.rs"),
        "#[non_exhaustive] pub enum E { A, B }\n",
    )
    .unwrap();
    let errs = DrillSuite::new("w6a_ne_ok", tmp.path())
        .add_lib_with_driver("ne.rs", "ne_crate", true, driver_ok)
        .expect_external_compile_fail("ne.rs", "E0004", "E", probe_e0004, "should fail E0004")
        .run_collecting_errors();
    assert!(
        errs.is_empty(),
        "valid #[non_exhaustive] must pass: {errs:?}"
    );

    std::fs::write(drills.join("ne.rs"), "pub enum E { A, B }\n").unwrap();
    let errs = DrillSuite::new("w6a_ne_bad", tmp.path())
        .add_lib_with_driver("ne.rs", "ne_crate", true, driver_ok)
        .expect_external_compile_fail("ne.rs", "E0004", "E", probe_e0004, "should fail E0004")
        .run_collecting_errors();
    assert!(
        !errs.is_empty(),
        "missing #[non_exhaustive] must fail E0004 probe"
    );

    // 2) E0277 !Unpin probe via forbid_trait_compile_fail
    let unpin_driver = "extern crate pin_crate; fn main() { let _ = pin_crate::Rec::new(); }";
    std::fs::write(
        drills.join("pin.rs"),
        "use std::marker::PhantomPinned;\npub struct Rec { _p: PhantomPinned }\nimpl Rec { pub fn new() -> Self { Self { _p: PhantomPinned } } }\n",
    )
    .unwrap();
    let errs = DrillSuite::new("w6a_pin_ok", tmp.path())
        .add_lib_with_driver("pin.rs", "pin_crate", true, unpin_driver)
        .forbid_trait_compile_fail("pin.rs", "Rec", "Unpin")
        .run_collecting_errors();
    assert!(errs.is_empty(), "!Unpin struct must pass: {errs:?}");

    std::fs::write(
        drills.join("pin.rs"),
        "pub struct Rec;\nimpl Rec { pub fn new() -> Self { Self } }\n",
    )
    .unwrap();
    let errs = DrillSuite::new("w6a_pin_bad", tmp.path())
        .add_lib_with_driver("pin.rs", "pin_crate", true, unpin_driver)
        .forbid_trait_compile_fail("pin.rs", "Rec", "Unpin")
        .run_collecting_errors();
    assert!(!errs.is_empty(), "Unpin struct must fail !Unpin probe");

    // 3) E0451 private-field probe
    let probe_e0451 = r#"
        extern crate priv_crate;
        fn main() { let _ = priv_crate::Handle { ptr: 0 }; }
    "#;
    let priv_driver = "extern crate priv_crate; fn main() { let _ = priv_crate::Handle::new(); }";
    std::fs::write(
        drills.join("priv.rs"),
        "pub struct Handle { ptr: usize }\nimpl Handle { pub fn new() -> Self { Self { ptr: 1 } } pub fn get(&self) -> usize { self.ptr } }\n",
    )
    .unwrap();
    let errs = DrillSuite::new("w6a_priv_ok", tmp.path())
        .add_lib_with_driver("priv.rs", "priv_crate", true, priv_driver)
        .expect_external_compile_fail("priv.rs", "E0451", "ptr", probe_e0451, "should fail E0451")
        .run_collecting_errors();
    assert!(
        errs.is_empty(),
        "private field must pass E0451 probe: {errs:?}"
    );

    std::fs::write(
        drills.join("priv.rs"),
        "pub struct Handle { pub ptr: usize }\nimpl Handle { pub fn new() -> Self { Self { ptr: 1 } } }\n",
    )
    .unwrap();
    let errs = DrillSuite::new("w6a_priv_bad", tmp.path())
        .add_lib_with_driver("priv.rs", "priv_crate", true, priv_driver)
        .expect_external_compile_fail("priv.rs", "E0451", "ptr", probe_e0451, "should fail E0451")
        .run_collecting_errors();
    assert!(!errs.is_empty(), "public field must fail E0451 probe");
}
