//! الاختبارات الذاتية الأساسية والنظافة البنيوية لحزمة `ex-ast-core` (`harness = false`).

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

fn main() {
    test_core_parse_and_enum_inject();
    #[cfg(feature = "taint")]
    test_diverging_preconds();
    test_hygiene();
    println!("ex-ast-core self-tests: all groups passed.");
}
