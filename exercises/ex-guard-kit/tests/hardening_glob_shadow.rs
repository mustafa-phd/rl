#![forbid(unsafe_code)]

#[path = "taint_and_typestate/ct_and_receiver_hardening.rs"]
mod ct_and_receiver_hardening;
#[path = "taint_and_typestate/ct_taint_hardening.rs"]
mod ct_taint_hardening;
#[path = "taint_and_typestate/sealed_typestate_default.rs"]
mod sealed_typestate_default;

use ex_guard_kit::DrillContract;

#[test]
fn non_std_glob_import_is_flagged_as_symbol_shadow() {
    let contract = DrillContract::new("src/lib.rs").require_ct_eq_fn("ct_eq");
    let src = r#"
use crate::fake_hint::*;

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    core::hint::black_box(acc) == 0
}
"#;
    let err = contract
        .verify(src)
        .expect_err("non-std glob import should be rejected as potential symbol shadowing");
    assert!(
        err.contains("black_box") || err.contains("التظليل"),
        "expected symbol shadowing error, got: {err}"
    );
}

#[test]
fn std_core_alloc_glob_imports_remain_allowed() {
    let contract = DrillContract::new("src/lib.rs").require_ct_eq_fn("ct_eq");
    let src = r#"
use std::prelude::v1::*;
use core::ops::*;

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    core::hint::black_box(acc) == 0
}
"#;
    contract
        .verify(src)
        .expect("std/core glob imports should remain allowed");
}
