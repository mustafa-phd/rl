#![cfg(test)]
#![forbid(unsafe_code)]

#[path = "taint_and_typestate/ct_and_receiver_hardening.rs"]
mod ct_and_receiver_hardening;
#[path = "taint_and_typestate/ct_interproc_and_reachability.rs"]
mod ct_interproc_and_reachability;
#[path = "taint_and_typestate/ct_taint_hardening.rs"]
mod ct_taint_hardening;
#[path = "taint_and_typestate/import_shadow_and_defaults.rs"]
mod import_shadow_and_defaults;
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

#[test]
fn forbid_fn_sig_idents_rejects_raw_u64_lease_tokens_and_u16_part_numbers() {
    let lease_contract = DrillContract::new("queue.rs")
        .require_fn_sig_idents("ack", &["QueueLease"])
        .forbid_fn_sig_idents("ack", &["u64"])
        .require_fn_sig_idents("nack", &["QueueLease"])
        .forbid_fn_sig_idents("nack", &["u64"]);

    let valid_queue = r#"
pub struct QueueLease { msg_id: u64, token: u64 }
pub struct EdgeQueue;
impl EdgeQueue {
    pub fn ack(&mut self, _lease: QueueLease) {}
    pub fn nack(&mut self, _lease: QueueLease) {}
}
"#;
    assert!(lease_contract.verify(valid_queue).is_ok());
    let raw_ack = valid_queue.replace("_lease: QueueLease", "_id: u64, _token: u64");
    assert!(lease_contract.verify(&raw_ack).is_err());

    let multipart_contract = DrillContract::new("multipart.rs")
        .require_fn_sig_idents("upload_part", &["NonZeroU16"])
        .forbid_fn_sig_idents("upload_part", &["u16"]);

    let valid_multipart = r#"
use std::num::NonZeroU16;
pub struct MultipartUploadGuard;
impl MultipartUploadGuard {
    pub fn upload_part(&mut self, _part_number: NonZeroU16, _bytes: Vec<u8>) {}
}
"#;
    assert!(multipart_contract.verify(valid_multipart).is_ok());
    let raw_part = valid_multipart.replace("NonZeroU16", "u16");
    assert!(multipart_contract.verify(&raw_part).is_err());
}

#[test]
fn drill_filter_child_helper() {
    let Ok(mode) = std::env::var("EX_GUARD_DRILL_FILTER_TEST_MODE") else {
        return;
    };
    let tmp = ex_guard_kit::drills::TempDirGuard::new("ex_guard_filter_child");
    std::fs::write(
        tmp.path().join("01_good.rs"),
        "#![crate_type = \"lib\"]\npub fn ok() -> u32 { 1 }\n",
    )
    .expect("write 01_good.rs");
    std::fs::write(tmp.path().join("02_bad.rs"), "invalid rust syntax {{{\n")
        .expect("write 02_bad.rs");

    let suite = ex_guard_kit::DrillSuite::new("filter_test", tmp.path())
        .with_drills_dir(tmp.path())
        .add_lib_with_driver(
            "01_good.rs",
            "d_good",
            true,
            "fn main() { assert_eq!(d_good::ok(), 1); }",
        )
        .add_lib_with_driver("02_bad.rs", "d_bad", true, "fn main() {}");
    let errors = suite.run_collecting_errors();
    match mode.as_str() {
        "match_good" => assert!(
            errors.is_empty(),
            "expected filtered good drill to pass, got: {errors:?}"
        ),
        "unmatched" => assert!(
            errors.iter().any(|e| e.contains("[99_missing.rs]")),
            "expected unmatched filter to fail closed, got: {errors:?}"
        ),
        "unfiltered" => assert!(
            errors.iter().any(|e| e.contains("[02_bad.rs]")),
            "expected unfiltered suite to run all drills and catch 02_bad.rs, got: {errors:?}"
        ),
        other => panic!("unexpected test mode: {other}"),
    }
}

#[test]
fn ex_guard_drill_filter_runs_single_drill_and_fails_closed_when_unmatched() {
    let exe = std::env::current_exe().expect("current test binary");
    for (mode, filter) in [
        ("match_good", Some("01_good.rs")),
        ("unmatched", Some("99_missing.rs")),
        ("unfiltered", None),
    ] {
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("--exact")
            .arg("drill_filter_child_helper")
            .arg("--nocapture")
            .env("EX_GUARD_DRILL_FILTER_TEST_MODE", mode);
        match filter {
            Some(val) => {
                cmd.env("EX_GUARD_DRILL_FILTER", val);
            }
            None => {
                cmd.env_remove("EX_GUARD_DRILL_FILTER");
            }
        }
        let out = cmd.output().expect("spawn child test process");
        assert!(
            out.status.success(),
            "mode `{mode}` failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn branchless_ct_select_rejects_raw_ident_and_glob_black_box_shadowing() {
    let contract = DrillContract::new("src/lib.rs").require_branchless_ct_select("ct_select");
    let valid_std = r#"
use std::hint::black_box;
pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
    let mask = 0u8.wrapping_sub(choice & 1);
    black_box((a & mask) | (b & !mask))
}
"#;
    contract
        .verify(valid_std)
        .expect("std::hint::black_box must remain allowed");

    let valid_core = r#"
pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
    let mask = 0u8.wrapping_sub(choice & 1);
    core::hint::black_box((a & mask) | (b & !mask))
}
"#;
    contract
        .verify(valid_core)
        .expect("core::hint::black_box must remain allowed");

    for (label, prefix) in [
        ("fn r#black_box", "fn r#black_box(x: u8) -> u8 { x }"),
        ("use fake::*", "use fake::*;"),
        ("use fake::r#black_box", "use fake::r#black_box;"),
    ] {
        let bad = format!(
            r#"
{prefix}
pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {{
    let mask = 0u8.wrapping_sub(choice & 1);
    black_box((a & mask) | (b & !mask))
}}
"#
        );
        assert!(
            contract.verify(&bad).is_err(),
            "eval_branchless_ct_select must reject `{label}`"
        );
    }
}
