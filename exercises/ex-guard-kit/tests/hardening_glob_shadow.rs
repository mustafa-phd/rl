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
