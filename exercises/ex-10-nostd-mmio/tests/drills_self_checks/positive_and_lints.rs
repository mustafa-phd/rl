//! اختبارات قبول الأنماط الاصطلاحية الصالحة ورفض كتم التحذيرات في تدريبات `ex-10-nostd-mmio`.

use super::drill_04_typestate::DRILL04_SANDBOX_FRAGMENT;
use crate::drill_contract;

const DRILL03_LINE_SAFETY_FRAGMENT: &str = r#"
#![crate_type = "lib"]
pub unsafe fn mmio_read_u32(reg_ptr: *const u32,) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(reg_ptr) };
    todo!()
}
pub unsafe fn mmio_write_u32(reg_ptr: *mut u32, value: u32,) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(reg_ptr, value) };
    todo!()
}
"#;

const DRILL03_VALID_PATTERNS: &[(&str, &str)] = &[
    ("line SAFETY comment", DRILL03_LINE_SAFETY_FRAGMENT),
    (
        "block SAFETY comment",
        r#"
#![crate_type = "lib"]
use core::ptr;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    /* SAFETY: caller guarantees valid aligned pointer */
    let _ = unsafe { ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    /* SAFETY: caller guarantees exclusive valid aligned pointer */
    unsafe { ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "pointer methods",
        r#"
#![crate_type = "lib"]
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { addr.read_volatile() };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { addr.write_volatile(val) };
    todo!()
}
"#,
    ),
    (
        "glob core::ptr::* import",
        r#"
#![crate_type = "lib"]
use core::ptr::*;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "aliased core::ptr as p import",
        r#"
#![crate_type = "lib"]
use core::ptr as p;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { p::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { p::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "NonNull::read_volatile and NonNull::write_volatile (FR1)",
        r#"
#![crate_type = "lib"]
use core::ptr::NonNull;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid non-null aligned pointer
    let _ = unsafe { NonNull::read_volatile(NonNull::new_unchecked(addr.cast_mut())) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive non-null aligned pointer
    unsafe { NonNull::write_volatile(NonNull::new_unchecked(addr), val) };
    todo!()
}
"#,
    ),
];

fn assert_drill01_positive() {
    let drill01_contract = drill_contract("01_nostd_core_not_std.rs");
    for (label, fragment) in [
        (
            "use core::fmt::{self, Write}",
            r#"
#![no_std]
use core::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> fmt::Result { todo!() }
}
pub fn format_boot_tag(_out: &mut TinyLog, _cpu_id: u8) -> fmt::Result {
    todo!()
}
"#,
        ),
        (
            "qualified core::fmt::Result",
            r#"
#![no_std]
pub struct TinyLog;
impl core::fmt::Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> core::fmt::Result { todo!() }
}
pub fn format_boot_tag(_out: &mut TinyLog, _cpu_id: u8) -> core::fmt::Result {
    todo!()
}
"#,
        ),
        (
            "idiomatic renamed params and Result import",
            r#"
#![no_std]
use core::fmt::{Result, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _msg: &str) -> Result { todo!() }
}
pub fn format_boot_tag(_dst: &mut TinyLog, _core_id: u8,) -> Result {
    todo!()
}
"#,
        ),
    ] {
        assert!(
            drill01_contract.verify(fragment).is_ok(),
            "يجب قبول التدريب 01 ({label})"
        );
    }
}

fn assert_drill02_positive() {
    let drill02_attr_fragment = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub const extern "C" fn xdp_status_code(_pass: bool,) -> u32 {
    todo!()
}
"#;
    assert!(
        drill_contract("02_rust2024_unsafe_attr.rs")
            .verify(drill02_attr_fragment)
            .is_ok(),
        "يجب قبول التدريب 02 مع `const` وإعادة تسمية المعامل والفاصلة الختامية"
    );
}

fn assert_drill03_positive_and_lints() {
    let drill03_contract = drill_contract("03_unsafe_op_in_unsafe_fn_mmio.rs");
    for &(label, fragment) in DRILL03_VALID_PATTERNS {
        assert!(
            drill03_contract.verify(fragment).is_ok(),
            "يجب قبول التدريب 03 بالنمط الصالح ({label})"
        );
    }

    for lint_bypass in [
        format!("#![allow(warnings)]\n{DRILL03_LINE_SAFETY_FRAGMENT}"),
        format!("#![expect(warnings)]\n{DRILL03_LINE_SAFETY_FRAGMENT}"),
        format!("#![allow(rust_2024_compatibility)]\n{DRILL03_LINE_SAFETY_FRAGMENT}"),
        format!("#![expect(rust_2024_compatibility)]\n{DRILL03_LINE_SAFETY_FRAGMENT}"),
        format!("#[allow(warnings)]\n{DRILL03_LINE_SAFETY_FRAGMENT}"),
    ] {
        assert!(
            drill03_contract.verify(&lint_bypass).is_err(),
            "يجب رفض كتم تحذيرات التدريب 03 عبر: {lint_bypass}"
        );
    }
}

fn assert_drill04_positive() {
    assert!(
        drill_contract("04_sealed_sandbox_typestate.rs")
            .verify(DRILL04_SANDBOX_FRAGMENT)
            .is_ok(),
        "يجب قبول التدريب 04 مع `#[must_use = \"...\"]` والتغليف الصحيح وتوقيعات Rust الاصطلاحية"
    );
}

fn assert_drill05_positive() {
    let drill05_contract = drill_contract("05_xdp_slice_lifetime_escape.rs");
    for (label, fragment) in [
        (
            "elided lifetime",
            "pub fn extract_l3_header(_pkt: &[u8]) -> Option<&[u8]> { todo!() }",
        ),
        (
            "explicit lifetime",
            "pub fn extract_l3_header<'a>(_pkt: &'a [u8]) -> Option<&'a [u8]> { todo!() }",
        ),
        (
            "const fn with fully-qualified Option",
            "pub const fn extract_l3_header(_frame: &[u8],) -> core::option::Option<&[u8]> { todo!() }",
        ),
    ] {
        assert!(
            drill05_contract.verify(fragment).is_ok(),
            "يجب قبول التدريب 05 ({label})"
        );
    }
}

pub(super) fn run_all() {
    assert_drill01_positive();
    assert_drill02_positive();
    assert_drill03_positive_and_lints();
    assert_drill04_positive();
    assert_drill05_positive();
}
