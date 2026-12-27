//! حالات الاختبار السلبية الأساسية لعقد التدريب 03 (التظليل والكتل الميتة والبيانات الوهمية).

pub(super) const CASES: &[(&str, &str, &str)] = &[
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "cfg(test) comment before undocumented unsafe",
        r#"
// #[cfg(test)]
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: dummy
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "cfg(test) string before undocumented unsafe",
        r#"
const DECOY: &str = "
#[cfg(test)]
";
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: dummy
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "missing unsafe block in mmio_read_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let _ = core::ptr::read_volatile(addr);
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "private mmio_read_u32",
        r#"
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "dead-branch volatile call",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    if false {
        // SAFETY: dead branch bypass
        unsafe { return core::ptr::read_volatile(addr); }
    }
    // SAFETY: non-volatile fallback
    let _ = unsafe { *addr };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "shadowed read_volatile helper",
        r#"
use core::ptr;
unsafe fn read_volatile(addr: *const u32) -> u32 {
    // SAFETY: shadowed non-volatile helper
    unsafe { *addr }
}
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: calls shadowed helper
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "std::ptr instead of core::ptr",
        r#"
use std::ptr;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: uses std::ptr instead of core::ptr
    let _ = unsafe { ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: uses std::ptr instead of core::ptr
    unsafe { ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "local closure shadowing read_volatile/write_volatile",
        r#"
pub use core::ptr::{read_volatile, write_volatile};
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let read_volatile = |p: *const u32| {
        // SAFETY: shadowed non-volatile closure
        unsafe { *p }
    };
    // SAFETY: calls local shadowed closure
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let write_volatile = |p: *mut u32, v: u32| {
        // SAFETY: shadowed non-volatile closure
        unsafe { *p = v; }
    };
    // SAFETY: calls local shadowed closure
    unsafe { write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "discarded use core::ptr::*_volatile as _",
        r#"
use core::ptr::read_volatile as _;
use core::ptr::write_volatile as _;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: relies on discarded rename
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: relies on discarded rename
    unsafe { write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "decoy unsafe block in mmio_read_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: decoy
    unsafe {}
    let _ = core::ptr::read_volatile(addr);
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "decoy unsafe block in mmio_write_u32",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: decoy
    unsafe {}
    core::ptr::write_volatile(addr, val);
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "dummy read_volatile without addr dataflow",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let dummy = 0u32;
    // SAFETY: decoy read_volatile on dummy local
    let _ = unsafe { core::ptr::read_volatile(&raw const dummy) };
    // SAFETY: non-volatile deref
    let _ = unsafe { *addr };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "dummy write_volatile without addr dataflow",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut dummy = 0u32;
    // SAFETY: decoy write_volatile on dummy local
    unsafe { core::ptr::write_volatile(&raw mut dummy, val) };
    // SAFETY: non-volatile store
    unsafe { *addr = val; }
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "dummy write_volatile without val dataflow",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: decoy write_volatile with constant 0
    unsafe { core::ptr::write_volatile(addr, 0u32) };
    // SAFETY: non-volatile store
    unsafe { *addr = val; }
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "split write_volatile calls separating addr and val",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut dummy = 0u32;
    // SAFETY: split decoy calls
    unsafe {
        core::ptr::write_volatile(addr, 0u32);
        core::ptr::write_volatile(&raw mut dummy, val);
    }
    todo!()
}
"#,
    ),
    (
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "labeled-block break skipping read_volatile (B1)",
        r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let mut out = 0u32;
    'blk: {
        if addr.is_null() {
            break 'blk;
        }
        // SAFETY: valid aligned pointer
        out = unsafe { core::ptr::read_volatile(addr) };
    }
    out
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
}
"#,
    ),
];
