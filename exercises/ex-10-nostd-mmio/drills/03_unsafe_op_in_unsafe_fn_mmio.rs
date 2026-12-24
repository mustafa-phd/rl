//! تدريب 03 — قاعدة `unsafe_op_in_unsafe_fn` في غلاف `MMIO` بإصدار Rust 2024 (`E0133`).
//!
//! المهمة: في Rust 2024 لم يعد جسم الدالة غير الآمنة يفتح نطاقًا غير آمن ضمنيًا،
//! بل يجب عزل العمليات المتطايرة صراحةً مع تعليق `// SAFETY:` واضح.
//! أصلح الدالتين أدناه مع الإبقاء على كونهما `pub unsafe fn` وتنفيذهما عبر `core::ptr::read_volatile`/`core::ptr::write_volatile`.

#![crate_type = "lib"]

use core::ptr;

/// # Safety
/// يجب أن يكون `addr` مؤشرًا صالحًا ومحاذى للقراءة المتطايرة لـ `u32`.
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    ptr::read_volatile(addr)
}

/// # Safety
/// يجب أن يكون `addr` مؤشرًا صالحًا ومحاذى وحصريًا للكتابة المتطايرة لـ `u32`.
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    ptr::write_volatile(addr, val);
}
