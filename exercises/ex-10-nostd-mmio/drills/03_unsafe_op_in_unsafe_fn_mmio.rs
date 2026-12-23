//! تدريب 03 — قاعدة `unsafe_op_in_unsafe_fn` في غلاف `MMIO` بإصدار Rust 2024 (`E0133`).
//!
//! المهمة: في Rust 2024 لم يعد جسم الدالة `unsafe fn` يفتح كتلة `unsafe` ضمنيًا،
//! بل يجب حصر كل عملية غير آمنة (`read_volatile`/`write_volatile`) داخل كتلة `unsafe { ... }`
//! مرفقة بتعليق `// SAFETY:` واضح.
//! أصلح الدالتين أدناه مع الإبقاء على كونهما `unsafe fn` وتنفيذهما عبر `read_volatile`/`write_volatile`.

use core::ptr;

/// # Safety
/// يجب أن يكون `addr` مؤشرًا صالحًا ومحاذى للقراءة المتطايرة لـ `u32`.
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // خطأ مقصود تحت Rust 2024 + `-D warnings`: استدعاء عملية غير آمنة دون كتلة `unsafe {}`!
    ptr::read_volatile(addr)
}

/// # Safety
/// يجب أن يكون `addr` مؤشرًا صالحًا ومحاذى وحصريًا للكتابة المتطايرة لـ `u32`.
unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // خطأ مقصود تحت Rust 2024 + `-D warnings`: استدعاء عملية غير آمنة دون كتلة `unsafe {}`!
    ptr::write_volatile(addr, val);
}

fn main() {
    let mut reg: u32 = 0x0000_0001;
    let ptr: *mut u32 = &raw mut reg;
    // SAFETY: `ptr` يشير إلى متغير محلي مهيّأ ومحاذى وحصري طوال هذا النطاق.
    unsafe {
        let before = mmio_read_u32(ptr);
        mmio_write_u32(ptr, before | (1 << 2));
        assert_eq!(mmio_read_u32(ptr), 0b101);
    }
}
