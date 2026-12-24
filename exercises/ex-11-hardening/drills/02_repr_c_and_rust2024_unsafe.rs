//! تدريب 02 — تخطيط ABI بـ `#[repr(C)]` وقاعدة `unsafe_op_in_unsafe_fn` في Rust 2024 (`E0133`).
//!
//! المهمة: في إصدار Rust 2024 تُعدّ أي عملية `unsafe` داخل `unsafe fn` دون كتلة `unsafe { ... }`
//! صريحة تحذيرًا (`unsafe_op_in_unsafe_fn`) يُرفض تحت `-D warnings`.
//! ثبّت تخطيط `AbiVtableHeader` بـ `#[repr(C)]` واحصر قراءة المؤشر الخام داخل كتلة `unsafe` صريحة
//! بعد التحقق من أن المؤشر غير صفري ومُحاذًى.

struct AbiVtableHeader {
    version: u8,
    drop_ptr: u64,
    align: u16,
}

/// # Safety
/// يجب أن يشير `ptr` إلى قيمة [`AbiVtableHeader`] صالحة ومُهيّأة ومُحاذاة للـ 8 بايت.
unsafe fn read_vtable_align(ptr: *const AbiVtableHeader) -> Option<u16> {
    if ptr.is_null() || !ptr.is_aligned() {
        return None;
    }
    // خطأ مقصود في Rust 2024 (`unsafe_op_in_unsafe_fn`): عملية غير آمنة بلا كتلة `unsafe {}` صريحة!
    let header = ptr.read();
    header.align.is_power_of_two().then_some(header.align)
}

fn main() {
    assert_eq!(std::mem::offset_of!(AbiVtableHeader, version), 0);
    assert_eq!(std::mem::offset_of!(AbiVtableHeader, drop_ptr), 8);
    assert_eq!(std::mem::offset_of!(AbiVtableHeader, align), 16);
    assert_eq!(std::mem::size_of::<AbiVtableHeader>(), 24);

    let hdr = AbiVtableHeader {
        version: 1,
        drop_ptr: 0x1000,
        align: 8,
    };
    assert_eq!((hdr.version, hdr.drop_ptr), (1, 0x1000));
    // SAFETY: `&raw const hdr` يشير إلى قيمة محلية صالحة ومُهيّأة ومُحاذاة لـ `AbiVtableHeader`.
    let align = unsafe { read_vtable_align(&raw const hdr) };
    assert_eq!(align, Some(8));
    // SAFETY: الدالة `read_vtable_align` تفحص `ptr.is_null()` وتُرجع `None` بأمان للمؤشر الصفري.
    assert_eq!(unsafe { read_vtable_align(std::ptr::null()) }, None);
}
