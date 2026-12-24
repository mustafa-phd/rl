//! تدريب 02 — تخطيط ABI الثابت وقاعدة `unsafe_op_in_unsafe_fn` في Rust 2024 (`E0133`).
//!
//! المهمة: في إصدار Rust 2024 لا يعمل جسم الدالة غير الآمنة ككتلة غير آمنة ضمنية
//! وتُرفض العمليات غير المعزولة تحت `-D warnings`.
//! ثبّت تخطيط `AbiVtableHeader` ليتوافق مع C ABI واعزل قراءة المؤشر الخام صراحةً
//! بعد التحقق من أن المؤشر غير صفري ومُحاذًى.

#![crate_type = "lib"]

pub struct AbiVtableHeader {
    pub version: u8,
    pub drop_ptr: u64,
    pub align: u16,
}

/// # Safety
/// يجب أن يشير `ptr` إلى قيمة [`AbiVtableHeader`] صالحة ومُهيّأة ومُحاذاة للـ 8 بايت.
pub unsafe fn read_vtable_align(ptr: *const AbiVtableHeader) -> Option<u16> {
    if ptr.is_null() || !ptr.is_aligned() {
        return None;
    }
    let header = ptr.read();
    header.align.is_power_of_two().then_some(header.align)
}
