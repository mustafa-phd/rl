//! تدريب 01 — قاعدة `unsafe_op_in_unsafe_fn` في Rust 2024 (`E0133` / `-D warnings`).
//!
//! المهمة: في Rust 2024 لا يعمل جسم `unsafe fn` ككتلة `unsafe` ضمنية؛ احصر عمليات
//! المؤشرات الخام داخل كتلة `unsafe { ... }` صريحة مع تعليق `// SAFETY:` دون إزالة
//! توثيق `# Safety` أو تغيير توقيع الدالة أو التأكيدات.

/// # Safety
/// يجب أن يكون `ptr` مؤشرًا محاذًى وصالحًا للقراءة والكتابة لقيمة `u64` مهيّأة
/// دون أي مرجع متداخل نشط طوال الاستدعاء.
unsafe fn add_and_read(ptr: *mut u64, delta: u64) -> u64 {
    *ptr = (*ptr).wrapping_add(delta);
    *ptr
}

fn main() {
    let mut counter = 10u64;
    // SAFETY: `&raw mut counter` مؤشر صالح ومحاذٍ لقيمة `u64` مهيّأة بلا ترادف.
    let updated = unsafe { add_and_read(&raw mut counter, 32) };
    assert_eq!(updated, 42);
    assert_eq!(counter, 42);
}
