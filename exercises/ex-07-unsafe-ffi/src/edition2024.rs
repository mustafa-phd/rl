//! تمارين درس 7.6: قواعد `unsafe` و FFI والمتانة في إصدار **Rust 2024**:
//! - `unsafe_op_in_unsafe_fn` (عزل العمليات الخطرة داخل كتلة `unsafe { ... }` حتى داخل `unsafe fn`)
//! - معاملا `&raw mut` و `&raw const`
//! - قاعدة `static_mut_refs` (الوصول إلى `static mut` عبر `&raw mut`/`&raw const` دون مراجع `&`/`&mut`)
//! - سمة الرابط الخطرة `#[unsafe(no_mangle)]` وكتلة `unsafe extern "C"` مع `safe fn`

use std::ffi::c_int;

static mut RAW_LAB_COUNTER: u64 = 0;

/// بدّل القيمتين المشار إليهما بـ `a` و `b` باستخدام `std::ptr::swap` داخل كتلة `unsafe` صريحة.
///
/// قاعدة Rust 2024 (`unsafe_op_in_unsafe_fn`):
/// حتى داخل `unsafe fn`، يُحذّر المترجم (ويفشل تحت `-D warnings`) من أي عملية خطرة غير محاطة
/// بكتلة `unsafe { ... }` داخلية صريحة مع تعليق `// SAFETY:`.
///
/// # Safety
/// يجب أن يكون كل من `a` و `b` مؤشرًا صالحًا ومحاذًى للقراءة والكتابة لقيمة مهيأة من النوع `T`.
#[allow(unused_variables)]
pub unsafe fn swap_with_raw_ptrs<T>(a: *mut T, b: *mut T) {
    todo!("استدعِ std::ptr::swap(a, b) داخل كتلة unsafe {{ ... }} صريحة مع تعليق SAFETY")
}

/// أضف `delta` إلى `value` عبر مؤشر خام مشتق بـ `&raw mut` ثم اقرأ النتيجة عبر `&raw const`.
///
/// شرح الصيغة `&raw mut *value` و `&raw const *value`:
/// معاملان أصيلان في Rust 2024 يشتقّان `*mut u64` و `*const u64` مباشرةً دون الحاجة إلى
/// ماكرو `addr_of_mut!` أو التحويل `as *mut _`.
/// تلميح: نفّذ إعادة استعارة خام متتابعة (أكمل الكتابة عبر `&raw mut *value` قبل اشتقاق `&raw const *value`):
/// `let write_ptr: *mut u64 = &raw mut *value; unsafe { *write_ptr += delta; } let read_ptr: *const u64 = &raw const *value; unsafe { *read_ptr }`.
/// ملاحظة ترادف (Miri): لا يجوز تداخل عمري `write_ptr` و `read_ptr` عبر عملية الكتابة (بأي ترتيب
/// للاشتقاق)، لأن تداخل المؤشرين الخام المشتقّين من `*value` يُبطل أحدهما ويُحدث سلوكًا غير معرّف (UB)
/// تحت نموذجَي `Stacked Borrows` و `Tree Borrows` في Miri.
#[allow(unused_variables)]
pub fn increment_via_raw_mut(value: &mut u64, delta: u64) -> u64 {
    todo!("أكمل الكتابة عبر &raw mut *value (+= delta) أولًا، ثم اشتق &raw const *value واقرأ القيمة")
}

/// أضف `delta` إلى العداد العالمي `RAW_LAB_COUNTER` (`static mut`) عبر `&raw mut` ثم اقرأه عبر `&raw const`.
///
/// قاعدة Rust 2024 (`static_mut_refs`):
/// يرفض المترجم افتراضيًا إنشاء `&RAW_LAB_COUNTER` أو `&mut RAW_LAB_COUNTER` لأن المراجع
/// إلى `static mut` تفرض وعد تفرد عالمي (`noalias`) يسهل خرقه؛ لذا نستخدم المؤشرات الخام
/// `&raw mut RAW_LAB_COUNTER` و `&raw const RAW_LAB_COUNTER` داخل كتلة `unsafe { ... }` صريحة.
///
/// تلميح: أكمل التحديث عبر `let write_ptr: *mut u64 = &raw mut RAW_LAB_COUNTER;`
/// (`*write_ptr = (*write_ptr).wrapping_add(delta);`) قبل اشتقاق `let read_ptr: *const u64 = &raw const RAW_LAB_COUNTER;`
/// وقراءة `*read_ptr` حتى لا يتداخل عمرا المؤشرين الخام عبر الكتابة تحت Miri.
///
/// # Safety
/// يجب استدعاء هذه الدالة بشكل متسلسل (دون تزامن من خيوط أخرى) ودون وجود أي مرجع أو مؤشر
/// آخر نشط يشير إلى `RAW_LAB_COUNTER` طوال الاستدعاء.
#[allow(unused_variables)]
pub unsafe fn bump_static_mut_counter(delta: u64) -> u64 {
    let _ = &raw const RAW_LAB_COUNTER;
    todo!(
        "حدّث RAW_LAB_COUNTER عبر &raw mut (بـ wrapping_add) ثم اقرأه عبر &raw const داخل كتلة unsafe صريحة"
    )
}

/// دالة مُصدَّرة عبر C ABI باستخدام سمة الرابط الخطرة في Rust 2024 (`#[unsafe(no_mangle)]`).
///
/// القاعدة المطلوبة:
/// أعد `x.wrapping_mul(2)` لتبقى الدالة كليّة (`Total`) على جميع قيم `c_int` دون فيضان غير
/// معرّف أو تفريغ `panic!` عبر حدود C ABI، مما يتيح إعلانها كـ `safe fn` داخل `unsafe extern "C"`.
///
/// ملاحظة: البادئة `rl_ed2024_` تمنع تصادم رموز الرابط (`Symbol Collision`) في مساحات العمل.
#[unsafe(no_mangle)]
#[allow(unused_variables)]
pub extern "C" fn rl_ed2024_double_wrapping(x: c_int) -> c_int {
    // ثابت مكسور عمدًا (بدل `todo!()` لأن `panic!` داخل `extern "C"` يُجهض العملية بـ SIGABRT):
    // أصلحه بإعادة `x.wrapping_mul(2)`.
    0
}

mod ffi_bindings {
    use std::ffi::c_int;

    // في Rust 2024: كتلة `extern` نفسها تتطلب `unsafe` لتوثيق صحة تواقيع ABI عند المصدر،
    // وتسمح بوسم الدوال الكليّة بـ `safe fn` حتى تُستدعى دون كتلة `unsafe` في موقع الاستدعاء.
    unsafe extern "C" {
        pub(super) safe fn rl_ed2024_double_wrapping(x: c_int) -> c_int;
    }
}

/// استدعِ الرمز المُصدَّر `rl_ed2024_double_wrapping` عبر تصريح `safe fn` داخل `unsafe extern "C"`.
///
/// لاحظ أن الاستدعاء هنا آمن تمامًا دون كتلة `unsafe` لأن `rl_ed2024_double_wrapping` مُعلنة
/// كـ `safe fn` داخل كتلة `unsafe extern "C"` وكليّة على جميع قيم `c_int`.
pub fn double_via_safe_extern_c(x: c_int) -> c_int {
    ffi_bindings::rl_ed2024_double_wrapping(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_with_raw_ptrs_exchanges_values() {
        let mut a = String::from("left");
        let mut b = String::from("right");
        // SAFETY: `&raw mut a` و `&raw mut b` مؤشران صالحان ومحاذَيان لقيمتين مهيأتين متباعدتين.
        unsafe {
            swap_with_raw_ptrs(&raw mut a, &raw mut b);
        }
        assert_eq!(a, "right");
        assert_eq!(b, "left");
    }

    #[test]
    fn increment_via_raw_mut_updates_and_reads_value() {
        let mut total = 10u64;
        let updated = increment_via_raw_mut(&mut total, 5);
        assert_eq!(updated, 15);
        assert_eq!(total, 15);
    }

    #[test]
    fn bump_static_mut_counter_uses_raw_ptrs_without_refs() {
        // SAFETY: هذا هو الاختبار الوحيد الذي يصل إلى `RAW_LAB_COUNTER`، لذا يظل الوصول
        // متسلسلًا وخاليًا من سباق البيانات حتى عند تشغيل اختبارات Cargo بالتوازي أو تحت Miri.
        unsafe {
            let first = bump_static_mut_counter(3);
            let second = bump_static_mut_counter(4);
            assert_eq!(first, 3);
            assert_eq!(second, 7);
        }
    }

    #[test]
    fn double_via_safe_extern_c_wraps_without_ub() {
        assert_eq!(double_via_safe_extern_c(21), 42);
        assert_eq!(double_via_safe_extern_c(-9), -18);
        assert_eq!(
            double_via_safe_extern_c(c_int::MAX),
            c_int::MAX.wrapping_mul(2)
        );
    }
}
