//! تمارين درس 7.6: قواعد `unsafe` و FFI والمتانة في إصدار **Rust 2024**:
//! - `unsafe_op_in_unsafe_fn`
//! - معاملا `&raw mut` و `&raw const`
//! - قاعدة `static_mut_refs`
//! - `#[unsafe(no_mangle)]` و `unsafe extern "C"` مع `safe fn`

use std::ffi::c_int;

static mut RAW_LAB_COUNTER: u64 = 0;

/// بدّل القيمتين المشار إليهما بـ `a` و `b` مع الالتزام بقاعدة `unsafe_op_in_unsafe_fn`.
///
/// العقد المطلوب:
/// - يجب أن تدعم الدالة حالة تساوي المؤشرين (`a == b`) دون UB تحت Miri.
/// - احصر كل عملية خطرة داخل كتلة `unsafe { ... }` صريحة مع تعليق `// SAFETY:`.
///
/// # Safety
/// يجب أن يكون كل من `a` و `b` مؤشرًا صالحًا ومحاذًى للقراءة والكتابة لقيمة مهيأة من النوع `T`.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub unsafe fn swap_with_raw_ptrs<T>(a: *mut T, b: *mut T) {
    todo!("نفّذ التبديل بالمؤشرات الخام داخل كتلة unsafe صريحة")
}

/// أضف `delta` إلى `value` عبر مؤشر خام مشتق بـ `&raw mut` ثم اقرأ النتيجة عبر `&raw const`
/// دون تداخل عمري المؤشرين عبر الكتابة تحت Miri.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub fn increment_via_raw_mut(value: &mut u64, delta: u64) -> u64 {
    todo!("حدّث القيمة ثم اقرأها بمؤشرات خام متتابعة دون ترادف")
}

/// أضف `delta` بالجمع الملتفّ (`wrapping`) إلى العداد العالمي `RAW_LAB_COUNTER` عبر مؤشرات خام
/// (`&raw mut` / `&raw const`) دون إنشاء أي مرجع `&` أو `&mut` لـ `static mut`.
///
/// # Safety
/// يجب استدعاء هذه الدالة بشكل متسلسل (دون تزامن من خيوط أخرى) ودون وجود أي مرجع أو مؤشر
/// آخر نشط يشير إلى `RAW_LAB_COUNTER` طوال الاستدعاء.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub unsafe fn bump_static_mut_counter(delta: u64) -> u64 {
    let _ = &raw const RAW_LAB_COUNTER;
    todo!("حدّث العداد العالمي بـ wrapping ثم اقرأه عبر مؤشرات خام")
}

/// دالة مُصدَّرة عبر C ABI بسمة `#[unsafe(no_mangle)]` ومُعلنة كـ `safe fn` داخل `unsafe extern "C"`.
///
/// العقد المطلوب:
/// أعد ضعف `x` بالضرب الملتفّ حتى تبقى الدالة كليّة (`Total`) بلا فيضان غير معرّف أو `panic!`.
#[unsafe(no_mangle)]
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub extern "C" fn rl_ed2024_double_wrapping(x: c_int) -> c_int {
    // قيمة حارسة مكسورة عمدًا لتفادي SIGABRT الناتج عن panic داخل extern "C".
    0
}

mod ffi_bindings {
    use std::ffi::c_int;

    unsafe extern "C" {
        pub(super) safe fn rl_ed2024_double_wrapping(x: c_int) -> c_int;
    }
}

/// استدعِ الرمز المُصدَّر `rl_ed2024_double_wrapping` عبر تصريح `safe fn` داخل `unsafe extern "C"`.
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

        // التبديل الذاتي (a == b) يجب أن يكون آمنًا تمامًا تحت Miri (بخلاف copy_nonoverlapping).
        let p = &raw mut a;
        // SAFETY: `p` مؤشر صالح ومحاذٍ لقيمة `String` مهيأة.
        unsafe {
            swap_with_raw_ptrs(p, p);
        }
        assert_eq!(a, "right");
    }

    #[test]
    fn increment_via_raw_mut_updates_and_reads_value() {
        let mut total = 10u64;
        assert_eq!(increment_via_raw_mut(&mut total, 0), 10);
        assert_eq!(increment_via_raw_mut(&mut total, 5), 15);
        assert_eq!(increment_via_raw_mut(&mut total, 27), 42);
        assert_eq!(total, 42);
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
            let wrapped = bump_static_mut_counter(u64::MAX);
            assert_eq!(wrapped, 6);
        }
    }

    #[test]
    fn double_via_safe_extern_c_wraps_without_ub() {
        assert_eq!(double_via_safe_extern_c(0), 0);
        assert_eq!(double_via_safe_extern_c(21), 42);
        assert_eq!(double_via_safe_extern_c(-9), -18);
        assert_eq!(
            double_via_safe_extern_c(c_int::MAX),
            c_int::MAX.wrapping_mul(2)
        );
        assert_eq!(
            double_via_safe_extern_c(c_int::MIN),
            c_int::MIN.wrapping_mul(2)
        );
    }
}
