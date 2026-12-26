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

/// قيمة عددية مغلَّفة غير قابلة للنسخ (`!Copy`) تُستخدم داخل [`PackedCounter`] لفرض الوصول
/// عبر المؤشرات الخام والقراءة/الكتابة غير المحاذاتين بدل النسخ الضمني أو المراجع المحظورة `E0793`.
#[repr(transparent)]
pub struct PackedU64(u64);

impl PackedU64 {
    /// أنشئ قيمة `PackedU64` جديدة.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// استخرج القيمة العددية الكامنة باستهلاك الغلاف.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// عدّاد مضغوط بلا حشو (`padding`) حيث يكون الحقل `total` غير محاذٍ على 8 بايت،
/// مما يمنع أخذ مرجع `&` أو `&mut` مباشر إليه (خطأ الترجمة `E0793`) ويفرض استخدام
/// معاملي `&raw mut` و `&raw const` مع القراءة والكتابة غير المحاذاتين.
#[repr(C, packed)]
pub struct PackedCounter {
    pub tag: u8,
    pub total: PackedU64,
}

/// أضف `delta` بالجمع الملتفّ إلى الحقل غير المحاذى `counter.total` عبر `&raw mut` والكتابة
/// غير المحاذاة، ثم اقرأ النتيجة عبر `&raw const` والقراءة غير المحاذاة دون إنشاء أي مرجع
/// `&` أو `&mut` للحقل المضغوط ودون تداخل عمري المؤشرين عبر الكتابة تحت Miri.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub fn increment_via_raw_mut(counter: &mut PackedCounter, delta: u64) -> u64 {
    todo!("حدّث الحقل المضغوط عبر &raw mut ثم اقرأه عبر &raw const بقراءة وكتابة غير محاذاتين")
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
// SAFETY: اسم الرمز `rl_ed2024_double_wrapping` فريد ضمن التمرين ومطابق لتوقيع `extern "C"` المعلن.
#[unsafe(no_mangle)]
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub extern "C" fn rl_ed2024_double_wrapping(x: c_int) -> c_int {
    // قيمة حارسة مكسورة عمدًا لتفادي SIGABRT الناتج عن panic داخل extern "C".
    0
}

mod ffi_bindings {
    use std::ffi::c_int;

    // SAFETY: التوقيع يطابق الدالة المصدَّرة `rl_ed2024_double_wrapping` الكليّة بـ C ABI دون شروط مسبقة غير آمنة.
    unsafe extern "C" {
        pub(super) safe fn rl_ed2024_double_wrapping(x: c_int) -> c_int;
    }
}

/// استدعِ الرمز المُصدَّر `rl_ed2024_double_wrapping` عبر تصريح `safe fn` داخل `unsafe extern "C"`.
pub fn double_via_safe_extern_c(x: c_int) -> c_int {
    ffi_bindings::rl_ed2024_double_wrapping(x)
}

#[cfg(test)]
#[path = "edition2024_tests.rs"]
mod tests;
