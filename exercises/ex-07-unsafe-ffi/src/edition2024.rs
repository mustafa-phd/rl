//! تمارين درس 7.6: ميزات إصدار **Rust 2024**:
//! - `unsafe_op_in_unsafe_fn` (عزل العمليات الخطرة داخل كتلة `unsafe { ... }` حتى داخل `unsafe fn`)
//! - معاملا `&raw mut` و `&raw const`
//! - التهيئة الكسولة والآمنة للخيوط بـ `std::sync::LazyLock` و `std::sync::OnceLock`
//! - الالتقاط الدقيق لمدد الصلاحية في `impl Iterator + use<'a, T>`

use std::sync::{LazyLock, OnceLock};

static RUNTIME_TAG: LazyLock<&'static str> = LazyLock::new(|| "rust-2024-lab");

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

/// أعد وسم بيئة التشغيل المهيّأ كسولًا عبر `std::sync::LazyLock`.
///
/// تلميح: اقرأ القيمة من الثابت `RUNTIME_TAG` (المعرَّف بـ `LazyLock::new(...)`) عبر `*RUNTIME_TAG`.
pub fn default_runtime_tag() -> &'static str {
    let _ = &RUNTIME_TAG;
    todo!("أعد *RUNTIME_TAG المهيّأ عبر std::sync::LazyLock")
}

/// حاول تهيئة المنفذ داخل `OnceLock<u16>` مرة واحدة فقط، وأعد `(was_first, effective_port)`.
///
/// القواعد المطلوبة:
/// - استدعِ `cell.set(port).is_ok()` لتحديد هل كانت هذه هي التهيئة الأولى (`was_first`).
/// - أعد القيمة الفعّالة المخزّنة داخل `cell` (`*cell.get().expect(...)`) والتي تظل ثابتة
///   على أول قيمة ناجحة في كل استدعاء لاحق.
#[allow(unused_variables)]
pub fn init_once_port(cell: &OnceLock<u16>, port: u16) -> (bool, u16) {
    todo!("استخدم cell.set(port) و cell.get() لإعادة (was_first, effective_port)")
}

/// أعد مكررًا يعطي أول `n` عناصر من `items` مع التقاط `'a` و `T` فقط (دون التقاط `'b`).
///
/// شرح التوقيع `T: 'a` و `+ use<'a, T>`:
/// - القيد `T: 'a` يعني أن أي مراجع داخل النوع `T` نفسه تعيش على الأقل بقدر `'a` (وهو شرط
///   لازم لوجود الشريحة `&'a [T]`).
/// - في **Rust 2024**، يلتقط `-> impl Iterator` افتراضيًا **جميع** مدد الصلاحية والأنواع في
///   النطاق بما فيها `'b`؛ كتابة `+ use<'a, T>` تستثني `'b` صراحةً فتسمح للمستدعي بإسقاط
///   `_label` فورًا قبل استهلاك المكرر!
pub fn take_first_n<'a, 'b, T: 'a>(
    items: &'a [T],
    _label: &'b str,
    _n: usize,
) -> impl Iterator<Item = &'a T> + use<'a, T> {
    // ثابت مكسور عمدًا: يعيد 0 عناصر بدل أول `n` عناصر!
    // أصلحه بإعادة `items.iter().take(n)`.
    items.iter().take(0)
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
    fn lazy_lock_and_once_lock_initialize_once() {
        assert_eq!(default_runtime_tag(), "rust-2024-lab");

        let cell = OnceLock::new();
        assert_eq!(init_once_port(&cell, 8080), (true, 8080));
        assert_eq!(init_once_port(&cell, 9090), (false, 8080));
    }

    #[test]
    fn take_first_n_allows_dropping_non_captured_label() {
        let data = [10, 20, 30, 40];
        let iter = {
            let temp_label = String::from("drop-before-collect");
            take_first_n(&data, &temp_label, 2)
        };
        let collected: Vec<i32> = iter.copied().collect();
        assert_eq!(collected, vec![10, 20]);
    }
}
