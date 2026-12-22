//! تمارين درس 7.4: تهيئة الذاكرة غير المهيأة (`MaybeUninit<T>`) مع تنظيف `Drop` عند الانهيار،
//! وغلاف الملكية الآمن `OwnedBox<T>` حول `NonNull<T>` و `PhantomData<T>`.

use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ptr::NonNull;

/// هيّئ مصفوفة `[u32; N]` عنصرًا بعنصر عبر `MaybeUninit` ثم حوّلها إلى مصفوفة مهيّأة.
///
/// تلميح: أنشئ `let mut arr = [MaybeUninit::<u32>::uninit(); N];`، اكتب كل عنصر عبر
/// `slot.write(init(i))`، ثم حوّلها عبر `arr.map(|slot| unsafe { slot.assume_init() })`.
#[allow(unused_variables, unused_mut)]
pub fn init_array<const N: usize>(mut init: impl FnMut(usize) -> u32) -> [u32; N] {
    let _ = MaybeUninit::<u32>::uninit();
    todo!("هيّئ عناصر المصفوفة بـ MaybeUninit ثم أعدها بأمان")
}

/// هيّئ مصفوفة عامة `[T; N]` (لأي نوع `T` حتى لو كان يملك `Drop` وغير `Copy`) بأمان كامل ضد
/// الانهيار (`Panic Safety`) دون تسريب الذاكرة أو إسقاط خانات غير مهيأة.
///
/// لماذا هذا التمرين أصعب من `init_array`؟
/// - `MaybeUninit<T>` لا يستدعي `Drop` تلقائيًا عند الخروج من النطاق؛ لذا لو نجحت تهيئة العناصر
///   `0..k` ثم وقع `panic!` أثناء `init(k)`، ستتسرّب العناصر الـ `k` المهيأة ما لم تكتب حارس
///   `Drop` محليًا (`struct InitGuard<'a, T, const N: usize>`) يتتبّع عدد العناصر المهيأة
///   ويستدعي `unsafe { slot.assume_init_drop(); }` على `0..self.initialized` فقط!
/// - بعد اكتمال جميع العناصر `N` بنجاح، عطّل الحارس (عبر `std::mem::forget(guard)` مثلًا)
///   ثم أعد `buf.map(|slot| unsafe { slot.assume_init() })`.
/// - استخدم `[const { MaybeUninit::uninit() }; N]` لتهيئة المصفوفة لأن `T` ليس `Copy`.
#[allow(unused_variables, unused_mut)]
pub fn try_init_array_panic_safe<T, const N: usize>(mut init: impl FnMut(usize) -> T) -> [T; N] {
    todo!(
        "هيّئ [const {{ MaybeUninit::uninit() }}; N] مع حارس Drop ينظّف العناصر المهيأة جزئيًا عند panic"
    )
}

/// غلاف ملكية آمن وبسيط حول مؤشر `NonNull<T>` مخصَّص على الكومة عبر `Box`.
///
/// شرح `PhantomData<T>`:
/// المؤشر الخام `NonNull<T>` لا يخبر مدقق الإسقاط (`dropck`) بأن هذا الهيكل **يملك** قيمة
/// من النوع `T` وسيشغّل `Drop` عليها لاحقًا؛ إضافة `_marker: PhantomData<T>` بصفر بايت
/// تُعلم المترجم بعلاقة الملكية الدقيقة وتفرض قواعد Drop Check السليمة.
///
/// ملاحظة تصميمية:
/// - لا يلزم إضافة `#[repr(transparent)]` على `OwnedBox<T>` ما لم يعبر حدود FFI.
/// - يغفل `OwnedBox<T>` هنا تطبيق `Send`/`Sync` عمدًا (فيبقى `!Send + !Sync` تلقائيًا
///   بسبب `NonNull<T>`) حتى تُثبت شروط التزامن وتُطبَّق يدويًا.
pub struct OwnedBox<T> {
    // أزل #[allow(dead_code)] بعد استخدام ptr في get/get_mut/Drop.
    #[allow(dead_code)]
    ptr: NonNull<T>,
    _marker: PhantomData<T>,
}

impl<T> OwnedBox<T> {
    /// خصّص `value` على الكومة عبر `Box::into_raw(Box::new(value))` وغلّفها بـ `NonNull`.
    #[allow(unused_variables)]
    pub fn new(value: T) -> Self {
        let _ = PhantomData::<T>;
        todo!("خصّص القيمة عبر Box::into_raw و NonNull::new_unchecked مع _marker: PhantomData")
    }

    /// أعد مرجعًا مشتركًا `&T` إلى القيمة المملوكة.
    pub fn get(&self) -> &T {
        todo!("أعد مرجعًا عبر unsafe {{ self.ptr.as_ref() }} مع تعليق SAFETY")
    }

    /// أعد مرجعًا قابلًا للتعديل `&mut T` إلى القيمة المملوكة.
    pub fn get_mut(&mut self) -> &mut T {
        todo!("أعد مرجعًا متغيرًا عبر unsafe {{ self.ptr.as_mut() }} مع تعليق SAFETY")
    }
}

impl<T> Drop for OwnedBox<T> {
    fn drop(&mut self) {
        // ثابت مكسور عمدًا: لا يحرّر الذاكرة ولا يستدعي Drop للقيمة T!
        // أصلحه باستعادة الملكية عبر:
        // unsafe { drop(Box::from_raw(self.ptr.as_ptr())); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct DropTracker<'a>(&'a Cell<usize>, usize);

    impl Drop for DropTracker<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn init_array_populates_all_elements() {
        let squares: [u32; 5] = init_array(|i| (i * i) as u32);
        assert_eq!(squares, [0, 1, 4, 9, 16]);

        let empty: [u32; 0] = init_array(|_| 99);
        assert_eq!(empty, []);
    }

    #[test]
    fn try_init_array_panic_safe_initializes_non_copy_elements() {
        let drops = Cell::new(0usize);
        {
            let items: [DropTracker<'_>; 4] =
                try_init_array_panic_safe(|i| DropTracker(&drops, i * 10));
            assert_eq!(
                items.iter().map(|t| t.1).collect::<Vec<_>>(),
                vec![0, 10, 20, 30]
            );
            assert_eq!(drops.get(), 0);
        }
        assert_eq!(
            drops.get(),
            4,
            "يجب إسقاط جميع العناصر الأربعة مرة واحدة عند الخروج"
        );
    }

    #[test]
    fn try_init_array_panic_safe_drops_only_initialized_prefix_on_panic() {
        let drops = Cell::new(0usize);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _items: [DropTracker<'_>; 5] = try_init_array_panic_safe(|i| {
                assert!(i != 2, "انهيار متعمد عند العنصر 2");
                DropTracker(&drops, i)
            });
        }));
        assert!(result.is_err(), "يجب أن ينهار البناء عند الفهرس 2");
        assert_eq!(
            drops.get(),
            2,
            "يجب تنظيف العنصرين المهيأين (0 و 1) فقط دون تسريب ودون إسقاط الخانات غير المهيأة"
        );
    }

    #[test]
    fn owned_box_reads_mutates_and_runs_drop_once() {
        let drops = Cell::new(0usize);
        {
            let mut boxed = OwnedBox::new((10u32, DropTracker(&drops, 1)));
            assert_eq!(boxed.get().0, 10);
            boxed.get_mut().0 = 42;
            assert_eq!(boxed.get().0, 42);
            assert_eq!(drops.get(), 0);
        }
        assert_eq!(drops.get(), 1, "يجب تشغيل Drop مرة واحدة بالضبط دون تسريب");
    }
}
