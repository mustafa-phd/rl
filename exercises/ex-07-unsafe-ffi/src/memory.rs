//! تمارين درس 7.4: تهيئة الذاكرة غير المهيأة (`MaybeUninit<T>`) مع تنظيف `Drop` عند الانهيار،
//! وغلاف الملكية الآمن `OwnedBox<T>` حول `NonNull<T>` و `PhantomData<T>`.

use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ptr::NonNull;

/// هيّئ المخزن غير المهيأ `buf` في موضعه عنصرًا بعنصر باستدعاء `init(i)` بالترتيب `0..buf.len()`،
/// ثم أعد شريحة مهيأة `&mut [u32]` مرتبطة بعمر `buf`.
///
/// العقد المطلوب:
/// - يُستدعى `init(i)` بالترتيب `0..buf.len()` مرة واحدة لكل فهرس.
/// - يُكتب كل عنصر في خانته داخل `buf` ثم تُحوَّل الشريحة إلى `&mut [u32]` في موضعها دون نسخ أو تخصيص.
/// - يجب دعم الشريحة الفارغة (`buf.is_empty()`).
#[expect(unused_variables, unused_mut, reason = "غير مستخدم حتى إكمال التمرين")]
pub fn init_array(buf: &mut [MaybeUninit<u32>], mut init: impl FnMut(usize) -> u32) -> &mut [u32] {
    todo!("هيّئ الشريحة غير المهيأة في موضعها بالترتيب 0..buf.len() ثم أعد &mut [u32]")
}

/// هيّئ المخزن غير المهيأ `buf` في موضعه للنوع العام `T` (حتى للأنواع ذات `Drop` وغير `Copy` و `ZST`)
/// بأمان كامل ضد الانهيار (`Panic Safety`)، ثم أعد شريحة مهيأة `&mut [T]` مرتبطة بعمر `buf`.
///
/// العقد المطلوب:
/// - يُستدعى `init(i)` بالترتيب `0..buf.len()` مرة واحدة لكل فهرس.
/// - إذا أطلق `init(k)` ذعرًا (`panic!`)، يجب إسقاط العناصر المهيأة `0..k` فقط دون تسريب
///   ودون إسقاط أي خانة غير مهيأة `k..buf.len()`.
/// - عند اكتمال جميع الخانات، لا يجوز إسقاط أي عنصر قبل إرجاع `&mut [T]`.
#[expect(unused_variables, unused_mut, reason = "غير مستخدم حتى إكمال التمرين")]
pub fn try_init_array_panic_safe<T>(
    buf: &mut [MaybeUninit<T>],
    mut init: impl FnMut(usize) -> T,
) -> &mut [T] {
    todo!("هيّئ الشريحة العامة في موضعها بأمان ضد panic مع تنظيف البادئة المهيأة فقط")
}

/// غلاف ملكية آمن حول مؤشر `NonNull<T>` مخصَّص على الكومة، مع `PhantomData<T>` لإبلاغ `dropck`.
///
/// يغفل `OwnedBox<T>` تطبيق `Send`/`Sync` عمدًا فيبقى `!Send + !Sync` افتراضيًا.
pub struct OwnedBox<T> {
    #[expect(dead_code, reason = "غير مستخدم حتى إكمال التمرين")]
    ptr: NonNull<T>,
    _marker: PhantomData<T>,
}

impl<T> OwnedBox<T> {
    /// خصّص `value` على الكومة وتبنَّ ملكيتها داخل `OwnedBox<T>`.
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
    pub fn new(value: T) -> Self {
        let _ = PhantomData::<T>;
        todo!("خصّص القيمة على الكومة وغلّف مؤشرها بـ NonNull")
    }

    /// أعد مرجعًا مشتركًا `&T` إلى القيمة المملوكة.
    pub fn get(&self) -> &T {
        todo!("أعد مرجعًا مشتركًا إلى القيمة المملوكة")
    }

    /// أعد مرجعًا حصريًا قابلًا للتعديل `&mut T` إلى القيمة المملوكة.
    pub fn get_mut(&mut self) -> &mut T {
        todo!("أعد مرجعًا حصريًا إلى القيمة المملوكة")
    }
}

impl<T> Drop for OwnedBox<T> {
    fn drop(&mut self) {
        // مكسور عمدًا في المختبر: لا يحرّر الكومة ولا يُسقط القيمة الداخلية T بعد.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct DropTracker<'a> {
        drops: &'a Cell<usize>,
        log: Option<&'a RefCell<Vec<usize>>>,
        id: usize,
    }

    impl<'a> DropTracker<'a> {
        fn new(drops: &'a Cell<usize>, id: usize) -> Self {
            Self {
                drops,
                log: None,
                id,
            }
        }

        fn logged(drops: &'a Cell<usize>, log: &'a RefCell<Vec<usize>>, id: usize) -> Self {
            Self {
                drops,
                log: Some(log),
                id,
            }
        }
    }

    impl Drop for DropTracker<'_> {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
            if let Some(log) = self.log {
                log.borrow_mut().push(self.id);
            }
        }
    }

    struct ZstDrop<'a>(&'a Cell<usize>);
    impl Drop for ZstDrop<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn init_array_populates_all_elements() {
        let mut seen = Vec::new();
        let mut buf = [const { MaybeUninit::<u32>::uninit() }; 5];
        let squares = init_array(&mut buf, |i| {
            seen.push(i);
            (i * i) as u32
        });
        assert_eq!(seen, vec![0, 1, 2, 3, 4]);
        assert_eq!(squares, &[0, 1, 4, 9, 16]);

        let mut empty_buf: [MaybeUninit<u32>; 0] = [];
        let empty = init_array(&mut empty_buf, |_| 99);
        assert_eq!(empty, &[]);
    }

    #[test]
    fn try_init_array_panic_safe_initializes_non_copy_elements() {
        let drops = Cell::new(0usize);
        let mut buf = [const { MaybeUninit::<DropTracker<'_>>::uninit() }; 4];
        {
            let items = try_init_array_panic_safe(&mut buf, |i| DropTracker::new(&drops, i * 10));
            assert_eq!(
                items.iter().map(|t| t.id).collect::<Vec<_>>(),
                vec![0, 10, 20, 30]
            );
            assert_eq!(drops.get(), 0);
            // SAFETY: جميع خانات `items` مهيأة بالكامل ولن يُعاد الوصول إليها بعد الإسقاط.
            unsafe {
                std::ptr::drop_in_place(items);
            }
        }
        assert_eq!(
            drops.get(),
            4,
            "يجب إسقاط جميع العناصر الأربعة مرة واحدة عند التنظيف"
        );

        let mut empty_buf: [MaybeUninit<DropTracker<'_>>; 0] = [];
        let empty = try_init_array_panic_safe(&mut empty_buf, |_| unreachable!());
        assert!(empty.is_empty());

        let zst_drops = Cell::new(0usize);
        let mut zst_buf = [const { MaybeUninit::<ZstDrop<'_>>::uninit() }; 3];
        {
            let zst_items = try_init_array_panic_safe(&mut zst_buf, |_| ZstDrop(&zst_drops));
            assert_eq!(zst_items.len(), 3);
            assert_eq!(zst_drops.get(), 0);
            // SAFETY: جميع عناصر ZST مهيأة بالكامل ولن تُستخدم بعد الإسقاط.
            unsafe {
                std::ptr::drop_in_place(zst_items);
            }
        }
        assert_eq!(zst_drops.get(), 3, "يجب إسقاط عناصر ZST الثلاثة مرة واحدة");
    }

    #[test]
    fn try_init_array_panic_safe_drops_only_initialized_prefix_on_panic() {
        let zero_drops = Cell::new(0usize);
        let mut zero_buf = [const { MaybeUninit::<DropTracker<'_>>::uninit() }; 3];
        let fail_at_zero = catch_unwind(AssertUnwindSafe(|| {
            let _items = try_init_array_panic_safe(&mut zero_buf, |i| {
                assert!(i != 0, "انهيار متعمد عند العنصر 0");
                DropTracker::new(&zero_drops, i)
            });
        }));
        assert!(fail_at_zero.is_err());
        assert_eq!(zero_drops.get(), 0, "لا يجوز إسقاط أي خانة عند فشل العنصر 0");

        let drops = Cell::new(0usize);
        let dropped_ids = RefCell::new(Vec::new());
        let mut buf = [const { MaybeUninit::<DropTracker<'_>>::uninit() }; 5];
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _items = try_init_array_panic_safe(&mut buf, |i| {
                assert!(i != 2, "انهيار متعمد عند العنصر 2");
                DropTracker::logged(&drops, &dropped_ids, i)
            });
        }));
        assert!(result.is_err(), "يجب أن ينهار البناء عند الفهرس 2");
        assert_eq!(
            drops.get(),
            2,
            "يجب تنظيف العنصرين المهيأين (0 و 1) فقط دون تسريب ودون إسقاط الخانات غير المهيأة"
        );
        let mut ids = dropped_ids.into_inner();
        ids.sort_unstable();
        assert_eq!(ids, vec![0, 1]);
    }

    #[test]
    fn owned_box_reads_mutates_and_runs_drop_once() {
        let drops = Cell::new(0usize);
        {
            let mut boxed = OwnedBox::new((String::from("init"), DropTracker::new(&drops, 1)));
            assert_eq!(boxed.get().0, "init");
            boxed.get_mut().0.push_str("-mut");
            assert_eq!(boxed.get().0, "init-mut");
            assert_eq!(drops.get(), 0);
        }
        assert_eq!(drops.get(), 1, "يجب تشغيل Drop مرة واحدة بالضبط دون تسريب");

        let zst_drops = Cell::new(0usize);
        {
            let zst_box = OwnedBox::new(ZstDrop(&zst_drops));
            assert_eq!(zst_box.get().0.get(), 0);
        }
        assert_eq!(zst_drops.get(), 1, "يجب إسقاط ZST ذي Drop مرة واحدة بالضبط");
    }
}
