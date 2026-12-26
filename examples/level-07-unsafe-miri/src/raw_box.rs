use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::marker::PhantomData;
use std::mem::{self, ManuallyDrop};
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};

/// صندوق مخصّص يدويًا على الكومة (Heap) يوضّح `Layout` و `ptr::write` و `ptr::drop_in_place` و `dealloc`.
///
/// يتعامل بأمان مع الأنواع ذات الحجم الصفري (ZST) دون تمرير `Layout` بحجم 0 إلى `alloc`
/// (لأن تمرير حجم صفري إلى `alloc` يُعدّ سلوكًا غير معرّف).
///
/// ```
/// use level_07_unsafe_miri::RawBox;
///
/// let mut boxed = RawBox::new(String::from("miri-safe"));
/// boxed.push_str("!");
/// assert_eq!(boxed.as_str(), "miri-safe!");
/// assert_eq!(boxed.into_inner(), "miri-safe!");
/// ```
pub struct RawBox<T> {
    ptr: NonNull<T>,
    _marker: PhantomData<T>,
}

impl<T> RawBox<T> {
    /// تخصيص مساحة على الكومة وكتابة `value` عبر `ptr::write` دون تشغيل `Drop` على ذاكرة غير مهيأة.
    pub fn new(value: T) -> Self {
        if mem::size_of::<T>() == 0 {
            let ptr: NonNull<T> = NonNull::dangling();
            // SAFETY: النوع ذو حجم صفري (ZST) والمؤشر `dangling` محاذٍ وصالح للكتابة الصفرية.
            unsafe { ptr.as_ptr().write(value) };
            return Self {
                ptr,
                _marker: PhantomData,
            };
        }

        let layout = Layout::new::<T>();
        // SAFETY: تحققنا أعلاه أن `size_of::<T>() > 0`، و `Layout::new::<T>()` محاذٍ وصالح دائمًا.
        let raw = unsafe { alloc(layout) }.cast::<T>();
        let Some(ptr) = NonNull::new(raw) else {
            handle_alloc_error(layout);
        };

        // SAFETY: `ptr` غير فارغ ومخصّص حديثًا بمحاذاة `T`، ونستخدم `write` لتفادي إسقاط بايتات غير مهيأة.
        unsafe { ptr.as_ptr().write(value) };
        Self {
            ptr,
            _marker: PhantomData,
        }
    }

    /// استخراج القيمة الداخلية وتحرير ذاكرة الكومة دون إسقاط القيمة نفسها.
    pub fn into_inner(self) -> T {
        let this = ManuallyDrop::new(self);
        // SAFETY: `this.ptr` يشير إلى قيمة `T` مهيأة وصالحة، ولن يعمل `Drop` بفضل `ManuallyDrop`.
        let value = unsafe { this.ptr.as_ptr().read() };
        if mem::size_of::<T>() > 0 {
            let layout = Layout::new::<T>();
            // SAFETY: الذاكرة خُصّصت بنفس `Layout::new::<T>()` في `RawBox::new`.
            unsafe { dealloc(this.ptr.as_ptr().cast::<u8>(), layout) };
        }
        value
    }
}

impl<T> Deref for RawBox<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: `self.ptr` يشير إلى قيمة `T` مهيأة طوال عمر `RawBox`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> DerefMut for RawBox<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: لدينا مرجع حصري `&mut self`، و `self.ptr` يشير إلى قيمة `T` مهيأة.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> Drop for RawBox<T> {
    fn drop(&mut self) {
        struct DeallocGuard<T> {
            ptr: NonNull<T>,
        }

        impl<T> Drop for DeallocGuard<T> {
            fn drop(&mut self) {
                if mem::size_of::<T>() > 0 {
                    // SAFETY: الذاكرة خُصّصت بنفس `Layout::new::<T>()` في `RawBox::new`،
                    // وقد نُفّذ `ptr::drop_in_place` على القيمة قبل تشغيل هذا الحارس.
                    unsafe {
                        dealloc(self.ptr.as_ptr().cast::<u8>(), Layout::new::<T>());
                    }
                }
            }
        }

        let _guard = DeallocGuard { ptr: self.ptr };
        // SAFETY: `self.ptr` يشير إلى قيمة `T` مهيأة؛ الحارس `_guard` يضمن تحرير الكومة
        // حتى إذا أطلق `T::drop` ذعرًا (`panic!`) أثناء التفكيك (unwinding).
        unsafe {
            ptr::drop_in_place(self.ptr.as_ptr());
        }
    }
}

// SAFETY: `RawBox<T>` يملك القيمة `T` ملكية حصرية فريدة عبر `NonNull<T>` (لا ترادف ولا نسخ
// للمؤشر)، وتحرير الذاكرة في `Drop` يتم عبر المخصّص العام الآمن للخيوط (`dealloc`).
// وبما أن `T: Send`، فإن نقل `RawBox<T>` إلى خيط آخر وإسقاطه هناك آمن تمامًا وخالٍ من سباق البيانات.
unsafe impl<T: Send> Send for RawBox<T> {}

// SAFETY: المرجع المشترك `&RawBox<T>` لا يمنح إلا `&T` عبر `Deref` دون أي تعديل داخلي
// غير متزامن. وبما أن `T: Sync`، فإن مشاركة `&RawBox<T>` عبر عدة خيوط آمنة تمامًا.
unsafe impl<T: Sync> Sync for RawBox<T> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;
    use std::slice;

    struct DropTracker {
        drops: Rc<Cell<usize>>,
        id: usize,
    }

    impl Drop for DropTracker {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    #[test]
    fn raw_box_runs_drop_in_place_exactly_once() {
        let drops = Rc::new(Cell::new(0));
        {
            let mut boxed = RawBox::new(DropTracker {
                drops: Rc::clone(&drops),
                id: 7,
            });
            assert_eq!(boxed.id, 7);
            boxed.id = 99;
            assert_eq!(boxed.id, 99);
            assert_eq!(drops.get(), 0);
        }
        assert_eq!(drops.get(), 1);
    }

    #[test]
    fn raw_box_into_inner_transfers_ownership_cleanly() {
        let drops = Rc::new(Cell::new(0));
        let boxed = RawBox::new(DropTracker {
            drops: Rc::clone(&drops),
            id: 11,
        });
        let inner = boxed.into_inner();
        assert_eq!(inner.id, 11);
        assert_eq!(drops.get(), 0);
        drop(inner);
        assert_eq!(drops.get(), 1);
    }

    #[test]
    fn raw_box_handles_zero_sized_type_without_ub() {
        let boxed = RawBox::new(());
        let () = *boxed;
        assert_eq!(boxed.into_inner(), ());
    }

    #[test]
    fn raw_box_deallocates_when_inner_drop_panics() {
        struct PanicOnDrop {
            drops: Rc<Cell<usize>>,
            _payload: [u64; 4],
        }

        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                self.drops.set(self.drops.get() + 1);
                panic!("simulated panic in RawBox inner Drop");
            }
        }

        let drops = Rc::new(Cell::new(0));
        let drops_clone = Rc::clone(&drops);

        let result = catch_unwind(AssertUnwindSafe(move || {
            let boxed = RawBox::new(PanicOnDrop {
                drops: drops_clone,
                _payload: [1, 2, 3, 4],
            });
            drop(boxed);
        }));

        assert!(result.is_err());
        assert_eq!(drops.get(), 1);
    }

    #[test]
    fn raw_box_drops_zst_with_drop_impl_without_dealloc() {
        thread_local! {
            static ZST_DROPS: Cell<usize> = const { Cell::new(0) };
        }

        struct ZstDrop;

        impl Drop for ZstDrop {
            fn drop(&mut self) {
                ZST_DROPS.with(|count| count.set(count.get() + 1));
            }
        }

        assert_eq!(mem::size_of::<ZstDrop>(), 0);
        ZST_DROPS.with(|count| count.set(0));

        {
            let _boxed = RawBox::new(ZstDrop);
            assert_eq!(ZST_DROPS.with(Cell::get), 0);
        }

        assert_eq!(ZST_DROPS.with(Cell::get), 1);
    }

    #[test]
    fn raw_box_send_and_sync_across_threads() {
        use rl_test_utils::assert_send;
        fn assert_sync<T: Sync>() {}

        assert_send::<RawBox<String>>();
        assert_sync::<RawBox<String>>();
        assert_send::<RawBox<u32>>();
        assert_sync::<RawBox<u32>>();
        assert_send::<RawBox<()>>();
        assert_sync::<RawBox<()>>();

        // نقل ملكية RawBox<String> إلى خيط آخر وتعديله ثم استعادته وإسقاطه تحت Miri.
        let boxed = RawBox::new(String::from("cross-thread"));
        let handle = std::thread::spawn(move || {
            let mut moved = boxed;
            moved.push_str("-ok");
            moved
        });
        let returned = handle.join().expect("worker thread must not panic");
        assert_eq!(returned.as_str(), "cross-thread-ok");

        // مشاركة &RawBox<Vec<u32>> عبر خيوط متعددة عبر std::thread::scope للتحقق من Sync.
        let shared = RawBox::new(vec![10u32, 20, 30, 40]);
        let sum = std::thread::scope(|s| {
            let t1 = s.spawn(|| shared[0] + shared[1]);
            let t2 = s.spawn(|| shared[2] + shared[3]);
            t1.join().expect("t1 must not panic") + t2.join().expect("t2 must not panic")
        });
        assert_eq!(sum, 100);
    }

    #[test]
    fn nonnull_npo_covariance_and_dangling_are_miri_sound() {
        fn shrink_nonnull<'a>(p: NonNull<&'static str>) -> NonNull<&'a str> {
            p
        }

        assert_eq!(
            mem::size_of::<Option<NonNull<u64>>>(),
            mem::size_of::<*mut u64>()
        );
        assert!(NonNull::new(ptr::null_mut::<u64>()).is_none());

        let mut val = 10u64;
        let mut nn = NonNull::from(&mut val);
        // SAFETY: `nn` مشتق من `&mut val` الحيّ والمحاذى ولا توجد مراجع أخرى متداخلة.
        unsafe {
            *nn.as_mut() += 32;
        }
        assert_eq!(val, 42);

        let static_label: &'static str = "level-07";
        let nn_static = NonNull::from(&static_label);
        let narrowed: NonNull<&str> = shrink_nonnull(nn_static);
        // SAFETY: `static_label` حيّ ولا توجد كتابة متزامنة أثناء القراءة.
        assert_eq!(unsafe { *narrowed.as_ref() }, "level-07");

        let empty_ptr: NonNull<u32> = NonNull::dangling();
        // SAFETY: الطول 0، و `dangling()` غير صفري ومحاذٍ لـ `align_of::<u32>()`.
        let empty = unsafe { slice::from_raw_parts(empty_ptr.as_ptr(), 0) };
        assert!(empty.is_empty());

        let zst_ptr: NonNull<()> = NonNull::dangling();
        // SAFETY: `()` نوع صفري الحجم (`ZST`) والمؤشر محاذٍ وغير صفري.
        let () = unsafe { zst_ptr.as_ptr().read() };
    }
}
