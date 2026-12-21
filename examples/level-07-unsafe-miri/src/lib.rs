//! أمثلة واختبارات عملية للمستوى 7: البرمجة منخفضة المستوى (`unsafe`) والتحقق بـ **Miri**.
//!
//! يغطّي هذا الصندوق الأنماط الأساسية في دروس المستوى 7 مع التحقق الصارم من خلوّها من السلوك
//! غير المعرّف (UB) وتسريب الذاكرة تحت `cargo +nightly miri test`:
//! - تهيئة المصفوفات عبر [`MaybeUninit`] مع حماية السقوط عند الـ `panic`.
//! - التخصيص اليدوي بـ `Layout` و `ptr::write` و `ptr::drop_in_place` عبر [`RawBox`].
//! - قواعد الترادف (`Stacked/Tree Borrows`) والتعديل الداخلي بـ [`UnsafeCell`] عبر [`MiniCell`]
//!   وتقسيم الشرائح بالمؤشرات الخام عبر [`split_at_mut_raw`].
//! - التحقق الآمن من حدود شرائح FFI ضد فيضان الأعداد عبر [`checked_ffi_slice`].
//!
//! > ملاحظة: لا يحتوي هذا الملف على `#[global_allocator]` ولا على استدعاءات `extern "C"` خارجية
//! > حتى تعمل اختبارات الوحدة بسلاسة كاملة تحت **Miri**. المخصّص المخصص معزول في المثال
//! > `examples/counting_allocator.rs`.

use std::alloc::{alloc, dealloc, handle_alloc_error, Layout};
use std::cell::UnsafeCell;
use std::marker::PhantomData;
use std::mem::{self, ManuallyDrop, MaybeUninit};
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use std::slice;

/// تهيئة مصفوفة ثابتة الطول `[T; N]` باستخدام [`MaybeUninit`] دون الحاجة لقيمة افتراضية (`Default`).
///
/// إذا حدث `panic!` داخل الدالة `f` أثناء تهيئة العنصر `k`، يتم إسقاط العناصر المهيّأة
/// `0..k` فقط عبر `ptr::drop_in_place` لمنع تسريب الذاكرة.
///
/// ```
/// let squares = level_07_unsafe_miri::init_array_with::<u32, 4>(|i| ((i + 1) * (i + 1)) as u32);
/// assert_eq!(squares, [1, 4, 9, 16]);
/// ```
pub fn init_array_with<T, const N: usize>(mut f: impl FnMut(usize) -> T) -> [T; N] {
    struct InitGuard<'a, T, const N: usize> {
        buf: &'a mut [MaybeUninit<T>; N],
        initialized: usize,
    }

    impl<T, const N: usize> Drop for InitGuard<'_, T, N> {
        fn drop(&mut self) {
            for slot in &mut self.buf[..self.initialized] {
                // SAFETY: جميع الخانات في `0..self.initialized` كُتبت قيمها بنجاح قبل وقوع الـ panic.
                unsafe { slot.assume_init_drop() };
            }
        }
    }

    let mut buf: [MaybeUninit<T>; N] = [const { MaybeUninit::uninit() }; N];
    let mut guard = InitGuard {
        buf: &mut buf,
        initialized: 0,
    };

    for i in 0..N {
        guard.buf[i].write(f(i));
        guard.initialized += 1;
    }

    // اكتملت التهيئة بنجاح؛ نلغي الحارس حتى لا يُسقط العناصر عند خروجه.
    mem::forget(guard);

    // SAFETY: جميع الخانات `0..N` تمت تهيئتها بالكامل في الحلقة أعلاه.
    buf.map(|slot| unsafe { slot.assume_init() })
}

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

/// خلية تعديل داخلي مصغّرة مبنية فوق [`UnsafeCell`] لتوضيح قواعد الترادف (`Aliasing`).
///
/// لأن `UnsafeCell<T>` لا يحقق `Sync`، تبقى هذه الخلية محصورة بخيط واحد ولا تمنح مراجع
/// `&T` أو `&mut T` متداخلة، بل تنقل القيم عبر `ptr::replace` ونسخ `Copy`.
///
/// ```
/// use level_07_unsafe_miri::MiniCell;
///
/// let cell = MiniCell::new(10u32);
/// assert_eq!(cell.get(), 10);
/// cell.set(42);
/// assert_eq!(cell.get(), 42);
/// ```
pub struct MiniCell<T> {
    inner: UnsafeCell<T>,
}

impl<T> MiniCell<T> {
    /// إنشاء خلية جديدة بقيمة ابتدائية.
    pub const fn new(value: T) -> Self {
        Self {
            inner: UnsafeCell::new(value),
        }
    }

    /// استبدال القيمة الداخلية وإرجاع القيمة القديمة دون إبقاء أي مرجع متداخل حيّ.
    pub fn replace(&self, value: T) -> T {
        // SAFETY: `MiniCell` غير `Sync` (خيط واحد فقط)، ولا توجد مراجع `&T` أو `&mut T`
        // حيّة تشير إلى الداخل أثناء تنفيذ `ptr::replace`.
        unsafe { ptr::replace(self.inner.get(), value) }
    }

    /// تعيين قيمة جديدة وإسقاط القيمة القديمة بعد إتمام الاستبدال بأمان.
    pub fn set(&self, value: T) {
        let old = self.replace(value);
        drop(old);
    }

    /// استهلاك الخلية واستعادة القيمة الداخلية دون `unsafe`.
    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }
}

impl<T: Copy> MiniCell<T> {
    /// قراءة نسخة من القيمة الداخلية للأنواع المحققة لـ `Copy`.
    pub fn get(&self) -> T {
        // SAFETY: `MiniCell` على خيط واحد فقط ولا توجد كتابة متزامنة على `self.inner.get()`.
        unsafe { *self.inner.get() }
    }

    /// تحديث القيمة الداخلية عبر دالة تحويل.
    pub fn update(&self, f: impl FnOnce(T) -> T) {
        let next = f(self.get());
        self.set(next);
    }
}

/// تقسيم شريحة قابلة للتعديل إلى شريحتين منفصلتين عبر المؤشرات الخام مع الحفاظ على
/// أصل المؤشر (`Provenance`) وقواعد `Stacked/Tree Borrows`.
///
/// ```
/// let mut data = [10, 20, 30, 40];
/// let (left, right) = level_07_unsafe_miri::split_at_mut_raw(&mut data, 2);
/// left[0] += 1;
/// right[1] += 2;
/// assert_eq!(data, [11, 20, 30, 42]);
/// ```
pub fn split_at_mut_raw<T>(slice: &mut [T], mid: usize) -> (&mut [T], &mut [T]) {
    let len = slice.len();
    assert!(
        mid <= len,
        "mid ({mid}) out of bounds for slice of length {len}"
    );

    let ptr = slice.as_mut_ptr();
    // SAFETY:
    // 1) `mid <= len` مضمونة بالتحقق أعلاه.
    // 2) كلتا الشريحتين مشتقتان من نفس المؤشر الخام `ptr` ولا تتقاطعان في الذاكرة:
    //    `[0, mid)` و `[mid, len)`.
    unsafe {
        (
            slice::from_raw_parts_mut(ptr, mid),
            slice::from_raw_parts_mut(ptr.add(mid), len - mid),
        )
    }
}

/// فحص حدود آمن لشريحة بايتات قبل تمريرها أو قراءتها عند حدود FFI.
///
/// يستخدم `checked_add` لمنع فيضان الحساب (`offset + len`) الذي قد يتجاوز فحص الطول.
///
/// ```
/// let packet = [0x10u8, 0x20, 0x30, 0x40];
/// assert_eq!(level_07_unsafe_miri::checked_ffi_slice(&packet, 1, 2), Some(&[0x20, 0x30][..]));
/// assert_eq!(level_07_unsafe_miri::checked_ffi_slice(&packet, usize::MAX, 1), None);
/// ```
pub fn checked_ffi_slice(buf: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    buf.get(offset..end)
}

/// النسخة القابلة للتعديل من [`checked_ffi_slice`] للكتابة الآمنة داخل شريحة فرعية محددة الحدود.
pub fn checked_ffi_slice_mut(buf: &mut [u8], offset: usize, len: usize) -> Option<&mut [u8]> {
    let end = offset.checked_add(len)?;
    buf.get_mut(offset..end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::rc::Rc;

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
    fn maybe_uninit_array_initializes_owned_values_without_leaks() {
        let drops = Rc::new(Cell::new(0));
        {
            let arr = init_array_with::<DropTracker, 4>(|i| DropTracker {
                drops: Rc::clone(&drops),
                id: i,
            });
            assert_eq!(arr[0].id, 0);
            assert_eq!(arr[3].id, 3);
            assert_eq!(drops.get(), 0);
        }
        assert_eq!(drops.get(), 4);
    }

    #[test]
    fn maybe_uninit_array_drops_partial_items_on_panic() {
        let drops = Rc::new(Cell::new(0));
        let drops_clone = Rc::clone(&drops);

        let result = catch_unwind(AssertUnwindSafe(move || {
            let _arr = init_array_with::<DropTracker, 5>(|i| {
                assert!(i < 3, "simulated panic during initialization");
                DropTracker {
                    drops: Rc::clone(&drops_clone),
                    id: i,
                }
            });
        }));

        assert!(result.is_err());
        // العناصر 0 و 1 و 2 فقط يجب أن تكون قد سقطت — لا تسريب ولا إسقاط لذاكرة غير مهيأة.
        assert_eq!(drops.get(), 3);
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
    fn mini_cell_interior_mutability_is_miri_sound() {
        let cell = MiniCell::new(5u64);
        assert_eq!(cell.get(), 5);
        cell.update(|v| v * 3);
        assert_eq!(cell.get(), 15);
        assert_eq!(cell.replace(100), 15);
        assert_eq!(cell.into_inner(), 100);

        let string_cell = MiniCell::new(String::from("first"));
        let prev = string_cell.replace(String::from("second"));
        assert_eq!(prev, "first");
        string_cell.set(String::from("third"));
        assert_eq!(string_cell.into_inner(), "third");
    }

    #[test]
    fn split_at_mut_raw_preserves_disjoint_provenance() {
        let mut values = [1, 2, 3, 4, 5];
        let (left, right) = split_at_mut_raw(&mut values, 2);
        left[0] = 10;
        right[2] = 50;
        assert_eq!(left, &[10, 2]);
        assert_eq!(right, &[3, 4, 50]);
        assert_eq!(values, [10, 2, 3, 4, 50]);

        // حالات حدية: التقسيم عند البداية والنهاية
        let (empty_l, full_r) = split_at_mut_raw(&mut values, 0);
        assert!(empty_l.is_empty());
        assert_eq!(full_r.len(), 5);

        let (full_l, empty_r) = split_at_mut_raw(&mut values, 5);
        assert_eq!(full_l.len(), 5);
        assert!(empty_r.is_empty());
    }

    #[test]
    fn checked_ffi_slice_rejects_overflow_and_oob() {
        let mut buf = [0xAAu8, 0xBB, 0xCC, 0xDD];
        assert_eq!(checked_ffi_slice(&buf, 1, 2), Some(&[0xBB, 0xCC][..]));
        assert_eq!(checked_ffi_slice(&buf, 4, 0), Some(&[][..]));
        assert_eq!(checked_ffi_slice(&buf, 3, 2), None);
        assert_eq!(checked_ffi_slice(&buf, usize::MAX, 1), None);

        let sub = checked_ffi_slice_mut(&mut buf, 1, 2).expect("valid mutable subslice");
        sub[0] = 0x11;
        sub[1] = 0x22;
        assert_eq!(buf, [0xAA, 0x11, 0x22, 0xDD]);
        assert_eq!(checked_ffi_slice_mut(&mut buf, usize::MAX, 2), None);
    }
}
