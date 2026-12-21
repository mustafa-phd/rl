//! أمثلة واختبارات عملية للمستوى 7: البرمجة منخفضة المستوى (`unsafe`) والتحقق بـ **Miri**.
//!
//! يغطّي هذا الصندوق الأنماط الأساسية في دروس المستوى 7 مع التحقق الصارم من خلوّها من السلوك
//! غير المعرّف (UB) وتسريب الذاكرة تحت `cargo +nightly miri test`:
//! - تهيئة المصفوفات عبر [`MaybeUninit`] مع حماية السقوط عند الـ `panic`.
//! - التخصيص اليدوي بـ `Layout` و `ptr::write` و `ptr::drop_in_place` عبر [`RawBox`].
//! - قواعد الترادف (`Stacked/Tree Borrows`) والتعديل الداخلي بـ [`UnsafeCell`] عبر [`MiniCell`]
//!   وتقسيم الشرائح بالمؤشرات الخام عبر [`split_at_mut_raw`].
//! - التحقق الآمن من حدود شرائح FFI ضد فيضان الأعداد عبر [`checked_ffi_slice`].
//! - واجهة C ABI متوافقة مع **Miri** (`#[repr(C)]`، `extern "C"`، [`CStr`](std::ffi::CStr)،
//!   رفض المؤشرات الصفرية، الحساب المفحوص بمؤشر مخرج، واحتواء `panic!` عبر `catch_unwind`)
//!   عبر [`PacketStat`] و [`ffi_inspect_cstr`] و [`ffi_add_checked`] و [`ffi_guarded_div`].
//!
//! > ملاحظة: دوال Rust المصدَّرة بـ `extern "C"` في هذا الملف تعمل بالكامل تحت **Miri** لأنها
//! > لا تستدعي دوال C أجنبية. أما `#[global_allocator]` واستدعاءات `libc` الخارجية فتبقى معزولة
//! > في المثالين `examples/counting_allocator.rs` و `examples/c_ffi_boundary.rs`.

use std::alloc::{alloc, dealloc, handle_alloc_error, Layout};
use std::cell::UnsafeCell;
use std::ffi::{c_char, c_int, CStr};
use std::marker::PhantomData;
use std::mem::{self, ManuallyDrop, MaybeUninit};
use std::ops::{Deref, DerefMut};
use std::panic::{catch_unwind, AssertUnwindSafe};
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

/// رمز نجاح قياسي لدوال واجهة C ABI.
pub const FFI_OK: c_int = 0;

/// رمز خطأ عند تمرير مؤشر صفري (`null`) عبر حدود FFI.
pub const FFI_ERR_NULL: c_int = -1;

/// رمز خطأ عند احتواء `panic!` عبر `catch_unwind` قبل عبور حدود `extern "C"`.
pub const FFI_ERR_PANIC: c_int = -2;

/// رمز خطأ عند حدوث فيضان عددي في الحساب المفحوص.
pub const FFI_ERR_OVERFLOW: c_int = -3;

/// هيكل نتيجة بتخطيط مطابق لـ C (`#[repr(C)]`) لإرجاع رمز الحالة وطول البيانات عبر حدود FFI.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketStat {
    /// رمز الحالة (`FFI_OK` عند النجاح، أو قيمة سالبة عند الخطأ).
    pub code: c_int,
    /// طول النص بالبايتات (دون بايت `NUL` الختامي) عند النجاح، أو `0` عند الخطأ.
    pub len: usize,
}

/// فحص نص C منتهٍ ببايت `NUL` عبر حدود `extern "C"` مع رفض `null` واحتواء أي `panic!`.
///
/// # Safety
/// إذا لم يكن `ptr` صفريًا، يجب أن يشير إلى نص C صالح ومنتهٍ ببايت `NUL` قابل للقراءة
/// دون تعديل متزامن طوال مدة الاستدعاء، وأن تقع كامل بايتاته ضمن تخصيص واحد صالح.
///
/// ```
/// use std::ffi::CString;
/// use level_07_unsafe_miri::{ffi_inspect_cstr, FFI_ERR_NULL, FFI_OK};
///
/// let msg = CString::new("hello-ffi").expect("no interior NUL");
/// // SAFETY: `msg` كائن `CString` حيّ ومنتهٍ ببايت NUL طوال الاستدعاء.
/// let stat = unsafe { ffi_inspect_cstr(msg.as_ptr()) };
/// assert_eq!(stat.code, FFI_OK);
/// assert_eq!(stat.len, 9);
///
/// // SAFETY: تمرير مؤشر صفري مدعوم صراحةً ويعيد `FFI_ERR_NULL`.
/// let null_stat = unsafe { ffi_inspect_cstr(std::ptr::null()) };
/// assert_eq!(null_stat.code, FFI_ERR_NULL);
/// ```
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ffi_inspect_cstr(ptr: *const c_char) -> PacketStat {
    if ptr.is_null() {
        return PacketStat {
            code: FFI_ERR_NULL,
            len: 0,
        };
    }

    let res = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: تحققنا من أن `ptr` غير صفري؛ ويضمن عقد `# Safety` نص C صالحًا منتهيًا ببايت NUL.
        let cstr = unsafe { CStr::from_ptr(ptr) };
        PacketStat {
            code: FFI_OK,
            len: cstr.to_bytes().len(),
        }
    }));

    res.unwrap_or(PacketStat {
        code: FFI_ERR_PANIC,
        len: 0,
    })
}

/// جمع عددين صحيحين بفحص الفيضان وكتابة النتيجة عبر مؤشر مخرج `out` مع رفض `null`.
///
/// يعيد [`FFI_OK`] عند النجاح، أو [`FFI_ERR_NULL`] إذا كان `out` صفريًا،
/// أو [`FFI_ERR_OVERFLOW`] عند الفيضان دون تعديل `*out`.
///
/// # Safety
/// إذا لم يكن `out` صفريًا، يجب أن يكون مؤشرًا محاذًى وصالحًا للكتابة لـ `c_int`
/// وغير مترادف مع أي مرجع آخر طوال مدة الاستدعاء.
///
/// ```
/// use std::ffi::c_int;
/// use level_07_unsafe_miri::{ffi_add_checked, FFI_ERR_OVERFLOW, FFI_OK};
///
/// let mut out: c_int = 0;
/// // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة لمتغير `c_int` حيّ.
/// assert_eq!(unsafe { ffi_add_checked(10, 32, &mut out) }, FFI_OK);
/// assert_eq!(out, 42);
///
/// // SAFETY: `&mut out` لا يزال مؤشرًا محاذًى وصالحًا للكتابة.
/// assert_eq!(unsafe { ffi_add_checked(c_int::MAX, 1, &mut out) }, FFI_ERR_OVERFLOW);
/// assert_eq!(out, 42);
/// ```
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ffi_add_checked(a: c_int, b: c_int, out: *mut c_int) -> c_int {
    if out.is_null() {
        return FFI_ERR_NULL;
    }

    let res = catch_unwind(AssertUnwindSafe(|| match a.checked_add(b) {
        Some(sum) => {
            // SAFETY: تحققنا من أن `out` غير صفري؛ ويضمن عقد `# Safety` أنه محاذٍ وصالح للكتابة.
            unsafe { out.write(sum) };
            FFI_OK
        }
        None => FFI_ERR_OVERFLOW,
    }));

    res.unwrap_or(FFI_ERR_PANIC)
}

/// قسمة عددين داخل حارس `catch_unwind` لتحويل أي `panic!` (مثل القسمة على صفر أو `MIN / -1`)
/// إلى رمز الخطأ [`FFI_ERR_PANIC`] بدل السماح للتفريغ بعبور حدود `extern "C"`.
///
/// # Safety
/// إذا لم يكن `out` صفريًا، يجب أن يكون مؤشرًا محاذًى وصالحًا للكتابة لـ `c_int`
/// وغير مترادف مع أي مرجع آخر طوال مدة الاستدعاء.
///
/// ```
/// use std::ffi::c_int;
/// use level_07_unsafe_miri::{ffi_guarded_div, FFI_ERR_PANIC, FFI_OK};
///
/// let mut out: c_int = -1;
/// // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة لمتغير `c_int` حيّ.
/// assert_eq!(unsafe { ffi_guarded_div(84, 2, &mut out) }, FFI_OK);
/// assert_eq!(out, 42);
///
/// // SAFETY: `&mut out` لا يزال مؤشرًا محاذًى وصالحًا للكتابة؛ سيُلتقط panic القسمة على صفر.
/// assert_eq!(unsafe { ffi_guarded_div(84, 0, &mut out) }, FFI_ERR_PANIC);
/// assert_eq!(out, 42);
/// ```
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ffi_guarded_div(
    numerator: c_int,
    denominator: c_int,
    out: *mut c_int,
) -> c_int {
    if out.is_null() {
        return FFI_ERR_NULL;
    }

    let res = catch_unwind(AssertUnwindSafe(|| {
        // القسمة المباشرة تُطلق panic! عند denominator == 0 أو (c_int::MIN / -1)،
        // ويلتقطه `catch_unwind` هنا لإثبات احتواء الذعر قبل العودة عبر C ABI.
        let quotient = numerator / denominator;
        // SAFETY: تحققنا من أن `out` غير صفري؛ ويضمن عقد `# Safety` أنه محاذٍ وصالح للكتابة.
        unsafe { out.write(quotient) };
        FFI_OK
    }));

    res.unwrap_or(FFI_ERR_PANIC)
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

    #[test]
    fn ffi_inspect_cstr_validates_cstring_and_rejects_null() {
        use std::ffi::CString;

        let msg = CString::new("rust-ffi-miri").expect("valid CString without interior NUL");
        // SAFETY: `msg` حيّ ومنتهٍ ببايت NUL طوال الاستدعاء.
        let stat = unsafe { ffi_inspect_cstr(msg.as_ptr()) };
        assert_eq!(
            stat,
            PacketStat {
                code: FFI_OK,
                len: 13
            }
        );

        let empty = CString::new("").expect("empty CString is valid");
        // SAFETY: `empty` حيّ ومنتهٍ ببايت NUL طوال الاستدعاء.
        let empty_stat = unsafe { ffi_inspect_cstr(empty.as_ptr()) };
        assert_eq!(
            empty_stat,
            PacketStat {
                code: FFI_OK,
                len: 0
            }
        );

        // SAFETY: المؤشر الصفري مرفوض بأمان ويعيد `FFI_ERR_NULL`.
        let null_stat = unsafe { ffi_inspect_cstr(ptr::null()) };
        assert_eq!(
            null_stat,
            PacketStat {
                code: FFI_ERR_NULL,
                len: 0
            }
        );
    }

    #[test]
    fn ffi_add_checked_handles_valid_overflow_and_null_out() {
        let mut out: c_int = 7;

        // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة لمتغير `c_int` حيّ.
        assert_eq!(unsafe { ffi_add_checked(15, 27, &mut out) }, FFI_OK);
        assert_eq!(out, 42);

        // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة؛ الفيضان يترك `out` دون تغيير.
        assert_eq!(
            unsafe { ffi_add_checked(c_int::MAX, 1, &mut out) },
            FFI_ERR_OVERFLOW
        );
        assert_eq!(out, 42);

        // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة؛ الفيضان السالب يترك `out` دون تغيير.
        assert_eq!(
            unsafe { ffi_add_checked(c_int::MIN, -1, &mut out) },
            FFI_ERR_OVERFLOW
        );
        assert_eq!(out, 42);

        // SAFETY: تمرير مؤشر صفري مدعوم صراحةً ويعيد `FFI_ERR_NULL`.
        assert_eq!(
            unsafe { ffi_add_checked(1, 2, ptr::null_mut()) },
            FFI_ERR_NULL
        );
    }

    #[test]
    fn ffi_guarded_div_contains_panics_across_c_abi() {
        let mut out: c_int = 99;

        // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة لمتغير `c_int` حيّ.
        assert_eq!(unsafe { ffi_guarded_div(84, 2, &mut out) }, FFI_OK);
        assert_eq!(out, 42);

        // SAFETY: القسمة على صفر تُطلق panic! ويحتويه `catch_unwind` دون تعديل `out`.
        assert_eq!(unsafe { ffi_guarded_div(84, 0, &mut out) }, FFI_ERR_PANIC);
        assert_eq!(out, 42);

        // SAFETY: قسمة `c_int::MIN / -1` تُطلق panic! ويحتويه `catch_unwind` دون تعديل `out`.
        assert_eq!(
            unsafe { ffi_guarded_div(c_int::MIN, -1, &mut out) },
            FFI_ERR_PANIC
        );
        assert_eq!(out, 42);

        // SAFETY: تمرير مؤشر صفري مدعوم صراحةً ويعيد `FFI_ERR_NULL`.
        assert_eq!(
            unsafe { ffi_guarded_div(10, 2, ptr::null_mut()) },
            FFI_ERR_NULL
        );
    }
}
