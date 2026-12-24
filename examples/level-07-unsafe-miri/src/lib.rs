//! أمثلة واختبارات عملية للمستوى 7: البرمجة منخفضة المستوى (`unsafe`) والتحقق بـ **Miri**.
//!
//! يغطّي هذا الصندوق الأنماط الأساسية في دروس المستوى 7 مع التحقق الصارم من خلوّها من السلوك
//! غير المعرّف (UB) وتسريب الذاكرة تحت `cargo +nightly miri test`:
//! - تهيئة المصفوفات عبر [`MaybeUninit`] مع حماية السقوط عند الـ `panic`.
//! - التخصيص اليدوي بـ `Layout` و `ptr::write` و `ptr::drop_in_place` عبر [`RawBox`].
//! - قواعد الترادف (`Stacked/Tree Borrows`) والتعديل الداخلي بـ [`UnsafeCell`] عبر [`MiniCell`]
//!   وتقسيم الشرائح بالمؤشرات الخام عبر [`split_at_mut_raw`]، ووسم المؤشرات بـ **Strict Provenance**
//!   عبر [`TaggedPtr`].
//! - التحقق الآمن من حدود شرائح FFI ضد فيضان الأعداد وقاعدة `(NULL, 0)` عبر [`checked_ffi_slice`]
//!   و [`ffi_bytes_from_raw`].
//! - واجهة C ABI متوافقة مع **Miri** (`#[repr(C)]`، `extern "C"`، [`CStr`](std::ffi::CStr)،
//!   فك ترميز التعدادات بـ `TryFrom` و`bool` عبر [`FfiStatus`] و [`ffi_bool_from_u8`]،
//!   المقابض المعتمة و`#[repr(transparent)]` عبر [`OpaqueCContext`] و [`OpaqueHandle`]،
//!   ردود النداء القابلة للفراغ `Option<extern "C" fn(...)>` عبر [`ffi_invoke_callback`]،
//!   رفض المؤشرات الصفرية، الحساب المفحوص بمؤشر مخرج، واحتواء `panic!` عبر `catch_unwind`)
//!   عبر [`PacketStat`] و [`ffi_inspect_cstr`] و [`ffi_add_checked`] و [`ffi_guarded_div`].
//!
//! > ملاحظة: دوال Rust المصدَّرة بـ `extern "C"` في هذا الملف تعمل بالكامل تحت **Miri** لأنها
//! > لا تستدعي دوال C أجنبية. أما `#[global_allocator]` واستدعاءات `libc` الخارجية فتبقى معزولة
//! > في المثالين `examples/counting_allocator.rs` و `examples/c_ffi_boundary.rs`.

use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::cell::{Cell, UnsafeCell};
use std::ffi::{CStr, c_char, c_int};
use std::fmt;
use std::marker::{PhantomData, PhantomPinned};
use std::mem::{self, ManuallyDrop, MaybeUninit};
use std::ops::{Deref, DerefMut};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::ptr::{self, NonNull};
use std::rc::Rc;
use std::slice;
use std::sync::atomic::{AtomicUsize, Ordering};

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

// SAFETY: `RawBox<T>` يملك القيمة `T` ملكية حصرية فريدة عبر `NonNull<T>` (لا ترادف ولا نسخ
// للمؤشر)، وتحرير الذاكرة في `Drop` يتم عبر المخصّص العام الآمن للخيوط (`dealloc`).
// وبما أن `T: Send`، فإن نقل `RawBox<T>` إلى خيط آخر وإسقاطه هناك آمن تمامًا وخالٍ من سباق البيانات.
unsafe impl<T: Send> Send for RawBox<T> {}

// SAFETY: المرجع المشترك `&RawBox<T>` لا يمنح إلا `&T` عبر `Deref` دون أي تعديل داخلي
// غير متزامن. وبما أن `T: Sync`، فإن مشاركة `&RawBox<T>` عبر عدة خيوط آمنة تمامًا.
unsafe impl<T: Sync> Sync for RawBox<T> {}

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

/// مؤشر موسوم (`Tagged Pointer`) يعتمد واجهات **Strict Provenance** المستقرة في Rust 1.84
/// (`addr` و `with_addr` و `map_addr`) لتخزين بتّات وصفية داخل البتّات الدنيا لمؤشر محاذٍ
/// دون أي تحويل ذهابًا وإيابًا عبر `as usize as *const T`.
///
/// يتطلب أن تكون محاذاة `T` مساوية لـ `2` على الأقل (`align_of::<T>() >= 2`)؛ ويُفرض هذا الشرط
/// في وقت الترجمة عبر `const { assert!(...) }`.
///
/// ```
/// use level_07_unsafe_miri::TaggedPtr;
///
/// #[repr(align(8))]
/// struct AlignedNode(u64);
///
/// let node = AlignedNode(0xCAFE);
/// let tagged = TaggedPtr::from_ref(&node, 0b101);
/// assert_eq!(tagged.tag(), 0b101);
/// // SAFETY: `node` حيّ طوال مدة القراءة ولا توجد كتابة متزامنة عليه.
/// assert_eq!(unsafe { tagged.as_ref() }.0, 0xCAFE);
///
/// let retagged = tagged.with_tag(0b010);
/// assert_eq!(retagged.tag(), 0b010);
/// // SAFETY: `node` لا يزال حيًا والمؤشر يحتفظ بنفس الـ Provenance الأصلي.
/// assert_eq!(unsafe { retagged.as_ref() }.0, 0xCAFE);
/// ```
///
/// محاولة استخدام نوع بمحاذاة `1` بايت (مثل `u8`) تُرفض في وقت الترجمة:
///
/// verify: uncoded-compile-fail
/// ```compile_fail
/// use level_07_unsafe_miri::TaggedPtr;
///
/// let byte: u8 = 1;
/// let _ = TaggedPtr::from_ref(&byte, 0);
/// ```
#[derive(Debug)]
pub struct TaggedPtr<T> {
    ptr: NonNull<T>,
}

/// أخطاء بناء أو إعادة وسم [`TaggedPtr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaggedPtrError {
    /// قيمة الوسم تتجاوز بتّات المحاذاة المتاحة (`TaggedPtr::<T>::tag_mask()`).
    TagOverflow,
    /// عنوان المؤشر غير محاذٍ لمحاذاة النوع `T`.
    UnalignedPointer,
}

impl fmt::Display for TaggedPtrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TagOverflow => {
                write!(f, "قيمة الوسم تتجاوز بتّات المحاذاة المتاحة للنوع")
            }
            Self::UnalignedPointer => {
                write!(f, "عنوان المؤشر غير محاذٍ لمحاذاة النوع المطلوبة")
            }
        }
    }
}

impl std::error::Error for TaggedPtrError {}

impl<T> Copy for TaggedPtr<T> {}

impl<T> Clone for TaggedPtr<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for TaggedPtr<T> {
    fn eq(&self, other: &Self) -> bool {
        self.ptr == other.ptr
    }
}

impl<T> Eq for TaggedPtr<T> {}

impl<T> TaggedPtr<T> {
    /// القناع البتّي المتاح لبتّات الوسم في البتّات الدنيا لمؤشر محاذٍ للنوع `T`.
    ///
    /// يفشل في وقت الترجمة إذا كانت `align_of::<T>() < 2`.
    pub const fn tag_mask() -> usize {
        const {
            assert!(
                mem::align_of::<T>() >= 2,
                "TaggedPtr requires align_of::<T>() >= 2"
            );
        }
        mem::align_of::<T>() - 1
    }

    /// بناء مؤشر موسوم من [`NonNull<T>`] محاذٍ ووسم يقع ضمن [`Self::tag_mask`] دون ذعر.
    ///
    /// يعيد [`TaggedPtrError::TagOverflow`] إذا تجاوز `tag` القناع المتاح،
    /// أو [`TaggedPtrError::UnalignedPointer`] إذا لم يكن عنوان `target` محاذيًا لمحاذاة `T`.
    /// يفشل في وقت الترجمة إذا كانت `align_of::<T>() < 2`.
    pub fn try_new(target: NonNull<T>, tag: usize) -> Result<Self, TaggedPtrError> {
        const {
            assert!(
                mem::align_of::<T>() >= 2,
                "TaggedPtr requires align_of::<T>() >= 2"
            );
        }
        let mask = Self::tag_mask();
        if tag > mask {
            return Err(TaggedPtrError::TagOverflow);
        }
        let raw = target.as_ptr();
        if raw.addr() & mask != 0 {
            return Err(TaggedPtrError::UnalignedPointer);
        }
        let tagged = raw.map_addr(|addr| addr | tag);
        // SAFETY: `target` غير صفري ومحاذٍ (`addr != 0` وبتّاته الدنيا أصفار)،
        // لذا فإن `addr | tag` يحتفظ ببتّات عليا غير صفرية ولا يمكن أن يكون `null`.
        let ptr = unsafe { NonNull::new_unchecked(tagged) };
        Ok(Self { ptr })
    }

    /// بناء مؤشر موسوم من [`NonNull<T>`] محاذٍ ووسم يقع ضمن [`Self::tag_mask`].
    ///
    /// # Panics
    /// يطلق ذعرًا إذا تجاوز `tag` القناع المتاح، أو إذا لم يكن عنوان `target` محاذيًا لمحاذاة `T`.
    /// (أما محاذاة `T < 2` فتُرفض في وقت الترجمة).
    pub fn new(target: NonNull<T>, tag: usize) -> Self {
        Self::try_new(target, tag).unwrap_or_else(|err| match err {
            TaggedPtrError::TagOverflow => panic!(
                "tag ({tag:#x}) exceeds available alignment bits ({:#x})",
                Self::tag_mask()
            ),
            TaggedPtrError::UnalignedPointer => panic!(
                "target pointer must be aligned to {} bytes",
                mem::align_of::<T>()
            ),
        })
    }

    /// بناء مؤشر موسوم مباشرةً من مرجع مشترك `&T` محاذٍ دون ذعر.
    pub fn try_from_ref(target: &T, tag: usize) -> Result<Self, TaggedPtrError> {
        Self::try_new(NonNull::from(target), tag)
    }

    /// بناء مؤشر موسوم مباشرةً من مرجع مشترك `&T` محاذٍ.
    ///
    /// # Panics
    /// يطلق ذعرًا إذا تجاوز `tag` القناع [`Self::tag_mask`].
    pub fn from_ref(target: &T, tag: usize) -> Self {
        Self::try_from_ref(target, tag).unwrap_or_else(|err| match err {
            TaggedPtrError::TagOverflow => panic!(
                "tag ({tag:#x}) exceeds available alignment bits ({:#x})",
                Self::tag_mask()
            ),
            TaggedPtrError::UnalignedPointer => panic!(
                "target pointer must be aligned to {} bytes",
                mem::align_of::<T>()
            ),
        })
    }

    /// استخراج بتّات الوسم دون كشف Provenance (عبر `ptr::addr`).
    pub fn tag(self) -> usize {
        self.ptr.as_ptr().addr() & Self::tag_mask()
    }

    /// تحديث بتّات الوسم دون ذعر مع الحفاظ الكامل على Provenance الأصلي عبر `with_addr`.
    ///
    /// يعيد [`TaggedPtrError::TagOverflow`] إذا تجاوز `new_tag` القناع [`Self::tag_mask`].
    pub fn try_with_tag(self, new_tag: usize) -> Result<Self, TaggedPtrError> {
        let mask = Self::tag_mask();
        if new_tag > mask {
            return Err(TaggedPtrError::TagOverflow);
        }
        let raw = self.ptr.as_ptr();
        let base_addr = raw.addr() & !mask;
        let updated = raw.with_addr(base_addr | new_tag);
        // SAFETY: العنوان الأساسي `base_addr` غير صفري (مشتق من `NonNull<T>` محاذٍ)،
        // وبالتالي `base_addr | new_tag` غير صفري دائمًا.
        let ptr = unsafe { NonNull::new_unchecked(updated) };
        Ok(Self { ptr })
    }

    /// تحديث بتّات الوسم مع الحفاظ الكامل على Provenance الأصلي عبر `with_addr`.
    ///
    /// # Panics
    /// يطلق ذعرًا إذا تجاوز `new_tag` القناع [`Self::tag_mask`].
    pub fn with_tag(self, new_tag: usize) -> Self {
        self.try_with_tag(new_tag).unwrap_or_else(|_| {
            panic!(
                "tag ({new_tag:#x}) exceeds available alignment bits ({:#x})",
                Self::tag_mask()
            )
        })
    }

    /// إزالة بتّات الوسم وإرجاع المؤشر الخام الأصلي مع الحفاظ على Provenance عبر `map_addr`.
    pub fn untagged_ptr(self) -> *const T {
        let mask = Self::tag_mask();
        self.ptr.as_ptr().map_addr(|addr| addr & !mask)
    }

    /// فك الإشارة إلى القيمة المستهدفة بعد تصفير بتّات الوسم.
    ///
    /// # Safety
    /// - يجب أن يظل الكائن المشار إليه حيًّا ومهيأً وصالحًا للقراءة المشتركة طوال مدة الصلاحية `'a`،
    ///   دون وجود أي مرجع `&mut T` نشط يتداخل معه.
    /// - **تحذير مدة الصلاحية غير المقيدة (`Unbounded Lifetime`):** المعامل `'a` غير مرتبط بأي
    ///   مرجع مُدخل، لذا يسمح المترجم للمستدعي باختيار أي مدة صلاحية بما فيها `'static`.
    ///   تقع على المستدعي مسؤولية تقييد `'a` بعمر الكائن الفعلي (أو ربطها بمرجع مالك)
    ///   وإلا نتج مرجع معلّق (Use-After-Free) وسلوك غير معرّف (UB).
    pub unsafe fn as_ref<'a>(self) -> &'a T {
        // SAFETY: يعيد `untagged_ptr` العنوان المحاذى الأصلي مع كامل الـ Provenance؛
        // ويضمن المستدعي استيفاء شروط العمر وعدم الترادف الموثّقة في `# Safety`.
        unsafe { &*self.untagged_ptr() }
    }
}

/// تعداد حالة مُعرَّف بتمثيل `i32` لتوضيح فك ترميز القيم الصحيحة القادمة عبر `extern "C"`
/// باستخدام [`TryFrom`] بدل قبول `enum` مباشرةً عبر حدود FFI.
///
/// ```
/// use level_07_unsafe_miri::FfiStatus;
///
/// assert_eq!(FfiStatus::try_from(0), Ok(FfiStatus::Ok));
/// assert_eq!(FfiStatus::try_from(2), Ok(FfiStatus::Denied));
/// assert_eq!(FfiStatus::try_from(99), Err(99));
/// ```
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiStatus {
    /// نجحت العملية.
    Ok = 0,
    /// يُنصح بإعادة المحاولة لاحقًا.
    Retry = 1,
    /// رُفضت العملية لأسباب صلاحية أو سياسة.
    Denied = 2,
}

impl TryFrom<c_int> for FfiStatus {
    type Error = c_int;

    fn try_from(raw: c_int) -> Result<Self, Self::Error> {
        match raw {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Retry),
            2 => Ok(Self::Denied),
            other => Err(other),
        }
    }
}

/// تحويل بايت قادم من C (`u8`) إلى `bool` بأمان عبر `raw != 0` بدل قبول `bool` مباشرةً عبر FFI
/// (لأن أي بايت غير `0` أو `1` في `bool` يُعدّ سلوكًا غير معرّف فوريًا).
///
/// ```
/// use level_07_unsafe_miri::ffi_bool_from_u8;
///
/// assert!(!ffi_bool_from_u8(0));
/// assert!(ffi_bool_from_u8(1));
/// assert!(ffi_bool_from_u8(42));
/// ```
pub const fn ffi_bool_from_u8(raw: u8) -> bool {
    raw != 0
}

/// أخطاء التحقق عند تحويل زوج `(ptr, len)` قادم من C إلى شريحة `&[u8]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiSliceError {
    /// المؤشر صفري (`null`) بينما الطول أكبر من صفر.
    NullPointer,
    /// الطول يتجاوز `isize::MAX as usize` (حد Rust الأقصى للشرائح).
    LengthOverflow,
}

/// تحويل مؤشر وطول بايتات قادمين من C إلى شريحة `&'a [u8]` مع معالجة قاعدة `(NULL, 0)`.
///
/// إذا كان `len == 0` يعيد `Ok(&[])` فورًا دون استدعاء [`slice::from_raw_parts`]
/// لأن `from_raw_parts(null(), 0)` سلوك غير معرّف فوري في Rust.
///
/// # Safety
/// - إذا كان `len > 0` ولم يكن `ptr` صفريًا، يجب أن يشير `ptr` إلى `len` بايت مهيأ
///   ومتجاور ضمن تخصيص واحد صالح للقراءة دون تعديل متزامن طوال مدة الصلاحية `'a`.
/// - **تحذير مدة الصلاحية غير المقيدة (`Unbounded Lifetime`):** المعامل `'a` غير مرتبط بأي
///   مرجع مُدخل، لذا يسمح المترجم للمستدعي باختيار أي مدة صلاحية بما فيها `'static`.
///   تقع على المستدعي مسؤولية تقييد `'a` بعمر التخصيص الفعلي (أو ربطها بمرجع مالك)
///   وإلا نتج مرجع معلّق (Use-After-Free) وسلوك غير معرّف (UB).
///
/// ```
/// use level_07_unsafe_miri::{ffi_bytes_from_raw, FfiSliceError};
///
/// // SAFETY: زوج `(NULL, 0)` مسموح ويعيد شريحة فارغة دون استدعاء `from_raw_parts`.
/// assert_eq!(unsafe { ffi_bytes_from_raw(std::ptr::null(), 0) }, Ok(&[][..]));
/// // SAFETY: المؤشر الصفري مع طول موجب يُرفض قبل أي قراءة.
/// assert_eq!(
///     unsafe { ffi_bytes_from_raw(std::ptr::null(), 4) },
///     Err(FfiSliceError::NullPointer)
/// );
/// let data = [1u8, 2, 3];
/// // SAFETY: `data` مصفوفة صالحة ومهيأة بطول 3.
/// assert_eq!(unsafe { ffi_bytes_from_raw(data.as_ptr(), data.len()) }, Ok(&data[..]));
/// ```
pub unsafe fn ffi_bytes_from_raw<'a>(
    ptr: *const u8,
    len: usize,
) -> Result<&'a [u8], FfiSliceError> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(FfiSliceError::NullPointer);
    }
    if len > isize::MAX as usize {
        return Err(FfiSliceError::LengthOverflow);
    }
    // SAFETY: تحققنا من `len > 0` و `!ptr.is_null()` و `len <= isize::MAX`؛
    // ومحاذاة `u8` هي 1 دائمًا، ويضمن عقد `# Safety` صلاحية الذاكرة وتهيئتها طوال `'a`.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

/// نوع C معتم (`Opaque Type`) يتبع توصية Rustonomicon الرسمية:
/// حجمه صفري، غير قابل للنسخ أو النقل بالقيمة، و`!Send` و`!Sync` و`!Unpin`.
#[repr(C)]
pub struct OpaqueCContext {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

/// عدّاد رتيب لمرات استدعاء [`ffi_ctx_destroy`] على مؤشر غير صفري للتحقق الحتمي من تحرير RAII.
static FFI_CTX_DESTROY_CALLS: AtomicUsize = AtomicUsize::new(0);

/// محاكاة آمنة تحت Miri لدالة C تنشئ سياقًا معتمًا مملوكًا على الكومة.
///
/// في الإنتاج تُستبدل هذه الدالة باستدعاء `unsafe extern "C"` لمكتبة C الحقيقية؛
/// لكننا نبقيها مكتوبة بـ Rust خالص حتى تعمل جميع اختبارات `OpaqueHandle` بنظافة تحت **Miri**.
#[unsafe(no_mangle)]
pub extern "C" fn ffi_ctx_create() -> *mut OpaqueCContext {
    Box::into_raw(Box::new(0u64)).cast::<OpaqueCContext>()
}

/// محاكاة آمنة تحت Miri لدالة C تحرّر سياقًا معتمًا أُنشئ عبر [`ffi_ctx_create`].
///
/// تمرير مؤشر صفري (`null`) آمن ولا يفعل شيئًا (مثل `free(NULL)` في C).
///
/// # Safety
/// إذا لم يكن `raw` صفريًا، يجب أن يكون مؤشرًا مملوكًا وحصريًا أُنشئ عبر [`ffi_ctx_create`]
/// ولم يُحرَّر من قبل.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ffi_ctx_destroy(raw: *mut OpaqueCContext) {
    if !raw.is_null() {
        FFI_CTX_DESTROY_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `raw` أُنشئ عبر `Box::into_raw(Box::new(0u64))` في `ffi_ctx_create`
        // ويُحرّر هنا مرة واحدة فقط وفق عقد `# Safety`.
        unsafe {
            drop(Box::from_raw(raw.cast::<u64>()));
        }
    }
}

/// إرجاع العدد التراكمي لمرات تحرير سياقات [`OpaqueCContext`] عبر [`ffi_ctx_destroy`].
pub fn ffi_ctx_destroy_count() -> usize {
    FFI_CTX_DESTROY_CALLS.load(Ordering::Relaxed)
}

/// غلاف ملكية صفري التكلفة (**RAII**، `#[repr(transparent)]`) حول [`NonNull<OpaqueCContext>`].
///
/// يطابق تمامًا حجم ومحاذاة وABI المؤشر `*mut OpaqueCContext`، ويمنع النسخ الضمني (لا يطبّق `Copy`
/// ولا `Clone`) لتفادي التحرير المزدوج (`Double-Free`)، كما يوفّر تحسين المؤشر الصفري (**NPO**)
/// بحيث يساوي حجم `Option<OpaqueHandle>` حجم `*mut OpaqueCContext` بالضبط (`None` ↔ `NULL`)،
/// ويحرّر المورد تلقائيًا وحتميًا عند الخروج من النطاق عبر [`Drop`].
///
/// ```
/// use level_07_unsafe_miri::{ffi_ctx_create, OpaqueCContext, OpaqueHandle};
///
/// assert_eq!(
///     std::mem::size_of::<OpaqueHandle>(),
///     std::mem::size_of::<*mut OpaqueCContext>()
/// );
/// assert_eq!(
///     std::mem::size_of::<Option<OpaqueHandle>>(),
///     std::mem::size_of::<*mut OpaqueCContext>()
/// );
/// // SAFETY: تمرير `null` آمن ويعيد `None` دون تشغيل `Drop`.
/// assert!(unsafe { OpaqueHandle::from_raw(std::ptr::null_mut()) }.is_none());
///
/// // SAFETY: `ffi_ctx_create` يعيد مقبضًا مملوكًا وحصريًا سيُحرَّر تلقائيًا عبر `Drop`.
/// let handle = unsafe { OpaqueHandle::from_raw(ffi_ctx_create()) }.expect("non-null");
/// assert!(!handle.as_raw().is_null());
/// ```
#[repr(transparent)]
#[derive(Debug)]
pub struct OpaqueHandle(NonNull<OpaqueCContext>);

impl OpaqueHandle {
    /// تبنّي ملكية مؤشر خام قادم من C داخل غلاف RAII، مع إرجاع `None` إذا كان `raw` صفريًا.
    ///
    /// # Safety
    /// إذا لم يكن `raw` صفريًا، يجب أن يكون مقبضًا مملوكًا وحصريًا أُنشئ عبر [`ffi_ctx_create`]
    /// ولم تُسلَّم ملكيته لأي غلاف آخر.
    pub unsafe fn from_raw(raw: *mut OpaqueCContext) -> Option<Self> {
        NonNull::new(raw).map(Self)
    }

    /// استعارة المؤشر الخام لتمريره إلى دالة C دون التخلي عن الملكية.
    pub const fn as_raw(&self) -> *mut OpaqueCContext {
        self.0.as_ptr()
    }

    /// التخلّي عن الملكية وإرجاع المؤشر الخام دون تشغيل [`Drop`].
    ///
    /// يصبح المستدعي مسؤولًا عن إعادة تغليف المؤشر عبر [`Self::from_raw`] أو تحريره عبر
    /// [`ffi_ctx_destroy`] لمنع تسريب الذاكرة.
    pub fn into_raw(self) -> *mut OpaqueCContext {
        let this = ManuallyDrop::new(self);
        this.0.as_ptr()
    }
}

impl Drop for OpaqueHandle {
    fn drop(&mut self) {
        // SAFETY: `OpaqueHandle` يملك هذا المقبض حصريًا ويحرّره مرة واحدة فقط عند الإسقاط.
        unsafe {
            ffi_ctx_destroy(self.0.as_ptr());
        }
    }
}

/// نوع دالة رد نداء C قابلة للفراغ (`NULL`) بفضل تحسين المؤشر الصفري (`NPO`) لـ `Option<extern "C" fn(...)>`.
pub type FfiCallback = Option<extern "C" fn(c_int) -> c_int>;

/// هيكل ذاتي الإشارة مثبَّت داخل [`Pin<Rc<Self>>`] عبر [`PhantomPinned`] و [`UnsafeCell`] و [`Cell`]
/// لتوضيح علاقة التثبيت (`Pin`) بقواعد الترادف (`Stacked/Tree Borrows`) تحت Miri.
///
/// يحمل `ptr` مؤشّرًا خامًا داخل [`Cell<NonNull<u8>>`] إلى داخل المصفوفة المضمَّنة `buf`
/// نفسها؛ ويمنع `PhantomPinned` (`!Unpin`) فك التثبيت عبر `Pin::into_inner`، بينما يُبقي
/// `UnsafeCell` صلاحية القراءة عبر `ptr` سليمة عند استدعاء [`Self::as_bytes`]`(Pin<&Self>)`
/// دون أي تفرّع `Option` أو `.expect()` في مسار القراءة.
///
/// # سلامة الترادف (لماذا `Pin<Rc<Self>>` بدلًا من `Self` أو `Pin<Box<Self>>`؟)
/// نُعيد **`Pin<Rc<Self>>`** مهيَّأً بالكامل من [`Self::new`] لأنه يمنع الوصول الحصري القابل للتعديل
/// (`&mut Self` و `Box<Self>`) على مستوى نظام الأنواع نفسه، فيُبقي المؤشّر الذاتي `ptr` سليمًا تحت
/// نموذجي الترادف في **Miri** دون الاعتماد على استثناءات `!Unpin` المؤقتة:
///
/// - **Stacked Borrows:** يطبّق إعادة وسم **`Unique`** على `Box<T>` وعلى `&mut T` عندما يكون
///   `T: Unpin`، بينما يُعطّل Miri إعادة الوسم الحصرية لـ `&mut T` (ومن ضمنه `Pin<&mut Self>`)
///   عندما يكون `T: !Unpin` كحلّ مؤقت بانتظار استقرار **`UnsafePinned<T>`** (RFC 3467). مع ذلك،
///   يظل `Box<Self>` يطبّق `DerefMut` ويحمل إعادة وسم **`Unique`** عند نقله أو تمريره بالقيمة،
///   مما قد يُبطِل المؤشّر الذاتي `ptr` في `Pin<Box<Self>>`.
/// - **Tree Borrows:** لا يستخدم وسم `Unique` أصلًا، بل يتتبّع الصلاحيات عبر حالات الشجرة
///   **`Reserved`** و **`Active`** و **`Frozen`** و **`Disabled`**، ويُعطّل بدوره إعادة الوسم
///   الحصرية على مراجع `&mut T` عندما يكون `T: !Unpin` مع بقاء التعارض الكتابي محظورًا.
/// - **لماذا `Pin<Rc<Self>>` هو الحلّ الصريح؟** لأن `Rc<T>` لا يطبّق `DerefMut` و `Self: !Unpin`،
///   فيستحيل في Rust الآمن إنشاء `&mut Self` أو `Pin<&mut Self>` أو نقل الكائن عبر `Box<Self>`
///   بإعادة وسم `Unique`. وبذلك يظل النقل والتبديل والاستنساخ (`clone`) لـ `Pin<Rc<Self>>` آمنًا
///   لأنه ينقل مقبضًا مشتركًا فحسب، وتُهيَّأ `ptr` عبر `Pin<&Self>` و [`Cell::set`] بصفر كتل `unsafe`.
pub struct PinnedSelfRef {
    buf: UnsafeCell<[u8; 32]>,
    len: usize,
    ptr: Cell<NonNull<u8>>,
    _pin: PhantomPinned,
}

impl PinnedSelfRef {
    /// إنشاء هيكل ذاتي الإشارة مثبَّت ومهيَّأ بالكامل داخل [`Pin<Rc<Self>>`].
    ///
    /// تُخصَّص الذاكرة عبر [`Rc::pin`] بمؤشر مبدئي [`NonNull::dangling`] ثم يُضبط المؤشّر الذاتي
    /// `ptr` عبر `Pin<&Self>` و [`Cell::set`] باستخدام `NonNull::from(&shared.buf).cast::<u8>()`
    /// دون أي كتلة `unsafe` ودون إنشاء `&mut Self` أبدًا.
    pub fn new(input: &[u8]) -> Pin<Rc<Self>> {
        let mut buf = [0u8; 32];
        let len = input.len().min(buf.len());
        buf[..len].copy_from_slice(&input[..len]);
        let pinned = Rc::pin(Self {
            buf: UnsafeCell::new(buf),
            len,
            ptr: Cell::new(NonNull::dangling()),
            _pin: PhantomPinned,
        });
        let shared: Pin<&Self> = pinned.as_ref();
        shared.ptr.set(NonNull::from(&shared.buf).cast::<u8>());
        pinned
    }

    /// قراءة البايتات عبر المؤشّر الذاتي المثبَّت مباشرةً دون تفرّع `Option`.
    pub fn as_bytes(self: Pin<&Self>) -> &[u8] {
        // SAFETY: `self` مثبّت داخل `Pin<Rc<Self>>` ولم يُنقل منذ `new()`، ويستحيل على أي
        // مستدعٍ آمن إنشاء `&mut Self` أو `Pin<&mut Self>` لأن `Rc` لا يطبّق `DerefMut`
        // و `Self: !Unpin`. والمؤشّر `self.ptr` مهيَّأ دائمًا في `new()` عبر
        // `NonNull::from(&shared.buf).cast::<u8>()` دون إعادة وسم `Unique`،
        // ويغطي `self.len <= 32` بايت مهيأة وصالحة للقراءة المشتركة طوال عمر `self`.
        unsafe { slice::from_raw_parts(self.ptr.get().as_ptr(), self.len) }
    }
}

/// استدعاء دالة رد نداء C قابلة للفراغ مع إرجاع [`FFI_ERR_NULL`] عند `None`.
///
/// بفضل تحسين المؤشر الصفري (`NPO`) يكون حجم وABI النوع [`FfiCallback`] مطابقًا تمامًا
/// لمؤشر دالة C قابل لأن يكون `NULL`.
///
/// ```
/// use std::ffi::c_int;
/// use level_07_unsafe_miri::{ffi_invoke_callback, FFI_ERR_NULL};
///
/// extern "C" fn double_val(x: c_int) -> c_int {
///     x * 2
/// }
///
/// assert_eq!(ffi_invoke_callback(Some(double_val), 21), 42);
/// assert_eq!(ffi_invoke_callback(None, 21), FFI_ERR_NULL);
/// ```
#[unsafe(no_mangle)]
pub extern "C" fn ffi_invoke_callback(cb: FfiCallback, value: c_int) -> c_int {
    let Some(func) = cb else {
        return FFI_ERR_NULL;
    };
    func(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind};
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
    fn raw_box_send_and_sync_across_threads() {
        fn assert_send<T: Send>() {}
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

        assert_eq!(
            // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة؛ الفيضان يترك `out` دون تغيير.
            unsafe { ffi_add_checked(c_int::MAX, 1, &mut out) },
            FFI_ERR_OVERFLOW
        );
        assert_eq!(out, 42);

        assert_eq!(
            // SAFETY: `&mut out` مؤشر محاذٍ وصالح للكتابة؛ الفيضان السالب يترك `out` دون تغيير.
            unsafe { ffi_add_checked(c_int::MIN, -1, &mut out) },
            FFI_ERR_OVERFLOW
        );
        assert_eq!(out, 42);

        assert_eq!(
            // SAFETY: تمرير مؤشر صفري مدعوم صراحةً ويعيد `FFI_ERR_NULL`.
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

        assert_eq!(
            // SAFETY: قسمة `c_int::MIN / -1` تُطلق panic! ويحتويه `catch_unwind` دون تعديل `out`.
            unsafe { ffi_guarded_div(c_int::MIN, -1, &mut out) },
            FFI_ERR_PANIC
        );
        assert_eq!(out, 42);

        assert_eq!(
            // SAFETY: تمرير مؤشر صفري مدعوم صراحةً ويعيد `FFI_ERR_NULL`.
            unsafe { ffi_guarded_div(10, 2, ptr::null_mut()) },
            FFI_ERR_NULL
        );
    }

    #[test]
    fn tagged_ptr_round_trips_tags_under_strict_provenance() {
        #[repr(align(8))]
        struct Node {
            value: u64,
        }

        let node = Node { value: 0xDEAD_BEEF };
        assert_eq!(TaggedPtr::<Node>::tag_mask(), 0b111);

        let tagged = TaggedPtr::from_ref(&node, 0b101);
        assert_eq!(tagged.tag(), 0b101);
        assert_eq!(tagged.untagged_ptr(), ptr::from_ref(&node));
        // SAFETY: `node` حيّ ولا توجد مراجع `&mut` متداخلة.
        assert_eq!(unsafe { tagged.as_ref() }.value, 0xDEAD_BEEF);

        let updated = tagged.with_tag(0b011);
        assert_eq!(updated.tag(), 0b011);
        assert_eq!(updated.untagged_ptr(), ptr::from_ref(&node));
        // SAFETY: `node` لا يزال حيًّا والمؤشر يحتفظ بالـ Provenance الأصلي.
        assert_eq!(unsafe { updated.as_ref() }.value, 0xDEAD_BEEF);

        let cleared = updated.with_tag(0);
        assert_eq!(cleared.tag(), 0);
        // SAFETY: `node` لا يزال حيًّا.
        assert_eq!(unsafe { cleared.as_ref() }.value, 0xDEAD_BEEF);
    }

    #[test]
    #[should_panic(expected = "exceeds available alignment bits")]
    fn tagged_ptr_rejects_tag_overflow() {
        let value: u64 = 7;
        let _ = TaggedPtr::from_ref(&value, TaggedPtr::<u64>::tag_mask() + 1);
    }

    #[test]
    fn tagged_ptr_fallible_apis_handle_valid_tags_overflow_and_unaligned_pointers() {
        let value: u64 = 0x1234_5678_9ABC_DEF0;
        let max_tag = TaggedPtr::<u64>::tag_mask();

        // `try_new` و `try_from_ref` مع وسوم صالحة (0 والحد الأقصى للقناع).
        let p0 = TaggedPtr::try_new(NonNull::from(&value), 0).expect("tag 0 is valid");
        assert_eq!(p0.tag(), 0);
        // SAFETY: `value` حيّ ولا توجد مراجع `&mut` متداخلة.
        assert_eq!(unsafe { *p0.as_ref() }, value);

        let p_max = TaggedPtr::try_from_ref(&value, max_tag).expect("max tag is valid");
        assert_eq!(p_max.tag(), max_tag);
        // SAFETY: `value` حيّ والمؤشر يحتفظ بالـ Provenance الأصلي.
        assert_eq!(unsafe { *p_max.as_ref() }, value);

        // `try_with_tag` مع وسم صالح ووسم متجاوز.
        let p_updated = p_max.try_with_tag(0b010).expect("valid replacement tag");
        assert_eq!(p_updated.tag(), 0b010);
        // SAFETY: `value` لا يزال حيًّا.
        assert_eq!(unsafe { *p_updated.as_ref() }, value);

        assert_eq!(
            p_updated.try_with_tag(max_tag + 1),
            Err(TaggedPtrError::TagOverflow)
        );
        assert_eq!(
            TaggedPtr::try_from_ref(&value, max_tag + 1),
            Err(TaggedPtrError::TagOverflow)
        );
        assert_eq!(
            TaggedPtr::try_new(NonNull::from(&value), max_tag + 1),
            Err(TaggedPtrError::TagOverflow)
        );

        // `try_new` يرفض المؤشر غير المحاذى بخطأ `UnalignedPointer` دون UB.
        let buf = [0u64; 2];
        let unaligned_raw = NonNull::from(&buf)
            .cast::<u8>()
            .as_ptr()
            .wrapping_add(1)
            .cast::<u64>();
        let unaligned = NonNull::new(unaligned_raw).expect("offset pointer within buf is non-null");
        assert_eq!(
            TaggedPtr::try_new(unaligned, 0),
            Err(TaggedPtrError::UnalignedPointer)
        );

        // التحقق من `Display` و `std::error::Error` لـ `TaggedPtrError`.
        let overflow_err: &dyn std::error::Error = &TaggedPtrError::TagOverflow;
        let unaligned_err: &dyn std::error::Error = &TaggedPtrError::UnalignedPointer;
        assert!(!overflow_err.to_string().is_empty());
        assert!(!unaligned_err.to_string().is_empty());
    }

    #[test]
    fn ffi_status_try_from_and_bool_decoding_reject_invalid_discriminants() {
        assert_eq!(FfiStatus::try_from(0), Ok(FfiStatus::Ok));
        assert_eq!(FfiStatus::try_from(1), Ok(FfiStatus::Retry));
        assert_eq!(FfiStatus::try_from(2), Ok(FfiStatus::Denied));
        assert_eq!(FfiStatus::try_from(-1), Err(-1));
        assert_eq!(FfiStatus::try_from(42), Err(42));

        assert!(!ffi_bool_from_u8(0));
        assert!(ffi_bool_from_u8(1));
        assert!(ffi_bool_from_u8(255));
    }

    #[test]
    fn ffi_bytes_from_raw_handles_null_zero_and_bounds() {
        let payload = [0x10u8, 0x20, 0x30];

        // SAFETY: `(NULL, 0)` يعيد شريحة فارغة دون استدعاء `slice::from_raw_parts`.
        assert_eq!(unsafe { ffi_bytes_from_raw(ptr::null(), 0) }, Ok(&[][..]));

        assert_eq!(
            // SAFETY: مؤشر صفري مع طول غير صفري يُرفض قبل أي قراءة.
            unsafe { ffi_bytes_from_raw(ptr::null(), 3) },
            Err(FfiSliceError::NullPointer)
        );

        assert_eq!(
            // SAFETY: طول أكبر من `isize::MAX` يُرفض قبل إنشاء الشريحة.
            unsafe { ffi_bytes_from_raw(payload.as_ptr(), (isize::MAX as usize) + 1) },
            Err(FfiSliceError::LengthOverflow)
        );

        assert_eq!(
            // SAFETY: `payload` شريحة صالحة ومهيأة بطول 3.
            unsafe { ffi_bytes_from_raw(payload.as_ptr(), payload.len()) },
            Ok(&payload[..])
        );
    }

    #[test]
    fn ffi_generic_slice_len_guard_rejects_overflow_and_accepts_valid_and_zst() {
        fn is_valid_ffi_slice_len<T>(len: usize) -> bool {
            len.checked_mul(mem::size_of::<T>())
                .is_some_and(|b| b <= isize::MAX as usize)
        }

        let max_u64_len = (isize::MAX as usize) / mem::size_of::<u64>();

        // فيضان الضرب يعيد `None` ويجب رفضه (على خلاف المقارنة الخاطئة `<= Some(...)`).
        assert!(usize::MAX.checked_mul(mem::size_of::<u64>()).is_none());
        assert!(!is_valid_ffi_slice_len::<u64>(usize::MAX));

        // تجاوز حد `isize::MAX` بايت بدون فيضان `usize` يجب رفضه أيضًا.
        assert!(!is_valid_ffi_slice_len::<u64>(max_u64_len + 1));

        // الأطوال الصالحة لـ `u64` بما فيها الحد الأقصى الدقيق مقبولة.
        assert!(is_valid_ffi_slice_len::<u64>(0));
        assert!(is_valid_ffi_slice_len::<u64>(1));
        assert!(is_valid_ffi_slice_len::<u64>(16));
        assert!(is_valid_ffi_slice_len::<u64>(max_u64_len));

        // الأنواع صفرية الحجم (`()`) ناتج ضربها `Some(0)` فتقبل أي طول وفق عقد `from_raw_parts`.
        assert!(is_valid_ffi_slice_len::<()>(0));
        assert!(is_valid_ffi_slice_len::<()>(1));
        assert!(is_valid_ffi_slice_len::<()>(isize::MAX as usize));
        assert!(is_valid_ffi_slice_len::<()>(usize::MAX));
    }

    #[test]
    fn opaque_handle_enforces_npo_and_single_drop_raii() {
        assert_eq!(mem::size_of::<OpaqueCContext>(), 0);
        assert_eq!(
            mem::size_of::<OpaqueHandle>(),
            mem::size_of::<*mut OpaqueCContext>()
        );
        assert_eq!(
            mem::align_of::<OpaqueHandle>(),
            mem::align_of::<*mut OpaqueCContext>()
        );
        // تحسين المؤشر الصفري (NPO): Option<OpaqueHandle> يطابق حجم *mut OpaqueCContext تمامًا.
        assert_eq!(
            mem::size_of::<Option<OpaqueHandle>>(),
            mem::size_of::<*mut OpaqueCContext>()
        );

        let before = ffi_ctx_destroy_count();
        // SAFETY: المؤشر الصفري يعيد `None` دون استدعاء `ffi_ctx_destroy`.
        assert!(unsafe { OpaqueHandle::from_raw(ptr::null_mut()) }.is_none());
        assert_eq!(ffi_ctx_destroy_count(), before);

        let raw_ctx = ffi_ctx_create();
        // SAFETY: `raw_ctx` أُنشئ للتو عبر `ffi_ctx_create` وهو مملوك حصريًا.
        let handle = unsafe { OpaqueHandle::from_raw(raw_ctx) }.expect("مقبض غير صفري");
        assert_eq!(handle.as_raw(), raw_ctx);
        assert_eq!(ffi_ctx_destroy_count(), before);

        // تحرير RAII حتمي لمرة واحدة فقط عند الإسقاط.
        drop(handle);
        assert_eq!(ffi_ctx_destroy_count(), before + 1);

        // نقل الملكية عبر `into_raw` يمنع تشغيل `Drop` حتى يُحرَّر المؤشر يدويًا.
        let raw_transfer = ffi_ctx_create();
        // SAFETY: `raw_transfer` مقبض مملوك أُنشئ عبر `ffi_ctx_create`.
        let transferred = unsafe { OpaqueHandle::from_raw(raw_transfer) }.expect("مقبض غير صفري");
        let leaked_raw = transferred.into_raw();
        assert_eq!(leaked_raw, raw_transfer);
        assert_eq!(ffi_ctx_destroy_count(), before + 1);

        // SAFETY: `leaked_raw` لم يُحرّر بعد بفضل `into_raw`، فنحرّره مرة واحدة الآن.
        unsafe { ffi_ctx_destroy(leaked_raw) };
        assert_eq!(ffi_ctx_destroy_count(), before + 2);
    }

    #[test]
    fn ffi_invoke_callback_supports_null_npo_and_valid_callbacks() {
        extern "C" fn add_ten(x: c_int) -> c_int {
            x + 10
        }

        extern "C" fn negate(x: c_int) -> c_int {
            -x
        }

        assert_eq!(mem::size_of::<FfiCallback>(), mem::size_of::<usize>());
        assert_eq!(ffi_invoke_callback(Some(add_ten), 32), 42);
        assert_eq!(ffi_invoke_callback(Some(negate), 7), -7);
        assert_eq!(ffi_invoke_callback(None, 32), FFI_ERR_NULL);
    }

    #[test]
    fn pinned_self_ref_reads_bytes_safely_under_pin_rc() {
        let pinned = PinnedSelfRef::new(b"miri-pinned");
        assert_eq!(pinned.as_ref().as_bytes(), b"miri-pinned");

        let empty = PinnedSelfRef::new(b"");
        assert_eq!(empty.as_ref().as_bytes(), b"");

        let long_input = [b'Z'; 48];
        let truncated = PinnedSelfRef::new(&long_input);
        assert_eq!(truncated.as_ref().as_bytes(), &[b'Z'; 32]);
    }

    #[test]
    fn pinned_self_ref_move_swap_and_clone_are_miri_sound() {
        fn roundtrip(p: Pin<Rc<PinnedSelfRef>>) -> Pin<Rc<PinnedSelfRef>> {
            assert_eq!(p.as_ref().as_bytes(), b"alpha-buffer");
            p
        }

        let mut a = PinnedSelfRef::new(b"alpha-buffer");
        let mut b = PinnedSelfRef::new(b"beta-buffer");

        // نقل المقبض عبر حدود دالة دون إعادة وسم `Unique` على التخصيص الداخلي.
        a = roundtrip(a);
        assert_eq!(a.as_ref().as_bytes(), b"alpha-buffer");

        // تبديل مقبضَي `Pin<Rc<PinnedSelfRef>>` بأمان دون تحريك التخصيص المثبّت في الكومة.
        mem::swap(&mut a, &mut b);
        assert_eq!(a.as_ref().as_bytes(), b"beta-buffer");
        assert_eq!(b.as_ref().as_bytes(), b"alpha-buffer");

        // استنساخ `Pin<Rc<PinnedSelfRef>>` وإسقاط النسخة الأصلية ثم القراءة عبر النسخة المستنسخة.
        let cloned = a.clone();
        assert_eq!(a.as_ref().as_bytes(), b"beta-buffer");
        assert_eq!(cloned.as_ref().as_bytes(), b"beta-buffer");
        drop(a);
        assert_eq!(cloned.as_ref().as_bytes(), b"beta-buffer");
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

    #[test]
    fn maybe_uninit_partial_prefix_and_drop_are_miri_sound() {
        let mut slot: MaybeUninit<String> = MaybeUninit::uninit();
        slot.write(String::from("uninit"));
        // SAFETY: `slot` مُهيّأ بـ `String` صالح عبر `write` أعلاه.
        unsafe {
            slot.assume_init_mut().push_str("-verified");
            assert_eq!(slot.assume_init_ref(), "uninit-verified");
            slot.assume_init_drop();
        }

        let mut buf: [MaybeUninit<u8>; 12] = [const { MaybeUninit::uninit() }; 12];
        let src = b"prefix";
        for (dst, &byte) in buf[..src.len()].iter_mut().zip(src) {
            dst.write(byte);
        }
        // SAFETY: البادئة `0..src.len()` مهيّأة بالكامل، ولا نلمس الذيل غير المهيّأ.
        let init_slice = unsafe { slice::from_raw_parts(buf.as_ptr().cast::<u8>(), src.len()) };
        assert_eq!(init_slice, b"prefix");
    }
}
