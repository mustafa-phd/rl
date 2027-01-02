//! تمارين درس 7.3: حدود C FFI و ABI (`#[repr(C)]`, `extern "C"`, `CStr`, `catch_unwind`,
//! فك ترميز التعدادات بـ `TryFrom` في `FfiStatus`, ومقبض الملكية المعتم `OpaqueHandle` مع RAII و NPO)
//! دون أي استدعاءات `libc` خارجية حتى يعمل كل اختبار بنظافة تحت Miri.

use std::ffi::{c_char, c_int};
use std::marker::{PhantomData, PhantomPinned};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};

/// رمز نجاح لعمليات C ABI.
pub const FFI_OK: c_int = 0;
/// رمز خطأ عند تمرير مؤشر صفري (`NULL`) إلى حدّ FFI.
pub const FFI_ERR_NULL: c_int = -1;
/// رمز خطأ عند التقاط `panic!` داخل حدّ `extern "C"` عبر `catch_unwind`.
pub const FFI_ERR_PANIC: c_int = -2;

/// أخطاء التحقق عند حدود FFI.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FfiError {
    NullPointer,
    LengthOverflow,
}

/// هيكل نتيجة متوافق ثنائيًا مع لغة C (`#[repr(C)]`) لتمثيل رمز الحالة وطول النص.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FfiInspectResult {
    pub code: c_int,
    pub len: usize,
}

/// تحقّق من ثوابت حدود FFI ثم مرّر شريحة `&[u8]` مقيّدة النطاق إلى الإغلاق `f`.
///
/// يمنع توقيع الرتبة العليا (**HRTB**: `for<'a> FnOnce(&'a [u8]) -> R`) تهريب الشريحة
/// خارج الإغلاق أو ترقيتها إلى `'static` في وقت الترجمة.
///
/// العقد المطلوب:
/// - إذا كان `len == 0`، استدعِ `f(&[])` وأعد `Ok(...)` حتى لو كان `ptr` صفريًا.
/// - إذا كان `ptr` صفريًا مع `len > 0`، أعد `Err(FfiError::NullPointer)`.
/// - إذا تجاوز `len` الحد الأقصى المسموح به للشرائح (`isize::MAX as usize`)، أعد `Err(FfiError::LengthOverflow)`.
/// - خلاف ذلك، أنشئ شريحة `&[u8]` تغطي البايتات الصالحة ومرّرها إلى `f` ثم أعد `Ok(f(slice))`.
///
/// # Safety
/// إذا كان `ptr` غير فارغ و `len > 0`، يجب أن يشير `ptr` إلى `len` بايت مهيّأ
/// ومتجاور وصالح للقراءة وغير معدَّل طوال تنفيذ الإغلاق `f`.
///
/// يمنع المترجم تهريب الشريحة `&[u8]` خارج إغلاق `with_ffi_bytes`:
///
/// ```compile_fail,E0521
/// use ex_07_unsafe_ffi::with_ffi_bytes;
///
/// let data = [1u8, 2, 3];
/// let mut escaped: Option<&[u8]> = None;
/// // SAFETY: `data` مصفوفة صالحة طوال الاستدعاء.
/// let _ = unsafe {
///     with_ffi_bytes(data.as_ptr(), data.len(), |bytes| {
///         escaped = Some(bytes);
///     })
/// };
/// let _ = escaped;
/// ```
///
/// كما يمنع ترقية الشريحة إلى `'static`:
///
/// ```compile_fail,E0521
/// use ex_07_unsafe_ffi::with_ffi_bytes;
///
/// let data = [1u8, 2, 3];
/// let mut escaped: &'static [u8] = &[];
/// // SAFETY: `data` مصفوفة صالحة طوال الاستدعاء.
/// let _ = unsafe {
///     with_ffi_bytes(data.as_ptr(), data.len(), |bytes| {
///         escaped = bytes;
///     })
/// };
/// let _ = escaped;
/// ```
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub unsafe fn with_ffi_bytes<R>(
    ptr: *const u8,
    len: usize,
    f: impl for<'a> FnOnce(&'a [u8]) -> R,
) -> Result<R, FfiError> {
    todo!("تحقق من حدود FFI ثم مرّر الشريحة إلى الإغلاق المقيّد النطاق")
}

#[cfg(test)]
thread_local! {
    static INJECT_INSPECT_CSTR_PANIC: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// حساب طول نص C منتهٍ ببايت NUL (تُستدعى داخل `catch_unwind` في [`ffi_inspect_cstr`]
/// وتدعم حقن `panic!` اختباريًا للتحقق من مسار العزل عبر حدود `extern "C"`).
///
/// # Safety
/// يجب أن يكون `ptr` غير صفري ويشير إلى نص C صالح ومنتهٍ ببايت NUL (`\0`) طوال الاستدعاء.
#[allow(dead_code)]
unsafe fn inspect_cstr_len(ptr: *const c_char) -> usize {
    #[cfg(test)]
    if INJECT_INSPECT_CSTR_PANIC.with(std::cell::Cell::get) {
        panic!("ذعر محقون اختباريًا داخل ffi_inspect_cstr");
    }
    // SAFETY: يضمن عقد `# Safety` أن `ptr` غير صفري ويشير إلى نص C صالح ومنتهٍ ببايت NUL.
    unsafe { std::ffi::CStr::from_ptr(ptr) }.to_bytes().len()
}

/// دالة بواجهة C ABI تفحص نص C منتهيًا ببايت NUL وتعيد طوله داخل `FfiInspectResult`.
///
/// العقد المطلوب:
/// - عند `ptr == null`، أعد `FfiInspectResult { code: FFI_ERR_NULL, len: 0 }`.
/// - امنع عبور أي `panic!` عبر `extern "C"` بتغليف استدعاء `inspect_cstr_len(ptr)` داخل
///   `catch_unwind` وأعد `FfiInspectResult { code: FFI_ERR_PANIC, len: 0 }` عند وقوعه.
/// - عند النجاح أعد `FFI_OK` مع طول البايتات قبل بايت NUL.
///
/// # Safety
/// إذا لم يكن `ptr` صفريًا، يجب أن يشير إلى نص C صالح ومنتهٍ ببايت NUL (`\0`) طوال الاستدعاء.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub unsafe extern "C" fn ffi_inspect_cstr(ptr: *const c_char) -> FfiInspectResult {
    // قيمة حارسة مكسورة عمدًا لتفادي SIGABRT الناتج عن panic داخل extern "C".
    FfiInspectResult { code: -99, len: 0 }
}

/// دالة بواجهة C ABI تحسب `numerator / denominator` بأمان ضد عبور `panic!` وتكتب النتيجة في `out`.
///
/// العقد المطلوب:
/// - إذا كان `out` صفريًا، أعد `FFI_ERR_NULL` فورًا دون تنفيذ القسمة.
/// - التقط أي `panic!` ناتج عن القسمة على صفر أو فيضان `c_int::MIN / -1` وأعد `FFI_ERR_PANIC`
///   دون تعديل `*out`.
/// - عند النجاح اكتب النتيجة في `out` دون إسقاط محتوى سابق غير مهيأ وأعد `FFI_OK`.
///
/// # Safety
/// إذا لم يكن `out` صفريًا، يجب أن يكون مؤشرًا محاذًى وصالحًا للكتابة لقيمة `c_int`.
#[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
pub unsafe extern "C" fn ffi_guarded_div(
    numerator: c_int,
    denominator: c_int,
    out: *mut c_int,
) -> c_int {
    // قيمة حارسة مكسورة عمدًا لتفادي SIGABRT الناتج عن panic داخل extern "C".
    -99
}

/// تعداد حالة مُعرَّف بتمثيل `i32` لفك ترميز القيم الصحيحة القادمة عبر `extern "C"`
/// عبر [`TryFrom<c_int>`] بدل قبول `enum` مباشرةً عبر حدود FFI.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiStatus {
    /// نجحت العملية (`0`).
    Ok = 0,
    /// يُنصح بإعادة المحاولة لاحقًا (`1`).
    Retry = 1,
    /// رُفضت العملية (`2`).
    Denied = 2,
}

impl TryFrom<c_int> for FfiStatus {
    type Error = c_int;

    /// حوّل القيم المعروفة (`0`/`1`/`2`) إلى المتغير المقابل، وأعد `Err(raw)` لأي قيمة غير معروفة.
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
    fn try_from(raw: c_int) -> Result<Self, Self::Error> {
        todo!("نفّذ فك ترميز المميّزات بأمان عبر TryFrom")
    }
}

/// نوع C معتم (`Opaque Type`): حجمه `0` بايت، و `!Send` و `!Sync` و `!Unpin`.
#[repr(C)]
pub struct OpaqueCContext {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

/// عدّاد رتيب لمرات التحرير عبر [`sim_ctx_destroy`] للتحقق الحتمي من إسقاط RAII لمرة واحدة.
static SIM_CTX_DESTROY_CALLS: AtomicUsize = AtomicUsize::new(0);

/// محاكاة آمنة تحت Miri لدالة C تنشئ سياقًا معتمًا مملوكًا.
pub extern "C" fn sim_ctx_create() -> *mut OpaqueCContext {
    catch_unwind(|| Box::into_raw(Box::new(0u64)).cast::<OpaqueCContext>())
        .unwrap_or(std::ptr::null_mut())
}

/// محاكاة آمنة تحت Miri لدالة C تحرّر سياقًا معتمًا أُنشئ عبر [`sim_ctx_create`].
///
/// # Safety
/// إذا لم يكن `raw` صفريًا، يجب أن يكون مؤشرًا مملوكًا وحصريًا أُنشئ عبر [`sim_ctx_create`]
/// ولم يُحرَّر من قبل.
pub unsafe extern "C" fn sim_ctx_destroy(raw: *mut OpaqueCContext) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !raw.is_null() {
            SIM_CTX_DESTROY_CALLS.fetch_add(1, Ordering::Relaxed);
            // SAFETY: `raw` أُنشئ عبر `Box::into_raw(Box::new(0u64))` في `sim_ctx_create`.
            unsafe {
                drop(Box::from_raw(raw.cast::<u64>()));
            }
        }
    }));
}

/// إرجاع العدد التراكمي لمرات التحرير عبر [`sim_ctx_destroy`].
pub fn sim_ctx_destroy_count() -> usize {
    SIM_CTX_DESTROY_CALLS.load(Ordering::Relaxed)
}

/// غلاف ملكية صفري التكلفة (**RAII**، `#[repr(transparent)]`) حول [`NonNull<OpaqueCContext>`].
///
/// الثوابت المطلوبة:
/// - غير قابل للنسخ (`!Copy` و `!Clone`) لمنع التحرير المزدوج.
/// - يحقّق تحسين المؤشر الصفري (**NPO**): حجم `Option<OpaqueHandle>` يساوي حجم `*mut OpaqueCContext`.
/// - يحرّر المقبض تلقائيًا مرة واحدة عند الإسقاط عبر [`sim_ctx_destroy`].
///
/// محاولة بناء الحقل الداخلي مباشرةً من خارج الحزمة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use ex_07_unsafe_ffi::ffi::{OpaqueCContext, OpaqueHandle};
/// use std::ptr::NonNull;
///
/// fn forge() -> OpaqueHandle {
///     OpaqueHandle { 0: NonNull::<OpaqueCContext>::dangling() }
/// }
/// ```
#[repr(transparent)]
#[derive(Debug)]
pub struct OpaqueHandle(NonNull<OpaqueCContext>);

impl OpaqueHandle {
    /// تبنّي ملكية مؤشر خام قادم من [`sim_ctx_create`] مع إرجاع `None` إذا كان `raw` صفريًا.
    ///
    /// # Safety
    /// إذا لم يكن `raw` صفريًا، يجب أن يكون مقبضًا مملوكًا وحصريًا أُنشئ عبر [`sim_ctx_create`].
    #[expect(unused_variables, reason = "غير مستخدم حتى إكمال التمرين")]
    pub unsafe fn from_raw(raw: *mut OpaqueCContext) -> Option<Self> {
        todo!("تبنَّ ملكية المؤشر غير الصفري أو أعد None")
    }

    /// استعارة المؤشر الخام دون التخلي عن الملكية.
    #[expect(
        clippy::panic,
        reason = "تمرين بداية غير محلول داخل const fn حتى يكمله المتعلّم"
    )]
    pub const fn as_raw(&self) -> *mut OpaqueCContext {
        panic!("غير مُنفَّذ بعد")
    }

    /// التخلّي عن الملكية وإرجاع المؤشر الخام دون تشغيل [`Drop`].
    pub fn into_raw(self) -> *mut OpaqueCContext {
        todo!("انقل الملكية للخارج دون تشغيل Drop")
    }
}

impl Drop for OpaqueHandle {
    fn drop(&mut self) {
        todo!("حرّر المقبض المعتم عبر دالة التحرير المناسبة")
    }
}

#[cfg(test)]
#[path = "ffi_tests.rs"]
mod tests;
