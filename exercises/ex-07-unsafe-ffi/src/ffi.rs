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
mod tests {
    use super::*;
    use std::ffi::CString;

    fn parsed_ffi_source() -> ex_guard_kit::ParsedSource {
        ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("ffi.rs"))
    }

    #[test]
    fn with_ffi_bytes_validates_boundaries() {
        let ast = parsed_ffi_source();
        ast.assert_non_exhaustive("src/ffi.rs", &["FfiError"])
            .expect("حارس #[non_exhaustive] على FfiError");
        ast.assert_newtype_private("src/ffi.rs", "OpaqueHandle")
            .expect("حارس خصوصية الحقل الداخلي في OpaqueHandle");
        assert!(
            ex_guard_kit::audit_unbounded_unsafe_lifetimes(&ast).is_empty(),
            "لا يجوز تعريض أي دالة pub unsafe fn بمدة صلاحية غير مقيدة في src/ffi.rs"
        );

        let data = [10u8, 20, 30, 40];

        assert_eq!(
            // SAFETY: (NULL, 0) يجب أن يمرّر شريحة فارغة دون تفكيك.
            unsafe { with_ffi_bytes(std::ptr::null(), 0, <[u8]>::len) },
            Ok(0)
        );
        assert_eq!(
            // SAFETY: (non-null, 0) يجب أن يمرّر شريحة فارغة دون تفكيك.
            unsafe { with_ffi_bytes(data.as_ptr(), 0, <[u8]>::to_vec) },
            Ok(Vec::new())
        );

        assert_eq!(
            // SAFETY: ptr null مع len > 0 يُرفض قبل أي قراءة.
            unsafe { with_ffi_bytes(std::ptr::null(), 4, <[u8]>::len) },
            Err(FfiError::NullPointer)
        );
        assert_eq!(
            // SAFETY: ptr null مع len == 1 يُرفض قبل أي قراءة.
            unsafe { with_ffi_bytes(std::ptr::null(), 1, <[u8]>::len) },
            Err(FfiError::NullPointer)
        );

        assert_eq!(
            // SAFETY: الطول الأكبر من isize::MAX يُرفض قبل إنشاء الشريحة.
            unsafe { with_ffi_bytes(data.as_ptr(), (isize::MAX as usize) + 1, <[u8]>::len) },
            Err(FfiError::LengthOverflow)
        );
        assert_eq!(
            // SAFETY: الطول usize::MAX يُرفض قبل إنشاء الشريحة.
            unsafe { with_ffi_bytes(data.as_ptr(), usize::MAX, <[u8]>::len) },
            Err(FfiError::LengthOverflow)
        );

        assert_eq!(
            // SAFETY: data مصفوفة صالحة ومهيأة بطول 4 طوال تنفيذ الإغلاق.
            unsafe { with_ffi_bytes(data.as_ptr(), data.len(), <[u8]>::to_vec) },
            Ok(data.to_vec())
        );
    }

    struct InspectCstrPanicGuard;

    impl InspectCstrPanicGuard {
        fn enable() -> Self {
            INJECT_INSPECT_CSTR_PANIC.with(|flag| flag.set(true));
            Self
        }
    }

    impl Drop for InspectCstrPanicGuard {
        fn drop(&mut self) {
            INJECT_INSPECT_CSTR_PANIC.with(|flag| flag.set(false));
        }
    }

    #[test]
    fn ffi_inspect_cstr_handles_null_and_valid_c_strings() {
        assert_eq!(
            // SAFETY: نمرر NULL لاختبار مسار الحماية قبل أي قراءة.
            unsafe { ffi_inspect_cstr(std::ptr::null()) },
            FfiInspectResult {
                code: FFI_ERR_NULL,
                len: 0
            }
        );

        let empty = CString::new("").expect("نص فارغ صالح");
        assert_eq!(
            // SAFETY: `empty` كائن `CString` حيّ ومنتهٍ ببايت NUL.
            unsafe { ffi_inspect_cstr(empty.as_ptr()) },
            FfiInspectResult {
                code: FFI_OK,
                len: 0
            }
        );

        let text = CString::new("rust-ffi-2024").expect("نص صالح بلا NUL داخلي");
        assert_eq!(
            // SAFETY: `text` كائن `CString` حيّ ومنتهٍ ببايت NUL طوال الاستدعاء.
            unsafe { ffi_inspect_cstr(text.as_ptr()) },
            FfiInspectResult {
                code: FFI_OK,
                len: 13
            }
        );

        // فحص ثوابت المصدر قبل حقن الذعر لتفادي إجهاض العملية (`SIGABRT`) إذا أُغفل `catch_unwind`
        let parsed = parsed_ffi_source();
        let inspect_body = parsed
            .fn_body("ffi_inspect_cstr")
            .expect("يجب أن تبقى الدالة ffi_inspect_cstr معرّفة في ffi.rs");
        assert!(
            inspect_body.contains_call("catch_unwind"),
            "يجب أن تغلّف ffi_inspect_cstr استدعاء `inspect_cstr_len` بـ `catch_unwind` لمنع عبور الذعر عبر FFI"
        );
        assert!(
            inspect_body.contains_ident("FFI_ERR_PANIC"),
            "يجب أن تعيد ffi_inspect_cstr الرمز `FFI_ERR_PANIC` عند التقاط الذعر"
        );

        // حقن ذعر فعلي داخل `inspect_cstr_len` للتأكد من عزله وإرجاع `FFI_ERR_PANIC` مع `len: 0`
        let panic_res = {
            let _inject = InspectCstrPanicGuard::enable();
            // SAFETY: `text` كائن `CString` حيّ ومنتهٍ ببايت NUL طوال الاستدعاء.
            unsafe { ffi_inspect_cstr(text.as_ptr()) }
        };
        assert_eq!(
            panic_res,
            FfiInspectResult {
                code: FFI_ERR_PANIC,
                len: 0
            },
            "يجب أن تلتقط ffi_inspect_cstr الذعر المحقون داخل `inspect_cstr_len` وتعيد `FFI_ERR_PANIC` مع `len: 0`"
        );
    }

    #[test]
    fn ffi_guarded_div_catches_panics_and_writes_output() {
        assert_eq!(
            // SAFETY: فحص null يجب أن يسبق القسمة حتى لو كان المقام صفرًا.
            unsafe { ffi_guarded_div(10, 0, std::ptr::null_mut()) },
            FFI_ERR_NULL
        );
        assert_eq!(
            // SAFETY: فحص null يجب أن يرفض مؤشر المخرج الصفري قبل أي كتابة.
            unsafe { ffi_guarded_div(10, 2, std::ptr::null_mut()) },
            FFI_ERR_NULL
        );

        let mut out: c_int = -999;
        // SAFETY: `&raw mut out` مؤشر محاذًى وصالح للكتابة.
        assert_eq!(unsafe { ffi_guarded_div(42, 6, &raw mut out) }, FFI_OK);
        assert_eq!(out, 7);

        // SAFETY: `&raw mut out` مؤشر محاذًى وصالح للكتابة.
        assert_eq!(unsafe { ffi_guarded_div(-42, 6, &raw mut out) }, FFI_OK);
        assert_eq!(out, -7);

        // فحص ثوابت المصدر قبل حالات الذعر لمنع الالتفاف عبر `checked_div` وتفادي `SIGABRT` إذا أُغفل `catch_unwind`
        let parsed = parsed_ffi_source();
        let div_body = parsed
            .fn_body("ffi_guarded_div")
            .expect("يجب أن تبقى الدالة ffi_guarded_div معرّفة في ffi.rs");
        assert!(
            div_body.contains_call("catch_unwind"),
            "يجب أن تغلّف ffi_guarded_div القسمة بـ `catch_unwind` بدل الالتفاف عليها لمنع عبور الذعر عبر FFI"
        );
        assert!(
            div_body.contains_ident("FFI_ERR_PANIC"),
            "يجب أن تعيد ffi_guarded_div الرمز `FFI_ERR_PANIC` عند التقاط الذعر"
        );

        // القسمة على صفر وفيضان c_int::MIN / -1 يجب أن تُلتقط وتعيد FFI_ERR_PANIC دون تعديل out.
        assert_eq!(
            // SAFETY: `&raw mut out` مؤشر صالح، والدالة تلتقط الـ panic ولا تكتب عند الفشل.
            unsafe { ffi_guarded_div(10, 0, &raw mut out) },
            FFI_ERR_PANIC
        );
        assert_eq!(out, -7);

        assert_eq!(
            // SAFETY: `&raw mut out` مؤشر صالح للكتابة.
            unsafe { ffi_guarded_div(c_int::MIN, -1, &raw mut out) },
            FFI_ERR_PANIC
        );
        assert_eq!(out, -7);
    }

    #[test]
    fn ffi_status_decodes_valid_and_rejects_unknown_discriminants() {
        assert_eq!(FfiStatus::try_from(0), Ok(FfiStatus::Ok));
        assert_eq!(FfiStatus::try_from(1), Ok(FfiStatus::Retry));
        assert_eq!(FfiStatus::try_from(2), Ok(FfiStatus::Denied));
        assert_eq!(FfiStatus::try_from(-1), Err(-1));
        assert_eq!(FfiStatus::try_from(3), Err(3));
        assert_eq!(FfiStatus::try_from(c_int::MIN), Err(c_int::MIN));
        assert_eq!(FfiStatus::try_from(c_int::MAX), Err(c_int::MAX));
    }

    #[test]
    fn opaque_handle_enforces_npo_and_raii_drop_cleanup() {
        assert_eq!(std::mem::size_of::<OpaqueCContext>(), 0);
        assert_eq!(
            std::mem::size_of::<OpaqueHandle>(),
            std::mem::size_of::<*mut OpaqueCContext>()
        );
        assert_eq!(
            std::mem::size_of::<Option<OpaqueHandle>>(),
            std::mem::size_of::<*mut OpaqueCContext>()
        );

        let before = sim_ctx_destroy_count();
        // SAFETY: تمرير null آمن ويعيد None دون تشغيل Drop.
        assert!(unsafe { OpaqueHandle::from_raw(std::ptr::null_mut()) }.is_none());
        assert_eq!(sim_ctx_destroy_count(), before);

        let raw = sim_ctx_create();
        // SAFETY: `raw` مقبض مملوك أُنشئ عبر `sim_ctx_create`.
        let handle = unsafe { OpaqueHandle::from_raw(raw) }.expect("مقبض غير صفري");
        assert_eq!(handle.as_raw(), raw);
        drop(handle);
        assert_eq!(sim_ctx_destroy_count(), before + 1);

        let raw2 = sim_ctx_create();
        // SAFETY: `raw2` مقبض مملوك أُنشئ عبر `sim_ctx_create`.
        let handle2 = unsafe { OpaqueHandle::from_raw(raw2) }.expect("مقبض غير صفري");
        let leaked = handle2.into_raw();
        assert_eq!(leaked, raw2);
        assert_eq!(sim_ctx_destroy_count(), before + 1);
        // SAFETY: `leaked` لم يُحرّر بفضل `into_raw` فنحرّره الآن لمنع التسريب تحت Miri.
        unsafe { sim_ctx_destroy(leaked) };
        assert_eq!(sim_ctx_destroy_count(), before + 2);
    }
}
