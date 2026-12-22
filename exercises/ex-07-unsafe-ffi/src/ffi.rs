//! تمارين درس 7.3: حدود C FFI و ABI (`#[repr(C)]`, `extern "C"`, `CStr`, `catch_unwind`,
//! فك ترميز التعدادات بـ `TryFrom` في `FfiStatus`, ومقبض الملكية المعتم `OpaqueHandle` مع RAII و NPO)
//! دون أي استدعاءات `libc` خارجية حتى يعمل كل اختبار بنظافة تحت Miri.

use std::ffi::{c_char, c_int};
use std::marker::{PhantomData, PhantomPinned};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};

/// رمز نجاح لعمليات C ABI.
pub const FFI_OK: c_int = 0;
/// رمز خطأ عند تمرير مؤشر صفري (`NULL`) إلى حدّ FFI.
pub const FFI_ERR_NULL: c_int = -1;
/// رمز خطأ عند التقاط `panic!` داخل حدّ `extern "C"` عبر `catch_unwind`.
pub const FFI_ERR_PANIC: c_int = -2;

/// أخطاء التحقق عند حدود FFI.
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

/// تحقّق من ثوابت حدود FFI ثم أنشئ شريحة `&'a [u8]`.
///
/// شرح مدة الصلاحية `'a`:
/// لأن المؤشر الخام `*const u8` لا يحمل مدة صلاحية، يختار المستدعي `'a` صراحةً أو ضمنيًا
/// ويتعهّد في عقد `# Safety` بأن تبقى الذاكرة صالحة وغير معدَّلة طوال `'a`.
///
/// القواعد المطلوبة:
/// - إذا كان `len == 0`: أعد `Ok(&[])` فورًا حتى لو كان `ptr` فارغًا (`null`)،
///   لأن `slice::from_raw_parts` يشترط مؤشرًا غير فارغ حتى عند الطول 0.
/// - إذا كان `ptr.is_null()` (مع `len > 0`): أعد `Err(FfiError::NullPointer)`.
/// - إذا كان `len > isize::MAX as usize`: أعد `Err(FfiError::LengthOverflow)`.
/// - وإلا استدعِ `unsafe { std::slice::from_raw_parts(ptr, len) }` مع تعليق `// SAFETY:`.
///
/// # Safety
/// إذا كان `ptr` غير فارغ و `len > 0`، يجب أن يشير `ptr` إلى `len` بايت مهيّأ
/// ومتجاور وصالح للقراءة طوال مدة الصلاحية `'a`.
#[allow(unused_variables)]
pub unsafe fn safe_slice_from_ffi<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], FfiError> {
    todo!("تحقق من len == 0 و ptr.is_null() و isize::MAX ثم استدعِ slice::from_raw_parts")
}

/// دالة بواجهة C ABI تفحص نص C منتهيًا ببايت NUL وتعيد طوله داخل `FfiInspectResult`.
///
/// القواعد المطلوبة:
/// - إذا كان `ptr.is_null()` فأعد فورًا `FfiInspectResult { code: FFI_ERR_NULL, len: 0 }`.
/// - غلّف قراءة `CStr::from_ptr(ptr)` داخل `std::panic::catch_unwind(AssertUnwindSafe(|| ...))`
///   بحيث يُعاد `FfiInspectResult { code: FFI_OK, len: cstr.to_bytes().len() }` عند النجاح،
///   و `FfiInspectResult { code: FFI_ERR_PANIC, len: 0 }` لو وقع أي `panic!`.
///
/// # Safety
/// إذا لم يكن `ptr` صفريًا، يجب أن يشير إلى نص C صالح ومنتهٍ ببايت NUL (`\0`) طوال الاستدعاء.
#[allow(unused_variables)]
pub unsafe extern "C" fn ffi_inspect_cstr(ptr: *const c_char) -> FfiInspectResult {
    // ثابت مكسور عمدًا (بدل todo! لأن panic داخل extern "C" يُجهض العملية فورًا بـ SIGABRT):
    // أصلحه بالتحقق من ptr.is_null() ثم catch_unwind + CStr::from_ptr.
    FfiInspectResult { code: -99, len: 0 }
}

/// دالة بواجهة C ABI تحسب `numerator / denominator` داخل `catch_unwind` وتكتب النتيجة في `out`.
///
/// القواعد المطلوبة:
/// - إذا كان `out.is_null()` فأعد `FFI_ERR_NULL` (`-1`).
/// - احسب `numerator / denominator` داخل `std::panic::catch_unwind`؛ عند القسمة على صفر أو
///   فيضان `c_int::MIN / -1` سيقع `panic!` داخل Rust ويجب التقاطه وإعادة `FFI_ERR_PANIC` (`-2`)
///   دون السماح له بالعبور خارج `extern "C"` (الذي يُجهض العملية فورًا في Rust).
/// - عند النجاح اكتب النتيجة عبر `unsafe { out.write(val); }` (وليس `*out = val`) وأعد `FFI_OK` (`0`).
///
/// # Safety
/// إذا لم يكن `out` صفريًا، يجب أن يكون مؤشرًا محاذًى وصالحًا للكتابة لقيمة `c_int`.
#[allow(unused_variables)]
pub unsafe extern "C" fn ffi_guarded_div(
    numerator: c_int,
    denominator: c_int,
    out: *mut c_int,
) -> c_int {
    // ثابت مكسور عمدًا (بدل todo! لأن panic داخل extern "C" يُجهض العملية فورًا بـ SIGABRT):
    // أصلحه بالتحقق من out.is_null() والتقاط panic القسمة عبر catch_unwind ثم الكتابة بـ out.write.
    -99
}

/// تعداد حالة مُعرَّف بتمثيل `i32` لفك ترميز القيم الصحيحة القادمة عبر `extern "C"`
/// باستخدام [`TryFrom<c_int>`] بدل قبول `enum` مباشرةً عبر حدود FFI (الذي يُحدث UB
/// فورًا عند استقبال مميّز غير صالح من C).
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

    /// حوّل `0 => Ok(Self::Ok)` و `1 => Ok(Self::Retry)` و `2 => Ok(Self::Denied)`
    /// وأي قيمة أخرى `other => Err(other)`.
    #[allow(unused_variables)]
    fn try_from(raw: c_int) -> Result<Self, Self::Error> {
        todo!("طابق 0/1/2 مع متغيرات FfiStatus وأعد Err(other) لأي قيمة غير صالحة")
    }
}

/// نوع C معتم (`Opaque Type`) يتبع توصية Rustonomicon الرسمية:
/// حجمه `0` بايت، و`!Send` و`!Sync` و`!Unpin` بفضل `PhantomData<(*mut u8, PhantomPinned)>`.
#[repr(C)]
pub struct OpaqueCContext {
    _data: [u8; 0],
    _marker: PhantomData<(*mut u8, PhantomPinned)>,
}

/// عدّاد رتيب لمرات التحرير عبر [`sim_ctx_destroy`] للتحقق الحتمي من إسقاط RAII لمرة واحدة.
static SIM_CTX_DESTROY_CALLS: AtomicUsize = AtomicUsize::new(0);

/// محاكاة آمنة تحت Miri لدالة C تنشئ سياقًا معتمًا مملوكًا (مجهَّزة مسبقًا لاستخدامها في التمرين).
pub extern "C" fn sim_ctx_create() -> *mut OpaqueCContext {
    Box::into_raw(Box::new(0u64)).cast::<OpaqueCContext>()
}

/// محاكاة آمنة تحت Miri لدالة C تحرّر سياقًا معتمًا أُنشئ عبر [`sim_ctx_create`].
///
/// # Safety
/// إذا لم يكن `raw` صفريًا، يجب أن يكون مؤشرًا مملوكًا وحصريًا أُنشئ عبر [`sim_ctx_create`]
/// ولم يُحرَّر من قبل.
pub unsafe extern "C" fn sim_ctx_destroy(raw: *mut OpaqueCContext) {
    if !raw.is_null() {
        SIM_CTX_DESTROY_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `raw` أُنشئ عبر `Box::into_raw(Box::new(0u64))` في `sim_ctx_create`.
        unsafe {
            drop(Box::from_raw(raw.cast::<u64>()));
        }
    }
}

/// إرجاع العدد التراكمي لمرات التحرير عبر [`sim_ctx_destroy`].
pub fn sim_ctx_destroy_count() -> usize {
    SIM_CTX_DESTROY_CALLS.load(Ordering::Relaxed)
}

/// غلاف ملكية صفري التكلفة (**RAII**، `#[repr(transparent)]`) حول [`NonNull<OpaqueCContext>`].
///
/// القواعد المطلوبة:
/// - لا يطبّق `Copy` ولا `Clone` لمنع التحرير المزدوج (`Double-Free`).
/// - بفضل `NonNull` يساوي حجم `Option<OpaqueHandle>` حجم `*mut OpaqueCContext` تمامًا (**NPO**).
/// - في [`Drop::drop`] استدعِ `unsafe { sim_ctx_destroy(self.0.as_ptr()); }` مع تعليق `// SAFETY:`.
/// - في [`Self::into_raw`] استخدم `std::mem::ManuallyDrop::new(self)` لمنع تشغيل `Drop` عند
///   تسليم الملكية للخارج.
#[repr(transparent)]
#[derive(Debug)]
pub struct OpaqueHandle(#[allow(dead_code)] NonNull<OpaqueCContext>);

impl OpaqueHandle {
    /// تبنّي ملكية مؤشر خام قادم من [`sim_ctx_create`] مع إرجاع `None` إذا كان `raw` صفريًا.
    ///
    /// # Safety
    /// إذا لم يكن `raw` صفريًا، يجب أن يكون مقبضًا مملوكًا وحصريًا أُنشئ عبر [`sim_ctx_create`].
    #[allow(unused_variables)]
    pub unsafe fn from_raw(raw: *mut OpaqueCContext) -> Option<Self> {
        todo!("استخدم NonNull::new(raw).map(Self)")
    }

    /// استعارة المؤشر الخام دون التخلي عن الملكية.
    pub const fn as_raw(&self) -> *mut OpaqueCContext {
        panic!("TODO: أعد self.0.as_ptr()")
    }

    /// التخلّي عن الملكية وإرجاع المؤشر الخام دون تشغيل [`Drop`].
    pub fn into_raw(self) -> *mut OpaqueCContext {
        todo!("استخدم ManuallyDrop::new(self) ثم أعد المؤشر الخام")
    }
}

impl Drop for OpaqueHandle {
    fn drop(&mut self) {
        todo!("استدعِ sim_ctx_destroy(self.0.as_ptr()) داخل unsafe مع تعليق SAFETY")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn safe_slice_from_ffi_validates_boundaries() {
        let data = [10u8, 20, 30, 40];

        // SAFETY: ptr null مع len == 0 يجب أن يعيد شريحة فارغة دون استدعاء from_raw_parts.
        let empty = unsafe { safe_slice_from_ffi(std::ptr::null(), 0) };
        assert_eq!(empty, Ok(&[][..]));

        // SAFETY: ptr null مع len > 0 يُرفض قبل أي قراءة.
        let null_err = unsafe { safe_slice_from_ffi(std::ptr::null(), 4) };
        assert_eq!(null_err, Err(FfiError::NullPointer));

        // SAFETY: الطول الأكبر من isize::MAX يُرفض قبل إنشاء الشريحة.
        let overflow_err = unsafe { safe_slice_from_ffi(data.as_ptr(), (isize::MAX as usize) + 1) };
        assert_eq!(overflow_err, Err(FfiError::LengthOverflow));

        // SAFETY: data مصفوفة صالحة ومهيأة بطول 4.
        let valid = unsafe { safe_slice_from_ffi(data.as_ptr(), data.len()) };
        assert_eq!(valid, Ok(&data[..]));
    }

    #[test]
    fn ffi_inspect_cstr_handles_null_and_valid_c_strings() {
        // SAFETY: نمرر NULL لاختبار مسار الحماية قبل أي قراءة.
        let null_res = unsafe { ffi_inspect_cstr(std::ptr::null()) };
        assert_eq!(
            null_res,
            FfiInspectResult {
                code: FFI_ERR_NULL,
                len: 0
            }
        );

        let text = CString::new("rust-ffi-2024").expect("نص صالح بلا NUL داخلي");
        // SAFETY: `text` كائن `CString` حيّ ومنتهٍ ببايت NUL طوال الاستدعاء.
        let ok_res = unsafe { ffi_inspect_cstr(text.as_ptr()) };
        assert_eq!(
            ok_res,
            FfiInspectResult {
                code: FFI_OK,
                len: 13
            }
        );
    }

    #[test]
    fn ffi_guarded_div_catches_panics_and_writes_output() {
        // SAFETY: نختبر رفض المؤشر الصفري قبل الكتابة.
        assert_eq!(
            unsafe { ffi_guarded_div(10, 2, std::ptr::null_mut()) },
            FFI_ERR_NULL
        );

        let mut out: c_int = -999;
        // SAFETY: `&raw mut out` مؤشر محاذًى وصالح للكتابة.
        assert_eq!(unsafe { ffi_guarded_div(42, 6, &raw mut out) }, FFI_OK);
        assert_eq!(out, 7);

        // القسمة على صفر وفيضان c_int::MIN / -1 يجب أن تُلتقط بـ catch_unwind وتعيد FFI_ERR_PANIC.
        // SAFETY: `&raw mut out` مؤشر صالح، والدالة تلتقط الـ panic ولا تكتب عند الفشل.
        assert_eq!(
            unsafe { ffi_guarded_div(10, 0, &raw mut out) },
            FFI_ERR_PANIC
        );
        assert_eq!(out, 7);

        // SAFETY: `&raw mut out` مؤشر صالح للكتابة.
        assert_eq!(
            unsafe { ffi_guarded_div(c_int::MIN, -1, &raw mut out) },
            FFI_ERR_PANIC
        );
        assert_eq!(out, 7);
    }

    #[test]
    fn ffi_status_decodes_valid_and_rejects_unknown_discriminants() {
        assert_eq!(FfiStatus::try_from(0), Ok(FfiStatus::Ok));
        assert_eq!(FfiStatus::try_from(1), Ok(FfiStatus::Retry));
        assert_eq!(FfiStatus::try_from(2), Ok(FfiStatus::Denied));
        assert_eq!(FfiStatus::try_from(-1), Err(-1));
        assert_eq!(FfiStatus::try_from(99), Err(99));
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
