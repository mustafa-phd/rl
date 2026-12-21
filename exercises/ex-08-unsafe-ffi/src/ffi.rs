//! تمارين درس 8.3: حدود C FFI و ABI (`#[repr(C)]`, `extern "C"`, `CStr`, `catch_unwind`)
//! دون أي استدعاءات `libc` خارجية حتى يعمل كل اختبار بنظافة تحت Miri.

use std::ffi::{c_char, c_int};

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
}
