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
