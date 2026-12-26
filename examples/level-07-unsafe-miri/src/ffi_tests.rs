use super::*;
use std::ptr;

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
fn ffi_add_checked_and_guarded_div_reject_unaligned_out_pointers() {
    #[repr(align(8))]
    struct AlignedBuf([u8; 8]);

    let mut buf = AlignedBuf([0xAA; 8]);
    // SAFETY: الإزاحة +1 بايت تقع داخل تخصيص `buf`، فتنتج مؤشرًا غير محاذٍ لـ `c_int`.
    let unaligned_out = unsafe { buf.0.as_mut_ptr().add(1) }.cast::<c_int>();
    assert!(!unaligned_out.is_aligned());

    assert_eq!(
        // SAFETY: المؤشر غير المحاذى يُرفض قبل أي كتابة ويعيد `FFI_ERR_UNALIGNED`.
        unsafe { ffi_add_checked(10, 32, unaligned_out) },
        FFI_ERR_UNALIGNED
    );
    assert_eq!(
        // SAFETY: رفض عدم المحاذاة يسبق حتى فحص فيضان الجمع.
        unsafe { ffi_add_checked(c_int::MAX, 1, unaligned_out) },
        FFI_ERR_UNALIGNED
    );
    assert_eq!(
        // SAFETY: المؤشر غير المحاذى يُرفض قبل أي كتابة ويعيد `FFI_ERR_UNALIGNED`.
        unsafe { ffi_guarded_div(84, 2, unaligned_out) },
        FFI_ERR_UNALIGNED
    );
    assert_eq!(
        // SAFETY: رفض عدم المحاذاة يسبق حتى القسمة على صفر.
        unsafe { ffi_guarded_div(84, 0, unaligned_out) },
        FFI_ERR_UNALIGNED
    );
    assert_eq!(buf.0, [0xAA; 8]);
}

#[test]
fn ffi_status_try_from_and_bool_decoding_reject_invalid_discriminants() {
    assert_eq!(FFI_OK, 0);
    assert_eq!(FFI_ERR_NULL, -1);
    assert_eq!(FFI_ERR_PANIC, -2);
    assert_eq!(FFI_ERR_OVERFLOW, -3);
    assert_eq!(FFI_ERR_UNALIGNED, -4);

    let all_variants = [
        (0, FfiStatus::Ok),
        (1, FfiStatus::Retry),
        (2, FfiStatus::Denied),
        (-1, FfiStatus::ErrNull),
        (-2, FfiStatus::ErrPanic),
        (-3, FfiStatus::ErrOverflow),
        (-4, FfiStatus::ErrUnaligned),
    ];
    for (raw, expected) in all_variants {
        assert_eq!(expected.as_c_int(), raw);
        assert_eq!(FfiStatus::try_from(raw), Ok(expected));
        assert_eq!(FfiStatus::try_from(expected.as_c_int()), Ok(expected));
    }

    assert_eq!(FfiStatus::try_from(-5), Err(-5));
    assert_eq!(FfiStatus::try_from(3), Err(3));
    assert_eq!(FfiStatus::try_from(42), Err(42));

    assert!(!ffi_bool_from_u8(0));
    assert!(ffi_bool_from_u8(1));
    assert!(ffi_bool_from_u8(255));
}

#[test]
fn with_ffi_bytes_handles_null_zero_and_bounds() {
    let payload = [0x10u8, 0x20, 0x30];

    assert_eq!(
        // SAFETY: `(NULL, 0)` يمرّر شريحة فارغة إلى الإغلاق دون استدعاء `slice::from_raw_parts`.
        unsafe { with_ffi_bytes(ptr::null(), 0, |b| b.to_vec()) },
        Ok(Vec::new())
    );

    assert_eq!(
        // SAFETY: مؤشر صفري مع طول غير صفري يُرفض قبل أي قراءة.
        unsafe { with_ffi_bytes(ptr::null(), 3, |b| b.len()) },
        Err(FfiSliceError::NullPointer)
    );

    assert_eq!(
        // SAFETY: طول أكبر من `isize::MAX` يُرفض قبل إنشاء الشريحة.
        unsafe { with_ffi_bytes(payload.as_ptr(), (isize::MAX as usize) + 1, |b| b.len()) },
        Err(FfiSliceError::LengthOverflow)
    );

    assert_eq!(
        // SAFETY: `payload` شريحة صالحة ومهيأة بطول 3 طوال تنفيذ الإغلاق.
        unsafe { with_ffi_bytes(payload.as_ptr(), payload.len(), |b| b.to_vec()) },
        Ok(payload.to_vec())
    );
}

#[test]
fn ffi_generic_slice_len_guard_rejects_overflow_and_accepts_valid_and_zst() {
    const MAX_U64_LEN: usize = (isize::MAX as usize) / mem::size_of::<u64>();
    const {
        assert!(is_valid_ffi_slice_len::<u64>(MAX_U64_LEN));
        assert!(!is_valid_ffi_slice_len::<u64>(usize::MAX));
        assert!(is_valid_ffi_slice_len::<()>(usize::MAX));
    }

    // فيضان الضرب يعيد `None` ويجب رفضه (على خلاف المقارنة الخاطئة `<= Some(...)`).
    assert!(usize::MAX.checked_mul(mem::size_of::<u64>()).is_none());
    assert!(!is_valid_ffi_slice_len::<u64>(usize::MAX));

    // تجاوز حد `isize::MAX` بايت بدون فيضان `usize` يجب رفضه أيضًا.
    assert!(!is_valid_ffi_slice_len::<u64>(MAX_U64_LEN + 1));
    assert!(!is_valid_ffi_slice_len::<u8>((isize::MAX as usize) + 1));

    // الأطوال الصالحة لـ `u64` و `u8` بما فيها الحد الأقصى الدقيق مقبولة.
    assert!(is_valid_ffi_slice_len::<u8>(isize::MAX as usize));
    assert!(is_valid_ffi_slice_len::<u64>(0));
    assert!(is_valid_ffi_slice_len::<u64>(1));
    assert!(is_valid_ffi_slice_len::<u64>(16));
    assert!(is_valid_ffi_slice_len::<u64>(MAX_U64_LEN));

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
    extern "C-unwind" fn add_ten(x: c_int) -> c_int {
        x.checked_add(10).unwrap_or(FFI_ERR_OVERFLOW)
    }

    extern "C-unwind" fn negate(x: c_int) -> c_int {
        x.checked_neg().unwrap_or(FFI_ERR_OVERFLOW)
    }

    extern "C-unwind" fn double_val(x: c_int) -> c_int {
        x.checked_mul(2).unwrap_or(FFI_ERR_OVERFLOW)
    }

    assert_eq!(mem::size_of::<FfiCallback>(), mem::size_of::<usize>());
    assert_eq!(ffi_invoke_callback(Some(add_ten), 32), 42);
    assert_eq!(ffi_invoke_callback(Some(negate), 7), -7);
    assert_eq!(ffi_invoke_callback(Some(double_val), 21), 42);
    assert_eq!(ffi_invoke_callback(Some(double_val), -21), -42);
    assert_eq!(ffi_invoke_callback(Some(double_val), 0), 0);
    assert_eq!(
        ffi_invoke_callback(Some(double_val), c_int::MAX),
        FFI_ERR_OVERFLOW
    );
    assert_eq!(
        ffi_invoke_callback(Some(double_val), c_int::MIN),
        FFI_ERR_OVERFLOW
    );
    assert_eq!(ffi_invoke_callback(None, 32), FFI_ERR_NULL);
}

#[test]
fn ffi_invoke_callback_catches_panicking_callback() {
    extern "C-unwind" fn panicking_cb(_x: c_int) -> c_int {
        panic!("intentional callback panic")
    }

    assert_eq!(ffi_invoke_callback(Some(panicking_cb), 21), FFI_ERR_PANIC);
}
