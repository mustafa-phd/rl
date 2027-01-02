//! مثال قابل للتشغيل: حدود C FFI (`unsafe extern "C"`, `#[repr(C)]`, `CStr`, `catch_unwind`,
//! `FfiStatus`/`TryFrom`, `ffi_bool_from_u8`, `is_valid_ffi_slice_len`, `with_ffi_bytes`, `OpaqueHandle`, و `Option<extern "C-unwind" fn>`).
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary`
//!
//! > ملاحظة: نعزل استدعاءات `libc` الخارجية (`abs`) في هذا المثال حتى تبقى اختبارات المكتبة
//! > في `src/lib.rs` (بما فيها دوال Rust المصدَّرة بـ `extern "C"`) قابلة للتحقق الكامل تحت **Miri**.

use std::ffi::{CString, c_int};
use std::mem;
use std::ptr;

use level_07_unsafe_miri::{
    CFrameHeader, FFI_ERR_NULL, FFI_ERR_OVERFLOW, FFI_ERR_PANIC, FFI_OK, FfiCallback,
    FfiSliceError, FfiStatus, OpaqueCContext, OpaqueHandle, PacketStat, RustFrameHeader,
    c_frame_header_offset_flags, c_frame_header_offset_length, c_frame_header_size,
    ffi_add_checked, ffi_bool_from_u8, ffi_ctx_create, ffi_ctx_destroy, ffi_ctx_destroy_count,
    ffi_guarded_div, ffi_inspect_cstr, ffi_invoke_callback, frame_header_checksum_via_c,
    is_valid_ffi_slice_len, sum_bytes_via_c, with_ffi_bytes,
};

// إعلان دالة من مكتبة C القياسية (libc) بصيغة Rust 2024 الصريحة `unsafe extern "C"`.
// SAFETY: توقيع `abs(c_int) -> c_int` يطابق واجهة libc القياسية لـ C ABI.
unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
}

extern "C-unwind" fn double_val(x: c_int) -> c_int {
    x.checked_mul(2).unwrap_or(FFI_ERR_OVERFLOW)
}

fn verify_real_c_bridge(payload: &[u8]) -> (i32, i32) {
    assert_eq!(mem::size_of::<CFrameHeader>(), c_frame_header_size());
    assert_eq!(
        mem::offset_of!(CFrameHeader, length),
        c_frame_header_offset_length()
    );
    assert_eq!(
        mem::offset_of!(CFrameHeader, flags),
        c_frame_header_offset_flags()
    );
    assert_eq!(mem::size_of::<CFrameHeader>(), 12);
    assert_eq!(mem::size_of::<RustFrameHeader>(), 8);
    let hdr = CFrameHeader {
        tag: 7,
        length: 1024,
        flags: 0x0010,
    };
    let c_hdr_checksum = frame_header_checksum_via_c(&hdr);
    assert_eq!(c_hdr_checksum, 7 + 1024 + 16);
    let c_bytes_sum = sum_bytes_via_c(payload);
    assert_eq!(c_bytes_sum, 100);
    (c_hdr_checksum, c_bytes_sum)
}

fn verify_opaque_handle_lifecycle() -> Result<(bool, bool, usize), Box<dyn std::error::Error>> {
    assert_eq!(
        mem::size_of::<OpaqueHandle>(),
        mem::size_of::<*mut OpaqueCContext>()
    );
    assert_eq!(
        mem::size_of::<Option<OpaqueHandle>>(),
        mem::size_of::<*mut OpaqueCContext>()
    );
    // SAFETY: تمرير `null` آمن ويعيد `None` دون تشغيل `Drop`.
    let null_handle = unsafe { OpaqueHandle::from_raw(ptr::null_mut()) };
    assert!(null_handle.is_none());

    let drops_before = ffi_ctx_destroy_count();
    let raw_ctx = ffi_ctx_create();
    // SAFETY: `raw_ctx` مقبض مملوك وحصري أُنشئ عبر `ffi_ctx_create`.
    let valid_handle = unsafe { OpaqueHandle::from_raw(raw_ctx) }.ok_or("مقبض غير صفري")?;
    assert_eq!(valid_handle.as_raw(), raw_ctx);
    let valid_non_null = !valid_handle.as_raw().is_null();
    drop(valid_handle);
    assert_eq!(ffi_ctx_destroy_count(), drops_before + 1);

    // نقل الملكية عبر `into_raw` ثم التحرير الصريح عبر `ffi_ctx_destroy`
    let transferred_raw = ffi_ctx_create();
    // SAFETY: `transferred_raw` مقبض مملوك أُنشئ عبر `ffi_ctx_create`.
    let transferred = unsafe { OpaqueHandle::from_raw(transferred_raw) }.ok_or("مقبض غير صفري")?;
    let raw_out = transferred.into_raw();
    assert_eq!(raw_out, transferred_raw);
    assert_eq!(ffi_ctx_destroy_count(), drops_before + 1);
    // SAFETY: `raw_out` لم يُحرَّر عبر `Drop` بفضل `into_raw` فنحرّره مرة واحدة الآن.
    unsafe { ffi_ctx_destroy(raw_out) };
    assert_eq!(ffi_ctx_destroy_count(), drops_before + 2);
    Ok((
        null_handle.is_none(),
        valid_non_null,
        ffi_ctx_destroy_count() - drops_before,
    ))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1) استدعاء دالة C خارجية من libc
    // SAFETY: `abs` من libc تقبل أي `c_int` ما عدا `c_int::MIN` (حيث يفيض `-MIN`).
    let positive = unsafe { abs(-42) };
    assert_eq!(positive, 42);

    // 2) فحص نص C عبر دالة Rust مصدَّرة بواجهة C ABI مع رفض المؤشر الصفري
    let msg = CString::new("hello-ffi")?;
    // SAFETY: `msg` كائن `CString` حيّ ومنتهٍ ببايت NUL طوال الاستدعاء.
    let stat = unsafe { ffi_inspect_cstr(msg.as_ptr()) };
    assert_eq!(
        stat,
        PacketStat {
            code: FFI_OK,
            len: 9
        }
    );

    // SAFETY: تمرير مؤشر صفري مدعوم صراحةً ويعيد `FFI_ERR_NULL`.
    let null_stat = unsafe { ffi_inspect_cstr(ptr::null()) };
    assert_eq!(null_stat.code, FFI_ERR_NULL);

    // 3) جمع مفحوص ضد الفيضان مع مؤشر مخرج `out`
    let mut sum: c_int = 0;
    // SAFETY: `&mut sum` مؤشر محاذٍ وصالح للكتابة لمتغير `c_int` حيّ.
    assert_eq!(unsafe { ffi_add_checked(10, 32, &mut sum) }, FFI_OK);
    assert_eq!(sum, 42);

    assert_eq!(
        // SAFETY: `&mut sum` لا يزال مؤشرًا محاذًى وصالحًا للكتابة؛ الفيضان يتركه دون تعديل.
        unsafe { ffi_add_checked(c_int::MAX, 1, &mut sum) },
        FFI_ERR_OVERFLOW
    );
    assert_eq!(sum, 42);

    // 4) احتواء `panic!` عبر `catch_unwind` قبل عبور حدود `extern "C"`
    let mut quotient: c_int = 0;
    // SAFETY: `&mut quotient` مؤشر محاذٍ وصالح للكتابة لمتغير `c_int` حيّ.
    assert_eq!(unsafe { ffi_guarded_div(84, 2, &mut quotient) }, FFI_OK);
    assert_eq!(quotient, 42);

    assert_eq!(
        // SAFETY: القسمة على صفر تُلتقط بـ `catch_unwind` وتُرجع `FFI_ERR_PANIC` بدل إجهاض العملية.
        unsafe { ffi_guarded_div(84, 0, &mut quotient) },
        FFI_ERR_PANIC
    );
    assert_eq!(quotient, 42);

    // 5) فك ترميز تعداد الحالة `FfiStatus` عبر `TryFrom<c_int>` بدل قبول `enum` مباشرةً عبر FFI
    let status_ok = FfiStatus::try_from(FFI_OK);
    let status_denied = FfiStatus::try_from(2);
    let status_null = FfiStatus::try_from(FFI_ERR_NULL);
    let status_invalid = FfiStatus::try_from(99);
    assert_eq!(status_ok, Ok(FfiStatus::Ok));
    assert_eq!(status_denied, Ok(FfiStatus::Denied));
    assert_eq!(status_null, Ok(FfiStatus::ErrNull));
    assert_eq!(status_invalid, Err(99));

    // 6) تحويل بايت C (`u8`) إلى `bool` بأمان عبر `ffi_bool_from_u8` لتفادي UB مع القيم غير 0/1
    let bool_zero = ffi_bool_from_u8(0);
    let bool_one = ffi_bool_from_u8(1);
    let bool_nonzero = ffi_bool_from_u8(42);
    assert!(!bool_zero);
    assert!(bool_one);
    assert!(bool_nonzero);

    // 7) التحقق من طول شرائح FFI وتمرير زوج `(ptr, len)` بنطاق مقيد عبر `with_ffi_bytes`
    assert!(is_valid_ffi_slice_len::<u64>(16));
    assert!(!is_valid_ffi_slice_len::<u64>(usize::MAX));

    // SAFETY: زوج `(NULL, 0)` مدعوم صراحةً ويمرّر شريحة فارغة إلى الإغلاق دون استدعاء `slice::from_raw_parts`.
    let empty_len = unsafe { with_ffi_bytes(ptr::null(), 0, |bytes| bytes.len()) };
    assert_eq!(empty_len, Ok(0));

    // SAFETY: المؤشر الصفري مع طول موجب يُرفض قبل أي قراءة ويعيد `FfiSliceError::NullPointer`.
    let null_slice_err = unsafe { with_ffi_bytes(ptr::null(), 4, |bytes| bytes.len()) };
    assert_eq!(null_slice_err, Err(FfiSliceError::NullPointer));

    let payload = [10u8, 20, 30, 40];
    // SAFETY: `payload` مصفوفة حية ومهيأة بطول 4 بايتات متجاورة طوال تنفيذ الإغلاق.
    let valid_summary = unsafe {
        with_ffi_bytes(payload.as_ptr(), payload.len(), |bytes| {
            (bytes.len(), bytes.iter().sum::<u8>())
        })
    };
    assert_eq!(valid_summary, Ok((4, 100)));

    // 8) مقبض C معتم مملوك `OpaqueHandle` (`NonNull` + `Drop` + `#[repr(transparent)]` + NPO)
    let (null_is_none, valid_non_null, destroys) = verify_opaque_handle_lifecycle()?;

    // 9) دالة رد نداء C قابلة للفراغ (`Option<extern "C-unwind" fn>`) بفضل تحسين المؤشر الصفري (`NPO`)
    assert_eq!(mem::size_of::<FfiCallback>(), mem::size_of::<usize>());
    let cb_some = ffi_invoke_callback(Some(double_val), 21);
    let cb_overflow = ffi_invoke_callback(Some(double_val), c_int::MAX);
    let cb_none = ffi_invoke_callback(None, 21);
    assert_eq!(cb_some, 42);
    assert_eq!(cb_overflow, FFI_ERR_OVERFLOW);
    assert_eq!(cb_none, FFI_ERR_NULL);

    // 10) ربط ملف C حقيقي (`csrc/ffi_demo.c` عبر `build.rs`) ومقارنة `#[repr(C)]` مع `#[repr(Rust)]`
    let (c_hdr_checksum, c_bytes_sum) = verify_real_c_bridge(&payload);

    let (valid_len, valid_sum) =
        valid_summary.map_err(|err| format!("شريحة غير صالحة: {err:?}"))?;
    println!(
        "=== التحقق من حدود C FFI ===\n\
         libc abs(-42)={positive}, cstr_len={}, sum={sum}, quotient={quotient}\n\
         FfiStatus: ok={status_ok:?}, denied={status_denied:?}, err_null={status_null:?}, invalid={status_invalid:?}\n\
         ffi_bool_from_u8: 0=>{bool_zero}, 1=>{bool_one}, 42=>{bool_nonzero}\n\
         with_ffi_bytes: (null,0)=>{empty_len:?}, (null,4)=>{null_slice_err:?}, valid_len={valid_len}, valid_sum={valid_sum}\n\
         OpaqueHandle (RAII+NPO): null.is_none()={null_is_none}, valid_non_null={valid_non_null}, destroys={destroys}\n\
         ffi_invoke_callback: Some(21)={cb_some}, Some(MAX)={cb_overflow}, None(21)={cb_none}\n\
         real C (csrc/ffi_demo.c): sizeof(CFrameHeader)={} vs RustFrameHeader={}, checksum={c_hdr_checksum}, sum_bytes={c_bytes_sum}",
        stat.len,
        c_frame_header_size(),
        mem::size_of::<RustFrameHeader>(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_handles_normal_overflow_and_null() {
        assert_eq!(ffi_invoke_callback(Some(double_val), 21), 42);
        assert_eq!(ffi_invoke_callback(Some(double_val), -21), -42);
        assert_eq!(
            ffi_invoke_callback(Some(double_val), c_int::MAX),
            FFI_ERR_OVERFLOW
        );
        assert_eq!(
            ffi_invoke_callback(Some(double_val), c_int::MIN),
            FFI_ERR_OVERFLOW
        );
        assert_eq!(ffi_invoke_callback(None, 21), FFI_ERR_NULL);
    }
}
