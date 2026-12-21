//! مثال قابل للتشغيل: حدود C FFI (`unsafe extern "C"`, `#[repr(C)]`, `CStr`, `catch_unwind`,
//! `FfiStatus`/`TryFrom`, `ffi_bool_from_u8`, `ffi_bytes_from_raw`, `OpaqueHandle`, و `Option<extern "C" fn>`).
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary`
//!
//! > ملاحظة: نعزل استدعاءات `libc` الخارجية (`abs`) في هذا المثال حتى تبقى اختبارات المكتبة
//! > في `src/lib.rs` (بما فيها دوال Rust المصدَّرة بـ `extern "C"`) قابلة للتحقق الكامل تحت **Miri**.

use std::ffi::{c_int, CString};
use std::mem;
use std::ptr;

use level_07_unsafe_miri::{
    ffi_add_checked, ffi_bool_from_u8, ffi_bytes_from_raw, ffi_guarded_div, ffi_inspect_cstr,
    ffi_invoke_callback, FfiCallback, FfiSliceError, FfiStatus, OpaqueCContext, OpaqueHandle,
    PacketStat, FFI_ERR_NULL, FFI_ERR_OVERFLOW, FFI_ERR_PANIC, FFI_OK,
};

// إعلان دالة من مكتبة C القياسية (libc) بصيغة Rust 2024 الصريحة `unsafe extern "C"`.
unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
}

extern "C" fn double_val(x: c_int) -> c_int {
    x * 2
}

fn main() {
    // 1) استدعاء دالة C خارجية من libc
    // SAFETY: `abs` من libc تقبل أي `c_int` ما عدا `c_int::MIN` (حيث يفيض `-MIN`).
    let positive = unsafe { abs(-42) };
    assert_eq!(positive, 42);

    // 2) فحص نص C عبر دالة Rust مصدَّرة بواجهة C ABI مع رفض المؤشر الصفري
    let msg = CString::new("hello-ffi").expect("النص لا يحتوي بايت NUL داخلي");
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

    // SAFETY: `&mut sum` لا يزال مؤشرًا محاذًى وصالحًا للكتابة؛ الفيضان يتركه دون تعديل.
    assert_eq!(
        unsafe { ffi_add_checked(c_int::MAX, 1, &mut sum) },
        FFI_ERR_OVERFLOW
    );
    assert_eq!(sum, 42);

    // 4) احتواء `panic!` عبر `catch_unwind` قبل عبور حدود `extern "C"`
    let mut quotient: c_int = 0;
    // SAFETY: `&mut quotient` مؤشر محاذٍ وصالح للكتابة لمتغير `c_int` حيّ.
    assert_eq!(unsafe { ffi_guarded_div(84, 2, &mut quotient) }, FFI_OK);
    assert_eq!(quotient, 42);

    // SAFETY: القسمة على صفر تُلتقط بـ `catch_unwind` وتُرجع `FFI_ERR_PANIC` بدل إجهاض العملية.
    assert_eq!(
        unsafe { ffi_guarded_div(84, 0, &mut quotient) },
        FFI_ERR_PANIC
    );
    assert_eq!(quotient, 42);

    // 5) فك ترميز تعداد الحالة `FfiStatus` عبر `TryFrom<c_int>` بدل قبول `enum` مباشرةً عبر FFI
    let status_ok = FfiStatus::try_from(0);
    let status_denied = FfiStatus::try_from(2);
    let status_invalid = FfiStatus::try_from(99);
    assert_eq!(status_ok, Ok(FfiStatus::Ok));
    assert_eq!(status_denied, Ok(FfiStatus::Denied));
    assert_eq!(status_invalid, Err(99));

    // 6) تحويل بايت C (`u8`) إلى `bool` بأمان عبر `ffi_bool_from_u8` لتفادي UB مع القيم غير 0/1
    let bool_zero = ffi_bool_from_u8(0);
    let bool_one = ffi_bool_from_u8(1);
    let bool_nonzero = ffi_bool_from_u8(42);
    assert!(!bool_zero);
    assert!(bool_one);
    assert!(bool_nonzero);

    // 7) تحويل زوج `(ptr, len)` إلى `&[u8]` مع معالجة `(NULL, 0)` ورفض `(NULL, 4)`
    // SAFETY: زوج `(NULL, 0)` مدعوم صراحةً ويعيد شريحة فارغة دون استدعاء `slice::from_raw_parts`.
    let empty_slice = unsafe { ffi_bytes_from_raw(ptr::null(), 0) };
    assert_eq!(empty_slice, Ok(&[][..]));

    // SAFETY: المؤشر الصفري مع طول موجب يُرفض قبل أي قراءة ويعيد `FfiSliceError::NullPointer`.
    let null_slice_err = unsafe { ffi_bytes_from_raw(ptr::null(), 4) };
    assert_eq!(null_slice_err, Err(FfiSliceError::NullPointer));

    let payload = [10u8, 20, 30, 40];
    // SAFETY: `payload` مصفوفة حية ومهيأة بطول 4 بايتات متجاورة طوال الاستدعاء.
    let valid_slice = unsafe { ffi_bytes_from_raw(payload.as_ptr(), payload.len()) };
    assert_eq!(valid_slice, Ok(&payload[..]));

    // 8) مقبض C معتم `OpaqueHandle` صفري التكلفة (`#[repr(transparent)]`)
    assert_eq!(
        mem::size_of::<OpaqueHandle>(),
        mem::size_of::<*mut OpaqueCContext>()
    );
    let null_handle = OpaqueHandle::null();
    assert!(null_handle.is_null());

    let mut backing_ctx: u64 = 0x5A5A;
    let raw_ctx = ptr::from_mut(&mut backing_ctx).cast::<OpaqueCContext>();
    let valid_handle = OpaqueHandle::from_raw(raw_ctx);
    assert!(!valid_handle.is_null());
    assert_eq!(valid_handle.as_raw(), raw_ctx);

    // 9) دالة رد نداء C قابلة للفراغ (`Option<extern "C" fn>`) بفضل تحسين المؤشر الصفري (`NPO`)
    assert_eq!(mem::size_of::<FfiCallback>(), mem::size_of::<usize>());
    let cb_some = ffi_invoke_callback(Some(double_val), 21);
    let cb_none = ffi_invoke_callback(None, 21);
    assert_eq!(cb_some, 42);
    assert_eq!(cb_none, FFI_ERR_NULL);

    println!(
        "=== التحقق من حدود C FFI ===\n\
         libc abs(-42)={positive}, cstr_len={}, sum={sum}, quotient={quotient}\n\
         FfiStatus: ok={status_ok:?}, denied={status_denied:?}, invalid={status_invalid:?}\n\
         ffi_bool_from_u8: 0=>{bool_zero}, 1=>{bool_one}, 42=>{bool_nonzero}\n\
         ffi_bytes_from_raw: (null,0)=>{empty_slice:?}, (null,4)=>{null_slice_err:?}, valid_len={}\n\
         OpaqueHandle: null.is_null()={}, valid.is_null()={}\n\
         ffi_invoke_callback: Some(21)={cb_some}, None(21)={cb_none}",
        stat.len,
        valid_slice.expect("شريحة صالحة").len(),
        null_handle.is_null(),
        valid_handle.is_null(),
    );
}
