//! مثال قابل للتشغيل: حدود C FFI (`unsafe extern "C"`, `#[repr(C)]`, `CStr`, `catch_unwind`).
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary`
//!
//! > ملاحظة: نعزل استدعاءات `libc` الخارجية (`abs`) في هذا المثال حتى تبقى اختبارات المكتبة
//! > في `src/lib.rs` (بما فيها دوال Rust المصدَّرة بـ `extern "C"`) قابلة للتحقق الكامل تحت **Miri**.

use std::ffi::{c_int, CString};
use std::ptr;

use level_07_unsafe_miri::{
    ffi_add_checked, ffi_guarded_div, ffi_inspect_cstr, PacketStat, FFI_ERR_NULL, FFI_ERR_OVERFLOW,
    FFI_ERR_PANIC, FFI_OK,
};

// إعلان دالة من مكتبة C القياسية (libc) بصيغة Rust 2024 الصريحة `unsafe extern "C"`.
unsafe extern "C" {
    fn abs(input: c_int) -> c_int;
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

    println!(
        "=== التحقق من حدود C FFI ===\nlibc abs(-42)={positive}, cstr_len={}, sum={sum}, quotient={quotient}",
        stat.len
    );
}
