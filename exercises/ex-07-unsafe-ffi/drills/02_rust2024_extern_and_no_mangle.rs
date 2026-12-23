//! تدريب 02 — بوابات FFI والرابط في Rust 2024 (`#[unsafe(no_mangle)]` و `unsafe extern "C"`).
//!
//! المهمة: حدّث سمة التصدير وكتلة `extern "C"` لتتوافق مع قواعد Rust 2024 الصارمة،
//! مع الإبقاء على دالة الربط كليّة (`Total`) قابلة للاستدعاء كـ `safe fn` بلا `unsafe` في `main`.

use std::ffi::c_int;

mod abi_impl {
    use std::ffi::c_int;

    #[no_mangle]
    pub extern "C" fn rl_drill02_triple_wrapping(x: c_int) -> c_int {
        x.wrapping_mul(3)
    }
}

extern "C" {
    fn rl_drill02_triple_wrapping(x: c_int) -> c_int;
}

fn main() {
    let res = rl_drill02_triple_wrapping(14);
    assert_eq!(res, 42);
    assert_eq!(
        rl_drill02_triple_wrapping(c_int::MAX),
        c_int::MAX.wrapping_mul(3)
    );
}
