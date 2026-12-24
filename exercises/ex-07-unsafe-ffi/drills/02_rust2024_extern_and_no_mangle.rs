//! تدريب 02 — بوابات FFI والرابط في Rust 2024 (سمات التصدير وكتلة الربط الخارجي).
//!
//! المهمة: حدّث سمة التصدير وكتلة الربط الخارجي لتتوافق مع قواعد Rust 2024 الصارمة،
//! مع الإبقاء على دالة الربط كليّة (`Total`) قابلة للاستدعاء بأمان في `call_triple_wrapping`.
#![crate_type = "lib"]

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

pub fn call_triple_wrapping(x: c_int) -> c_int {
    rl_drill02_triple_wrapping(x)
}
