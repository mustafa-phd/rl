//! تدريب 02 — سمات الرابط غير الآمنة في Rust 2024 (`#[unsafe(no_mangle)]` و`#[unsafe(link_section = ...)]`).
//!
//! المهمة: بدءًا من إصدار Rust 2024 أصبحت سمات `no_mangle` و`link_section` سمات غير آمنة
//! يجب تغليفها بـ `#[unsafe(...)]` لأن تصادم الرموز أو إساءة مقطع ELF يسبّب UB صامتًا عند الرابط.
//! أصلح السمات أدناه مع الإبقاء على تصدير الرمز ومقطع `.text` حتى يترجم الملف وينجح `main`.

// خطأ مقصود (Rust 2024): كتابة `#[no_mangle]` و`#[link_section = ".text"]` دون `unsafe(...)`!
#[no_mangle]
#[link_section = ".text"]
pub extern "C" fn xdp_status_code(allow: bool) -> u32 {
    if allow { 2 } else { 1 }
}

fn main() {
    assert_eq!(xdp_status_code(true), 2);
    assert_eq!(xdp_status_code(false), 1);
}
