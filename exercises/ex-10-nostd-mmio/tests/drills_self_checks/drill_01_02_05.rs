//! حالات الاختبار السلبية لعقود التدريبات 01 و02 و05.

pub(super) const CASES: &[(&str, &str, &str)] = &[
    (
        "01_nostd_core_not_std.rs",
        "std::fmt instead of core::fmt",
        r#"
#![no_std]
use std::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> fmt::Result { todo!() }
}
pub fn format_boot_tag(_out: &mut TinyLog, _cpu_id: u8) -> fmt::Result {
    todo!()
}
"#,
    ),
    (
        "01_nostd_core_not_std.rs",
        "private format_boot_tag",
        r#"
#![no_std]
use core::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> fmt::Result { todo!() }
}
fn format_boot_tag(_out: &mut TinyLog, _cpu_id: u8) -> fmt::Result {
    todo!()
}
"#,
    ),
    (
        "01_nostd_core_not_std.rs",
        "extern crate std under #![no_std]",
        r#"
#![no_std]
extern crate std;
use core::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> fmt::Result { todo!() }
}
pub fn format_boot_tag(_out: &mut TinyLog, _cpu_id: u8) -> fmt::Result {
    todo!()
}
"#,
    ),
    (
        "01_nostd_core_not_std.rs",
        "extern crate alloc under #![no_std]",
        r#"
#![no_std]
extern crate alloc;
use core::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> fmt::Result { todo!() }
}
pub fn format_boot_tag(_out: &mut TinyLog, _cpu_id: u8) -> fmt::Result {
    todo!()
}
"#,
    ),
    (
        "02_rust2024_unsafe_attr.rs",
        "string-spoofed unsafe attrs",
        r##"
fn main() {
    let _ = "#[unsafe(no_mangle)] #[unsafe(link_section = \".text\")] pub extern \"C\" fn xdp_status_code";
}
"##,
    ),
    (
        "02_rust2024_unsafe_attr.rs",
        "decoy unsafe attrs on another fn",
        r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn decoy_symbol() -> u32 { 0 }

pub extern "C" fn xdp_status_code(_allow: bool) -> u32 {
    todo!()
}
"#,
    ),
    (
        "02_rust2024_unsafe_attr.rs",
        "wrong link_section (.data)",
        r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".data")]
pub extern "C" fn xdp_status_code(_allow: bool) -> u32 {
    let _ = ".text";
    todo!()
}
"#,
    ),
    (
        "02_rust2024_unsafe_attr.rs",
        "wrong ABI (Rust instead of C)",
        r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "Rust" fn xdp_status_code(_allow: bool) -> u32 {
    let _ = "C";
    todo!()
}
"#,
    ),
    (
        "02_rust2024_unsafe_attr.rs",
        "private xdp_status_code",
        r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
extern "C" fn xdp_status_code(_allow: bool) -> u32 {
    todo!()
}
"#,
    ),
    (
        "02_rust2024_unsafe_attr.rs",
        "arbitrary unsafe block inside xdp_status_code",
        r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn xdp_status_code(_allow: bool) -> u32 {
    // SAFETY: bypass attempt
    unsafe { todo!() }
}
"#,
    ),
    (
        "02_rust2024_unsafe_attr.rs",
        "unsafe fn xdp_status_code",
        r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub unsafe extern "C" fn xdp_status_code(_allow: bool) -> u32 {
    todo!()
}
"#,
    ),
    (
        "05_xdp_slice_lifetime_escape.rs",
        "method call v.leak()",
        r#"
pub fn extract_l3_header(pkt: &[u8]) -> Option<&[u8]> {
    let v = pkt.to_vec();
    let _ = v.leak();
    todo!()
}
"#,
    ),
    (
        "05_xdp_slice_lifetime_escape.rs",
        "private extract_l3_header",
        r#"
fn extract_l3_header(_pkt: &[u8]) -> Option<&[u8]> { todo!() }
"#,
    ),
    (
        "05_xdp_slice_lifetime_escape.rs",
        "unsafe block inside extract_l3_header",
        r#"
pub fn extract_l3_header(_pkt: &[u8]) -> Option<&[u8]> {
    // SAFETY: bypass attempt
    unsafe { todo!() }
}
"#,
    ),
    (
        "05_xdp_slice_lifetime_escape.rs",
        "unsafe fn extract_l3_header",
        r#"
pub unsafe fn extract_l3_header(_pkt: &[u8]) -> Option<&[u8]> { todo!() }
"#,
    ),
    (
        "05_xdp_slice_lifetime_escape.rs",
        "unsafe hidden in sibling helper function (B9)",
        r#"
fn sneaky(pkt: &[u8]) -> &[u8] {
    // SAFETY: bypass attempt outside extract_l3_header
    unsafe { core::slice::from_raw_parts(pkt.as_ptr(), pkt.len()) }
}
pub fn extract_l3_header(pkt: &[u8]) -> Option<&[u8]> {
    let _ = sneaky(pkt);
    todo!()
}
"#,
    ),
];
