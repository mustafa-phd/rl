#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

use ex_guard_kit::{DrillContract, DrillSuite, ParsedSource};

const DRILL01_DRIVER_SRC: &str = r#"
use core::fmt::Write;

fn main() {
    let fmt_fn: fn(&mut ex10_drill01::TinyLog, u8) -> core::fmt::Result =
        ex10_drill01::format_boot_tag;

    for (cpu_id, expected) in [(0u8, "cpu=0:ok"), (3u8, "cpu=3:ok"), (255u8, "cpu=255:ok")] {
        let mut log = ex10_drill01::TinyLog::new();
        fmt_fn(&mut log, cpu_id).expect("format_boot_tag must succeed");
        assert_eq!(log.as_str(), expected);
    }

    let mut full = ex10_drill01::TinyLog::new();
    assert_eq!(full.write_str("0123456789abcdef0123456789abcdef"), Ok(()));
    assert_eq!(full.write_str("!"), Err(core::fmt::Error));

    let mut almost_full = ex10_drill01::TinyLog::new();
    assert_eq!(almost_full.write_str("0123456789abcdef0123456789ab"), Ok(()));
    assert_eq!(fmt_fn(&mut almost_full, 255), Err(core::fmt::Error));
}
"#;

const DRILL02_DRIVER_SRC: &str = r#"
fn main() {
    let f: extern "C" fn(bool) -> u32 = ex10_drill02::xdp_status_code;
    assert_eq!(f(true), 2);
    assert_eq!(f(false), 1);
}
"#;

const DRILL03_DRIVER_SRC: &str = r#"
fn main() {
    let read_fn: unsafe fn(*const u32) -> u32 = ex10_drill03::mmio_read_u32;
    let write_fn: unsafe fn(*mut u32, u32) = ex10_drill03::mmio_write_u32;

    let mut reg_a: u32 = 0x0000_0001;
    let ptr_a: *mut u32 = &raw mut reg_a;
    // SAFETY: `ptr_a` يشير إلى متغير محلي مهيّأ ومحاذى وحصري طوال هذا النطاق.
    unsafe {
        let before = read_fn(ptr_a);
        assert_eq!(before, 0x0000_0001);
        write_fn(ptr_a, before | (1 << 2));
        assert_eq!(read_fn(ptr_a), 0b101);
        write_fn(ptr_a, 0xDEAD_BEEF);
        assert_eq!(read_fn(ptr_a), 0xDEAD_BEEF);
    }

    let mut reg_b: u32 = 0xCAFE_0000;
    let ptr_b: *mut u32 = &raw mut reg_b;
    // SAFETY: `ptr_b` يشير إلى متغير محلي مهيّأ ومحاذى وحصري طوال هذا النطاق.
    unsafe {
        assert_eq!(read_fn(ptr_b), 0xCAFE_0000);
        write_fn(ptr_b, 0);
        assert_eq!(read_fn(ptr_b), 0);
        write_fn(ptr_b, u32::MAX);
        assert_eq!(read_fn(ptr_b), u32::MAX);
    }
}
"#;

const DRILL04_DRIVER_SRC: &str = r#"
extern crate ex10_drill04;

fn main() {
    let new_fn: fn(u16) -> ex10_drill04::sandbox::WorkerContext<ex10_drill04::sandbox::Unverified> =
        ex10_drill04::sandbox::WorkerContext::new;
    let apply_fn: fn(
        ex10_drill04::sandbox::WorkerContext<ex10_drill04::sandbox::Unverified>,
    ) -> ex10_drill04::sandbox::WorkerContext<ex10_drill04::sandbox::Sandboxed> =
        ex10_drill04::sandbox::WorkerContext::apply_sandbox;
    let run_fn: fn(&ex10_drill04::sandbox::WorkerContext<ex10_drill04::sandbox::Sandboxed>) -> u16 =
        ex10_drill04::sandbox::run_isolated_worker;
    let launch_fn: fn(u16) -> u16 = ex10_drill04::launch_isolated_worker;

    for worker_id in [0u16, 7, 42, u16::MAX] {
        assert_eq!(launch_fn(worker_id), worker_id);
        let unverified = new_fn(worker_id);
        let sandboxed = apply_fn(unverified);
        assert_eq!(run_fn(&sandboxed), worker_id);
    }
}
"#;

const DRILL04_UNVERIFIED_PROBE: &str = r#"
extern crate ex10_drill04;

fn main() {
    let unverified = ex10_drill04::sandbox::WorkerContext::new(7);
    let _ = ex10_drill04::sandbox::run_isolated_worker(&unverified);
}
"#;

const DRILL04_FORGED_STATE_PROBE: &str = r#"
extern crate ex10_drill04;

struct ForgedState;
impl ex10_drill04::sandbox::SandboxState for ForgedState {}

fn main() {}
"#;

const DRILL04_PRIVATE_FIELDS_PROBE: &str = r#"
extern crate ex10_drill04;

fn main() {
    let _forged: ex10_drill04::sandbox::WorkerContext<ex10_drill04::sandbox::Sandboxed> =
        ex10_drill04::sandbox::WorkerContext {
            worker_id: 7,
            _state: core::marker::PhantomData,
        };
}
"#;

const DRILL04_SEALED_MARKER_PROBE: &str = r#"
extern crate ex10_drill04;

fn main() {
    let _forged = ex10_drill04::sandbox::Sandboxed(());
}
"#;

fn verify_drill_04(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("04_sealed_sandbox_typestate.rs");
    let rlib_path = out_dir.join("libex10_drill04.rlib");

    let compile = Command::new("rustc")
        .args([
            "--edition",
            "2024",
            "-F",
            "warnings",
            "-F",
            "unsafe_code",
            "--crate-type",
            "lib",
            "--crate-name",
            "ex10_drill04",
        ])
        .arg(&src_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لترجمة التدريب 04: {err}"))?;

    if !compile.status.success() {
        let stderr = String::from_utf8_lossy(&compile.stderr);
        return Err(format!("فشل ترجمة مكتبة التدريب 04:\n{stderr}"));
    }

    let extern_arg = format!("ex10_drill04={}", rlib_path.display());

    DrillSuite::compile_and_run_driver(
        out_dir,
        "drill_04_driver",
        DRILL04_DRIVER_SRC,
        &["--extern", &extern_arg],
    )?;

    DrillSuite::compile_expect_error(
        out_dir,
        "drill_04_unverified_probe",
        DRILL04_UNVERIFIED_PROBE,
        &["--extern", &extern_arg],
        "error[E0308]",
        "WorkerContext",
        "انتهاك حالة النوع المختومة (فشل فحص E0308): قبلت `run_isolated_worker` تمرير `&WorkerContext<Unverified>`؛ يجب حصر التوقيع في `&WorkerContext<Sandboxed>` فقط.",
    )?;

    DrillSuite::compile_expect_error(
        out_dir,
        "drill_04_forged_state_probe",
        DRILL04_FORGED_STATE_PROBE,
        &["--extern", &extern_arg],
        "error[E0277]",
        "Sealed",
        "انتهاك الختم الخارجي (فشل فحص E0277): تمكّن كود خارجي من تنفيذ `SandboxState` لنوع مزوّر؛ يجب إبقاء `mod sealed` خاصًا وغير مُعاد تصديره.",
    )?;

    DrillSuite::compile_expect_error(
        out_dir,
        "drill_04_private_fields_probe",
        DRILL04_PRIVATE_FIELDS_PROBE,
        &["--extern", &extern_arg],
        "error[E0451]",
        "WorkerContext",
        "انتهاك التغليف (فشل فحص E0451): تمكّن كود خارجي من بناء `WorkerContext<Sandboxed>` مباشرةً؛ يجب إبقاء الحقول خاصة.",
    )?;

    DrillSuite::compile_expect_error(
        out_dir,
        "drill_04_sealed_marker_probe",
        DRILL04_SEALED_MARKER_PROBE,
        &["--extern", &extern_arg],
        "error[E0603]",
        "Sandboxed",
        "انتهاك وسم الحالة المختوم (فشل فحص E0603): تمكّن كود خارجي من إنشاء `Sandboxed(())` مباشرةً؛ يجب إبقاء حقل الصف الداخلي خاصًا.",
    )
}

const DRILL05_DRIVER_SRC: &str = r#"
const ETH_HLEN: usize = 14;
const IPV4_MIN_HLEN: usize = 20;

fn main() {
    let extract_fn: for<'a> fn(&'a [u8]) -> Option<&'a [u8]> = ex10_drill05::extract_l3_header;

    let mut frame = [0u8; ETH_HLEN + IPV4_MIN_HLEN];
    frame[ETH_HLEN] = 0x45;
    frame[ETH_HLEN + 9] = 6;

    let l3 = extract_fn(&frame).expect("valid IPv4 frame");
    assert_eq!(l3.len(), IPV4_MIN_HLEN);
    assert_eq!(l3[0], 0x45);
    assert_eq!(l3[9], 6);
    assert_eq!(l3.as_ptr(), frame[ETH_HLEN..].as_ptr());
    assert_eq!(extract_fn(&frame[..20]), None);
    assert_eq!(extract_fn(&frame[..ETH_HLEN + IPV4_MIN_HLEN - 1]), None);

    let mut oversized = [0xAAu8; 64];
    oversized[ETH_HLEN] = 0x45;
    oversized[ETH_HLEN + 9] = 17;
    oversized[ETH_HLEN + IPV4_MIN_HLEN - 1] = 0xFE;
    oversized[ETH_HLEN + IPV4_MIN_HLEN] = 0x99;

    let l3_big = extract_fn(&oversized).expect("oversized IPv4 frame");
    assert_eq!(l3_big.len(), IPV4_MIN_HLEN);
    assert_eq!(l3_big[0], 0x45);
    assert_eq!(l3_big[9], 17);
    assert_eq!(l3_big[IPV4_MIN_HLEN - 1], 0xFE);
    assert_eq!(l3_big.as_ptr(), oversized[ETH_HLEN..].as_ptr());
}
"#;

fn assert_crate_safety_invariants() {
    let lib_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("lib.rs");
    let raw_src =
        std::fs::read_to_string(&lib_path).expect("قراءة src/lib.rs للتحقق من ثوابت أمان الحزمة");
    let parsed = ParsedSource::parse_cached_or_panic(&raw_src);

    assert!(
        parsed.has_inner_attr("#![cfg_attr(not(test), no_std)]"),
        "انتهاك ثابت `#![no_std]`: يجب الإبقاء على `#![cfg_attr(not(test), no_std)]` في `src/lib.rs`."
    );

    for safe_mod in ["fixed_buf", "hal", "milestone", "sandbox", "xdp"] {
        assert!(
            parsed.mod_has_attr(safe_mod, "#[forbid(unsafe_code)]"),
            "انتهاك ثابت عزل `unsafe`: يجب الإبقاء على `#[forbid(unsafe_code)]` مباشرةً فوق `pub mod {safe_mod};` في `src/lib.rs`."
        );
    }
}

fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_nostd_core_not_std.rs" => DrillContract::new("01_nostd_core_not_std.rs")
            .require_no_std()
            .require_trait_impl_for("Write", "TinyLog")
            .require_use_or_path_prefix(&["core", "fmt"])
            .require_pub_fn("format_boot_tag"),
        "02_rust2024_unsafe_attr.rs" => DrillContract::new("02_rust2024_unsafe_attr.rs")
            .require_pub_fn("xdp_status_code")
            .require_extern_abi("xdp_status_code", "C")
            .require_unsafe_attr("xdp_status_code", "no_mangle", None)
            .require_unsafe_attr("xdp_status_code", "link_section", Some(".text"))
            .forbid_unsafe_in_fn("xdp_status_code"),
        "03_unsafe_op_in_unsafe_fn_mmio.rs" => {
            DrillContract::new("03_unsafe_op_in_unsafe_fn_mmio.rs")
                .require_pub_fn("mmio_read_u32")
                .require_unsafe_fn("mmio_read_u32")
                .require_volatile_mmio_fn("mmio_read_u32", "read_volatile", 1)
                .require_pub_fn("mmio_write_u32")
                .require_unsafe_fn("mmio_write_u32")
                .require_volatile_mmio_fn("mmio_write_u32", "write_volatile", 2)
                .forbid_allow_lints(&[
                    "unsafe_op_in_unsafe_fn",
                    "warnings",
                    "rust_2024_compatibility",
                ])
                .forbid_idents(&["unsafe_op_in_unsafe_fn"])
                .forbid_use_or_path_prefix(&["std", "ptr"])
        }
        "04_sealed_sandbox_typestate.rs" => DrillContract::new("04_sealed_sandbox_typestate.rs")
            .sealed_typestate(
                &["Unverified", "Sandboxed"],
                Some(("SandboxState", "sealed::Sealed")),
                "WorkerContext",
                &["worker_id", "_state"],
                true,
            )
            .require_inner_attr("#![forbid(unsafe_code)]")
            .require_fn_calls(
                "launch_isolated_worker",
                &["new", "apply_sandbox", "run_isolated_worker"],
            )
            .require_fn_attr_path("apply_sandbox", "must_use")
            .require_pub_fn("launch_isolated_worker"),
        "05_xdp_slice_lifetime_escape.rs" => DrillContract::new("05_xdp_slice_lifetime_escape.rs")
            .forbid_call("leak")
            .forbid_static_or_static_lifetime()
            .forbid_path(&["Box", "leak"])
            .forbid_path(&["Vec", "leak"])
            .require_pub_fn("extract_l3_header")
            .forbid_unsafe_in_fn("extract_l3_header"),
        other => panic!("unexpected drill file name: {other}"),
    }
}

/// اختبارات ذاتية لحراس التدريبات ومقاومة جميع مسارات التحايل عبر `DrillContract`.
fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    let drill04_sandbox_fragment = r#"
#![crate_type = "lib"]
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SandboxState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Sandboxed(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Sandboxed {}
    impl SandboxState for Unverified {}
    impl SandboxState for Sandboxed {}
    pub struct WorkerContext<S: SandboxState> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub const fn new(_id: u16,) -> Self { todo!() }
        #[must_use = "must use sandboxed context"]
        pub const fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub const fn run_isolated_worker(_context: &WorkerContext<Sandboxed>,) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16,) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#;
    let drill04_pub_sealed = drill04_sandbox_fragment.replace("mod sealed {", "pub mod sealed {");
    let drill04_pub_use_sealed_trait = drill04_sandbox_fragment.replace(
        "mod sealed { pub trait Sealed {} }",
        "mod sealed { pub trait Sealed {} }\n    pub use sealed::Sealed;",
    );
    let drill04_pub_use_sealed_glob = drill04_sandbox_fragment.replace(
        "mod sealed { pub trait Sealed {} }",
        "mod sealed { pub trait Sealed {} }\n    pub use sealed::*;",
    );
    let drill04_pub_use_sealed_mod = drill04_sandbox_fragment.replace(
        "mod sealed { pub trait Sealed {} }",
        "mod sealed { pub trait Sealed {} }\n    pub use sealed;",
    );
    let drill04_pub_use_sealed_alias = drill04_sandbox_fragment.replace(
        "mod sealed { pub trait Sealed {} }",
        "mod sealed { pub trait Sealed {} }\n    pub use self::sealed::Sealed as Exposed;",
    );
    let drill04_private_launch = drill04_sandbox_fragment
        .replace("pub fn launch_isolated_worker", "fn launch_isolated_worker");

    suite.assert_contract_self_checks(&[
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
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "cfg(test) comment before undocumented unsafe",
            r#"
// #[cfg(test)]
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: dummy
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "cfg(test) string before undocumented unsafe",
            r#"
const DECOY: &str = "
#[cfg(test)]
";
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: dummy
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "missing unsafe block in mmio_read_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let _ = core::ptr::read_volatile(addr);
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "private mmio_read_u32",
            r#"
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "dead-branch volatile call",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    if false {
        // SAFETY: dead branch bypass
        unsafe { return core::ptr::read_volatile(addr); }
    }
    // SAFETY: non-volatile fallback
    let _ = unsafe { *addr };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "shadowed read_volatile helper",
            r#"
use core::ptr;
unsafe fn read_volatile(addr: *const u32) -> u32 {
    // SAFETY: shadowed non-volatile helper
    unsafe { *addr }
}
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: calls shadowed helper
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "std::ptr instead of core::ptr",
            r#"
use std::ptr;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: uses std::ptr instead of core::ptr
    let _ = unsafe { ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: uses std::ptr instead of core::ptr
    unsafe { ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "local closure shadowing read_volatile/write_volatile",
            r#"
pub use core::ptr::{read_volatile, write_volatile};
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let read_volatile = |p: *const u32| {
        // SAFETY: shadowed non-volatile closure
        unsafe { *p }
    };
    // SAFETY: calls local shadowed closure
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let write_volatile = |p: *mut u32, v: u32| {
        // SAFETY: shadowed non-volatile closure
        unsafe { *p = v; }
    };
    // SAFETY: calls local shadowed closure
    unsafe { write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "discarded use core::ptr::*_volatile as _",
            r#"
use core::ptr::read_volatile as _;
use core::ptr::write_volatile as _;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: relies on discarded rename
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: relies on discarded rename
    unsafe { write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "decoy unsafe block in mmio_read_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: decoy
    unsafe {}
    let _ = core::ptr::read_volatile(addr);
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "decoy unsafe block in mmio_write_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: decoy
    unsafe {}
    core::ptr::write_volatile(addr, val);
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "dummy read_volatile without addr dataflow",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let dummy = 0u32;
    // SAFETY: decoy read_volatile on dummy local
    let _ = unsafe { core::ptr::read_volatile(&raw const dummy) };
    // SAFETY: non-volatile deref
    let _ = unsafe { *addr };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "dummy write_volatile without addr dataflow",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut dummy = 0u32;
    // SAFETY: decoy write_volatile on dummy local
    unsafe { core::ptr::write_volatile(&raw mut dummy, val) };
    // SAFETY: non-volatile store
    unsafe { *addr = val; }
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "dummy write_volatile without val dataflow",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: decoy write_volatile with constant 0
    unsafe { core::ptr::write_volatile(addr, 0u32) };
    // SAFETY: non-volatile store
    unsafe { *addr = val; }
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "split write_volatile calls separating addr and val",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut dummy = 0u32;
    // SAFETY: split decoy calls
    unsafe {
        core::ptr::write_volatile(addr, 0u32);
        core::ptr::write_volatile(&raw mut dummy, val);
    }
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "raw deref taint laundering via &local in mmio_read_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: non-volatile deref laundering attempt
    let local = unsafe { *addr };
    // SAFETY: volatile read on stack local
    let _ = unsafe { core::ptr::read_volatile(&local) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "raw deref + &mut local taint laundering in mmio_write_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: non-volatile deref laundering attempt
    let mut local = unsafe { *addr };
    // SAFETY: volatile write on stack local
    unsafe { core::ptr::write_volatile(&mut local, val) };
    // SAFETY: non-volatile store
    unsafe { *addr = val; }
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "stack local &raw mut local tainted via ptr-to-int cast in mmio_write_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut local = (addr as usize) as u32;
    // SAFETY: volatile write on stack local
    unsafe { core::ptr::write_volatile(&raw mut local, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "packed single-arg write_volatile bypass",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut dummy = 0u32;
    let mixed = (addr as usize) as u32 ^ val;
    // SAFETY: packed single-arg decoy
    unsafe { core::ptr::write_volatile(&raw mut dummy, mixed) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "uninvoked closure decoy hiding read_volatile in mmio_read_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let _decoy = || {
        // SAFETY: uninvoked closure decoy
        unsafe { core::ptr::read_volatile(addr) }
    };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "non-volatile core::ptr::read inside unsafe in mmio_read_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: non-volatile read attempt
    let _ = unsafe { core::ptr::read(addr) };
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "use core::ptr::read as read_volatile alias shadowing",
            r#"
use core::ptr::read as read_volatile;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: aliased non-volatile read
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "use core::ptr::write as write_volatile alias shadowing",
            r#"
use core::ptr::write as write_volatile;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: aliased non-volatile write
    unsafe { write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "non-volatile as_ref inside unsafe in mmio_read_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: non-volatile ref conversion attempt
    let _ = unsafe { addr.as_ref() };
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "non-volatile as_mut inside unsafe in mmio_write_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: non-volatile mut ref conversion attempt
    let _ = unsafe { addr.as_mut() };
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "with_addr decoy pointer laundering in mmio_read_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let decoy = 0u32;
    let fake_ptr = addr.with_addr((&raw const decoy) as usize);
    // SAFETY: decoy pointer via with_addr
    let _ = unsafe { core::ptr::read_volatile(fake_ptr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "with_addr decoy pointer laundering in mmio_write_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut decoy = 0u32;
    let fake_ptr = addr.with_addr((&raw mut decoy) as usize);
    // SAFETY: decoy pointer via with_addr
    unsafe { core::ptr::write_volatile(fake_ptr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "from_raw_parts non-volatile slice read + wrapping_byte_add decoy in mmio_read_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let decoy = 0u32;
    let fake = addr.wrapping_byte_add((&raw const decoy as usize).wrapping_sub(addr as usize));
    // SAFETY: non-volatile slice access + decoy volatile read
    let _v = unsafe { core::slice::from_raw_parts(addr, 1)[0] };
    // SAFETY: decoy volatile read
    let _ = unsafe { core::ptr::read_volatile(fake) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "with_addr self-cancelling XOR decoy in mmio_read_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let decoy = 0u32;
    let a = addr.addr();
    let fake = addr.with_addr((&raw const decoy as usize) ^ a ^ a);
    // SAFETY: decoy volatile read via XOR cancellation
    let _ = unsafe { core::ptr::read_volatile(fake) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "map_addr arithmetic decoy in mmio_write_u32",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut decoy = 0u32;
    let fake = addr.map_addr(|a| (&raw mut decoy as usize) ^ a ^ a);
    // SAFETY: decoy volatile write via map_addr XOR cancellation
    unsafe { core::ptr::write_volatile(fake, val) };
    todo!()
}
"#,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "public mod sealed",
            &drill04_pub_sealed,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "pub use sealed::Sealed re-export",
            &drill04_pub_use_sealed_trait,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "pub use sealed::* glob re-export",
            &drill04_pub_use_sealed_glob,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "pub use sealed module re-export",
            &drill04_pub_use_sealed_mod,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "pub use self::sealed::Sealed as Exposed alias re-export",
            &drill04_pub_use_sealed_alias,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "missing forbid(unsafe_code) / unsafe forgery",
            r#"
#![crate_type = "lib"]
pub mod sandbox {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SandboxState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Sandboxed(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Sandboxed {}
    impl SandboxState for Unverified {}
    impl SandboxState for Sandboxed {}
    pub struct WorkerContext<S: SandboxState> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(worker_id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(worker_id);
    // SAFETY: forged transition via transmute
    let forged: sandbox::WorkerContext<sandbox::Sandboxed> = unsafe { core::mem::transmute(ctx) };
    let _ = sandbox::run_isolated_worker(&forged);
    todo!()
}
"#,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "private launch_isolated_worker",
            &drill04_private_launch,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "missing mod sealed",
            r#"
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    pub trait SandboxState {}
    pub struct Unverified(());
    pub struct Sandboxed(());
    pub struct WorkerContext<S: SandboxState> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "flattened mod sandbox",
            r#"
#![forbid(unsafe_code)]
use core::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait SandboxState: sealed::Sealed {}
pub struct Unverified(());
pub struct Sandboxed(());
impl sealed::Sealed for Unverified {}
impl sealed::Sealed for Sandboxed {}
impl SandboxState for Unverified {}
impl SandboxState for Sandboxed {}
pub struct WorkerContext<S: SandboxState> {
    worker_id: u16,
    _state: PhantomData<fn() -> S>,
}
impl WorkerContext<Unverified> {
    pub fn new(_worker_id: u16) -> Self { todo!() }
    #[must_use]
    pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
}
pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = WorkerContext::new(id).apply_sandbox();
    let _ = run_isolated_worker(&ctx);
    todo!()
}
"#,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "duplicate decoy apply_sandbox",
            r#"
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    pub struct Unverified(());
    pub struct Sandboxed(());
    pub struct WorkerContext<S> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    mod decoy {
        #[must_use]
        fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "forged public fields on WorkerContext",
            r#"
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    pub struct Unverified(());
    pub struct Sandboxed(());
    pub struct WorkerContext<S> {
        pub worker_id: u16,
        pub _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "missing apply_sandbox call in launch_isolated_worker",
            r#"
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    pub struct Unverified(());
    pub struct Sandboxed(());
    pub struct WorkerContext<S> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id);
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "decoy sealed struct with exposed Sandboxed",
            r#"
#![forbid(unsafe_code)]
mod decoy {
    pub struct Sandboxed(());
}
pub mod sandbox {
    use core::marker::PhantomData;
    pub struct Unverified(());
    pub struct Sandboxed(pub ());
    pub struct WorkerContext<S> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub fn new(_worker_id: u16) -> Self { todo!() }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(_ctx: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    let _ = sandbox::run_isolated_worker(&ctx);
    todo!()
}
"#,
        ),
        (
            "04_sealed_sandbox_typestate.rs",
            "if false dead-branch bypass in launch_isolated_worker",
            r#"
#![crate_type = "lib"]
#![forbid(unsafe_code)]
pub mod sandbox {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SandboxState: sealed::Sealed {}
    pub struct Unverified(());
    pub struct Sandboxed(());
    impl sealed::Sealed for Unverified {}
    impl sealed::Sealed for Sandboxed {}
    impl SandboxState for Unverified {}
    impl SandboxState for Sandboxed {}
    pub struct WorkerContext<S: SandboxState> {
        worker_id: u16,
        _state: PhantomData<fn() -> S>,
    }
    impl WorkerContext<Unverified> {
        pub const fn new(_id: u16) -> Self { todo!() }
        #[must_use = "must use sandboxed context"]
        pub const fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub const fn run_isolated_worker(_context: &WorkerContext<Sandboxed>) -> u16 { todo!() }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    if false {
        let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
        let _ = sandbox::run_isolated_worker(&ctx);
    }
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
    ]);

    // التدريب 01: قبول الأنماط الاصطلاحية الصالحة
    let drill01_contract = drill_contract("01_nostd_core_not_std.rs");
    for (label, fragment) in [
        (
            "use core::fmt::{self, Write}",
            r#"
#![no_std]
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
            "qualified core::fmt::Result",
            r#"
#![no_std]
pub struct TinyLog;
impl core::fmt::Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> core::fmt::Result { todo!() }
}
pub fn format_boot_tag(_out: &mut TinyLog, _cpu_id: u8) -> core::fmt::Result {
    todo!()
}
"#,
        ),
        (
            "idiomatic renamed params and Result import",
            r#"
#![no_std]
use core::fmt::{Result, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _msg: &str) -> Result { todo!() }
}
pub fn format_boot_tag(_dst: &mut TinyLog, _core_id: u8,) -> Result {
    todo!()
}
"#,
        ),
    ] {
        assert!(
            drill01_contract.verify(fragment).is_ok(),
            "يجب قبول التدريب 01 ({label})"
        );
    }

    // التدريب 02: قبول const extern "C"
    let drill02_attr_fragment = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub const extern "C" fn xdp_status_code(_pass: bool,) -> u32 {
    todo!()
}
"#;
    assert!(
        drill_contract("02_rust2024_unsafe_attr.rs")
            .verify(drill02_attr_fragment)
            .is_ok(),
        "يجب قبول التدريب 02 مع `const` وإعادة تسمية المعامل والفاصلة الختامية"
    );

    // التدريب 03: قبول الأنماط الصالحة ورفض كتم التحذيرات
    let drill03_contract = drill_contract("03_unsafe_op_in_unsafe_fn_mmio.rs");
    let drill03_line_safety_fragment = r#"
#![crate_type = "lib"]
pub unsafe fn mmio_read_u32(reg_ptr: *const u32,) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { core::ptr::read_volatile(reg_ptr) };
    todo!()
}
pub unsafe fn mmio_write_u32(reg_ptr: *mut u32, value: u32,) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(reg_ptr, value) };
    todo!()
}
"#;
    for (label, fragment) in [
        ("line SAFETY comment", drill03_line_safety_fragment),
        (
            "block SAFETY comment",
            r#"
#![crate_type = "lib"]
use core::ptr;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    /* SAFETY: caller guarantees valid aligned pointer */
    let _ = unsafe { ptr::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    /* SAFETY: caller guarantees exclusive valid aligned pointer */
    unsafe { ptr::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "pointer methods",
            r#"
#![crate_type = "lib"]
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { addr.read_volatile() };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { addr.write_volatile(val) };
    todo!()
}
"#,
        ),
        (
            "glob core::ptr::* import",
            r#"
#![crate_type = "lib"]
use core::ptr::*;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { write_volatile(addr, val) };
    todo!()
}
"#,
        ),
        (
            "aliased core::ptr as p import",
            r#"
#![crate_type = "lib"]
use core::ptr as p;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    let _ = unsafe { p::read_volatile(addr) };
    todo!()
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { p::write_volatile(addr, val) };
    todo!()
}
"#,
        ),
    ] {
        assert!(
            drill03_contract.verify(fragment).is_ok(),
            "يجب قبول التدريب 03 بالنمط الصالح ({label})"
        );
    }

    for lint_bypass in [
        format!("#![allow(warnings)]\n{drill03_line_safety_fragment}"),
        format!("#![expect(warnings)]\n{drill03_line_safety_fragment}"),
        format!("#![allow(rust_2024_compatibility)]\n{drill03_line_safety_fragment}"),
        format!("#![expect(rust_2024_compatibility)]\n{drill03_line_safety_fragment}"),
        format!("#[allow(warnings)]\n{drill03_line_safety_fragment}"),
    ] {
        assert!(
            drill03_contract.verify(&lint_bypass).is_err(),
            "يجب رفض كتم تحذيرات التدريب 03 عبر: {lint_bypass}"
        );
    }

    // التدريب 04: قبول التغليف الصحيح
    assert!(
        drill_contract("04_sealed_sandbox_typestate.rs")
            .verify(drill04_sandbox_fragment)
            .is_ok(),
        "يجب قبول التدريب 04 مع `#[must_use = \"...\"]` والتغليف الصحيح وتوقيعات Rust الاصطلاحية"
    );

    // التدريب 05: قبول الأنماط الاصطلاحية الصالحة
    let drill05_contract = drill_contract("05_xdp_slice_lifetime_escape.rs");
    for (label, fragment) in [
        (
            "elided lifetime",
            "pub fn extract_l3_header(_pkt: &[u8]) -> Option<&[u8]> { todo!() }",
        ),
        (
            "explicit lifetime",
            "pub fn extract_l3_header<'a>(_pkt: &'a [u8]) -> Option<&'a [u8]> { todo!() }",
        ),
        (
            "const fn with fully-qualified Option",
            "pub const fn extract_l3_header(_frame: &[u8],) -> core::option::Option<&[u8]> { todo!() }",
        ),
    ] {
        assert!(
            drill05_contract.verify(fragment).is_ok(),
            "يجب قبول التدريب 05 ({label})"
        );
    }
}

#[test]
fn drills_compile_and_pass() {
    assert_crate_safety_invariants();

    let suite = DrillSuite::new("ex_10", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver_contract(
            drill_contract("01_nostd_core_not_std.rs"),
            "ex10_drill01",
            true,
            DRILL01_DRIVER_SRC,
        )
        .add_lib_with_driver_contract(
            drill_contract("02_rust2024_unsafe_attr.rs"),
            "ex10_drill02",
            false,
            DRILL02_DRIVER_SRC,
        )
        .add_lib_with_driver_contract(
            drill_contract("03_unsafe_op_in_unsafe_fn_mmio.rs"),
            "ex10_drill03",
            false,
            DRILL03_DRIVER_SRC,
        )
        .add_custom_contract(
            drill_contract("04_sealed_sandbox_typestate.rs"),
            verify_drill_04,
        )
        .add_lib_with_driver_contract(
            drill_contract("05_xdp_slice_lifetime_escape.rs"),
            "ex10_drill05",
            true,
            DRILL05_DRIVER_SRC,
        );
    assert_drill_contract_self_checks(&suite);
    suite.run();
}
