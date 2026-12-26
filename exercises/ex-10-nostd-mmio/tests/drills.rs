#![forbid(unsafe_code)]

mod drills_self_checks;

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

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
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
    let cases = drills_self_checks::negative_cases();
    let borrowed: Vec<(&str, &str, &str)> = cases
        .iter()
        .map(|(file, desc, src)| (*file, *desc, src.as_ref()))
        .collect();
    suite.assert_contract_self_checks(&borrowed);
    drills_self_checks::assert_positive_and_lint_checks();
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
