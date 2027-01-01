//! السائقون ومسابير فشل الترجمة الخارجية لتدريبات المستوى 10 (`ex-10-nostd-mmio`).

use ex_guard_kit::{ExternalCompileFailSpec, LibDrillSpec};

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

pub(crate) const DRILL_SPECS: &[LibDrillSpec] = &[
    LibDrillSpec::safe(
        "01_nostd_core_not_std.rs",
        "ex10_drill01",
        DRILL01_DRIVER_SRC,
    ),
    LibDrillSpec::allow_unsafe(
        "02_rust2024_unsafe_attr.rs",
        "ex10_drill02",
        DRILL02_DRIVER_SRC,
    ),
    LibDrillSpec::allow_unsafe(
        "03_unsafe_op_in_unsafe_fn_mmio.rs",
        "ex10_drill03",
        DRILL03_DRIVER_SRC,
    ),
    LibDrillSpec::safe(
        "04_sealed_sandbox_typestate.rs",
        "ex10_drill04",
        DRILL04_DRIVER_SRC,
    ),
    LibDrillSpec::safe(
        "05_xdp_slice_lifetime_escape.rs",
        "ex10_drill05",
        DRILL05_DRIVER_SRC,
    ),
];

pub(crate) const EXTERNAL_PROBES: &[ExternalCompileFailSpec] = &[
    ExternalCompileFailSpec::new(
        "04_sealed_sandbox_typestate.rs",
        "error[E0308]",
        "WorkerContext",
        DRILL04_UNVERIFIED_PROBE,
        "انتهاك حالة النوع المختومة (فشل فحص E0308): قبلت `run_isolated_worker` تمرير `&WorkerContext<Unverified>`؛ يجب حصر التوقيع في `&WorkerContext<Sandboxed>` فقط.",
    ),
    ExternalCompileFailSpec::new(
        "04_sealed_sandbox_typestate.rs",
        "error[E0277]",
        "Sealed",
        DRILL04_FORGED_STATE_PROBE,
        "انتهاك الختم الخارجي (فشل فحص E0277): تمكّن كود خارجي من تنفيذ `SandboxState` لنوع مزوّر؛ يجب إبقاء `mod sealed` خاصًا وغير مُعاد تصديره.",
    ),
    ExternalCompileFailSpec::new(
        "04_sealed_sandbox_typestate.rs",
        "error[E0451]",
        "WorkerContext",
        DRILL04_PRIVATE_FIELDS_PROBE,
        "انتهاك التغليف (فشل فحص E0451): تمكّن كود خارجي من بناء `WorkerContext<Sandboxed>` مباشرةً؛ يجب إبقاء الحقول خاصة.",
    ),
    ExternalCompileFailSpec::new(
        "04_sealed_sandbox_typestate.rs",
        "error[E0603]",
        "Sandboxed",
        DRILL04_SEALED_MARKER_PROBE,
        "انتهاك وسم الحالة المختوم (فشل فحص E0603): تمكّن كود خارجي من إنشاء `Sandboxed(())` مباشرةً؛ يجب إبقاء حقل الصف الداخلي خاصًا.",
    ),
];
