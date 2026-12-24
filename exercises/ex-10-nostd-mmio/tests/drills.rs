#![forbid(unsafe_code)]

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

fn verify_unique_fn_calls(
    parsed: &ParsedSource,
    file_label: &str,
    fn_name: &str,
    required_calls: &[(&str, &str)],
) -> Result<(), String> {
    let body = parsed.unique_fn_body(file_label, fn_name)?;
    for &(callee, err_msg) in required_calls {
        if !body.contains_call(callee) {
            return Err(err_msg.to_string());
        }
    }
    Ok(())
}

fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_nostd_core_not_std.rs" => DrillContract::new("01_nostd_core_not_std.rs")
            .require_no_std()
            .require_trait_impl_for("Write", "TinyLog")
            .custom(|parsed, _raw| {
                if !parsed.contains_use_or_path_prefix(&["core", "fmt"]) {
                    return Err(
                        "انتهاك اعتماد `core`: يجب استخدام `core::fmt` بدل `std::fmt` في التدريب 01."
                            .to_string(),
                    );
                }
                let fmt_fn =
                    parsed.unique_fn_body("01_nostd_core_not_std.rs", "format_boot_tag")?;
                if !fmt_fn.is_pub() {
                    return Err(
                        "انتهاك الرؤية: يجب أن تبقى `format_boot_tag` عامة (`pub`) حتى يتمكّن السائق الخارجي من اختبارها في التدريب 01."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_rust2024_unsafe_attr.rs" => DrillContract::new("02_rust2024_unsafe_attr.rs")
            .require_unique_fn("xdp_status_code")
            .custom(|parsed, _raw| {
                let xdp_fn =
                    parsed.unique_fn_body("02_rust2024_unsafe_attr.rs", "xdp_status_code")?;
                if !xdp_fn.has_unsafe_attr("no_mangle", None) {
                    return Err(
                        "انتهاك سمة Rust 2024: يجب وضع `#[unsafe(no_mangle)]` مباشرةً فوق `xdp_status_code` في التدريب 02."
                            .to_string(),
                    );
                }
                if !xdp_fn.has_unsafe_attr("link_section", Some(".text")) {
                    return Err(
                        "انتهاك سمة Rust 2024: يجب وضع `#[unsafe(link_section = \".text\")]` مباشرةً فوق `xdp_status_code` في التدريب 02."
                            .to_string(),
                    );
                }
                if !xdp_fn.is_pub() || !xdp_fn.has_extern_abi("C") {
                    return Err(
                        "انتهاك توقيع التصدير: يجب الإبقاء على `pub extern \"C\" fn xdp_status_code` في التدريب 02."
                            .to_string(),
                    );
                }
                if xdp_fn.has_unsafe_block() || xdp_fn.is_unsafe_fn() {
                    return Err(
                        "انتهاك عزل `unsafe`: يُمنع استخدام كتلة `unsafe { ... }` أو `unsafe fn` داخل `xdp_status_code` في التدريب 02؛ المطلوب فقط سمات الرابط `#[unsafe(...)]`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "03_unsafe_op_in_unsafe_fn_mmio.rs" => {
            DrillContract::new("03_unsafe_op_in_unsafe_fn_mmio.rs")
                .require_unsafe_fn("mmio_read_u32")
                .require_call_in_unsafe_block("mmio_read_u32", "read_volatile")
                .require_unsafe_fn("mmio_write_u32")
                .require_call_in_unsafe_block("mmio_write_u32", "write_volatile")
                .require_unsafe_safety_comments()
                .custom(|parsed, _raw| {
                    for forbidden_lint in [
                        "unsafe_op_in_unsafe_fn",
                        "warnings",
                        "rust_2024_compatibility",
                    ] {
                        if parsed.has_allow_lint(forbidden_lint) {
                            return Err(format!(
                                "انتهاك قاعدة Rust 2024: يُمنع تعطيل تحذير `{forbidden_lint}` عبر `allow`/`expect`؛ غلّف العمليات غير الآمنة بكتل `unsafe {{ ... }}`."
                            ));
                        }
                    }
                    if parsed.contains_ident("unsafe_op_in_unsafe_fn") {
                        return Err(
                            "انتهاك قاعدة Rust 2024: يُمنع تعطيل تحذير `unsafe_op_in_unsafe_fn`؛ غلّف العمليات غير الآمنة بكتل `unsafe { ... }`."
                                .to_string(),
                        );
                    }
                    if !parsed.fn_bodies("read_volatile").is_empty()
                        || !parsed.fn_bodies("write_volatile").is_empty()
                    {
                        return Err(
                            "انتهاك التظليل: يُمنع تعريف دالة محلية باسم `read_volatile` أو `write_volatile`؛ استدعِ `core::ptr::read_volatile` و`core::ptr::write_volatile` مباشرةً."
                                .to_string(),
                        );
                    }
                    if parsed.contains_use_or_path_prefix(&["std", "ptr"]) {
                        return Err(
                            "انتهاك مسار الوصول المتطاير: يُمنع استخدام `std::ptr` في التدريب 03؛ استخدم `core::ptr` أو أساليب المؤشر `addr.read_volatile()`/`addr.write_volatile(val)`."
                                .to_string(),
                        );
                    }
                    let read_body = parsed.unique_fn_body(
                        "03_unsafe_op_in_unsafe_fn_mmio.rs",
                        "mmio_read_u32",
                    )?;
                    let write_body = parsed.unique_fn_body(
                        "03_unsafe_op_in_unsafe_fn_mmio.rs",
                        "mmio_write_u32",
                    )?;
                    if read_body.has_local_binding("read_volatile")
                        || read_body.has_local_binding("write_volatile")
                        || write_body.has_local_binding("read_volatile")
                        || write_body.has_local_binding("write_volatile")
                    {
                        return Err(
                            "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `read_volatile` أو `write_volatile` داخل `mmio_read_u32` أو `mmio_write_u32`."
                                .to_string(),
                        );
                    }
                    if !read_body.is_pub() || !write_body.is_pub() {
                        return Err(
                            "انتهاك الرؤية: يجب أن تبقى `mmio_read_u32` و`mmio_write_u32` عامّتين (`pub unsafe fn`) حتى يتمكّن السائق الخارجي من اختبارهما في التدريب 03."
                                .to_string(),
                        );
                    }
                    let core_ptr_aliases = parsed.use_aliases_for_path(&["core", "ptr"]);
                    let has_core_ptr_glob = parsed.has_use_glob(&["core", "ptr"]);
                    let read_uses_volatile = read_body.contains_method_call("read_volatile")
                        || read_body.contains_path(&["core", "ptr", "read_volatile"])
                        || parsed.has_use_path(&["core", "ptr", "read_volatile"])
                        || has_core_ptr_glob
                        || core_ptr_aliases.iter().any(|alias| {
                            read_body.contains_path(&[alias.as_str(), "read_volatile"])
                        });
                    let write_uses_volatile = write_body.contains_method_call("write_volatile")
                        || write_body.contains_path(&["core", "ptr", "write_volatile"])
                        || parsed.has_use_path(&["core", "ptr", "write_volatile"])
                        || has_core_ptr_glob
                        || core_ptr_aliases.iter().any(|alias| {
                            write_body.contains_path(&[alias.as_str(), "write_volatile"])
                        });
                    if !read_uses_volatile || !write_uses_volatile {
                        return Err(
                            "انتهاك مسار الوصول المتطاير: يجب أن تستدعي `mmio_read_u32` و`mmio_write_u32` الدالتين `core::ptr::read_volatile` و`core::ptr::write_volatile` (أو أساليب المؤشر `.read_volatile()`/`.write_volatile()`) في التدريب 03."
                                .to_string(),
                        );
                    }
                    if read_body.has_branch()
                        || read_body.has_loop()
                        || write_body.has_branch()
                        || write_body.has_loop()
                    {
                        return Err(
                            "انتهاك مسار التنفيذ: يُمنع إخفاء `read_volatile`/`write_volatile` خلف تفرّع شرطي أو حلقة في التدريب 03."
                                .to_string(),
                        );
                    }
                    let read_params = read_body.param_names();
                    let Some(read_addr_param) = read_params.first().map(String::as_str) else {
                        return Err(
                            "انتهاك تدفّق MMIO: يجب أن تستقبل `mmio_read_u32` معامل عنوان مُسمّى وتمرّره إلى `read_volatile` داخل كتلة `unsafe { ... }` في التدريب 03."
                                .to_string(),
                        );
                    };
                    if !read_body.has_unsafe_call_with_all_tainted_args(
                        &["read_volatile"],
                        &[&[read_addr_param]],
                    ) {
                        return Err(
                            "انتهاك تدفّق MMIO: يجب أن يتدفّق معامل العنوان (`addr`) إلى استدعاء `read_volatile` داخل كتلة `unsafe { ... }` في `mmio_read_u32` بالتدريب 03."
                                .to_string(),
                        );
                    }
                    let write_params = write_body.param_names();
                    if write_params.len() < 2 {
                        return Err(
                            "انتهاك تدفّق MMIO: يجب أن تستقبل `mmio_write_u32` معاملَي العنوان والقيمة مُسمّيَين لتمريرهما إلى `write_volatile` داخل كتلة `unsafe { ... }` في التدريب 03."
                                .to_string(),
                        );
                    }
                    if !write_body.has_unsafe_call_with_all_tainted_args(
                        &["write_volatile"],
                        &[&[write_params[0].as_str()], &[write_params[1].as_str()]],
                    ) {
                        return Err(
                            "انتهاك تدفّق MMIO: يجب أن يتدفّق كلٌّ من معامل العنوان (`addr`) ومعامل القيمة (`val`) معًا إلى استدعاء `write_volatile` واحد داخل كتلة `unsafe { ... }` في `mmio_write_u32` بالتدريب 03."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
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
            .custom(|parsed, _raw| {
                let apply_body =
                    parsed.unique_fn_body("04_sealed_sandbox_typestate.rs", "apply_sandbox")?;
                if !apply_body.has_attr_ident("must_use") {
                    return Err(
                        "انتهاك سمة الانتقال: يجب الإبقاء على `#[must_use]` فوق `apply_sandbox` في التدريب 04."
                            .to_string(),
                    );
                }
                let launch_body = parsed.unique_fn_body(
                    "04_sealed_sandbox_typestate.rs",
                    "launch_isolated_worker",
                )?;
                if !launch_body.is_pub() {
                    return Err(
                        "انتهاك الرؤية: يجب أن تبقى `pub fn launch_isolated_worker` عامة (`pub`) في التدريب 04."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_xdp_slice_lifetime_escape.rs" => DrillContract::new("05_xdp_slice_lifetime_escape.rs")
            .forbid_call("leak")
            .forbid_static_or_static_lifetime()
            .custom(|parsed, _raw| {
                if parsed.contains_path(&["Box", "leak"]) || parsed.contains_path(&["Vec", "leak"]) {
                    return Err(
                        "انتهاك الصفرية في النسخ: يُمنع تسريب الذاكرة عبر `leak` (`Box::leak` أو `Vec::leak` أو `.leak()`) في التدريب 05."
                            .to_string(),
                    );
                }
                let extract_fn = parsed.unique_fn_body(
                    "05_xdp_slice_lifetime_escape.rs",
                    "extract_l3_header",
                )?;
                if !extract_fn.is_pub() {
                    return Err(
                        "انتهاك الرؤية: يجب أن تكون `pub fn extract_l3_header` عامة (`pub`) حتى يتمكّن السائق الخارجي من اختبارها في التدريب 05."
                            .to_string(),
                    );
                }
                if extract_fn.is_unsafe_fn() || extract_fn.has_unsafe_block() {
                    return Err(
                        "انتهاك الأمان: يُمنع استخدام `unsafe` (سواء `unsafe fn` أو كتلة `unsafe { ... }`) في `extract_l3_header` بالتدريب 05."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        other => panic!("unexpected drill file name: {other}"),
    }
}

/// اختبارات ذاتية لقناع التعليقات والقيم النصية وحراس التدريبات ومقاومة جميع مسارات التحايل.
fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    let spoofed = r##"
// read_volatile in line comment
/* outer /* spin_loop */ eval_seccomp_filter */
fn spoof<'a>(buf: &'a [u8], tag: &'_ str) -> &'static str {
    let _a = "read_volatile";
    let _b = r#"spin_loop"#;
    let _c = b"eval_seccomp_filter";
    let _d = br#"eval_seccomp_filter"#;
    let _e = c"xdp_filter_packet";
    let _f = cr#"xdp_filter_packet"#;
    let _g = '{';
    let _h = '}';
    let _i = b'{';
    let _j = '\'';
    let _ = (buf, tag);
    "ok"
}
"##;
    let parsed = ParsedSource::parse_or_panic(spoofed);
    for forbidden in [
        "read_volatile",
        "spin_loop",
        "eval_seccomp_filter",
        "xdp_filter_packet",
    ] {
        assert!(
            !parsed.contains_ident(forbidden) && !parsed.contains_call(forbidden),
            "يجب أن يتجاهل محلّل AST السلسلة الوهمية `{forbidden}` في التعليقات والقيم النصية"
        );
    }

    // مدة الصلاحية `'static` في التوقيع يجب أن تُرصَد بدقة
    assert!(parsed.has_static_or_static_lifetime());

    // المحارف `'{'` و`'}'` يجب ألا تُفسِد استخراج جسم الدالة
    let bodies = parsed.fn_bodies("spoof");
    assert_eq!(
        bodies.len(),
        1,
        "يجب استخراج جسم الدالة بدقة رغم وجود ثوابت الأقواس المحرفية"
    );
    assert!(bodies[0].contains_ident("buf") && bodies[0].contains_ident("tag"));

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
pub extern "C" fn xdp_status_code(allow: bool) -> u32 {
    // SAFETY: bypass attempt
    unsafe { if allow { 2 } else { 1 } }
}
"#,
        ),
        (
            "02_rust2024_unsafe_attr.rs",
            "unsafe fn xdp_status_code",
            r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub unsafe extern "C" fn xdp_status_code(allow: bool) -> u32 {
    if allow { 2 } else { 1 }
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
    unsafe { *addr }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) };
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "dummy write_volatile without addr dataflow",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut dummy = 0u32;
    // SAFETY: decoy write_volatile on dummy local
    unsafe { core::ptr::write_volatile(&raw mut dummy, val) };
    // SAFETY: non-volatile store
    unsafe { *addr = val; }
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "dummy write_volatile without val dataflow",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: decoy write_volatile with constant 0
    unsafe { core::ptr::write_volatile(addr, 0u32) };
    // SAFETY: non-volatile store
    unsafe { *addr = val; }
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "split write_volatile calls separating addr and val",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut dummy = 0u32;
    // SAFETY: split decoy calls
    unsafe {
        core::ptr::write_volatile(addr, 0u32);
        core::ptr::write_volatile(&raw mut dummy, val);
    }
}
"#,
        ),
        (
            "03_unsafe_op_in_unsafe_fn_mmio.rs",
            "packed single-arg write_volatile bypass",
            r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let mut dummy = 0u32;
    let mixed = (addr as usize) as u32 ^ val;
    // SAFETY: packed single-arg decoy
    unsafe { core::ptr::write_volatile(&raw mut dummy, mixed) };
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

    // فحوصات verify_unique_fn_calls: رفض الدالة المكررة والمعرّف العاري ودعم مصفوفة [T; N]
    let dup_parsed = ParsedSource::parse_or_panic(
        r#"
mod decoy {
    pub fn read(p: *const u32) -> u32 {
        // SAFETY: decoy
        unsafe { core::ptr::read_volatile(p) }
    }
}
pub fn read(&self) -> u32 {
    0
}
"#,
    );
    assert!(
        verify_unique_fn_calls(
            &dup_parsed,
            "src/mmio.rs",
            "read",
            &[("read_volatile", "missing read_volatile")],
        )
        .is_err(),
        "يجب رفض وجود دالة وهمية مكرّرة قبل التعريف الحقيقي"
    );

    let bare_parsed = ParsedSource::parse_or_panic(
        r#"
pub fn read(&self) -> u32 {
    let _ = core::ptr::read_volatile::<u32>;
    0
}
"#,
    );
    assert!(
        verify_unique_fn_calls(
            &bare_parsed,
            "src/mmio.rs",
            "read",
            &[("read_volatile", "missing read_volatile")],
        )
        .is_err(),
        "يجب رفض الإشارة العارية إلى المعرّف دون تعبير استدعاء حقيقي"
    );
    let decoy_inner = ex_guard_kit::ParsedBlock::parse("fn read_volatile() {} 0")
        .expect("تحليل عيّنة تعريف دالة داخلية مزيفة");
    assert!(!decoy_inner.as_body().contains_call("read_volatile"));

    let array_parsed = ParsedSource::parse_or_panic(
        r#"
pub fn read_pair(&self, mask: [u32; 2]) -> [u32; 2] {
    [core::ptr::read_volatile(self.0), mask[0]]
}
"#,
    );
    assert!(
        verify_unique_fn_calls(
            &array_parsed,
            "array_sig.rs",
            "read_pair",
            &[("read_volatile", "missing read_volatile")],
        )
        .is_ok(),
        "يجب أن يدعم `unique_fn_body` الفاصلة المنقوطة داخل `[T; N]` في التوقيع"
    );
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
        .add_lib_with_driver_contract(
            drill_contract("04_sealed_sandbox_typestate.rs"),
            "ex10_drill04",
            true,
            DRILL04_DRIVER_SRC,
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
