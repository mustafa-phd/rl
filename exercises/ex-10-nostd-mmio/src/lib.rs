#![cfg_attr(not(test), no_std)]

//! # مختبر المستوى 10: برمجة `#![no_std]`، سجلات `MMIO`، تجريد `embedded-hal`، عزل `seccomp`/`Landlock`، وترشيح `XDP`
//!
//! الهدف: إتقان الركائز الخمس لبرمجة الأنظمة المنخفضة في Rust دون أي تبعيات خارجية
//! وببناء `#![no_std]` نقي يعتمد على `core` فقط عبر خمس وحدات مرتّبة وفق دروس المستوى:
//! 1. **وحدة [`fixed_buf`] (درس 10.1):** مخزن البايتات الثابت [`FixedBuf`] (مع `try_as_str`)
//!    والمخزن النصي المضمون UTF-8 [`FixedStr`] مع `core::fmt::Write` وحماية الفيضان بلا Heap (بـ `#[forbid(unsafe_code)]`).
//! 2. **وحدة [`mmio`] (درس 10.2):** سجل العتاد المحاكى [`VolatileReg`] بأوضاع وصول مختومة
//!    ([`ReadOnly`]/[`WriteOnly`]/[`ReadWrite`]) مع `read`/`write`/`modify`/`set_bits`/`clear_bits`/`wait_ready`
//!    عبر `read_volatile`/`write_volatile`. هذه هي الوحدة الوحيدة المسموح لها بـ `unsafe`.
//! 3. **وحدة [`hal`] (درس 10.2ب):** مشغّل محمول عام فوق سمتَي [`OutputPin`] و [`SpiDevice`]
//!    ([`TempSensor`] و [`DriverError`] و [`pulse_reset`]) مع اختبار Mock حتمي (بـ `#[forbid(unsafe_code)]`).
//! 4. **وحدة [`sandbox`] (درس 10.3):** مرشّح `seccomp-bpf` ([`eval_seccomp_filter`] مع فحص
//!    `AUDIT_ARCH` أولًا والقتل الافتراضي `KillProcess`) ومدقّق احتواء المسارات النسبية بأسلوب
//!    Landlock ([`validate_landlock_rel_path`] -> [`LandlockRelPath`]) (بـ `#[forbid(unsafe_code)]`).
//! 5. **وحدة [`xdp`] (درس 10.4):** مرشّح حزم [`xdp_filter_packet`] بفحوصات حدود صريحة
//!    (Ethernet ووسوم 802.1Q/QinQ وIPv4/IPv6 مع تتبّع محدود لترويسات امتداد IPv6 وTCP/UDP)
//!    بسياسة Fail-Closed وبلا `panic!` (بـ `#[forbid(unsafe_code)]`).
//! 6. **مشروع المرحلة ([`milestone`]):** بوابة استيعاب حزم وتفويض مسارات `#![no_std]`
//!    ([`TelemetryGate`]) تجمع آلة الحالة المختومة و`FixedStr` و`seccomp` و`LandlockRelPath` و`XDP`
//!    (بـ `#[forbid(unsafe_code)]`).
//! 7. **تدريبات أخطاء المترجم (`drills/`):** 5 ملفات Rustlings-style مستقلة (`01` حتى `05`)
//!    تغطي نقاء `#![no_std]`، سمات Rust 2024 غير الآمنة، `unsafe_op_in_unsafe_fn` في `MMIO`،
//!    آلة الحالة المختومة للعزل، وعمر شرائح `XDP` الصفرية النسخ (`drills_compile_and_pass`).
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-10-nostd-mmio
//! ```
//! وتحقّق من الترجمة النقية بـ `#![no_std]` فقط:
//! ```text
//! cargo check -p ex-10-nostd-mmio
//! ```

#[forbid(unsafe_code)]
pub mod fixed_buf;
#[forbid(unsafe_code)]
pub mod hal;
#[forbid(unsafe_code)]
pub mod milestone;
pub mod mmio;
#[forbid(unsafe_code)]
pub mod sandbox;
#[forbid(unsafe_code)]
pub mod xdp;

pub use fixed_buf::{BufFull, FixedBuf, FixedStr};
pub use hal::{DriverError, OutputPin, SpiDevice, TempSensor, pulse_reset};
pub use milestone::{Confined, GateError, TelemetryGate, Unrestricted};
pub use mmio::{AccessMode, ReadOnly, ReadWrite, Readable, VolatileReg, Writable, WriteOnly};
pub use sandbox::{
    AuditArch, ENOSYS, LandlockRelPath, PathError, SYS_STATX, SeccompData, SeccompVerdict,
    WORKER_ALLOWED_SYSCALLS, X32_SYSCALL_BIT, eval_seccomp_filter, validate_landlock_rel_path,
};
pub use xdp::{
    BLOCKED_PORTS, ETH_HLEN, ETH_P_8021AD, ETH_P_8021Q, ETH_P_IPV4, ETH_P_IPV6, IPPROTO_AH,
    IPPROTO_DSTOPTS, IPPROTO_ESP, IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_TCP,
    IPPROTO_UDP, IPV4_MIN_HLEN, IPV6_FRAG_HLEN, IPV6_HLEN, L4_PORTS_LEN, MAX_IPV6_EXT_HEADERS,
    MAX_VLAN_TAGS, VLAN_TAG_LEN, XdpAction, xdp_filter_packet,
};

/// يتحقق من الحفاظ على `#![cfg_attr(not(test), no_std)]` و`#[forbid(unsafe_code)]`
/// فوق جميع الوحدات الآمنة في `src/lib.rs`.
#[cfg(test)]
pub(crate) fn assert_crate_safety_invariants() {
    let lib_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("lib.rs");
    let raw_src =
        std::fs::read_to_string(&lib_path).expect("قراءة src/lib.rs للتحقق من ثوابت أمان الحزمة");
    let parsed = ex_guard_kit::ParsedSource::parse_or_panic(&raw_src);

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

/// يتحقق من وجود تعريف إنتاجي وحيد للدالة `fn_name` داخل `parsed` (رافضًا الدوال
/// الوهمية المكررة) ومن أنها تحتوي على تعبيرات استدعاء حقيقية لكل دالة مطلوبة.
#[cfg(test)]
pub(crate) fn verify_unique_fn_calls(
    parsed: &ex_guard_kit::ParsedSource,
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

#[cfg(test)]
mod tests {
    use crate::{assert_crate_safety_invariants, verify_unique_fn_calls};
    use ex_guard_kit::{DrillSuite, ParsedSource};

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

    fn drill_contract(file_name: &str) -> ex_guard_kit::DrillContract {
        use ex_guard_kit::DrillContract;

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
                        Ok(())
                    })
            }
            "04_sealed_sandbox_typestate.rs" => {
                DrillContract::new("04_sealed_sandbox_typestate.rs")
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
                        let apply_body = parsed
                            .unique_fn_body("04_sealed_sandbox_typestate.rs", "apply_sandbox")?;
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
                    })
            }
            "05_xdp_slice_lifetime_escape.rs" => {
                DrillContract::new("05_xdp_slice_lifetime_escape.rs")
                    .forbid_call("leak")
                    .forbid_static_or_static_lifetime()
                    .custom(|parsed, _raw| {
                        if parsed.contains_path(&["Box", "leak"])
                            || parsed.contains_path(&["Vec", "leak"])
                        {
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
                    })
            }
            other => panic!("unexpected drill file name: {other}"),
        }
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        drill_contract(file_name).verify(raw_src)
    }

    /// اختبارات ذاتية لقناع التعليقات والقيم النصية وحراس التدريبات ومقاومة جميع مسارات التحايل.
    fn assert_source_guard_self_tests() {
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

        // التدريب 01: قبول `use core::fmt::{self, Write}` و`core::fmt::Result` ورفض `std::fmt` أو إسقاط `pub`
        let drill01_use_fragment = r#"
#![no_std]
use core::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, s: &str) -> fmt::Result { stub_write(s) }
}
pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result {
    stub_format(out, cpu_id)
}
"#;
        assert!(
            verify_drill_source_invariants("01_nostd_core_not_std.rs", drill01_use_fragment)
                .is_ok(),
            "يجب قبول التدريب 01 مع `use core::fmt::{{self, Write}}`"
        );

        let drill01_qualified_fragment = r#"
#![no_std]
pub struct TinyLog;
impl core::fmt::Write for TinyLog {
    fn write_str(&mut self, s: &str) -> core::fmt::Result { stub_write(s) }
}
pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> core::fmt::Result {
    stub_format(out, cpu_id)
}
"#;
        assert!(
            verify_drill_source_invariants("01_nostd_core_not_std.rs", drill01_qualified_fragment)
                .is_ok(),
            "يجب قبول التدريب 01 مع المسارات المؤهّلة `core::fmt::Result`"
        );

        let drill01_idiomatic_sig_fragment = r#"
#![no_std]
use core::fmt::{Result, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, msg: &str) -> Result { stub_write(msg) }
}
pub fn format_boot_tag(dst: &mut TinyLog, core_id: u8,) -> Result {
    stub_format(dst, core_id)
}
"#;
        assert!(
            verify_drill_source_invariants(
                "01_nostd_core_not_std.rs",
                drill01_idiomatic_sig_fragment,
            )
            .is_ok(),
            "يجب قبول التدريب 01 مع إعادة تسمية المعاملات والفاصلة الختامية واستيراد `core::fmt::Result`"
        );

        let drill01_missing_core = r#"
#![no_std]
use std::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> fmt::Result { Ok(()) }
}
pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result {
    let _ = (out, cpu_id);
    Ok(())
}
"#;
        assert!(
            verify_drill_source_invariants("01_nostd_core_not_std.rs", drill01_missing_core)
                .is_err(),
            "يجب رفض التدريب 01 عند استخدام `std::fmt` بدل `core::fmt`"
        );

        let drill01_private_fn = r#"
#![no_std]
use core::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> fmt::Result { Ok(()) }
}
fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result {
    let _ = (out, cpu_id);
    Ok(())
}
"#;
        assert!(
            verify_drill_source_invariants("01_nostd_core_not_std.rs", drill01_private_fn).is_err(),
            "يجب رفض التدريب 01 عند إزالة `pub` من `format_boot_tag`"
        );

        let drill01_extern_crate_std = r#"
#![no_std]
extern crate std;
use core::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> fmt::Result { Ok(()) }
}
pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result {
    let _ = (out, cpu_id);
    Ok(())
}
"#;
        let drill01_extern_crate_alloc = r#"
#![no_std]
extern crate alloc;
use core::fmt::{self, Write};
pub struct TinyLog;
impl Write for TinyLog {
    fn write_str(&mut self, _s: &str) -> fmt::Result { Ok(()) }
}
pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result {
    let _ = (out, cpu_id);
    Ok(())
}
"#;
        drill_contract("01_nostd_core_not_std.rs").assert_rejects_bypasses(&[
            (
                "extern crate std under #![no_std]",
                drill01_extern_crate_std,
            ),
            (
                "extern crate alloc under #![no_std]",
                drill01_extern_crate_alloc,
            ),
        ]);

        // 1) مسار التحايل: تعليق أو نص متعدد الأسطر يحتوي `#[cfg(test)]` قبل كتلة `unsafe` غير موثّقة
        let cfg_test_comment_bypass = r#"
// #[cfg(test)]
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: dummy
    unsafe { core::ptr::write_volatile(addr, val) }
}
"#;
        assert!(
            verify_drill_source_invariants(
                "03_unsafe_op_in_unsafe_fn_mmio.rs",
                cfg_test_comment_bypass,
            )
            .is_err(),
            "يجب رفض محاولة إخفاء `unsafe` خلف تعليق يحتوي `#[cfg(test)]`"
        );

        let cfg_test_string_bypass = r#"
const DECOY: &str = "
#[cfg(test)]
";
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: dummy
    unsafe { core::ptr::write_volatile(addr, val) }
}
"#;
        assert!(
            verify_drill_source_invariants(
                "03_unsafe_op_in_unsafe_fn_mmio.rs",
                cfg_test_string_bypass,
            )
            .is_err(),
            "يجب رفض محاولة إخفاء `unsafe` خلف سلسلة نصية متعددة الأسطر تحتوي `#[cfg(test)]`"
        );

        let drill03_line_safety_fragment = r#"
#![crate_type = "lib"]
pub unsafe fn mmio_read_u32(reg_ptr: *const u32,) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    unsafe { core::ptr::read_volatile(stub_addr(reg_ptr)) }
}
pub unsafe fn mmio_write_u32(reg_ptr: *mut u32, value: u32,) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(stub_mut_addr(reg_ptr), value) }
}
"#;
        assert!(
            verify_drill_source_invariants(
                "03_unsafe_op_in_unsafe_fn_mmio.rs",
                drill03_line_safety_fragment,
            )
            .is_ok(),
            "يجب قبول التدريب 03 عند تغليف العمليات غير الآمنة بتعليق `// SAFETY:`"
        );

        // قبول تعليقات الكتلة `/* SAFETY: ... */` دون اشتراط `// SAFETY:` حرفيًا
        let drill03_block_safety_fragment = r#"
#![crate_type = "lib"]
use core::ptr;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    /* SAFETY: caller guarantees valid aligned pointer */
    unsafe { ptr::read_volatile(stub_addr(addr)) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    /* SAFETY: caller guarantees exclusive valid aligned pointer */
    unsafe { ptr::write_volatile(stub_mut_addr(addr), val) }
}
"#;
        assert!(
            verify_drill_source_invariants(
                "03_unsafe_op_in_unsafe_fn_mmio.rs",
                drill03_block_safety_fragment,
            )
            .is_ok(),
            "يجب قبول التدريب 03 مع تعليقات `/* SAFETY: ... */` الصالحة"
        );

        // قبول جميع الأنماط الاصطلاحية الثلاثة الصالحة في التدريب 03: أساليب المؤشر، الاستيراد الشامل، والاسم المستعار
        let drill03_ptr_method_fragment = r#"
#![crate_type = "lib"]
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    unsafe { stub_addr(addr).read_volatile() }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { stub_mut_addr(addr).write_volatile(val) }
}
"#;
        let drill03_glob_import_fragment = r#"
#![crate_type = "lib"]
use core::ptr::*;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    unsafe { read_volatile(stub_addr(addr)) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { write_volatile(stub_mut_addr(addr), val) }
}
"#;
        let drill03_aliased_import_fragment = r#"
#![crate_type = "lib"]
use core::ptr as p;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    unsafe { p::read_volatile(stub_addr(addr)) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { p::write_volatile(stub_mut_addr(addr), val) }
}
"#;
        for (label, fragment) in [
            ("pointer methods", drill03_ptr_method_fragment),
            ("glob core::ptr::* import", drill03_glob_import_fragment),
            (
                "aliased core::ptr as p import",
                drill03_aliased_import_fragment,
            ),
        ] {
            assert!(
                verify_drill_source_invariants("03_unsafe_op_in_unsafe_fn_mmio.rs", fragment)
                    .is_ok(),
                "يجب قبول التدريب 03 بالنمط الصالح ({label})"
            );
        }

        // رفض كتم التحذيرات عبر `#![allow(warnings)]` أو `#[expect(warnings)]` أو `rust_2024_compatibility`
        for lint_bypass in [
            format!("#![allow(warnings)]\n{drill03_line_safety_fragment}"),
            format!("#![expect(warnings)]\n{drill03_line_safety_fragment}"),
            format!("#![allow(rust_2024_compatibility)]\n{drill03_line_safety_fragment}"),
            format!("#![expect(rust_2024_compatibility)]\n{drill03_line_safety_fragment}"),
            format!("#[allow(warnings)]\n{drill03_line_safety_fragment}"),
        ] {
            assert!(
                verify_drill_source_invariants("03_unsafe_op_in_unsafe_fn_mmio.rs", &lint_bypass)
                    .is_err(),
                "يجب رفض كتم تحذيرات التدريب 03 عبر: {lint_bypass}"
            );
        }

        // رفض إهمال كتلة `unsafe { ... }` داخل `mmio_read_u32` أو `mmio_write_u32`
        let drill03_missing_unsafe_block = r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    core::ptr::read_volatile(addr)
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) }
}
"#;
        assert!(
            verify_drill_source_invariants(
                "03_unsafe_op_in_unsafe_fn_mmio.rs",
                drill03_missing_unsafe_block,
            )
            .is_err(),
            "يجب رفض غياب كتلة `unsafe {{ ... }}` داخل `mmio_read_u32` في التدريب 03"
        );

        // رفض إزالة `pub` أو إخفاء الاستدعاء المتطاير خلف فرع ميت أو تظليل الدالة المساعدة
        let drill03_private_fn_bypass = r#"
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    unsafe { core::ptr::read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) }
}
"#;
        let drill03_dead_branch_bypass = r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    if false {
        // SAFETY: dead branch bypass
        unsafe { return core::ptr::read_volatile(addr); }
    }
    // SAFETY: non-volatile fallback
    unsafe { *addr }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) }
}
"#;
        let drill03_shadowed_helper_bypass = r#"
use core::ptr;
unsafe fn read_volatile(addr: *const u32) -> u32 {
    // SAFETY: shadowed non-volatile helper
    unsafe { *addr }
}
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: calls shadowed helper
    unsafe { read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { ptr::write_volatile(addr, val) }
}
"#;
        let drill03_missing_core_ptr_bypass = r#"
use std::ptr;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: uses std::ptr instead of core::ptr
    unsafe { ptr::read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: uses std::ptr instead of core::ptr
    unsafe { ptr::write_volatile(addr, val) }
}
"#;
        let drill03_closure_shadow_bypass = r#"
pub use core::ptr::{read_volatile, write_volatile};
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    let read_volatile = |p: *const u32| {
        // SAFETY: shadowed non-volatile closure
        unsafe { *p }
    };
    // SAFETY: calls local shadowed closure
    unsafe { read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    let write_volatile = |p: *mut u32, v: u32| {
        // SAFETY: shadowed non-volatile closure
        unsafe { *p = v; }
    };
    // SAFETY: calls local shadowed closure
    unsafe { write_volatile(addr, val) }
}
"#;
        let drill03_discard_rename_bypass = r#"
use core::ptr::read_volatile as _;
use core::ptr::write_volatile as _;
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: relies on discarded rename
    unsafe { read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: relies on discarded rename
    unsafe { write_volatile(addr, val) }
}
"#;
        drill_contract("03_unsafe_op_in_unsafe_fn_mmio.rs").assert_rejects_bypasses(&[
            ("private mmio_read_u32", drill03_private_fn_bypass),
            ("dead-branch volatile call", drill03_dead_branch_bypass),
            (
                "shadowed read_volatile helper",
                drill03_shadowed_helper_bypass,
            ),
            (
                "std::ptr instead of core::ptr",
                drill03_missing_core_ptr_bypass,
            ),
            (
                "local closure shadowing read_volatile/write_volatile",
                drill03_closure_shadow_bypass,
            ),
            (
                "discarded use core::ptr::*_volatile as _",
                drill03_discard_rename_bypass,
            ),
        ]);

        // 2) مسار التحايل: دالة وهمية مكررة قبل التعريف الحقيقي
        let duplicate_decoy_fn = r#"
mod decoy {
    pub fn read(p: *const u32) -> u32 {
        // SAFETY: decoy
        unsafe { core::ptr::read_volatile(p) }
    }
}
pub fn read(&self) -> u32 {
    0
}
"#;
        let dup_parsed = ParsedSource::parse_or_panic(duplicate_decoy_fn);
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

        // 3) مسار التحايل: معرّف عارٍ غير مُستدعى (`let _ = read_volatile;`) أو تعريف دالة داخلية مزيفة
        let bare_ident_decoy = r#"
pub fn read(&self) -> u32 {
    let _ = core::ptr::read_volatile::<u32>;
    0
}
"#;
        let bare_parsed = ParsedSource::parse_or_panic(bare_ident_decoy);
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

        // 4) توقيع يحتوي مصفوفة `[T; N]` بفاصلة منقوطة داخل التوقيع يجب ألا يكسر استخراج الجسم
        let array_sig_src = r#"
pub fn read_pair(&self, mask: [u32; 2]) -> [u32; 2] {
    [core::ptr::read_volatile(self.0), mask[0]]
}
"#;
        let array_parsed = ParsedSource::parse_or_panic(array_sig_src);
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

        // التدريب 02: رفض التزوير النصي أو السمات الوهمية على دالة أخرى أو المقطع/ABI الخاطئ
        let drill02_spoofed_str = r##"
fn main() {
    let _ = "#[unsafe(no_mangle)] #[unsafe(link_section = \".text\")] pub extern \"C\" fn xdp_status_code";
}
"##;
        assert!(
            verify_drill_source_invariants("02_rust2024_unsafe_attr.rs", drill02_spoofed_str)
                .is_err()
        );

        let drill02_decoy_attr_elsewhere = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn decoy_symbol() -> u32 { 0 }

pub extern "C" fn xdp_status_code(allow: bool) -> u32 {
    u32::from(allow)
}
"#;
        assert!(
            verify_drill_source_invariants(
                "02_rust2024_unsafe_attr.rs",
                drill02_decoy_attr_elsewhere,
            )
            .is_err(),
            "يجب رفض وضع سمات `#[unsafe(...)]` على دالة وهمية بدل `xdp_status_code`"
        );

        let drill02_wrong_section = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".data")]
pub extern "C" fn xdp_status_code(allow: bool) -> u32 {
    let _ = ".text";
    u32::from(allow)
}
"#;
        assert!(
            verify_drill_source_invariants("02_rust2024_unsafe_attr.rs", drill02_wrong_section)
                .is_err()
        );

        let drill02_wrong_abi = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "Rust" fn xdp_status_code(allow: bool) -> u32 {
    let _ = "C";
    u32::from(allow)
}
"#;
        assert!(
            verify_drill_source_invariants("02_rust2024_unsafe_attr.rs", drill02_wrong_abi)
                .is_err()
        );

        let drill02_private_fn = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
extern "C" fn xdp_status_code(allow: bool) -> u32 {
    u32::from(allow)
}
"#;
        assert!(
            verify_drill_source_invariants("02_rust2024_unsafe_attr.rs", drill02_private_fn)
                .is_err(),
            "يجب رفض إزالة `pub` من `xdp_status_code` في التدريب 02"
        );

        let drill02_attr_fragment = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub const extern "C" fn xdp_status_code(pass: bool,) -> u32 {
    stub_status(pass)
}
"#;
        assert!(
            verify_drill_source_invariants("02_rust2024_unsafe_attr.rs", drill02_attr_fragment)
                .is_ok(),
            "يجب قبول التدريب 02 مع `const` وإعادة تسمية المعامل والفاصلة الختامية"
        );

        // رفض كتلة `unsafe {}` الوهمية خارج الاستدعاء المتطاير في التدريب 03
        let drill03_decoy_read_unsafe_bypass = r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: decoy
    unsafe {}
    core::ptr::read_volatile(addr)
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) }
}
"#;
        let drill03_decoy_write_unsafe_bypass = r#"
pub unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::read_volatile(addr) }
}
pub unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: decoy
    unsafe {}
    core::ptr::write_volatile(addr, val)
}
"#;
        drill_contract("03_unsafe_op_in_unsafe_fn_mmio.rs").assert_rejects_bypasses(&[
            (
                "decoy unsafe block in mmio_read_u32",
                drill03_decoy_read_unsafe_bypass,
            ),
            (
                "decoy unsafe block in mmio_write_u32",
                drill03_decoy_write_unsafe_bypass,
            ),
        ]);

        // التدريب 04: قبول `#[must_use = "..."]` داخل `pub mod sandbox` ورفض التزوير بـ `unsafe` وغياب `apply_sandbox` والبنية الوهمية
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
        pub const fn new(id: u16,) -> Self { Self { worker_id: id, _state: PhantomData } }
        #[must_use = "must use sandboxed context"]
        pub const fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
            WorkerContext { worker_id: self.worker_id, _state: PhantomData }
        }
    }
    pub const fn run_isolated_worker(context: &WorkerContext<Sandboxed>,) -> u16 { context.worker_id }
}
pub fn launch_isolated_worker(id: u16,) -> u16 {
    let ctx = sandbox::WorkerContext::new(stub_worker_id(id)).apply_sandbox();
    sandbox::run_isolated_worker(&ctx)
}
"#;
        assert!(
            verify_drill_source_invariants(
                "04_sealed_sandbox_typestate.rs",
                drill04_sandbox_fragment,
            )
            .is_ok(),
            "يجب قبول التدريب 04 مع `#[must_use = \"...\"]` والتغليف الصحيح وتوقيعات Rust الاصطلاحية"
        );

        let drill04_unsafe_forgery_bypass = r#"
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
        pub fn new(worker_id: u16) -> Self { Self { worker_id, _state: PhantomData } }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
            WorkerContext { worker_id: self.worker_id, _state: PhantomData }
        }
    }
    pub fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 { ctx.worker_id }
}
pub fn launch_isolated_worker(worker_id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(worker_id);
    // SAFETY: forged transition via transmute
    let forged: sandbox::WorkerContext<sandbox::Sandboxed> = unsafe { core::mem::transmute(ctx) };
    sandbox::run_isolated_worker(&forged)
}
"#;

        let drill04_missing_sealed_bypass = r#"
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
        pub fn new(worker_id: u16) -> Self { Self { worker_id, _state: PhantomData } }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
            WorkerContext { worker_id: self.worker_id, _state: PhantomData }
        }
    }
    pub fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 { ctx.worker_id }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    sandbox::run_isolated_worker(&ctx)
}
"#;
        let drill04_flattened_sandbox_bypass = r#"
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
    pub fn new(worker_id: u16) -> Self { Self { worker_id, _state: PhantomData } }
    #[must_use]
    pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
        WorkerContext { worker_id: self.worker_id, _state: PhantomData }
    }
}
pub fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 { ctx.worker_id }
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = WorkerContext::new(id).apply_sandbox();
    run_isolated_worker(&ctx)
}
"#;

        drill_contract("04_sealed_sandbox_typestate.rs").assert_rejects_bypasses(&[
            (
                "public mod sealed",
                &drill04_sandbox_fragment.replace("mod sealed {", "pub mod sealed {"),
            ),
            (
                "missing forbid(unsafe_code) / unsafe forgery",
                drill04_unsafe_forgery_bypass,
            ),
            (
                "private launch_isolated_worker",
                &drill04_sandbox_fragment
                    .replace("pub fn launch_isolated_worker", "fn launch_isolated_worker"),
            ),
            ("missing mod sealed", drill04_missing_sealed_bypass),
            ("flattened mod sandbox", drill04_flattened_sandbox_bypass),
        ]);

        let drill04_duplicate_decoy = r#"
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
        pub fn new(worker_id: u16) -> Self { Self { worker_id, _state: PhantomData } }
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> { todo!() }
    }
    pub fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 { ctx.worker_id }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    sandbox::run_isolated_worker(&ctx)
}
"#;
        assert!(
            verify_drill_source_invariants(
                "04_sealed_sandbox_typestate.rs",
                drill04_duplicate_decoy
            )
            .is_err(),
            "يجب رفض الدالة الوهمية المكرّرة لـ `apply_sandbox` في التدريب 04"
        );

        let drill04_forged_pub_fields = r#"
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
        pub fn new(worker_id: u16) -> Self { Self { worker_id, _state: PhantomData } }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
            WorkerContext { worker_id: self.worker_id, _state: PhantomData }
        }
    }
    pub fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 { ctx.worker_id }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    sandbox::run_isolated_worker(&ctx)
}
"#;
        assert!(
            verify_drill_source_invariants(
                "04_sealed_sandbox_typestate.rs",
                drill04_forged_pub_fields,
            )
            .is_err(),
            "يجب رفض كشف حقول `WorkerContext` لتزوير الحالة في التدريب 04"
        );

        let drill04_missing_apply_sandbox = r#"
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
        pub fn new(worker_id: u16) -> Self { Self { worker_id, _state: PhantomData } }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
            WorkerContext { worker_id: self.worker_id, _state: PhantomData }
        }
    }
    pub fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 { ctx.worker_id }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id);
    sandbox::run_isolated_worker(&ctx)
}
"#;
        assert!(
            verify_drill_source_invariants(
                "04_sealed_sandbox_typestate.rs",
                drill04_missing_apply_sandbox,
            )
            .is_err(),
            "يجب رفض غياب استدعاء `apply_sandbox` داخل `launch_isolated_worker` في التدريب 04"
        );

        let drill04_decoy_sealed_struct = r#"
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
        pub fn new(worker_id: u16) -> Self { Self { worker_id, _state: PhantomData } }
        #[must_use]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
            WorkerContext { worker_id: self.worker_id, _state: PhantomData }
        }
    }
    pub fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 { ctx.worker_id }
}
pub fn launch_isolated_worker(id: u16) -> u16 {
    let ctx = sandbox::WorkerContext::new(id).apply_sandbox();
    sandbox::run_isolated_worker(&ctx)
}
"#;
        assert!(
            verify_drill_source_invariants(
                "04_sealed_sandbox_typestate.rs",
                drill04_decoy_sealed_struct,
            )
            .is_err(),
            "يجب رفض التحايل بوحدة وهمية تحتوي `pub struct Sandboxed(());` مع بنية مكشوفة في التدريب 04"
        );

        // التدريب 05: قبول العمر الضمني أو `'a` أو `const fn` مع إعادة تسمية المعامل ورفض `v.leak()` أو `unsafe` أو حذف `pub`
        let drill05_elided_lt_fragment = r#"
pub fn extract_l3_header(pkt: &[u8]) -> Option<&[u8]> { stub_body(pkt) }
"#;
        assert!(
            verify_drill_source_invariants(
                "05_xdp_slice_lifetime_escape.rs",
                drill05_elided_lt_fragment,
            )
            .is_ok(),
            "يجب قبول التدريب 05 بالعمر الضمني على `pub fn extract_l3_header`"
        );

        let drill05_explicit_lt_fragment = r#"
pub fn extract_l3_header<'a>(pkt: &'a [u8]) -> Option<&'a [u8]> { stub_body(pkt) }
"#;
        assert!(
            verify_drill_source_invariants(
                "05_xdp_slice_lifetime_escape.rs",
                drill05_explicit_lt_fragment,
            )
            .is_ok(),
            "يجب قبول التدريب 05 بالعمر الصريح `'a` على `pub fn extract_l3_header`"
        );

        let drill05_idiomatic_const_fragment = r#"
pub const fn extract_l3_header(frame: &[u8],) -> core::option::Option<&[u8]> { stub_body(frame) }
"#;
        assert!(
            verify_drill_source_invariants(
                "05_xdp_slice_lifetime_escape.rs",
                drill05_idiomatic_const_fragment,
            )
            .is_ok(),
            "يجب قبول التدريب 05 مع `pub const fn` وإعادة تسمية المعامل والفاصلة الختامية"
        );

        let drill05_method_leak_bypass = r#"
pub fn extract_l3_header(pkt: &[u8]) -> Option<&[u8]> {
    let v = stub_vec(pkt);
    Some(v.leak())
}
"#;
        assert!(
            verify_drill_source_invariants(
                "05_xdp_slice_lifetime_escape.rs",
                drill05_method_leak_bypass,
            )
            .is_err(),
            "يجب رفض التحايل عبر استدعاء الأسلوب `v.leak()` في التدريب 05"
        );

        let drill05_private_fn = r#"
fn extract_l3_header(pkt: &[u8]) -> Option<&[u8]> { stub_body(pkt) }
"#;
        assert!(
            verify_drill_source_invariants("05_xdp_slice_lifetime_escape.rs", drill05_private_fn)
                .is_err(),
            "يجب رفض إزالة `pub` من `extract_l3_header` في التدريب 05"
        );

        let drill05_unsafe_block = r#"
pub fn extract_l3_header(pkt: &[u8]) -> Option<&[u8]> {
    // SAFETY: bypass attempt
    unsafe { stub_unsafe_slice(pkt) }
}
"#;
        assert!(
            verify_drill_source_invariants("05_xdp_slice_lifetime_escape.rs", drill05_unsafe_block)
                .is_err(),
            "يجب رفض استخدام كتلة `unsafe` داخل `extract_l3_header` في التدريب 05"
        );

        let drill05_unsafe_fn = r#"
pub unsafe fn extract_l3_header(pkt: &[u8]) -> Option<&[u8]> { stub_body(pkt) }
"#;
        assert!(
            verify_drill_source_invariants("05_xdp_slice_lifetime_escape.rs", drill05_unsafe_fn)
                .is_err(),
            "يجب رفض تعريف `extract_l3_header` كـ `unsafe fn` في التدريب 05"
        );
    }

    #[test]
    fn drills_compile_and_pass() {
        assert_crate_safety_invariants();
        assert_source_guard_self_tests();

        DrillSuite::new("ex_10", env!("CARGO_MANIFEST_DIR"))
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
            )
            .run();
    }
}
