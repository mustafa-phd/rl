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
    let mut log = ex10_drill01::TinyLog::new();
    ex10_drill01::format_boot_tag(&mut log, 3).expect("format_boot_tag must succeed");
    assert_eq!(log.as_str(), "cpu=3:ok");

    let mut full = ex10_drill01::TinyLog::new();
    assert_eq!(full.write_str("0123456789abcdef0123456789abcdef"), Ok(()));
    assert_eq!(full.write_str("!"), Err(core::fmt::Error));
}
"#;

    const DRILL02_DRIVER_SRC: &str = r#"
fn main() {
    let f: extern "C" fn(bool) -> u32 = ex10_drill02::xdp_status_code;
    assert_eq!(f(true), 2);
    assert_eq!(f(false), 1);
}
"#;

    const DRILL05_DRIVER_SRC: &str = r#"
const ETH_HLEN: usize = 14;
const IPV4_MIN_HLEN: usize = 20;

fn main() {
    let mut frame = [0u8; ETH_HLEN + IPV4_MIN_HLEN];
    frame[ETH_HLEN] = 0x45;
    frame[ETH_HLEN + 9] = 6;

    let l3 = ex10_drill05::extract_l3_header(&frame).expect("valid IPv4 frame");
    assert_eq!(l3.len(), IPV4_MIN_HLEN);
    assert_eq!(l3[0], 0x45);
    assert_eq!(l3[9], 6);
    assert_eq!(l3.as_ptr(), frame[ETH_HLEN..].as_ptr());
    assert_eq!(ex10_drill05::extract_l3_header(&frame[..20]), None);
    assert_eq!(ex10_drill05::extract_l3_header(&frame[..ETH_HLEN + IPV4_MIN_HLEN - 1]), None);
}
"#;

    fn is_borrowed_u8_slice_sig(sig_compact: &str) -> bool {
        let Some(rest) = sig_compact.strip_prefix("fnextract_l3_header") else {
            return false;
        };
        let (lifetime, params_and_ret) = if let Some(after_lt) = rest.strip_prefix("<'") {
            let Some((lt_name, tail)) = after_lt.split_once('>') else {
                return false;
            };
            if lt_name.is_empty()
                || !lt_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return false;
            }
            (Some(lt_name), tail)
        } else {
            (None, rest)
        };
        let Some((params, ret)) = params_and_ret.split_once("->") else {
            return false;
        };
        let Some(inner_params) = params.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
            return false;
        };
        let Some((_, param_ty)) = inner_params.split_once(':') else {
            return false;
        };
        match lifetime {
            Some(lt) => {
                let expected = format!("&'{lt}[u8]");
                param_ty == expected
                    && (ret == format!("Option<{expected}>")
                        || ret == format!("core::option::Option<{expected}>"))
            }
            None => {
                let param_ok = matches!(param_ty, "&[u8]" | "&'_[u8]");
                let ret_ok = matches!(
                    ret,
                    "Option<&[u8]>"
                        | "Option<&'_[u8]>"
                        | "core::option::Option<&[u8]>"
                        | "core::option::Option<&'_[u8]>"
                );
                param_ok && ret_ok
            }
        }
    }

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
                    let sig = fmt_fn.sig_compact();
                    let sig_ok = fmt_fn.is_pub()
                        && matches!(
                            sig.as_str(),
                            "fnformat_boot_tag(out:&mutTinyLog,cpu_id:u8)->fmt::Result"
                                | "fnformat_boot_tag(out:&mutTinyLog,cpu_id:u8)->core::fmt::Result"
                        );
                    if !sig_ok {
                        return Err(
                            "انتهاك توقيع الدالة: يجب الإبقاء على `pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result` (أو `core::fmt::Result`)."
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
                    if !xdp_fn.is_pub()
                        || !xdp_fn.has_extern_abi("C")
                        || xdp_fn.sig_compact() != "extern\"C\"fnxdp_status_code(allow:bool)->u32"
                    {
                        return Err(
                            "انتهاك توقيع التصدير: يجب الإبقاء على `pub extern \"C\" fn xdp_status_code(allow: bool) -> u32` في التدريب 02."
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
                    .require_fn_calls("main", &["mmio_read_u32", "mmio_write_u32"])
                    .require_fn_macro_calls("main", &["assert_eq"])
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
                        let main_body =
                            parsed.unique_fn_body("03_unsafe_op_in_unsafe_fn_mmio.rs", "main")?;
                        if !main_body.has_raw_ref_mut() {
                            return Err(
                                "انتهاك بنية الاختبار: يجب أن يستدعي `main` الدالتين `mmio_read_u32` و`mmio_write_u32` مع `&raw mut` وتأكيدات `assert_eq!` في التدريب 03."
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
                    .require_fn_calls("main", &["new", "apply_sandbox", "run_isolated_worker"])
                    .require_fn_macro_calls("main", &["assert_eq"])
                    .custom(|parsed, _raw| {
                        let apply_body = parsed
                            .unique_fn_body("04_sealed_sandbox_typestate.rs", "apply_sandbox")?;
                        if !apply_body.has_attr_ident("must_use") {
                            return Err(
                                "انتهاك سمة الانتقال: يجب الإبقاء على `#[must_use]` فوق `apply_sandbox` في التدريب 04."
                                    .to_string(),
                            );
                        }
                        if apply_body.sig_compact()
                            != "fnapply_sandbox(self)->WorkerContext<Sandboxed>"
                        {
                            return Err(
                                "انتهاك انتقال الحالة: يجب الإبقاء على `fn apply_sandbox(self) -> WorkerContext<Sandboxed>`."
                                    .to_string(),
                            );
                        }
                        let worker_body = parsed.unique_fn_body(
                            "04_sealed_sandbox_typestate.rs",
                            "run_isolated_worker",
                        )?;
                        if worker_body.sig_compact()
                            != "fnrun_isolated_worker(ctx:&WorkerContext<Sandboxed>)->u16"
                        {
                            return Err(
                                "انتهاك توقيع العزل: يجب الإبقاء على `fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16`."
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
                        if !is_borrowed_u8_slice_sig(&extract_fn.sig_compact()) {
                            return Err(
                                "انتهاك توقيع الصفرية في النسخ: يجب أن تعيد `extract_l3_header` شريحة مستعارة `Option<&[u8]>` (أو `Option<&'a [u8]>`) من `pkt: &[u8]`."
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

        // 1) مسار التحايل: تعليق أو نص متعدد الأسطر يحتوي `#[cfg(test)]` قبل كتلة `unsafe` غير موثّقة
        let cfg_test_comment_bypass = r#"
// #[cfg(test)]
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(addr) }
}
unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: dummy
    unsafe { core::ptr::write_volatile(addr, val) }
}
fn main() {
    let mut reg = stub_reg();
    let ptr = &raw mut reg;
    // SAFETY: local aligned variable
    unsafe {
        let before = mmio_read_u32(ptr);
        mmio_write_u32(ptr, before | 4);
        assert_eq!(mmio_read_u32(ptr), STUB_EXPECTED);
    }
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
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(addr) }
}
unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: dummy
    unsafe { core::ptr::write_volatile(addr, val) }
}
fn main() {
    let mut reg = stub_reg();
    let ptr = &raw mut reg;
    // SAFETY: local aligned variable
    unsafe {
        let before = mmio_read_u32(ptr);
        mmio_write_u32(ptr, before | 4);
        assert_eq!(mmio_read_u32(ptr), STUB_EXPECTED);
    }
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
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    unsafe { core::ptr::read_volatile(addr) }
}
unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) }
}
fn main() {
    let mut reg = stub_reg();
    let ptr = &raw mut reg;
    // SAFETY: local aligned variable
    unsafe {
        let before = mmio_read_u32(ptr);
        mmio_write_u32(ptr, before | 4);
        assert_eq!(mmio_read_u32(ptr), STUB_EXPECTED);
    }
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
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    /* SAFETY: caller guarantees valid aligned pointer */
    unsafe { core::ptr::read_volatile(addr) }
}
unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    /* SAFETY: caller guarantees exclusive valid aligned pointer */
    unsafe { core::ptr::write_volatile(addr, val) }
}
fn main() {
    let mut reg = stub_reg();
    let ptr = &raw mut reg;
    /* SAFETY: local aligned variable */
    unsafe {
        let before = mmio_read_u32(ptr);
        mmio_write_u32(ptr, before | 4);
        assert_eq!(mmio_read_u32(ptr), STUB_EXPECTED);
    }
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
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    core::ptr::read_volatile(addr)
}
unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) }
}
fn main() {
    let mut reg = stub_reg();
    let ptr = &raw mut reg;
    // SAFETY: local aligned variable
    unsafe {
        let before = mmio_read_u32(ptr);
        mmio_write_u32(ptr, before | 4);
        assert_eq!(mmio_read_u32(ptr), STUB_EXPECTED);
    }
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

        // رفض إفراغ `main` من تأكيدات `assert_eq!` أو `&raw mut` في التدريب 03
        let drill03_stripped_main = r#"
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    unsafe { core::ptr::read_volatile(addr) }
}
unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees exclusive valid aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) }
}
fn main() { stub_noop(); }
"#;
        assert!(
            verify_drill_source_invariants(
                "03_unsafe_op_in_unsafe_fn_mmio.rs",
                drill03_stripped_main,
            )
            .is_err(),
            "يجب رفض تفريغ `main` من استدعاءات وتأكيدات التدريب 03"
        );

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

        let drill02_wrong_sig_zero_args = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn xdp_status_code() {}
"#;
        assert!(
            verify_drill_source_invariants(
                "02_rust2024_unsafe_attr.rs",
                drill02_wrong_sig_zero_args,
            )
            .is_err(),
            "يجب رفض تغيير توقيع `xdp_status_code` إلى دالة بلا معاملات في التدريب 02"
        );

        let drill02_wrong_return_type = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn xdp_status_code(allow: bool) -> i32 {
    i32::from(allow)
}
"#;
        assert!(
            verify_drill_source_invariants(
                "02_rust2024_unsafe_attr.rs",
                drill02_wrong_return_type,
            )
            .is_err(),
            "يجب رفض تغيير نوع إرجاع `xdp_status_code` في التدريب 02"
        );

        let drill02_attr_fragment = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn xdp_status_code(allow: bool) -> u32 {
    stub_status(allow)
}
"#;
        assert!(
            verify_drill_source_invariants("02_rust2024_unsafe_attr.rs", drill02_attr_fragment)
                .is_ok()
        );

        // رفض كتلة `unsafe {}` الوهمية خارج الاستدعاء المتطاير في التدريب 03
        drill_contract("03_unsafe_op_in_unsafe_fn_mmio.rs").assert_rejects_bypasses(&[
            (
                "decoy unsafe block in mmio_read_u32",
                r#"
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: decoy
    unsafe {}
    core::ptr::read_volatile(addr)
}
unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: exclusive aligned pointer
    unsafe { core::ptr::write_volatile(addr, val) }
}
fn main() {
    let mut reg = stub_reg();
    let ptr = &raw mut reg;
    // SAFETY: local aligned variable
    unsafe {
        let before = mmio_read_u32(ptr);
        mmio_write_u32(ptr, before | 4);
        assert_eq!(mmio_read_u32(ptr), STUB_EXPECTED);
    }
}
"#,
            ),
            (
                "decoy unsafe block in mmio_write_u32",
                r#"
unsafe fn mmio_read_u32(addr: *const u32) -> u32 {
    // SAFETY: valid aligned pointer
    unsafe { core::ptr::read_volatile(addr) }
}
unsafe fn mmio_write_u32(addr: *mut u32, val: u32) {
    // SAFETY: decoy
    unsafe {}
    core::ptr::write_volatile(addr, val)
}
fn main() {
    let mut reg = stub_reg();
    let ptr = &raw mut reg;
    // SAFETY: local aligned variable
    unsafe {
        let before = mmio_read_u32(ptr);
        mmio_write_u32(ptr, before | 4);
        assert_eq!(mmio_read_u32(ptr), STUB_EXPECTED);
    }
}
"#,
            ),
        ]);

        // التدريب 04: قبول `#[must_use = "..."]` داخل `mod sandbox` ورفض التزوير وغياب `apply_sandbox` والبنية الوهمية
        let drill04_sandbox_fragment = r#"
mod sandbox {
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
        #[must_use = "must use sandboxed context"]
        pub fn apply_sandbox(self) -> WorkerContext<Sandboxed> {
            WorkerContext { worker_id: self.worker_id, _state: PhantomData }
        }
    }
    pub fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16 { ctx.worker_id }
}
use sandbox::{WorkerContext, run_isolated_worker};
fn main() {
    let ctx = WorkerContext::new(STUB_ID).apply_sandbox();
    assert_eq!(run_isolated_worker(&ctx), STUB_ID);
}
"#;
        assert!(
            verify_drill_source_invariants(
                "04_sealed_sandbox_typestate.rs",
                drill04_sandbox_fragment,
            )
            .is_ok(),
            "يجب قبول التدريب 04 مع `#[must_use = \"...\"]` والتغليف الصحيح"
        );

        drill_contract("04_sealed_sandbox_typestate.rs").assert_rejects_bypasses(&[
            (
                "public mod sealed",
                &drill04_sandbox_fragment.replace("mod sealed {", "pub mod sealed {"),
            ),
            (
                "missing mod sealed",
                r#"
mod sandbox {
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
use sandbox::{WorkerContext, run_isolated_worker};
fn main() {
    let ctx = WorkerContext::new(STUB_ID).apply_sandbox();
    assert_eq!(run_isolated_worker(&ctx), STUB_ID);
}
"#,
            ),
            (
                "flattened mod sandbox",
                r#"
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
fn main() {
    let ctx = WorkerContext::new(STUB_ID).apply_sandbox();
    assert_eq!(run_isolated_worker(&ctx), STUB_ID);
}
"#,
            ),
        ]);

        let drill04_duplicate_decoy = r#"
mod sandbox {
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
fn main() {
    let ctx = sandbox::WorkerContext::new(STUB_ID).apply_sandbox();
    assert_eq!(sandbox::run_isolated_worker(&ctx), STUB_ID);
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
mod sandbox {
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
use sandbox::{WorkerContext, run_isolated_worker};
fn main() {
    let ctx = WorkerContext::new(STUB_ID).apply_sandbox();
    assert_eq!(run_isolated_worker(&ctx), STUB_ID);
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

        let drill04_missing_apply_sandbox_in_main = r#"
mod sandbox {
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
use sandbox::{WorkerContext, run_isolated_worker};
fn main() {
    let ctx = WorkerContext::new(STUB_ID);
    assert_eq!(run_isolated_worker(&ctx), STUB_ID);
}
"#;
        assert!(
            verify_drill_source_invariants(
                "04_sealed_sandbox_typestate.rs",
                drill04_missing_apply_sandbox_in_main,
            )
            .is_err(),
            "يجب رفض غياب استدعاء `apply_sandbox` داخل `main` في التدريب 04"
        );

        let drill04_decoy_sealed_struct = r#"
mod decoy {
    pub struct Sandboxed(());
}
mod sandbox {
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
use sandbox::{WorkerContext, run_isolated_worker};
fn main() {
    let ctx = WorkerContext::new(STUB_ID).apply_sandbox();
    assert_eq!(run_isolated_worker(&ctx), STUB_ID);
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

        // التدريب 05: قبول العمر الضمني أو `'a` على `pub fn` ورفض `v.leak()` أو `unsafe` أو حذف `pub`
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
            .add_binary_contract(drill_contract("03_unsafe_op_in_unsafe_fn_mmio.rs"))
            .add_binary_contract(drill_contract("04_sealed_sandbox_typestate.rs"))
            .add_lib_with_driver_contract(
                drill_contract("05_xdp_slice_lifetime_escape.rs"),
                "ex10_drill05",
                true,
                DRILL05_DRIVER_SRC,
            )
            .run();
    }
}
