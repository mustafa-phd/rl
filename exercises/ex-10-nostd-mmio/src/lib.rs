#![cfg_attr(not(test), no_std)]

//! # مختبر المستوى 10: برمجة `#![no_std]`، سجلات `MMIO`، تجريد `embedded-hal`، عزل `seccomp`/`Landlock`، وترشيح `XDP`
//!
//! الهدف: إتقان الركائز الخمس لبرمجة الأنظمة المنخفضة في Rust دون أي تبعيات خارجية
//! وببناء `#![no_std]` نقي يعتمد على `core` فقط عبر خمس وحدات مرتّبة وفق دروس المستوى:
//! 1. **وحدة [`fixed_buf`] (درس 10.1):** مخزن المكدس الثابت [`FixedBuf`] مع `core::fmt::Write`
//!    وحماية الفيضان بلا Heap (بـ `#[forbid(unsafe_code)]`).
//! 2. **وحدة [`mmio`] (درس 10.2):** سجل العتاد المحاكى [`VolatileReg`] (`read` و `write` و `modify`
//!    و `set_bits` و `clear_bits` و `wait_ready`) عبر `read_volatile`/`write_volatile`. هذه هي الوحدة الوحيدة المسموح لها بـ `unsafe`.
//! 3. **وحدة [`hal`] (درس 10.2ب):** مشغّل محمول عام فوق سمتَي [`OutputPin`] و [`SpiDevice`]
//!    ([`TempSensor`] و [`pulse_reset`]) مع اختبار Mock حتمي (بـ `#[forbid(unsafe_code)]`).
//! 4. **وحدة [`sandbox`] (درس 10.3):** مرشّح `seccomp-bpf` ([`eval_seccomp_filter`] مع فحص
//!    `AUDIT_ARCH` أولًا والقتل الافتراضي `KillProcess`) ومدقّق احتواء المسارات النسبية بأسلوب
//!    Landlock ([`validate_landlock_rel_path`]) (بـ `#[forbid(unsafe_code)]`).
//! 5. **وحدة [`xdp`] (درس 10.4):** مرشّح حزم [`xdp_filter_packet`] بفحوصات حدود صريحة
//!    (Ethernet ووسوم 802.1Q/QinQ وIPv4/IPv6 وTCP/UDP) بسياسة Fail-Closed وبلا `panic!`
//!    (بـ `#[forbid(unsafe_code)]`).
//! 6. **مشروع المرحلة ([`milestone`]):** بوابة استيعاب حزم وتفويض مسارات `#![no_std]`
//!    ([`TelemetryGate`]) تجمع آلة الحالة المختومة و`FixedBuf` و`seccomp` و`Landlock` و`XDP`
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

pub use fixed_buf::{BufFull, FixedBuf};
pub use hal::{DriverError, OutputPin, SpiDevice, TempSensor, pulse_reset};
pub use milestone::{Confined, GateError, TelemetryGate, Unrestricted};
pub use mmio::VolatileReg;
pub use sandbox::{
    AuditArch, ENOSYS, PathError, SYS_STATX, SeccompData, SeccompVerdict, WORKER_ALLOWED_SYSCALLS,
    X32_SYSCALL_BIT, eval_seccomp_filter, validate_landlock_rel_path,
};
pub use xdp::{
    BLOCKED_PORTS, ETH_HLEN, ETH_P_8021AD, ETH_P_8021Q, ETH_P_IPV4, ETH_P_IPV6, IPPROTO_TCP,
    IPPROTO_UDP, IPV4_MIN_HLEN, IPV6_HLEN, L4_PORTS_LEN, MAX_VLAN_TAGS, VLAN_TAG_LEN, XdpAction,
    xdp_filter_packet,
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
    let prod_masked = rl_test_utils::source_guards::production_source(&raw_src);
    let compact = rl_test_utils::source_guards::compact_tokens(&prod_masked);

    assert!(
        compact.contains("#![cfg_attr(not(test), no_std)]")
            || compact.contains("#![cfg_attr(not(test),no_std)]"),
        "انتهاك ثابت `#![no_std]`: يجب الإبقاء على `#![cfg_attr(not(test), no_std)]` في `src/lib.rs`."
    );

    for safe_mod in ["fixed_buf", "hal", "milestone", "sandbox", "xdp"] {
        let expected = format!("#[forbid(unsafe_code)] pub mod {safe_mod};");
        assert!(
            compact.contains(&expected),
            "انتهاك ثابت عزل `unsafe`: يجب الإبقاء على `#[forbid(unsafe_code)]` مباشرةً فوق `pub mod {safe_mod};` في `src/lib.rs`."
        );
    }
}

/// يتحقق من وجود تعريف إنتاجي وحيد للدالة `fn_name` داخل `prod_masked` (رافضًا الدوال
/// الوهمية المكررة) ومن أنها تحتوي على تعبيرات استدعاء حقيقية لكل دالة مطلوبة.
#[cfg(test)]
pub(crate) fn verify_unique_fn_calls(
    prod_masked: &str,
    file_label: &str,
    fn_name: &str,
    required_calls: &[(&str, &str)],
) -> Result<(), String> {
    let bodies = rl_test_utils::source_guards::extract_fn_bodies(prod_masked, fn_name);
    if bodies.is_empty() {
        return Err(format!(
            "تعذّر استخراج جسم الدالة `{fn_name}` من `{file_label}`."
        ));
    }
    if bodies.len() > 1 {
        return Err(format!(
            "انتهاك بنية `{file_label}`: وُجدت {} تعريفات إنتاجية للدالة `{fn_name}`؛ يُمنع إضافة تعريفات وهمية مكرّرة للتحايل على فحص البنية.",
            bodies.len()
        ));
    }
    let body = bodies[0];
    for &(callee, err_msg) in required_calls {
        if !rl_test_utils::source_guards::contains_call(body, callee) {
            return Err(err_msg.to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{assert_crate_safety_invariants, verify_unique_fn_calls};
    use rl_test_utils::source_guards::{
        check_safety_comments_for_unsafe_blocks, compact_tokens, contains_call, contains_word,
        extract_fn_bodies, has_real_extern_fn, has_real_unsafe_link_section, production_source,
        strip_comments_and_literals,
    };

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        let prod_masked = production_source(raw_src);
        let compact = compact_tokens(&prod_masked);

        match file_name {
            "01_nostd_core_not_std.rs" => {
                if !compact.contains("#![no_std]") {
                    return Err(
                        "انتهاك ثابت `#![no_std]`: يجب الإبقاء على `#![no_std]` في التدريب 01."
                            .to_string(),
                    );
                }
                if !prod_masked.contains("core::fmt") {
                    return Err(
                        "انتهاك اعتماد `core`: يجب استخدام `core::fmt` بدل `std::fmt` في التدريب 01."
                            .to_string(),
                    );
                }
                if !compact.contains("impl Write for TinyLog") {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `impl Write for TinyLog` في التدريب 01."
                            .to_string(),
                    );
                }
                if !compact.contains(
                    "pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result",
                ) {
                    return Err(
                        "انتهاك توقيع الدالة: يجب الإبقاء على `pub fn format_boot_tag(out: &mut TinyLog, cpu_id: u8) -> fmt::Result`."
                            .to_string(),
                    );
                }
            }
            "02_rust2024_unsafe_attr.rs" => {
                if !compact.contains("#[unsafe(no_mangle)]") {
                    return Err(
                        "انتهاك سمة Rust 2024: يجب استخدام `#[unsafe(no_mangle)]` في التدريب 02."
                            .to_string(),
                    );
                }
                if !has_real_unsafe_link_section(raw_src, &prod_masked, ".text") {
                    return Err(
                        "انتهاك سمة Rust 2024: يجب استخدام `#[unsafe(link_section = \".text\")]` في التدريب 02."
                            .to_string(),
                    );
                }
                if !has_real_extern_fn(raw_src, &prod_masked, "C", "xdp_status_code") {
                    return Err(
                        "انتهاك توقيع التصدير: يجب الإبقاء على `pub extern \"C\" fn xdp_status_code` في التدريب 02."
                            .to_string(),
                    );
                }
            }
            "03_unsafe_op_in_unsafe_fn_mmio.rs" => {
                if compact.contains("allow(unsafe_op_in_unsafe_fn)")
                    || prod_masked.contains("unsafe_op_in_unsafe_fn")
                {
                    return Err(
                        "انتهاك قاعدة Rust 2024: يُمنع تعطيل تحذير `unsafe_op_in_unsafe_fn`؛ غلّف العمليات غير الآمنة بكتل `unsafe { ... }`."
                            .to_string(),
                    );
                }
                if !compact.contains("unsafe fn mmio_read_u32") {
                    return Err(
                        "انتهاك توقيع الدالة: يجب الإبقاء على `unsafe fn mmio_read_u32` في التدريب 03."
                            .to_string(),
                    );
                }
                verify_unique_fn_calls(
                    &prod_masked,
                    file_name,
                    "mmio_read_u32",
                    &[(
                        "read_volatile",
                        "انتهاك الوصول المتطاير: يجب أن تستدعي `mmio_read_u32` الدالة `read_volatile(...)`.",
                    )],
                )?;
                if !compact.contains("unsafe fn mmio_write_u32") {
                    return Err(
                        "انتهاك توقيع الدالة: يجب الإبقاء على `unsafe fn mmio_write_u32` في التدريب 03."
                            .to_string(),
                    );
                }
                verify_unique_fn_calls(
                    &prod_masked,
                    file_name,
                    "mmio_write_u32",
                    &[(
                        "write_volatile",
                        "انتهاك الوصول المتطاير: يجب أن تستدعي `mmio_write_u32` الدالة `write_volatile(...)`.",
                    )],
                )?;
                if !raw_src.contains("// SAFETY:") {
                    return Err(
                        "انتهاك توثيق الأمان: يجب تضمين تعليقات `// SAFETY:` فوق كتل `unsafe` في التدريب 03."
                            .to_string(),
                    );
                }
                check_safety_comments_for_unsafe_blocks(raw_src)?;
            }
            "04_sealed_sandbox_typestate.rs" => {
                if !compact.contains("pub struct Unverified(());") {
                    return Err(
                        "انتهاك ثابت الإغلاق: يجب الإبقاء على `pub struct Unverified(());` بحقل خاص في التدريب 04."
                            .to_string(),
                    );
                }
                if !compact.contains("pub struct Sandboxed(());") {
                    return Err(
                        "انتهاك ثابت الإغلاق: يجب الإبقاء على `pub struct Sandboxed(());` بحقل خاص في التدريب 04."
                            .to_string(),
                    );
                }
                if !compact.contains("#[must_use]") {
                    return Err(
                        "انتهاك سمة الانتقال: يجب الإبقاء على `#[must_use]` فوق `apply_sandbox` في التدريب 04."
                            .to_string(),
                    );
                }
                if !compact.contains("fn apply_sandbox(self) -> WorkerContext<Sandboxed>") {
                    return Err(
                        "انتهاك انتقال الحالة: يجب الإبقاء على `fn apply_sandbox(self) -> WorkerContext<Sandboxed>`."
                            .to_string(),
                    );
                }
                if !compact
                    .contains("fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16")
                {
                    return Err(
                        "انتهاك توقيع العزل: يجب الإبقاء على `fn run_isolated_worker(ctx: &WorkerContext<Sandboxed>) -> u16`."
                            .to_string(),
                    );
                }
            }
            "05_xdp_slice_lifetime_escape.rs" => {
                if compact.contains("Box::leak") {
                    return Err(
                        "انتهاك الصفرية في النسخ: يُمنع تسريب الذاكرة عبر `Box::leak` في التدريب 05."
                            .to_string(),
                    );
                }
                if compact.contains("Vec::leak") {
                    return Err(
                        "انتهاك الصفرية في النسخ: يُمنع تسريب الذاكرة عبر `Vec::leak` في التدريب 05."
                            .to_string(),
                    );
                }
                if contains_word(&prod_masked, "static") {
                    return Err(
                        "انتهاك عمر الشريحة: يُمنع الهروب عبر `static` أو `'static` في التدريب 05؛ استعِر مباشرةً من `pkt`."
                            .to_string(),
                    );
                }
                if !prod_masked.contains(".as_ptr()") {
                    return Err(
                        "انتهاك تأكيدات الصفرية في النسخ: يجب الإبقاء على فحص هوية المؤشر `.as_ptr()` في التدريب 05."
                            .to_string(),
                    );
                }
            }
            _ => {}
        }

        Ok(())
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
        let masked = strip_comments_and_literals(spoofed);
        assert_eq!(masked.len(), spoofed.len());
        assert_eq!(
            masked.bytes().filter(|&b| b == b'\n').count(),
            spoofed.bytes().filter(|&b| b == b'\n').count()
        );

        for forbidden in [
            "read_volatile",
            "spin_loop",
            "eval_seccomp_filter",
            "xdp_filter_packet",
        ] {
            assert!(
                !masked.contains(forbidden),
                "يجب أن يحجب القناع السلسلة الوهمية `{forbidden}` بالكامل"
            );
        }

        // مدد الصلاحية (`'a` و`'_` و`'static`) يجب أن تبقى سليمة
        assert!(masked.contains("'a"));
        assert!(masked.contains("'_"));
        assert!(masked.contains("'static"));
        assert!(contains_word(&masked, "static"));

        // المحارف `'{'` و`'}'` المحجوبة يجب ألا تُفسِد توازن الأقواس في `extract_fn_bodies`
        let bodies = extract_fn_bodies(&masked, "spoof");
        assert_eq!(
            bodies.len(),
            1,
            "يجب استخراج جسم الدالة بدقة رغم وجود ثوابت الأقواس المحرفية"
        );
        let body = bodies[0];
        assert!(!body.contains("read_volatile"));
        assert!(!body.contains("spin_loop"));
        assert!(!body.contains("eval_seccomp_filter"));
        assert!(!body.contains("xdp_filter_packet"));
        assert!(body.contains("(buf, tag)"));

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
"#;
        assert!(
            verify_drill_source_invariants(
                "03_unsafe_op_in_unsafe_fn_mmio.rs",
                cfg_test_string_bypass,
            )
            .is_err(),
            "يجب رفض محاولة إخفاء `unsafe` خلف سلسلة نصية متعددة الأسطر تحتوي `#[cfg(test)]`"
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
        let dup_prod = production_source(duplicate_decoy_fn);
        assert!(
            verify_unique_fn_calls(
                &dup_prod,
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
        let bare_prod = production_source(bare_ident_decoy);
        assert!(
            verify_unique_fn_calls(
                &bare_prod,
                "src/mmio.rs",
                "read",
                &[("read_volatile", "missing read_volatile")],
            )
            .is_err(),
            "يجب رفض الإشارة العارية إلى المعرّف دون تعبير استدعاء حقيقي"
        );
        assert!(!contains_call("fn read_volatile() {} 0", "read_volatile"));

        // 4) توقيع يحتوي مصفوفة `[T; N]` بفاصلة منقوطة داخل التوقيع يجب ألا يكسر استخراج الجسم
        let array_sig_src = r#"
pub fn read_pair(&self, mask: [u32; 2]) -> [u32; 2] {
    [core::ptr::read_volatile(self.0), mask[0]]
}
"#;
        let array_prod = production_source(array_sig_src);
        assert!(
            verify_unique_fn_calls(
                &array_prod,
                "array_sig.rs",
                "read_pair",
                &[("read_volatile", "missing read_volatile")],
            )
            .is_ok(),
            "يجب أن يدعم `extract_fn_bodies` الفاصلة المنقوطة داخل `[T; N]` في التوقيع"
        );

        // التدريب 02: رفض التزوير النصي أو المقطع/ABI الخاطئ وقبول التوقيع الحقيقي فقط
        let drill02_spoofed_str = r##"
fn main() {
    let _ = "#[unsafe(no_mangle)] #[unsafe(link_section = \".text\")] pub extern \"C\" fn xdp_status_code";
}
"##;
        assert!(
            verify_drill_source_invariants("02_rust2024_unsafe_attr.rs", drill02_spoofed_str)
                .is_err()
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

        let drill02_valid = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn xdp_status_code(allow: bool) -> u32 {
    if allow { 2 } else { 1 }
}
"#;
        assert!(
            verify_drill_source_invariants("02_rust2024_unsafe_attr.rs", drill02_valid).is_ok()
        );
    }

    #[test]
    fn drills_compile_and_pass() {
        use std::fs;
        use std::path::Path;
        use std::process::Command;

        assert_crate_safety_invariants();
        assert_source_guard_self_tests();

        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        // (اسم الملف، هل هو مكتبة `#![no_std]` تُفحص بـ `--crate-type lib` دون تشغيل ثنائي)
        let expected_drills = [
            ("01_nostd_core_not_std.rs", true),
            ("02_rust2024_unsafe_attr.rs", false),
            ("03_unsafe_op_in_unsafe_fn_mmio.rs", false),
            ("04_sealed_sandbox_typestate.rs", false),
            ("05_xdp_slice_lifetime_escape.rs", false),
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_10_drills_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for (file_name, is_nostd_lib) in expected_drills {
            let src_path = drills_dir.join(file_name);
            let raw_src =
                fs::read_to_string(&src_path).expect("قراءة ملف التدريب للتحقق من ثوابته");
            if let Err(msg) = verify_drill_source_invariants(file_name, &raw_src) {
                failures.push(format!("[{file_name}] {msg}"));
                continue;
            }

            let stem = file_name.trim_end_matches(".rs");
            let mut cmd = Command::new("rustc");
            cmd.args(["--edition", "2024", "-D", "warnings"]);

            let out_path = if is_nostd_lib {
                cmd.args(["--crate-type", "lib"]);
                out_dir.join(format!("lib{stem}.rlib"))
            } else {
                out_dir.join(stem)
            };

            let compile = cmd
                .arg(&src_path)
                .arg("-o")
                .arg(&out_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة ملف التدريب");

            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
                continue;
            }

            if !is_nostd_lib {
                let run = Command::new(&out_path)
                    .output()
                    .expect("فشل تشغيل الملف الثنائي للتدريب");
                if !run.status.success() {
                    let stderr = String::from_utf8_lossy(&run.stderr);
                    failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
                }
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}
