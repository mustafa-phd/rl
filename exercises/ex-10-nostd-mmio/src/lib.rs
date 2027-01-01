#![cfg_attr(not(test), no_std)]

//! # مختبر المستوى 10: برمجة `#![no_std]`، سجلات `MMIO`، تجريد `embedded-hal`، عزل `seccomp`/`Landlock`، وترشيح `XDP`
//!
//! الهدف: إتقان الركائز الخمس لبرمجة الأنظمة المنخفضة في Rust دون أي تبعيات خارجية
//! وببناء `#![no_std]` نقي يعتمد على `core` فقط عبر خمس وحدات مرتّبة وفق دروس المستوى، مع فرض
//! صفر `unsafe` في `src/lib.rs` و`#[forbid(unsafe_code)]` على جميع الوحدات الآمنة وحصر السماح
//! بـ `unsafe` في وحدة `mmio` فقط:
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
pub use hal::{
    DelayNs, DriverError, I2c, I2cTempSensor, OutputPin, SpiDevice, TempSensor, pulse_reset,
    pulse_reset_with_delay,
};
pub use milestone::{Confined, GateError, TelemetryGate, Unrestricted};
pub use mmio::{
    AccessMode, MmioWord, ReadOnly, ReadWrite, Readable, VolatileReg, Writable, WriteOnly,
};
pub use sandbox::{
    AuditArch, ENOSYS, LandlockRelPath, PathError, SYS_STATX, SeccompData, SeccompVerdict,
    WORKER_ALLOWED_SYSCALLS, X32_SYSCALL_BIT, eval_seccomp_filter, validate_landlock_rel_path,
};
pub use xdp::{
    ARP_MIN_HLEN, BLOCKED_PORTS, ETH_HLEN, ETH_P_8021AD, ETH_P_8021Q, ETH_P_ARP, ETH_P_IPV4,
    ETH_P_IPV6, ETH_P_QINQ1, ICMP_MIN_HLEN, IPPROTO_AH, IPPROTO_DSTOPTS, IPPROTO_ESP,
    IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_ROUTING, IPPROTO_TCP,
    IPPROTO_UDP, IPV4_MIN_HLEN, IPV6_FRAG_HLEN, IPV6_HLEN, L4_PORTS_LEN, MAX_IPV6_EXT_HEADERS,
    MAX_VLAN_TAGS, TCP_MIN_HLEN, UDP_MIN_HLEN, VLAN_TAG_LEN, XdpAction, xdp_filter_packet,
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
/// الوهمية المكررة) ومن أنها تحتوي على استدعاءات قابلة للوصول (خارج `if false` والفروع
/// الميتة ساكنًا) لكل دالة مطلوبة.
#[cfg(test)]
pub(crate) fn verify_unique_fn_calls(
    parsed: &ex_guard_kit::ParsedSource,
    file_label: &str,
    fn_name: &str,
    required_calls: &[(&str, &str)],
) -> Result<(), String> {
    let body = parsed.unique_fn_body(file_label, fn_name)?;
    for &(callee, err_msg) in required_calls {
        if !body.contains_reachable_call(callee) {
            return Err(err_msg.to_string());
        }
    }
    Ok(())
}
