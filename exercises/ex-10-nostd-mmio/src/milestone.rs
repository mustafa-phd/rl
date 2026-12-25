//! مشروع المرحلة غير المحلول (Milestone): بوابة استيعاب حزم وتدقيق عزل `#![no_std]`
//! (`TelemetryGate<S, const LOG_CAP: usize>`).
//!
//! يدمج هذا المشروع ركائز المستوى 10 معًا بصفر تبعيات خارجية وتحت `#[forbid(unsafe_code)]`:
//! 1. **آلة حالة مختومة (`Unrestricted` -> `Confined`):** يستحيل فحص الحزم أو تفويض المسارات
//!    قبل إتمام انتقال العزل عبر [`TelemetryGate::lockdown`].
//! 2. **سياسة `seccomp-bpf` (`eval_seccomp_filter`):** يُرفض أي استدعاء غير مسموح (أو معمارية
//!    غير `X86_64` أو بتّ `X32_SYSCALL_BIT`) قبل لمس الحزمة أو المسار.
//! 3. **مرشّح `XDP` (`xdp_filter_packet`):** يرشّح الحزم بسياسة Fail-Closed (بما فيها تتبّع
//!    ترويسات امتداد IPv6 ورفض الشظايا غير الأولية و`ESP`/`AH`) ويحدّث عدّادات القبول والإسقاط دون فيضان.
//! 4. **احتواء مسارات `Landlock` (`validate_landlock_rel_path` -> [`LandlockRelPath`]):** يرفض المسارات
//!    المطلقة وبايتات `NUL` ومكوّنات `..` ويعيد مسارًا مُثبَتًا على مستوى النوع.
//! 5. **سجل تدقيق نصي مضمون UTF-8 بلا Heap (`FixedStr<LOG_CAP>`):** يكتب أسطر التدقيق ذرّيًا
//!    (دون كتابة جزئية عند الامتلاء) ويعيد [`GateError::LogFull`] عند نفاد السعة.

use core::error::Error;
use core::fmt;
use core::marker::PhantomData;

use crate::fixed_buf::{BufFull, FixedStr};
use crate::sandbox::{LandlockRelPath, PathError, SeccompData, SeccompVerdict};
use crate::xdp::XdpAction;

mod sealed {
    pub trait Sealed {}
}

/// حالة ما قبل العزل: لا تسمح بفحص الحزم أو تفويض المسارات قبل [`TelemetryGate::lockdown`].
///
/// ```compile_fail,E0423
/// use ex_10_nostd_mmio::Unrestricted;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Unrestricted(());
/// ```
pub struct Unrestricted(());

/// حالة ما بعد العزل: بوابة مقيدة ومؤهلة لاستقبال الحزم وتفويض المسارات النسبية.
///
/// ```compile_fail,E0423
/// use ex_10_nostd_mmio::Confined;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن اصطناع حالة العزل من خارج الوحدة
/// let _forged = Confined(());
/// ```
pub struct Confined(());

impl sealed::Sealed for Unrestricted {}
impl sealed::Sealed for Confined {}

/// أخطاء بوابة التدقيق والعزل `#![no_std]`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateError {
    /// رُفض استدعاء النظام بواسطة مرشّح `seccomp-bpf` (لم يُعِد `SeccompVerdict::Allow`).
    SyscallBlocked(SeccompVerdict),
    /// رُفض المسار النسبي بواسطة مدقّق احتواء Landlock.
    InvalidPath(PathError),
    /// امتلأ مخزن سجل التدقيق النصي الثابت `FixedStr<LOG_CAP>` دون حدوث كتابة جزئية.
    LogFull,
}

impl From<BufFull> for GateError {
    fn from(_: BufFull) -> Self {
        Self::LogFull
    }
}

impl From<PathError> for GateError {
    fn from(err: PathError) -> Self {
        Self::InvalidPath(err)
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SyscallBlocked(SeccompVerdict::KillProcess) => {
                f.write_str("تم حظر استدعاء النظام بـ KillProcess")
            }
            Self::SyscallBlocked(SeccompVerdict::Errno(code)) => {
                write!(f, "تم رفض استدعاء النظام برمز الخطأ {code}")
            }
            Self::SyscallBlocked(SeccompVerdict::Allow) => f.write_str("تم حظر استدعاء النظام"),
            Self::InvalidPath(err) => write!(f, "مسار غير صالح: {err}"),
            Self::LogFull => f.write_str("سجل التدقيق الثابت ممتلئ"),
        }
    }
}

impl Error for GateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPath(err) => Some(err),
            Self::SyscallBlocked(_) | Self::LogFull => None,
        }
    }
}

/// بوابة استيعاب حزم وتفويض مسارات في `#![no_std]` بحالة عزل مرمّزة في نظام الأنواع.
///
/// يفرض نظام الأنواع استحالة استخدام حالة خارجية مزوّرة لأن السمة `sealed::Sealed` خاصة:
///
/// ```compile_fail,E0277
/// use ex_10_nostd_mmio::TelemetryGate;
///
/// struct ForgedState;
/// // ❌ خطأ ترجمة E0277: `sealed::Sealed` مختومة وخاصة ولا يمكن تنفيذها لنوع خارجي
/// let _ = core::mem::size_of::<TelemetryGate<ForgedState, 64>>();
/// ```
///
/// كما يمنع فحص الحزم قبل إتمام انتقال العزل عبر [`TelemetryGate::lockdown`]:
///
/// ```compile_fail,E0599
/// use ex_10_nostd_mmio::{AuditArch, SeccompData, TelemetryGate, Unrestricted};
///
/// let mut gate = TelemetryGate::<Unrestricted, 64>::new();
/// let sc = SeccompData {
///     arch: AuditArch::X86_64,
///     nr: 0,
/// };
/// // ❌ خطأ ترجمة E0599: `inspect_packet` غير متاحة إلا على `TelemetryGate<Confined, LOG_CAP>`
/// let _ = gate.inspect_packet(sc, &[]);
/// ```
///
/// ويمنع تفويض المسارات قبل العزل:
///
/// ```compile_fail,E0599
/// use ex_10_nostd_mmio::{AuditArch, SeccompData, TelemetryGate, Unrestricted};
///
/// let mut gate = TelemetryGate::<Unrestricted, 64>::new();
/// let sc = SeccompData {
///     arch: AuditArch::X86_64,
///     nr: 0,
/// };
/// // ❌ خطأ ترجمة E0599: `authorize_artifact_path` غير متاحة إلا على `TelemetryGate<Confined, LOG_CAP>`
/// let _ = gate.authorize_artifact_path(sc, "pub/report.txt");
/// ```
///
/// ويمنع استدعاء [`TelemetryGate::lockdown`] مرتين بعد الانتقال إلى [`Confined`]:
///
/// ```compile_fail,E0599
/// use ex_10_nostd_mmio::{Confined, TelemetryGate};
///
/// fn double_lockdown(gate: TelemetryGate<Confined, 64>) {
///     // ❌ خطأ ترجمة E0599: `lockdown` غير متاحة إلا على `TelemetryGate<Unrestricted, LOG_CAP>`
///     let _ = gate.lockdown();
/// }
/// ```
pub struct TelemetryGate<S: sealed::Sealed, const LOG_CAP: usize> {
    log: FixedStr<LOG_CAP>,
    passed_packets: u64,
    dropped_packets: u64,
    _state: PhantomData<fn() -> S>,
}

impl<S: sealed::Sealed, const LOG_CAP: usize> fmt::Debug for TelemetryGate<S, LOG_CAP> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelemetryGate")
            .field("log_len", &self.log.len())
            .field("log_cap", &LOG_CAP)
            .field("passed_packets", &self.passed_packets)
            .field("dropped_packets", &self.dropped_packets)
            .finish()
    }
}

impl<const LOG_CAP: usize> TelemetryGate<Unrestricted, LOG_CAP> {
    /// ينشئ بوابة جديدة في حالة ما قبل العزل `Unrestricted`.
    pub const fn new() -> Self {
        Self {
            log: FixedStr::new(),
            passed_packets: 0,
            dropped_packets: 0,
            _state: PhantomData,
        }
    }

    /// أتمّ انتقال العزل أحادي الاتجاه إلى [`Confined`] وسجّل سطر البداية `"gate:locked\n"`.
    ///
    /// - إذا لم تتسع سعة `LOG_CAP` لسطر `"gate:locked\n"` فأعد `Err(GateError::LogFull)` دون كتابة جزئية.
    /// - عند النجاح أعد `Ok(TelemetryGate<Confined, LOG_CAP>)` محتفظًا بالمخزن والعدّادات.
    pub fn lockdown(self) -> Result<TelemetryGate<Confined, LOG_CAP>, GateError> {
        todo!("نفّذ انتقال العزل إلى Confined مع تسجيل gate:locked\\n ذرّيًا")
    }
}

impl<const LOG_CAP: usize> Default for TelemetryGate<Unrestricted, LOG_CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const LOG_CAP: usize> TelemetryGate<Confined, LOG_CAP> {
    /// عدد الحزم التي اجتازت مرشّح `XDP` (`XdpAction::Pass`).
    pub const fn passed_count(&self) -> u64 {
        self.passed_packets
    }

    /// عدد الحزم التي أسقطها مرشّح `XDP` (`XdpAction::Drop`).
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_packets
    }

    /// يعيد محتوى سجل التدقيق النصي المضمون UTF-8 المخزّن في `FixedStr<LOG_CAP>`.
    pub fn audit_log(&self) -> &str {
        self.log.as_str()
    }

    /// يفرّغ سجل التدقيق لإعادة استخدامه دون إعادة تخصيص.
    pub fn clear_log(&mut self) {
        self.log.clear();
    }

    /// افحص حزمة شبكة عبر `seccomp` ثم `XDP` وسجّل قرارها في سجل التدقيق الثابت.
    ///
    /// الثوابت المطلوبة بالترتيب:
    /// 1. قيّم `syscall` عبر `eval_seccomp_filter`؛ إذا لم يكن القرار `SeccompVerdict::Allow`
    ///    فأعد `Err(GateError::SyscallBlocked(verdict))` فورًا دون تعديل العدّادات أو السجل.
    /// 2. مرّر `pkt` إلى `xdp_filter_packet` وحدّد سطر التدقيق:
    ///    - `"xdp=pass\n"` عند `XdpAction::Pass`
    ///    - `"xdp=drop\n"` عند `XdpAction::Drop`
    /// 3. اكتب سطر التدقيق في `self.log`؛ إذا امتلأ المخزن فأعد `Err(GateError::LogFull)`
    ///    دون كتابة جزئية ودون زيادة العدّادات.
    /// 4. بعد نجاح الكتابة، زد عدّاد `passed_packets` أو `dropped_packets` بـ `saturating_add(1)`
    ///    وأعد `Ok(action)`.
    #[expect(unused_variables, reason = "مشروع مرحلة غير محلول حتى يكمله المتعلّم")]
    pub fn inspect_packet(
        &mut self,
        syscall: SeccompData,
        pkt: &[u8],
    ) -> Result<XdpAction, GateError> {
        todo!("نفّذ فحص seccomp ثم XDP مع تحديث السجل والعدّادات ذرّيًا")
    }

    /// فوّض مسار ملف نسبي بعد التحقق من `seccomp` واحتواء Landlock وسجّله في سجل التدقيق.
    ///
    /// الثوابت المطلوبة بالترتيب:
    /// 1. قيّم `syscall` عبر `eval_seccomp_filter`؛ إذا لم يكن القرار `SeccompVerdict::Allow`
    ///    فأعد `Err(GateError::SyscallBlocked(verdict))` فورًا دون تعديل السجل.
    /// 2. تحقّق من `rel_path` عبر `validate_landlock_rel_path` وحوّل أي خطأ إلى `GateError::InvalidPath`.
    /// 3. احسب طول سطر التدقيق `"path=ok:"` + `validated.as_str()` + `"\n"` وتحقق من كفاية `self.log.remaining()`
    ///    **قبل** أي كتابة حتى لا يحدث سطر جزئي عند الامتلاء (وإلا أعد `Err(GateError::LogFull)`).
    /// 4. اكتب السطر كاملًا في `self.log` وأعد `Ok(validated)`.
    #[expect(unused_variables, reason = "مشروع مرحلة غير محلول حتى يكمله المتعلّم")]
    pub fn authorize_artifact_path<'a>(
        &mut self,
        syscall: SeccompData,
        rel_path: &'a str,
    ) -> Result<LandlockRelPath<'a>, GateError> {
        todo!("نفّذ فحص seccomp ثم validate_landlock_rel_path والتسجيل الذرّي في FixedStr")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{AuditArch, ENOSYS, SYS_STATX, X32_SYSCALL_BIT};
    use crate::xdp::{
        ETH_P_8021Q, ETH_P_IPV4, ETH_P_IPV6, IPPROTO_ESP, IPPROTO_HOPOPTS, IPPROTO_TCP, IPPROTO_UDP,
    };

    fn build_vlan_ipv4_tcp(dst_port: u16) -> [u8; 58] {
        let mut pkt = [0u8; 58];
        pkt[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
        pkt[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        pkt[18] = 0x45;
        pkt[20..22].copy_from_slice(&40u16.to_be_bytes());
        pkt[27] = IPPROTO_TCP;
        pkt[40..42].copy_from_slice(&dst_port.to_be_bytes());
        pkt[50] = 5 << 4;
        pkt
    }

    fn build_ipv6_tcp(dst_port: u16) -> [u8; 74] {
        let mut pkt = [0u8; 74];
        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        pkt[14] = 6 << 4;
        pkt[18..20].copy_from_slice(&20u16.to_be_bytes());
        pkt[20] = IPPROTO_TCP;
        pkt[56..58].copy_from_slice(&dst_port.to_be_bytes());
        pkt[66] = 5 << 4;
        pkt
    }

    fn build_ipv6_hopopts_tcp(dst_port: u16) -> [u8; 82] {
        let mut pkt = [0u8; 82];
        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        pkt[14] = 6 << 4;
        pkt[18..20].copy_from_slice(&28u16.to_be_bytes());
        pkt[20] = IPPROTO_HOPOPTS;
        pkt[54] = IPPROTO_TCP;
        pkt[64..66].copy_from_slice(&dst_port.to_be_bytes());
        pkt[74] = 5 << 4;
        pkt
    }

    fn build_ipv6_esp() -> [u8; 58] {
        let mut pkt = [0u8; 58];
        pkt[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        pkt[14] = 6 << 4;
        pkt[18..20].copy_from_slice(&4u16.to_be_bytes());
        pkt[20] = IPPROTO_ESP;
        pkt[56..58].copy_from_slice(&443u16.to_be_bytes());
        pkt
    }

    fn build_ipv4_udp(dst_port: u16) -> [u8; 42] {
        let mut pkt = [0u8; 42];
        pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        pkt[14] = 0x45;
        pkt[16..18].copy_from_slice(&28u16.to_be_bytes());
        pkt[23] = IPPROTO_UDP;
        pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
        pkt[38..40].copy_from_slice(&8u16.to_be_bytes());
        pkt
    }

    fn build_ipv4_non_initial_fragment(dst_port: u16) -> [u8; 54] {
        let mut pkt = [0u8; 54];
        pkt[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        pkt[14] = 0x45;
        pkt[16..18].copy_from_slice(&40u16.to_be_bytes());
        pkt[20..22].copy_from_slice(&0x0001u16.to_be_bytes());
        pkt[23] = IPPROTO_TCP;
        pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
        pkt[46] = 5 << 4;
        pkt
    }

    fn read_milestone_parsed() -> ex_guard_kit::ParsedSource {
        ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("milestone.rs"))
    }

    const ALLOWED_READ: SeccompData = SeccompData {
        arch: AuditArch::X86_64,
        nr: 0,
    };

    #[test]
    fn milestone_lockdown_and_packet_filtering_integrate_seccomp_xdp_and_fixed_buf() {
        let ast = read_milestone_parsed();
        ast.assert_non_exhaustive("src/milestone.rs", &["GateError"])
            .expect("حارس #[non_exhaustive] على GateError");

        let mut gate = TelemetryGate::<Unrestricted, 160>::new()
            .lockdown()
            .expect("160B يتسع لأسطر العزل والترشيح");
        assert_eq!(gate.audit_log(), "gate:locked\n");

        let https_pkt = build_vlan_ipv4_tcp(443);
        let telnet_pkt = build_vlan_ipv4_tcp(23);
        let ipv6_https_pkt = build_ipv6_tcp(443);
        let ipv6_telnet_pkt = build_ipv6_tcp(23);
        let ipv6_hopopts_telnet = build_ipv6_hopopts_tcp(23);
        let ipv6_esp_pkt = build_ipv6_esp();
        let udp_blocked_pkt = build_ipv4_udp(2323);
        let ipv4_frag_pkt = build_ipv4_non_initial_fragment(443);

        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &https_pkt),
            Ok(XdpAction::Pass)
        );
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &telnet_pkt),
            Ok(XdpAction::Drop)
        );
        // حزمة مبتورة خلف وسم VLAN -> Fail-Closed (Drop)
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &https_pkt[..37]),
            Ok(XdpAction::Drop)
        );
        // IPv6 (ETH_P_IPV6): منفذ 443 يمرّ ومنفذ 23 يُسقَط (مباشرة أو خلف ترويسة امتداد Hop-by-Hop)
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &ipv6_https_pkt),
            Ok(XdpAction::Pass)
        );
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &ipv6_telnet_pkt),
            Ok(XdpAction::Drop)
        );
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &ipv6_hopopts_telnet),
            Ok(XdpAction::Drop)
        );
        // IPv6 بترويسة ESP المعتمة -> Fail-Closed (Drop)
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &ipv6_esp_pkt),
            Ok(XdpAction::Drop)
        );
        // UDP (IPPROTO_UDP) على منفذ محظور 2323 -> Drop
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &udp_blocked_pkt),
            Ok(XdpAction::Drop)
        );
        // شظية IPv4 غير أولية (frag_offset != 0) حتى على منفذ 443 -> Fail-Closed (Drop)
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &ipv4_frag_pkt),
            Ok(XdpAction::Drop)
        );

        assert_eq!(gate.passed_count(), 2);
        assert_eq!(gate.dropped_count(), 7);
        assert_eq!(
            gate.audit_log(),
            "gate:locked\nxdp=pass\nxdp=drop\nxdp=drop\nxdp=pass\nxdp=drop\nxdp=drop\nxdp=drop\nxdp=drop\nxdp=drop\n"
        );

        // حراس منع الاختصارات: ثوابت الحزمة وتفويض `inspect_packet` إلى `eval_seccomp_filter` و`xdp_filter_packet`
        crate::assert_crate_safety_invariants();
        let parsed = read_milestone_parsed();
        if let Err(msg) = crate::verify_unique_fn_calls(
            &parsed,
            "src/milestone.rs",
            "inspect_packet",
            &[
                (
                    "eval_seccomp_filter",
                    "انتهاك التفويض: يجب أن تستدعي `inspect_packet` الدالة `eval_seccomp_filter(...)`.",
                ),
                (
                    "xdp_filter_packet",
                    "انتهاك التفويض: يجب أن تستدعي `inspect_packet` الدالة `xdp_filter_packet(...)`.",
                ),
            ],
        ) {
            panic!("{msg}");
        }
    }

    #[test]
    fn milestone_rejects_untrusted_syscalls_and_compat_abi_before_packet_or_path_processing() {
        let mut gate = TelemetryGate::<Unrestricted, 64>::new().lockdown().unwrap();
        let https_pkt = build_vlan_ipv4_tcp(443);

        // محاولة Compat-ABI (int 0x80) بالرقم 11 -> KillProcess
        let compat = SeccompData {
            arch: AuditArch::I386Compat,
            nr: 11,
        };
        assert_eq!(
            gate.inspect_packet(compat, &https_pkt),
            Err(GateError::SyscallBlocked(SeccompVerdict::KillProcess))
        );

        // محاولة x32 عبر __X32_SYSCALL_BIT -> KillProcess
        let x32 = SeccompData {
            arch: AuditArch::X86_64,
            nr: 1 | X32_SYSCALL_BIT,
        };
        assert_eq!(
            gate.authorize_artifact_path(x32, "pub/report.txt"),
            Err(GateError::SyscallBlocked(SeccompVerdict::KillProcess))
        );
        // أولوية seccomp على Landlock: استدعاء غير موثوق مع مسار غير صالح يعيد SyscallBlocked لا InvalidPath
        assert_eq!(
            gate.authorize_artifact_path(x32, "../etc/passwd"),
            Err(GateError::SyscallBlocked(SeccompVerdict::KillProcess))
        );

        // statx(332) يعيد Errno(ENOSYS) وليس Allow -> يُرفض كـ SyscallBlocked(Errno(ENOSYS))
        let statx = SeccompData {
            arch: AuditArch::X86_64,
            nr: SYS_STATX,
        };
        assert_eq!(
            gate.inspect_packet(statx, &https_pkt),
            Err(GateError::SyscallBlocked(SeccompVerdict::Errno(ENOSYS)))
        );

        assert_eq!(gate.passed_count(), 0);
        assert_eq!(gate.dropped_count(), 0);
        assert_eq!(gate.audit_log(), "gate:locked\n");
    }

    #[test]
    fn milestone_authorizes_valid_landlock_paths_and_rejects_traversal_and_nul() {
        let mut gate = TelemetryGate::<Unrestricted, 96>::new().lockdown().unwrap();

        let p1 = gate
            .authorize_artifact_path(ALLOWED_READ, "pub/..hidden")
            .unwrap();
        assert_eq!(p1.as_str(), "pub/..hidden");
        let p2 = gate
            .authorize_artifact_path(ALLOWED_READ, "notes..")
            .unwrap();
        assert_eq!(p2.as_str(), "notes..");
        assert_eq!(
            gate.authorize_artifact_path(ALLOWED_READ, "../etc/passwd"),
            Err(GateError::InvalidPath(PathError::ParentTraversal))
        );
        assert_eq!(
            gate.authorize_artifact_path(ALLOWED_READ, "/etc/shadow"),
            Err(GateError::InvalidPath(PathError::AbsolutePath))
        );
        assert_eq!(
            gate.authorize_artifact_path(ALLOWED_READ, "pub/a\0b"),
            Err(GateError::InvalidPath(PathError::NulByte))
        );
        assert_eq!(
            gate.authorize_artifact_path(ALLOWED_READ, "a\nxdp=pass\npath=ok:forged"),
            Err(GateError::InvalidPath(PathError::ControlChar))
        );

        assert_eq!(
            gate.audit_log(),
            "gate:locked\npath=ok:pub/..hidden\npath=ok:notes..\n"
        );

        // التحقق من تنفيذ Display و core::error::Error (مع source()) و From<PathError> على GateError
        let converted: GateError = PathError::ParentTraversal.into();
        assert_eq!(
            converted,
            GateError::InvalidPath(PathError::ParentTraversal)
        );
        assert!(converted.source().is_some());
        assert!(GateError::LogFull.source().is_none());
        assert!(
            GateError::SyscallBlocked(SeccompVerdict::KillProcess)
                .source()
                .is_none()
        );
        use core::fmt::Write as _;
        let mut msg = FixedStr::<128>::new();
        for err in [
            converted,
            GateError::LogFull,
            GateError::SyscallBlocked(SeccompVerdict::KillProcess),
            GateError::SyscallBlocked(SeccompVerdict::Errno(ENOSYS)),
        ] {
            msg.clear();
            write!(&mut msg, "{err}").unwrap();
            assert!(!msg.as_str().is_empty());
        }

        // حراس منع الاختصارات: ثوابت الحزمة وتفويض `authorize_artifact_path` إلى `eval_seccomp_filter` و`validate_landlock_rel_path`
        crate::assert_crate_safety_invariants();
        let parsed = read_milestone_parsed();
        if let Err(msg) = crate::verify_unique_fn_calls(
            &parsed,
            "src/milestone.rs",
            "authorize_artifact_path",
            &[
                (
                    "eval_seccomp_filter",
                    "انتهاك التفويض: يجب أن تستدعي `authorize_artifact_path` الدالة `eval_seccomp_filter(...)`.",
                ),
                (
                    "validate_landlock_rel_path",
                    "انتهاك التفويض: يجب أن تستدعي `authorize_artifact_path` الدالة `validate_landlock_rel_path(...)`.",
                ),
            ],
        ) {
            panic!("{msg}");
        }
    }

    #[test]
    fn milestone_enforces_log_capacity_without_partial_writes_and_reuses_after_clear() {
        // سعة أصغر من "gate:locked\n" (12 بايت) -> فشل lockdown بـ LogFull
        assert_eq!(
            TelemetryGate::<Unrestricted, 8>::new()
                .lockdown()
                .unwrap_err(),
            GateError::LogFull
        );

        // سعة 22 بايت: "gate:locked\n" (12B) + المتبقي 10B (لا يتسع لـ "path=ok:abc\n" = 12B)
        let mut gate = TelemetryGate::<Unrestricted, 22>::new().lockdown().unwrap();
        assert_eq!(
            gate.authorize_artifact_path(ALLOWED_READ, "abc"),
            Err(GateError::LogFull)
        );
        assert_eq!(
            gate.audit_log(),
            "gate:locked\n",
            "يجب عدم حدوث كتابة جزئية لـ path=ok: عند امتلاء السجل"
        );

        // سطر "xdp=pass\n" (9B) يتسع ضمن الـ 10B المتبقية، ثم تفشل الحزمة التالية بـ LogFull دون زيادة العدّاد
        let https_pkt = build_vlan_ipv4_tcp(443);
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &https_pkt),
            Ok(XdpAction::Pass)
        );
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &https_pkt),
            Err(GateError::LogFull)
        );
        assert_eq!(gate.passed_count(), 1);

        // عند عدم كفاية السعة المتبقية (1B)، تبقى أولوية الفحص: seccomp ثم Landlock قبل LogFull
        let compat = SeccompData {
            arch: AuditArch::I386Compat,
            nr: 11,
        };
        let x32 = SeccompData {
            arch: AuditArch::X86_64,
            nr: 1 | X32_SYSCALL_BIT,
        };
        assert_eq!(
            gate.inspect_packet(compat, &https_pkt),
            Err(GateError::SyscallBlocked(SeccompVerdict::KillProcess))
        );
        assert_eq!(
            gate.authorize_artifact_path(x32, "abc"),
            Err(GateError::SyscallBlocked(SeccompVerdict::KillProcess))
        );
        assert_eq!(
            gate.authorize_artifact_path(ALLOWED_READ, "../etc/passwd"),
            Err(GateError::InvalidPath(PathError::ParentTraversal))
        );

        // مسار الإسقاط (XdpAction::Drop) عند امتلاء السجل يعيد LogFull دون زيادة dropped_count أو كتابة جزئية
        let telnet_pkt = build_vlan_ipv4_tcp(23);
        assert_eq!(
            gate.inspect_packet(ALLOWED_READ, &telnet_pkt),
            Err(GateError::LogFull)
        );
        assert_eq!(gate.passed_count(), 1);
        assert_eq!(gate.dropped_count(), 0);
        assert_eq!(gate.audit_log(), "gate:locked\nxdp=pass\n");

        // التفريغ يعيد استخدام المخزن الثابت بلا Heap
        gate.clear_log();
        assert_eq!(gate.audit_log(), "");
        let p = gate.authorize_artifact_path(ALLOWED_READ, "abc").unwrap();
        assert_eq!(p.as_str(), "abc");
        assert_eq!(gate.audit_log(), "path=ok:abc\n");
    }
}
