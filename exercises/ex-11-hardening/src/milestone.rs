//! # مشروع المرحلة غير المحلول للمستوى 11 (`HardenedReleaseGate`)
//!
//! يدمج هذا المشروع ثوابت المستوى 11 كاملةً بصفر تبعيات خارجية وتحت `#![forbid(unsafe_code)]`:
//! 1. **آلة حالة مختومة (`Sealed Typestate`):** `Pending` -> `Attested` -> `Admitted` بسمة مختومة
//!    (`E0277`) وهياكل حالة خاصة الحقول غير قابلة للاصطناع خارجيًا (`E0423` / `E0451`) مع حمل
//!    `VtableHeader` و `child_traceparent` مباشرةً داخل حالتَي `Attested` و `Admitted` بلا `Option`
//!    ومع الحفاظ على `Send + Sync`.
//! 2. **مرحلة الإثبات (`attest`):** التحقق من إثبات مصدر `SLSA` (الاسم + الباني الموثوق + بصمة
//!    `SHA-256` بزمن ثابت)، فك ترويسة `VtableHeader` (`24B` LE ومحاذاة قوة للعدد 2)، وتحليل
//!    ترويسة `W3C traceparent` وتوليد مقطع فرعي (`child_traceparent`).
//! 3. **مرحلة القبول والعزل (`admit`):** التحقق من ضوابط `IsolationPolicy` وقائمة `seccomp`
//!    البيضاء لجميع الاستدعاءات المطلوبة، ثم حجز الموارد ذرّيًا في `CgroupV2` دون تسريب جزئي عند الفشل.
//! 4. **التنفيذ المحصّن (`lookup_policy_flag` و `dispatch_with_secret`):** قراءة جدول سياسة محمية ضد
//!    `Spectre v1` عبر `spectre_safe_get`، والتحقق من رمز تفويض عابر مع حجب `Debug` وتصفير الذاكرة
//!    عبر `SecretBuf` عند انتهاء النطاق.

use crate::{
    Artifact, CgroupError, CgroupV2, IsolationPolicy, PolicyViolation, ProvenanceError,
    SlsaAttestation, TraceparentHeader, Unvalidated, VtableHeader,
};

mod sealed {
    pub trait Sealed {}
}

/// سمة مختومة تحصر حالات [`HardenedReleaseGate`] في المراحل الشرعية فقط.
///
/// ```compile_fail,E0277
/// use ex_11_hardening::milestone::GateState;
///
/// struct ForgedGateState;
/// // ❌ خطأ ترجمة E0277: السمة مختومة عبر `mod sealed` الخاص لمنع تزوير حالات جديدة
/// impl GateState for ForgedGateState {}
/// ```
pub trait GateState: sealed::Sealed {}

/// المرحلة الأولى: طلب نشر وارد قبل التحقق من `SLSA` و `ABI` و `traceparent` (صفري الحجم).
///
/// ```compile_fail,E0423
/// use ex_11_hardening::milestone::Pending;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Pending(());
/// ```
#[derive(Debug)]
pub struct Pending(());

/// المرحلة الثانية: اجتاز الثنائي التحقق من `SLSA` وترويسة `VtableHeader` وسياق التتبّع،
/// ويحمل القيمتين مباشرةً داخل نوع الحالة (بلا `Option`)، لكنه لم يجتَز بعد فحص العزل وحجز `Cgroups v2`.
///
/// ```compile_fail,E0451
/// use ex_11_hardening::milestone::Attested;
/// use ex_11_hardening::{TraceparentHeader, VtableHeader};
///
/// fn forge(child_traceparent: TraceparentHeader) {
///     // ❌ خطأ ترجمة E0451: الحقول خاصة لمنع اصطناع حالة الإثبات من خارج الوحدة
///     let _forged = Attested {
///         vtable: VtableHeader { drop_ptr: 0, size: 0, align: 8 },
///         child_traceparent,
///     };
/// }
/// ```
#[derive(Debug)]
pub struct Attested {
    #[allow(dead_code)]
    vtable: VtableHeader,
    #[allow(dead_code)]
    child_traceparent: TraceparentHeader,
}

/// المرحلة النهائية: ثنائي موثَّق ومعزول ومقبول في `Cgroups v2` ومسموح بتشغيله،
/// ويحمل `vtable` و `child_traceparent` مباشرةً داخل نوع الحالة (بلا `Option`).
///
/// ```compile_fail,E0451
/// use ex_11_hardening::milestone::Admitted;
/// use ex_11_hardening::{TraceparentHeader, VtableHeader};
///
/// fn forge(child_traceparent: TraceparentHeader) {
///     // ❌ خطأ ترجمة E0451: الحقول خاصة لمنع اصطناع حالة القبول من خارج الوحدة
///     let _forged = Admitted {
///         vtable: VtableHeader { drop_ptr: 0, size: 0, align: 8 },
///         child_traceparent,
///     };
/// }
/// ```
#[derive(Debug)]
pub struct Admitted {
    #[allow(dead_code)]
    vtable: VtableHeader,
    #[allow(dead_code)]
    child_traceparent: TraceparentHeader,
}

impl sealed::Sealed for Pending {}
impl sealed::Sealed for Attested {}
impl sealed::Sealed for Admitted {}

impl GateState for Pending {}
impl GateState for Attested {}
impl GateState for Admitted {}

/// أخطاء بوابة النشر والتحصين المتكاملة.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    /// فشل التحقق من إثبات مصدر `SLSA`.
    Provenance(ProvenanceError),
    /// ترويسة `VtableHeader` غير صالحة (طول خاطئ أو محاذاة ليست قوة للعدد 2).
    InvalidVtableHeader,
    /// ترويسة `W3C traceparent` أو معرّف المقطع الفرعي غير صالح.
    InvalidTraceContext,
    /// مخالفة سياسة عزل Linux أو استدعاء نظام غير مصرَّح به.
    Isolation(PolicyViolation<'static>),
    /// رفض حجز الموارد في `Cgroups v2` (مع ضمان التراجع الذرّي).
    Cgroup(CgroupError),
    /// رمز التفويض العابر لا يطابق البصمة المثبّتة.
    UnauthorizedToken,
}

/// إيصال نشر نهائي لا يُنتَج إلا من بوابة في حالة [`Admitted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchReceipt {
    pub artifact_name: &'static str,
    pub child_traceparent: TraceparentHeader,
    pub vtable_align: u64,
    pub policy_flag: u8,
}

/// بوابة نشر وتحصين متكاملة محروسة بآلة حالة مختومة (`Pending -> Attested -> Admitted`).
///
/// تخزّن البيانات المضمونة بكل مرحلة داخل نوع الحالة `S` مباشرةً بدل `Option<T>`،
/// فتجعل غياب `vtable` أو `child_traceparent` في حالتَي `Attested`/`Admitted`
/// مستحيلًا وقت الترجمة دون حاجة لأي `unwrap` أو `unwrap_or_default`.
///
/// ```compile_fail,E0599
/// use ex_11_hardening::milestone::{HardenedReleaseGate, Pending};
/// use ex_11_hardening::{CgroupV2, IsolationPolicy};
///
/// let gate: HardenedReleaseGate<Pending> = HardenedReleaseGate::new("edge-gw", "abcd");
/// let policy = IsolationPolicy::hardened_default();
/// let mut cg = CgroupV2::new(65_536, 16);
/// // ❌ خطأ ترجمة E0599: لا يمكن استدعاء `admit` قبل اجتياز `attest`!
/// let _ = gate.admit(policy, &["read"], &mut cg, 1024, 1);
/// ```
///
/// ```compile_fail,E0599
/// use ex_11_hardening::milestone::{HardenedReleaseGate, Pending};
///
/// let gate: HardenedReleaseGate<Pending> = HardenedReleaseGate::new("edge-gw", "abcd");
/// // ❌ خطأ ترجمة E0599: لا تتوفّر `vtable_header()` قبل اجتياز `attest`
/// let _ = gate.vtable_header();
/// ```
///
/// ```compile_fail,E0599
/// use ex_11_hardening::milestone::{HardenedReleaseGate, Pending};
///
/// let gate: HardenedReleaseGate<Pending> = HardenedReleaseGate::new("edge-gw", "abcd");
/// let mut token = *b"session-key-11";
/// // ❌ خطأ ترجمة E0599: لا يمكن استدعاء `dispatch_with_secret` قبل اجتياز `attest` و `admit`
/// let _ = gate.dispatch_with_secret(b"session-key-11", &mut token, &[1, 2, 3], 0);
/// ```
#[derive(Debug)]
pub struct HardenedReleaseGate<S: GateState> {
    artifact_name: &'static str,
    sha256: &'static str,
    state: S,
}

impl<S: GateState> HardenedReleaseGate<S> {
    /// اسم الثنائي الخاضع للبوابة.
    pub const fn artifact_name(&self) -> &'static str {
        self.artifact_name
    }

    /// بصمة `SHA-256` المسجَّلة للثنائي.
    pub const fn sha256(&self) -> &'static str {
        self.sha256
    }
}

impl HardenedReleaseGate<Pending> {
    /// أنشئ بوابة نشر في حالتها الابتدائية `Pending`.
    pub const fn new(artifact_name: &'static str, sha256: &'static str) -> Self {
        Self {
            artifact_name,
            sha256,
            state: Pending(()),
        }
    }

    /// المرحلة 1 (`Pending -> Attested`):
    ///
    /// الترتيب الإلزامي للتحقق:
    /// 1. تحقّق من إثبات مصدر `SLSA` عبر [`Artifact::new`] و [`Artifact::verify`]؛ عند الفشل أعد
    ///    `Err(GateError::Provenance(e))`.
    /// 2. فكّ ترويسة `vtable_bytes` عبر [`crate::parse_vtable_header`]؛ عند الفشل أعد
    ///    `Err(GateError::InvalidVtableHeader)`.
    /// 3. حلّل `incoming_traceparent` عبر [`crate::parse_traceparent`] ثم اشتقّ ترويسة المقطع
    ///    الفرعي باستخدام `child_span_id`؛ عند فشل أي منهما أعد `Err(GateError::InvalidTraceContext)`.
    /// 4. انقل القيمتين مباشرةً داخل `Attested { vtable, child_traceparent }` بلا `Option`.
    pub fn attest(
        self,
        _attestation: &SlsaAttestation,
        _builder_id: &str,
        _vtable_bytes: &[u8],
        _incoming_traceparent: &str,
        _child_span_id: &str,
    ) -> Result<HardenedReleaseGate<Attested>, GateError> {
        let _ = (&self.state, Artifact::new(self.artifact_name, self.sha256));
        todo!("تحقق من SLSA و VtableHeader و W3C traceparent قبل الانتقال إلى Attested")
    }
}

impl HardenedReleaseGate<Attested> {
    /// ترويسة `VtableHeader` المستخرجة والمضمونة بنوع الحالة [`Attested`].
    pub const fn vtable_header(&self) -> VtableHeader {
        self.state.vtable
    }

    /// ترويسة المقطع الفرعي `W3C traceparent` المضمونة بنوع الحالة [`Attested`].
    pub const fn child_traceparent(&self) -> &str {
        self.state.child_traceparent.as_str()
    }

    /// المرحلة 2 (`Attested -> Admitted`):
    ///
    /// الترتيب الإلزامي للتحقق:
    /// 1. استهلك `policy: IsolationPolicy<Unvalidated>` عبر `policy.validate_baseline()` للانتقال إلى
    ///    `IsolationPolicy<Validated>`؛ عند الفشل أعد `Err(GateError::Isolation(e))`.
    /// 2. تحقّق من كل استدعاء نظام في `required_syscalls` عبر `validated.check_syscall`؛ عند رفض أي
    ///    استدعاء أعد `Err(GateError::Isolation(e.into_owned()))` **دون تعديل `cgroup`**.
    /// 3. احجز `(mem_kb, pids)` ذرّيًا في `cgroup` عبر `cgroup.try_admit`؛ عند الفشل أعد
    ///    `Err(GateError::Cgroup(e))`.
    /// 4. انقل `vtable` و `child_traceparent` مباشرةً من `self.state` إلى `Admitted`.
    pub fn admit(
        self,
        _policy: IsolationPolicy<Unvalidated>,
        _required_syscalls: &[&str],
        _cgroup: &mut CgroupV2,
        _mem_kb: u64,
        _pids: u32,
    ) -> Result<HardenedReleaseGate<Admitted>, GateError> {
        todo!("تحقق من سياسة العزل واستدعاءات seccomp ثم احجز الموارد ذرّيًا في CgroupV2")
    }
}

impl HardenedReleaseGate<Admitted> {
    /// ترويسة `VtableHeader` المضمونة بنوع الحالة [`Admitted`].
    pub const fn vtable_header(&self) -> VtableHeader {
        self.state.vtable
    }

    /// ترويسة المقطع الفرعي `W3C traceparent` المضمونة بنوع الحالة [`Admitted`].
    pub const fn child_traceparent(&self) -> &str {
        self.state.child_traceparent.as_str()
    }

    /// قراءة علم سياسة من جدول `policy_table` مع حماية ضد `Spectre v1` (بلا `panic!` على أي فهرس).
    pub fn lookup_policy_flag(&self, _policy_table: &[u8], _index: usize) -> Option<u8> {
        todo!("اقرأ من جدول السياسة باستخدام القراءة المقنّعة ضد Spectre v1")
    }

    /// تنفيذ الإرسال النهائي بعد التحقق من رمز التفويض العابر بزمن ثابت وتصفير المخزن السرّي
    /// تلقائيًا عند انتهاء النطاق، ثم إرجاع [`DispatchReceipt`].
    ///
    /// - غلّف `ephemeral_token` داخل [`crate::SecretBuf`] بحيث يُصفَّر المخزن حتميًا عند الخروج
    ///   سواء نجح التحقق أو فشل.
    /// - قارن البايتات مع `expected_token` بزمن ثابت؛ عند عدم التطابق أعد
    ///   `Err(GateError::UnauthorizedToken)`.
    /// - استخرج علم السياسة عند `flag_index` من `policy_table` (وعند غيابه استخدم `0`).
    pub fn dispatch_with_secret(
        &self,
        _expected_token: &[u8],
        _ephemeral_token: &mut [u8],
        _policy_table: &[u8],
        _flag_index: usize,
    ) -> Result<DispatchReceipt, GateError> {
        todo!("صفّر رمز التفويض عبر SecretBuf وتحقق منه بزمن ثابت ثم أنشئ DispatchReceipt")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    fn valid_vtable_bytes(align: u64) -> [u8; 24] {
        let mut raw = [0u8; 24];
        raw[0..8].copy_from_slice(&0x0000_5555_5555_1234u64.to_le_bytes());
        raw[8..16].copy_from_slice(&32u64.to_le_bytes());
        raw[16..24].copy_from_slice(&align.to_le_bytes());
        raw
    }

    fn sample_attestation() -> SlsaAttestation {
        SlsaAttestation {
            artifact_name: "edge-gw",
            expected_sha256: "e3b0c44298fc1c149afbf4c8996fb924",
            trusted_builder: "github-actions-slsa3",
        }
    }

    #[test]
    fn milestone_end_to_end_attest_admit_and_dispatch_zeroizes_secret() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
            .expect("milestone.rs must parse cleanly");
        ast.assert_non_exhaustive("src/milestone.rs", &["GateError"])
            .expect("حارس #[non_exhaustive] على GateError");

        use rl_test_utils::assert_send_sync;
        assert_send_sync::<HardenedReleaseGate<Pending>>();
        assert_send_sync::<HardenedReleaseGate<Attested>>();
        assert_send_sync::<HardenedReleaseGate<Admitted>>();
        assert_eq!(std::mem::size_of::<Pending>(), 0);

        let att = sample_attestation();
        let vtable = valid_vtable_bytes(8);
        let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        let attested = HardenedReleaseGate::new("edge-gw", att.expected_sha256)
            .attest(
                &att,
                "github-actions-slsa3",
                &vtable,
                trace,
                "b7ad6b7169203331",
            )
            .expect("يجب أن تنجح مرحلة الإثبات مع مدخلات سليمة");

        assert_eq!(attested.vtable_header().align, 8);
        assert_eq!(
            attested.child_traceparent(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01"
        );

        let policy = IsolationPolicy::hardened_default();
        let mut cg = CgroupV2::new(65_536, 16);
        let admitted = attested
            .admit(policy, &["read", "write", "futex"], &mut cg, 4_096, 2)
            .expect("يجب أن ينجح القبول مع سياسة عزل سليمة");
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (4_096, 2));

        let table = [0x11, 0x22, 0x33, 0x44, 0x55];
        let mut token = *b"session-key-11";
        let receipt = admitted
            .dispatch_with_secret(b"session-key-11", &mut token, &table, 3)
            .expect("يجب أن ينجح الإرسال عند تطابق الرمز");
        assert_eq!(
            token, [0u8; 14],
            "يجب تصفير الرمز العابر تلقائيًا بعد الإرسال"
        );
        assert_eq!(receipt.artifact_name, "edge-gw");
        assert_eq!(
            receipt.child_traceparent,
            "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01"
        );
        assert_eq!(receipt.vtable_align, 8);
        assert_eq!(receipt.policy_flag, 0x44);
    }

    #[test]
    fn milestone_attest_rejects_slsa_vtable_and_trace_violations_in_order() {
        let att = sample_attestation();
        let good_vtable = valid_vtable_bytes(16);
        let bad_vtable = valid_vtable_bytes(6);
        let good_trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        assert_eq!(
            HardenedReleaseGate::new("wrong-svc", att.expected_sha256)
                .attest(&att, "github-actions-slsa3", &bad_vtable, "bad", "bad")
                .unwrap_err(),
            GateError::Provenance(ProvenanceError::ArtifactNameMismatch)
        );
        assert_eq!(
            HardenedReleaseGate::new("edge-gw", att.expected_sha256)
                .attest(
                    &att,
                    "untrusted",
                    &good_vtable,
                    good_trace,
                    "b7ad6b7169203331"
                )
                .unwrap_err(),
            GateError::Provenance(ProvenanceError::UntrustedBuilder)
        );
        assert_eq!(
            HardenedReleaseGate::new("edge-gw", "0000")
                .attest(
                    &att,
                    "github-actions-slsa3",
                    &good_vtable,
                    good_trace,
                    "b7ad6b7169203331"
                )
                .unwrap_err(),
            GateError::Provenance(ProvenanceError::DigestMismatch)
        );
        assert_eq!(
            HardenedReleaseGate::new("edge-gw", att.expected_sha256)
                .attest(
                    &att,
                    "github-actions-slsa3",
                    &bad_vtable,
                    good_trace,
                    "b7ad6b7169203331"
                )
                .unwrap_err(),
            GateError::InvalidVtableHeader
        );
        assert_eq!(
            HardenedReleaseGate::new("edge-gw", att.expected_sha256)
                .attest(
                    &att,
                    "github-actions-slsa3",
                    &good_vtable,
                    "invalid-header",
                    "b7ad6b7169203331"
                )
                .unwrap_err(),
            GateError::InvalidTraceContext
        );
        assert_eq!(
            HardenedReleaseGate::new("edge-gw", att.expected_sha256)
                .attest(
                    &att,
                    "github-actions-slsa3",
                    &good_vtable,
                    good_trace,
                    "0000000000000000"
                )
                .unwrap_err(),
            GateError::InvalidTraceContext
        );
    }

    #[test]
    fn milestone_admit_rejects_isolation_and_cgroup_failures_without_partial_mutation() {
        let att = sample_attestation();
        let vtable = valid_vtable_bytes(8);
        let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        let make_attested = || {
            HardenedReleaseGate::new("edge-gw", att.expected_sha256)
                .attest(
                    &att,
                    "github-actions-slsa3",
                    &vtable,
                    trace,
                    "b7ad6b7169203331",
                )
                .unwrap()
        };

        let mut cg = CgroupV2::new(8_192, 4);

        let bad_policy = IsolationPolicy::hardened_default().with_read_only_rootfs(false);
        assert_eq!(
            make_attested()
                .admit(bad_policy, &["read"], &mut cg, 1_024, 1)
                .unwrap_err(),
            GateError::Isolation(PolicyViolation::WritableRootfs)
        );
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (0, 0));

        assert_eq!(
            make_attested()
                .admit(
                    IsolationPolicy::hardened_default(),
                    &["read", "ptrace"],
                    &mut cg,
                    1_024,
                    1
                )
                .unwrap_err(),
            GateError::Isolation(PolicyViolation::DeniedSyscall(Cow::Borrowed("ptrace")))
        );
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (0, 0));

        assert_eq!(
            make_attested()
                .admit(
                    IsolationPolicy::hardened_default(),
                    &["read"],
                    &mut cg,
                    1_024,
                    5
                )
                .unwrap_err(),
            GateError::Cgroup(CgroupError::PidsLimitExceeded)
        );
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (0, 0));
    }

    #[test]
    fn milestone_spectre_lookup_and_rejected_token_still_zeroizes_buffer() {
        let att = sample_attestation();
        let vtable = valid_vtable_bytes(8);
        let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
        let policy = IsolationPolicy::hardened_default();
        let mut cg = CgroupV2::new(16_384, 8);

        let admitted = HardenedReleaseGate::new("edge-gw", att.expected_sha256)
            .attest(
                &att,
                "github-actions-slsa3",
                &vtable,
                trace,
                "1122334455667788",
            )
            .unwrap()
            .admit(policy, &["read"], &mut cg, 2_048, 1)
            .unwrap();

        let sign_bit = (isize::MAX as usize) + 1;
        let odd_table = [0xA1, 0xB2, 0xC3];
        assert_eq!(admitted.lookup_policy_flag(&[], 0), None);
        assert_eq!(admitted.lookup_policy_flag(&odd_table, 0), Some(0xA1));
        assert_eq!(admitted.lookup_policy_flag(&odd_table, 2), Some(0xC3));
        assert_eq!(admitted.lookup_policy_flag(&odd_table, 3), None);
        assert_eq!(admitted.lookup_policy_flag(&odd_table, sign_bit), None);
        assert_eq!(admitted.lookup_policy_flag(&odd_table, usize::MAX), None);

        // حتى عند رفض الرمز غير المطابق، يجب تصفير المخزن السرّي تلقائيًا قبل العودة!
        let mut wrong_token = *b"forged-token!!";
        assert_eq!(
            admitted.dispatch_with_secret(b"real-token-123", &mut wrong_token, &odd_table, 1),
            Err(GateError::UnauthorizedToken)
        );
        assert_eq!(wrong_token, [0u8; 14]);

        // فهرس خارج الحدود عند نجاح الرمز يعيد policy_flag = 0 دون panic!
        let mut ok_token = *b"real-token-123";
        let receipt = admitted
            .dispatch_with_secret(b"real-token-123", &mut ok_token, &odd_table, usize::MAX)
            .unwrap();
        assert_eq!(ok_token, [0u8; 14]);
        assert_eq!(receipt.policy_flag, 0);
    }
}
