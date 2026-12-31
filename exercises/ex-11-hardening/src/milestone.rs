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

use std::fmt;

use crate::{
    Artifact, CgroupError, CgroupV2, IsolationPolicy, PolicyViolation, SignedSlsaProvenance,
    TraceparentHeader, TrustedRootPolicy, Unvalidated, VtableHeader,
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
    Provenance(PolicyViolation<'static>),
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
///
/// محاولة بناء حقول `DispatchReceipt` مباشرةً من خارج الوحدة تفشل وقت الترجمة:
///
/// ```compile_fail,E0451
/// use ex_11_hardening::TraceparentHeader;
/// use ex_11_hardening::milestone::DispatchReceipt;
///
/// fn forge(child_traceparent: TraceparentHeader) -> DispatchReceipt {
///     // ❌ الحقول خاصة لمنع تزوير إيصال النشر من خارج وحدة بوابة الإصدار
///     DispatchReceipt {
///         artifact_name: "forged-gw",
///         child_traceparent,
///         vtable_align: 8,
///         policy_flag: 0xFF,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchReceipt {
    artifact_name: &'static str,
    child_traceparent: TraceparentHeader,
    vtable_align: u64,
    policy_flag: u8,
}

impl DispatchReceipt {
    /// ينشئ إيصال نشر محقَّقًا داخل وحدة بوابة الإصدار بعد التحقق من اسم الثنائي ومحاذاة `vtable`.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "مُنشئ محقَّق داخل الحزمة يُستخدم عند استكمال dispatch_with_secret وفي الاختبارات"
        )
    )]
    pub(crate) fn new(
        artifact_name: &'static str,
        child_traceparent: TraceparentHeader,
        vtable_align: u64,
        policy_flag: u8,
    ) -> Result<Self, GateError> {
        if artifact_name.is_empty() || !vtable_align.is_power_of_two() {
            return Err(GateError::InvalidVtableHeader);
        }
        Ok(Self {
            artifact_name,
            child_traceparent,
            vtable_align,
            policy_flag,
        })
    }

    /// اسم الثنائي الذي أُرسل عبر البوابة.
    pub const fn artifact_name(&self) -> &'static str {
        self.artifact_name
    }

    /// ترويسة المقطع الفرعي `W3C traceparent` المربوطة بالإرسال.
    pub const fn child_traceparent(&self) -> TraceparentHeader {
        self.child_traceparent
    }

    /// محاذاة ترويسة `VtableHeader` بالبايتات.
    pub const fn vtable_align(&self) -> u64 {
        self.vtable_align
    }

    /// علم السياسة المستخرج بحماية `Spectre v1`.
    pub const fn policy_flag(&self) -> u8 {
        self.policy_flag
    }
}

/// مدقّق رمز تفويض مثبَّت مملوك للخادم يُنشأ مرة واحدة ويُمرَّر إلى
/// [`HardenedReleaseGate::dispatch_with_secret`] بدل تمرير رمز متوقَّع خام من المستدعي،
/// مع حجب كامل في `Debug` وتصفير مقاوم لـ `DSE` عند الإسقاط.
pub struct DispatchTokenVerifier {
    pinned_token: Vec<u8>,
}

impl DispatchTokenVerifier {
    /// يُنشئ مدقّق رمز تفويض مثبَّت؛ يرفض الرمز الفارغ بـ [`GateError::UnauthorizedToken`].
    pub fn new(pinned_token: &[u8]) -> Result<Self, GateError> {
        if pinned_token.is_empty() {
            return Err(GateError::UnauthorizedToken);
        }
        Ok(Self {
            pinned_token: pinned_token.to_vec(),
        })
    }

    /// يتحقق من الرمز المرشَّح مقابل البصمة المثبَّتة بزمن ثابت عبر `secret_primitives::constant_time_eq`.
    pub fn verify(&self, candidate: &[u8]) -> bool {
        secret_primitives::constant_time_eq(&self.pinned_token, candidate)
    }
}

impl fmt::Debug for DispatchTokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DispatchTokenVerifier([REDACTED])")
    }
}

impl Drop for DispatchTokenVerifier {
    fn drop(&mut self) {
        stack_buf_primitives::volatile_zeroize(&mut self.pinned_token);
    }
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
/// use ex_11_hardening::milestone::{DispatchTokenVerifier, HardenedReleaseGate, Pending};
///
/// let gate: HardenedReleaseGate<Pending> = HardenedReleaseGate::new("edge-gw", "abcd");
/// let verifier = DispatchTokenVerifier::new(b"session-key-11").unwrap();
/// let mut token = *b"session-key-11";
/// // ❌ خطأ ترجمة E0599: لا يمكن استدعاء `dispatch_with_secret` قبل اجتياز `attest` و `admit`
/// let _ = gate.dispatch_with_secret(&verifier, &mut token, &[1, 2, 3], 0);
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
        _signed: &SignedSlsaProvenance,
        _policy: &TrustedRootPolicy,
        _vtable_bytes: &[u8],
        _incoming_traceparent: &str,
        _child_span_id: &str,
    ) -> Result<HardenedReleaseGate<Attested>, GateError> {
        let _ = (
            &self.state,
            Artifact::new(self.artifact_name, self.sha256.as_bytes().to_vec()),
        );
        todo!(
            "تحقق من توقيع SLSA وثوابته و VtableHeader و W3C traceparent قبل الانتقال إلى Attested"
        )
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

    /// تنفيذ الإرسال النهائي بعد التحقق من رمز التفويض العابر عبر [`DispatchTokenVerifier`] بزمن ثابت
    /// وتصفير المخزن السرّي تلقائيًا عند انتهاء النطاق، ثم إرجاع [`DispatchReceipt`].
    ///
    /// - غلّف `ephemeral_token` داخل [`crate::SecretBuf`] بحيث يُصفَّر المخزن حتميًا عند الخروج
    ///   سواء نجح التحقق أو فشل.
    /// - تحقّق من بايتات الرمز عبر `verifier.verify(secret.as_bytes())`؛ عند عدم التطابق أعد
    ///   `Err(GateError::UnauthorizedToken)`.
    /// - استخرج علم السياسة عند `flag_index` من `policy_table` (وعند غيابه استخدم `0`).
    pub fn dispatch_with_secret(
        &self,
        _verifier: &DispatchTokenVerifier,
        _ephemeral_token: &mut [u8],
        _policy_table: &[u8],
        _flag_index: usize,
    ) -> Result<DispatchReceipt, GateError> {
        todo!(
            "صفّر رمز التفويض عبر SecretBuf وتحقق منه عبر DispatchTokenVerifier ثم أنشئ DispatchReceipt"
        )
    }
}

#[cfg(test)]
#[path = "milestone_tests.rs"]
mod tests;
