//! درسا 11.4 و 11.5: التحقق من سياسات عزل Linux (Syscall Allowlist & Capabilities)
//! والتحقق من بصمات سلسلة التوريد (`SBOM` / `SLSA` Provenance).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::marker::PhantomData;

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// أخطاء مخالفة سياسة العزل أو سلسلة التوريد.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyViolation<'a> {
    #[error("Linux capabilities must be dropped before running untrusted workloads")]
    CapabilitiesNotDropped,
    #[error("root filesystem must be mounted read-only")]
    WritableRootfs,
    #[error("cgroup memory limit must be non-zero")]
    UnboundedMemory,
    #[error("cgroup pids limit must be non-zero")]
    UnboundedPids,
    #[error("syscall allowlist cannot be empty")]
    EmptySyscallAllowlist,
    #[error("syscall '{0}' is denied by seccomp allowlist")]
    DeniedSyscall(Cow<'a, str>),
    #[error("untrusted SLSA builder: expected '{expected}', got '{actual}'")]
    UntrustedBuilder { expected: String, actual: String },
    #[error("SLSA artifact name mismatch: expected '{expected}', got '{actual}'")]
    ArtifactNameMismatch { expected: String, actual: String },
    #[error("SLSA artifact SHA-256 digest mismatch")]
    DigestMismatch,
    #[error("SBOM must include at least one audited component")]
    EmptySbom,
    #[error("invalid SBOM component at index {index}")]
    InvalidSbomComponent { index: usize },
}

impl PolicyViolation<'_> {
    /// يحوّل المخالفة المستعارة إلى نسخة مملوكة بعمر `'static`.
    pub fn into_owned(self) -> PolicyViolation<'static> {
        match self {
            Self::CapabilitiesNotDropped => PolicyViolation::CapabilitiesNotDropped,
            Self::WritableRootfs => PolicyViolation::WritableRootfs,
            Self::UnboundedMemory => PolicyViolation::UnboundedMemory,
            Self::UnboundedPids => PolicyViolation::UnboundedPids,
            Self::EmptySyscallAllowlist => PolicyViolation::EmptySyscallAllowlist,
            Self::DeniedSyscall(syscall) => {
                PolicyViolation::DeniedSyscall(Cow::Owned(syscall.into_owned()))
            }
            Self::UntrustedBuilder { expected, actual } => {
                PolicyViolation::UntrustedBuilder { expected, actual }
            }
            Self::ArtifactNameMismatch { expected, actual } => {
                PolicyViolation::ArtifactNameMismatch { expected, actual }
            }
            Self::DigestMismatch => PolicyViolation::DigestMismatch,
            Self::EmptySbom => PolicyViolation::EmptySbom,
            Self::InvalidSbomComponent { index } => PolicyViolation::InvalidSbomComponent { index },
        }
    }
}

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ سمات الحالة لحالات مزوّرة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`IsolationPolicy`] في الحالات الشرعية المعرّفة داخل الوحدة فقط.
pub trait PolicyState: sealed::Sealed {}

/// حالة سياسة عزل قبل اجتياز التحقق من الحد الأدنى للتحصين (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unvalidated(());

/// حالة سياسة عزل اجتازت [`IsolationPolicy::validate_baseline`] (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use level_11_security::policy::Validated;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Validated(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validated(());

impl sealed::Sealed for Unvalidated {}
impl sealed::Sealed for Validated {}

impl PolicyState for Unvalidated {}
impl PolicyState for Validated {}

/// سياسة عزل لحاوية/عملية Linux تجمع بين `seccomp` و `Capabilities` و `Cgroups v2`
/// بآلة حالة مختومة (`Unvalidated` -> `Validated`) تمنع فحص `seccomp` قبل التحقق من خط الأساس.
///
/// ```compile_fail,E0599
/// use level_11_security::policy::IsolationPolicy;
///
/// let unvalidated = IsolationPolicy::hardened_default();
/// // ❌ خطأ ترجمة E0599: check_syscall متاحة فقط على IsolationPolicy<Validated>
/// let _ = unvalidated.check_syscall("read");
/// ```
///
/// ```compile_fail,E0277
/// use level_11_security::policy::PolicyState;
///
/// struct ForgedPolicyState;
/// impl PolicyState for ForgedPolicyState {} // ❌ خطأ ترجمة E0277: السمة مختومة عبر mod sealed الخاص
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IsolationPolicy<State: PolicyState = Unvalidated> {
    allowed_syscalls: BTreeSet<Cow<'static, str>>,
    drop_all_caps: bool,
    read_only_rootfs: bool,
    memory_limit_bytes: u64,
    pids_limit: u32,
    #[serde(skip)]
    _state: PhantomData<fn() -> State>,
}

impl<State: PolicyState> IsolationPolicy<State> {
    /// قائمة استدعاءات النظام المسموحة في `seccomp`.
    #[inline]
    pub fn allowed_syscalls(&self) -> &BTreeSet<Cow<'static, str>> {
        &self.allowed_syscalls
    }

    /// هل تم إسقاط جميع قدرات Linux (`Capabilities`) أم لا.
    #[inline]
    pub fn drop_all_caps(&self) -> bool {
        self.drop_all_caps
    }

    /// هل نظام الملفات الجذري مثبّت للقراءة فقط (`read-only rootfs`) أم لا.
    #[inline]
    pub fn read_only_rootfs(&self) -> bool {
        self.read_only_rootfs
    }

    /// سقف ذاكرة `Cgroups v2` بالبايت.
    #[inline]
    pub fn memory_limit_bytes(&self) -> u64 {
        self.memory_limit_bytes
    }

    /// سقف عدد العمليات/الخيوط (`pids.max`).
    #[inline]
    pub fn pids_limit(&self) -> u32 {
        self.pids_limit
    }
}

#[derive(Deserialize)]
struct IsolationPolicyWire {
    allowed_syscalls: BTreeSet<Cow<'static, str>>,
    drop_all_caps: bool,
    read_only_rootfs: bool,
    memory_limit_bytes: u64,
    pids_limit: u32,
}

impl<'de> Deserialize<'de> for IsolationPolicy<Unvalidated> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = IsolationPolicyWire::deserialize(deserializer)?;
        Ok(Self {
            allowed_syscalls: wire.allowed_syscalls,
            drop_all_caps: wire.drop_all_caps,
            read_only_rootfs: wire.read_only_rootfs,
            memory_limit_bytes: wire.memory_limit_bytes,
            pids_limit: wire.pids_limit,
            _state: PhantomData,
        })
    }
}

impl IsolationPolicy<Unvalidated> {
    /// سياسة تحصين افتراضية لخدمة معزولة بأقل صلاحيات ممكنة تستعير أسماء الـ syscalls الثابتة دون تخصيص نصي.
    pub fn hardened_default() -> Self {
        let allowed_syscalls = [
            "read",
            "write",
            "close",
            "fstat",
            "futex",
            "clock_gettime",
            "exit_group",
        ]
        .into_iter()
        .map(Cow::Borrowed)
        .collect();

        Self {
            allowed_syscalls,
            drop_all_caps: true,
            read_only_rootfs: true,
            memory_limit_bytes: 256 * 1024 * 1024,
            pids_limit: 64,
            _state: PhantomData,
        }
    }

    /// يضبط قائمة استدعاءات النظام المسموحة قبل التحقق من خط الأساس.
    pub fn with_allowed_syscalls(mut self, allowed_syscalls: BTreeSet<Cow<'static, str>>) -> Self {
        self.allowed_syscalls = allowed_syscalls;
        self
    }

    /// يضبط خيار إسقاط قدرات Linux قبل التحقق من خط الأساس.
    pub fn with_drop_all_caps(mut self, drop_all_caps: bool) -> Self {
        self.drop_all_caps = drop_all_caps;
        self
    }

    /// يضبط خيار تثبيت نظام الملفات الجذري للقراءة فقط قبل التحقق من خط الأساس.
    pub fn with_read_only_rootfs(mut self, read_only_rootfs: bool) -> Self {
        self.read_only_rootfs = read_only_rootfs;
        self
    }

    /// يضبط سقف الذاكرة بالبايت قبل التحقق من خط الأساس.
    pub fn with_memory_limit_bytes(mut self, memory_limit_bytes: u64) -> Self {
        self.memory_limit_bytes = memory_limit_bytes;
        self
    }

    /// يضبط سقف عدد العمليات قبل التحقق من خط الأساس.
    pub fn with_pids_limit(mut self, pids_limit: u32) -> Self {
        self.pids_limit = pids_limit;
        self
    }

    /// يستهلك السياسة غير المتحقق منها ويتحقق من استيفاء الحد الأدنى لمتطلبات العزل
    /// للانتقال إلى [`IsolationPolicy<Validated>`].
    pub fn validate_baseline(self) -> Result<IsolationPolicy<Validated>, PolicyViolation<'static>> {
        if !self.drop_all_caps {
            return Err(PolicyViolation::CapabilitiesNotDropped);
        }
        if !self.read_only_rootfs {
            return Err(PolicyViolation::WritableRootfs);
        }
        if self.memory_limit_bytes == 0 {
            return Err(PolicyViolation::UnboundedMemory);
        }
        if self.pids_limit == 0 {
            return Err(PolicyViolation::UnboundedPids);
        }
        if self.allowed_syscalls.is_empty() {
            return Err(PolicyViolation::EmptySyscallAllowlist);
        }
        Ok(IsolationPolicy {
            allowed_syscalls: self.allowed_syscalls,
            drop_all_caps: self.drop_all_caps,
            read_only_rootfs: self.read_only_rootfs,
            memory_limit_bytes: self.memory_limit_bytes,
            pids_limit: self.pids_limit,
            _state: PhantomData,
        })
    }
}

impl IsolationPolicy<Validated> {
    /// فحص هل استدعاء النظام مسموح في قائمة `seccomp` البيضاء أم لا بصفر تخصيص (متاح فقط بعد [`IsolationPolicy::validate_baseline`]).
    pub fn check_syscall<'a>(&self, syscall: &'a str) -> Result<(), PolicyViolation<'a>> {
        if self.allowed_syscalls.contains(syscall) {
            Ok(())
        } else {
            Err(PolicyViolation::DeniedSyscall(Cow::Borrowed(syscall)))
        }
    }
}

/// مكوّن برمجي داخل قائمة المكونات (`SBOM`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomComponent {
    pub name: String,
    pub version: String,
    pub sha256_hex: String,
}

/// إثبات مصدر بناء مبسّط (`SLSA Provenance`) مرتبط بقائمة `SBOM`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaProvenance {
    pub artifact_name: String,
    pub expected_sha256_hex: String,
    pub trusted_builder: String,
    pub sbom: Vec<SbomComponent>,
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[2 * i])?;
        let lo = decode_hex_nibble(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn format_sha256_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &byte in digest {
        out.push(HEX_LOWER[(byte >> 4) as usize] as char);
        out.push(HEX_LOWER[(byte & 0x0f) as usize] as char);
    }
    out
}

/// حساب بصمة SHA-256 بصيغة ستّ عشرية صغيرة (lowercase hex).
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    format_sha256_hex(&digest)
}

fn verify_artifact_provenance_digest(
    artifact_bytes: &[u8],
    builder_id: &str,
    provenance: &SlsaProvenance,
) -> Result<[u8; 32], PolicyViolation<'static>> {
    if provenance.sbom.is_empty() {
        return Err(PolicyViolation::EmptySbom);
    }
    for (index, component) in provenance.sbom.iter().enumerate() {
        if component.name.trim().is_empty()
            || component.version.trim().is_empty()
            || decode_sha256_hex(&component.sha256_hex).is_none()
        {
            return Err(PolicyViolation::InvalidSbomComponent { index });
        }
    }
    if provenance.trusted_builder.is_empty() || builder_id != provenance.trusted_builder {
        return Err(PolicyViolation::UntrustedBuilder {
            expected: provenance.trusted_builder.clone(),
            actual: builder_id.to_string(),
        });
    }
    let actual: [u8; 32] = Sha256::digest(artifact_bytes).into();
    let Some(expected) = decode_sha256_hex(&provenance.expected_sha256_hex) else {
        return Err(PolicyViolation::DigestMismatch);
    };
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(PolicyViolation::DigestMismatch);
    }
    Ok(actual)
}

/// التحقق من إثبات مصدر الثنائي (`SLSA`) وبصمته بـ SHA-256 (مقارنة ثابتة الزمن على 32 بايت بصفر تخصيص) ووجود SBOM صالح.
pub fn verify_artifact_provenance(
    artifact_bytes: &[u8],
    builder_id: &str,
    provenance: &SlsaProvenance,
) -> Result<(), PolicyViolation<'static>> {
    verify_artifact_provenance_digest(artifact_bytes, builder_id, provenance).map(|_| ())
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`Artifact`] في الحالات الشرعية المعرّفة داخل الوحدة فقط
/// وتحدّد نوع البصمة المملوك لكل حالة (`()` قبل التحقق، و `[u8; 32]` بعده).
pub trait ArtifactState: sealed::Sealed {
    /// نوع البصمة المخزَّنة في هذه الحالة.
    type Digest: std::fmt::Debug + PartialEq + Eq;
}

/// حالة ثنائي قبل التحقق من إثبات مصدر `SLSA` وقائمة `SBOM` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unverified(());

/// حالة ثنائي اجتاز التحقق من الباني الموثوق وبصمة `SHA-256` ووجود `SBOM` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use level_11_security::policy::ProvenanceVerified;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = ProvenanceVerified(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenanceVerified(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for ProvenanceVerified {}

impl ArtifactState for Unverified {
    type Digest = ();
}

impl ArtifactState for ProvenanceVerified {
    type Digest = [u8; 32];
}

/// ثنائي محروس بآلة حالة مختومة (`Sealed Typestate`) تمنع نشره قبل اجتياز [`verify_artifact_provenance`].
///
/// استخدام `PhantomData<fn() -> State>` يفصل علامة الحالة عن الملكية فلا يسرّب `!Send`/`!Sync`
/// إلى الهيكل، بينما تمنع `mod sealed` حقن حالات مزوّرة خارج الوحدة:
///
/// ```compile_fail,E0277
/// use level_11_security::policy::ArtifactState;
///
/// struct ForgedState;
/// impl ArtifactState for ForgedState {
///     type Digest = ();
/// } // ❌ خطأ ترجمة: السمة مختومة عبر mod sealed الخاص
/// ```
///
/// ```compile_fail,E0308
/// use level_11_security::policy::{deploy_verified, Artifact};
///
/// let raw = Artifact::new("edge-gateway", b"\x7fELF-unverified".to_vec());
/// // ❌ خطأ ترجمة: لا يمكن نشر ثنائي في حالة Unverified قبل اجتياز التحقق من SLSA
/// let _ = deploy_verified(&raw);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Artifact<State: ArtifactState> {
    name: String,
    bytes: Vec<u8>,
    digest: State::Digest,
    _state: PhantomData<fn() -> State>,
}

impl<State: ArtifactState> Artifact<State> {
    /// اسم الثنائي.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// بايتات الثنائي الخام.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Artifact<Unverified> {
    /// يُنشئ ثنائيًا غير متحقق منه بعد — بوابة البناء الوحيدة لـ [`Artifact`].
    pub fn new(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            bytes: bytes.into(),
            digest: (),
            _state: PhantomData,
        }
    }

    /// يستهلك الثنائي غير المتحقق منه ويتحقق من تطابق `provenance.artifact_name` مع `self.name`
    /// ثم يتحقق من الباني والبصمة و `SBOM` ويخزّن البصمة المعتمدة (32 بايت) داخل `Artifact<ProvenanceVerified>`.
    pub fn verify(
        self,
        builder_id: &str,
        provenance: &SlsaProvenance,
    ) -> Result<Artifact<ProvenanceVerified>, PolicyViolation<'static>> {
        if self.name != provenance.artifact_name {
            return Err(PolicyViolation::ArtifactNameMismatch {
                expected: provenance.artifact_name.clone(),
                actual: self.name,
            });
        }
        let digest = verify_artifact_provenance_digest(&self.bytes, builder_id, provenance)?;
        Ok(Artifact {
            name: self.name,
            bytes: self.bytes,
            digest,
            _state: PhantomData,
        })
    }
}

impl Artifact<ProvenanceVerified> {
    /// يعيد بصمة `SHA-256` المعتمدة المخزَّنة (32 بايت) بصفر تخصيص ودون إعادة تجزئة `bytes`.
    #[inline]
    pub fn sha256_digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// يعيد بصمة `SHA-256` المعتمدة للثنائي بصيغة ست عشرية صغيرة انطلاقًا من البصمة المخزَّنة.
    pub fn sha256_hex(&self) -> String {
        format_sha256_hex(&self.digest)
    }
}

/// بوابة نشر لا تقبل وقت الترجمة إلا ثنائيًا اجتاز التحقق (`Artifact<ProvenanceVerified>`).
pub fn deploy_verified(artifact: &Artifact<ProvenanceVerified>) -> &str {
    artifact.name()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_isolation_policy_enforces_allowlist_and_limits() {
        use rl_test_utils::assert_send_sync;
        assert_send_sync::<IsolationPolicy<Unvalidated>>();
        assert_send_sync::<IsolationPolicy<Validated>>();
        assert_eq!(std::mem::size_of::<Unvalidated>(), 0);
        assert_eq!(std::mem::size_of::<Validated>(), 0);

        let unvalidated = IsolationPolicy::hardened_default();
        assert!(
            unvalidated
                .allowed_syscalls
                .iter()
                .all(|s| matches!(s, Cow::Borrowed(_)))
        );

        let policy = unvalidated
            .validate_baseline()
            .expect("hardened default must pass baseline validation");
        assert_eq!(policy.check_syscall("read"), Ok(()));
        assert_eq!(policy.check_syscall("exit_group"), Ok(()));
        assert_eq!(
            policy.check_syscall("ptrace"),
            Err(PolicyViolation::DeniedSyscall("ptrace".into()))
        );
        assert_eq!(
            policy.check_syscall("kexec_load"),
            Err(PolicyViolation::DeniedSyscall("kexec_load".into()))
        );
    }

    #[test]
    fn isolation_policy_serde_deserializes_as_unvalidated_and_validates() {
        let default_policy = IsolationPolicy::hardened_default();
        let json = serde_json::to_string(&default_policy).expect("serialize policy");
        let parsed: IsolationPolicy = serde_json::from_str(&json).expect("deserialize unvalidated");
        assert_eq!(parsed, default_policy);

        let validated = parsed
            .validate_baseline()
            .expect("deserialized hardened policy validates");
        assert_eq!(validated.check_syscall("read"), Ok(()));
        assert_eq!(
            serde_json::to_string(&validated).expect("serialize validated policy"),
            json
        );
    }

    #[test]
    fn isolation_policy_rejects_missing_hardening_controls() {
        let mut no_cap_drop = IsolationPolicy::hardened_default();
        no_cap_drop.drop_all_caps = false;
        assert_eq!(
            no_cap_drop.validate_baseline(),
            Err(PolicyViolation::CapabilitiesNotDropped)
        );

        let mut writable = IsolationPolicy::hardened_default();
        writable.read_only_rootfs = false;
        assert_eq!(
            writable.validate_baseline(),
            Err(PolicyViolation::WritableRootfs)
        );

        let mut unbounded_mem = IsolationPolicy::hardened_default();
        unbounded_mem.memory_limit_bytes = 0;
        assert_eq!(
            unbounded_mem.validate_baseline(),
            Err(PolicyViolation::UnboundedMemory)
        );

        let mut unbounded_pids = IsolationPolicy::hardened_default();
        unbounded_pids.pids_limit = 0;
        assert_eq!(
            unbounded_pids.validate_baseline(),
            Err(PolicyViolation::UnboundedPids)
        );

        let mut empty_seccomp = IsolationPolicy::hardened_default();
        empty_seccomp.allowed_syscalls.clear();
        assert_eq!(
            empty_seccomp.validate_baseline(),
            Err(PolicyViolation::EmptySyscallAllowlist)
        );
    }

    const SAMPLE_BINARY: &[u8] = b"\x7fELF-mock-release-binary-v1";
    const TRUSTED_BUILDER: &str = "https://github.com/actions/runner";

    fn sample_provenance(binary: &[u8]) -> SlsaProvenance {
        SlsaProvenance {
            artifact_name: "edge-gateway".into(),
            expected_sha256_hex: compute_sha256_hex(binary),
            trusted_builder: TRUSTED_BUILDER.into(),
            sbom: vec![SbomComponent {
                name: "snow".into(),
                version: "0.9".into(),
                sha256_hex: compute_sha256_hex(binary),
            }],
        }
    }

    fn sample_provenance_with(
        binary: &[u8],
        mutate: impl FnOnce(&mut SlsaProvenance),
    ) -> SlsaProvenance {
        let mut prov = sample_provenance(binary);
        mutate(&mut prov);
        prov
    }

    #[test]
    fn slsa_provenance_verifies_digest_builder_and_sbom() {
        let prov = sample_provenance(SAMPLE_BINARY);

        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, TRUSTED_BUILDER, &prov),
            Ok(())
        );

        let uppercase_digest = sample_provenance_with(SAMPLE_BINARY, |p| {
            p.expected_sha256_hex = p.expected_sha256_hex.to_ascii_uppercase();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, TRUSTED_BUILDER, &uppercase_digest),
            Ok(())
        );

        let malformed_hex = sample_provenance_with(SAMPLE_BINARY, |p| {
            p.expected_sha256_hex = "not-valid-hex".into();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, TRUSTED_BUILDER, &malformed_hex),
            Err(PolicyViolation::DigestMismatch)
        );

        assert_eq!(
            verify_artifact_provenance(b"tampered-binary", TRUSTED_BUILDER, &prov),
            Err(PolicyViolation::DigestMismatch)
        );
        assert!(matches!(
            verify_artifact_provenance(SAMPLE_BINARY, "https://evil.example/ci", &prov),
            Err(PolicyViolation::UntrustedBuilder { .. })
        ));

        let empty_builder = sample_provenance_with(SAMPLE_BINARY, |p| p.trusted_builder.clear());
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, "", &empty_builder),
            Err(PolicyViolation::UntrustedBuilder {
                expected: String::new(),
                actual: String::new(),
            })
        );

        let mut empty_sbom = prov;
        empty_sbom.sbom.clear();
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, TRUSTED_BUILDER, &empty_sbom),
            Err(PolicyViolation::EmptySbom)
        );
    }

    #[test]
    fn slsa_provenance_rejects_malformed_sbom_components() {
        let empty_name = sample_provenance_with(SAMPLE_BINARY, |p| {
            p.sbom[0].name.clear();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, TRUSTED_BUILDER, &empty_name),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let whitespace_name = sample_provenance_with(SAMPLE_BINARY, |p| {
            p.sbom[0].name = " \t\n ".into();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, TRUSTED_BUILDER, &whitespace_name),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let empty_version = sample_provenance_with(SAMPLE_BINARY, |p| {
            p.sbom[0].version.clear();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, TRUSTED_BUILDER, &empty_version),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let whitespace_version = sample_provenance_with(SAMPLE_BINARY, |p| {
            p.sbom[0].version = "   ".into();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, TRUSTED_BUILDER, &whitespace_version),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let bad_sha = sample_provenance_with(SAMPLE_BINARY, |p| {
            p.sbom.push(SbomComponent {
                name: "sha2".into(),
                version: "0.10".into(),
                sha256_hex: "not-valid-sha256-hex".into(),
            });
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, TRUSTED_BUILDER, &bad_sha),
            Err(PolicyViolation::InvalidSbomComponent { index: 1 })
        );
    }

    #[test]
    fn sealed_artifact_typestate_delegates_provenance_and_preserves_send_sync() {
        use rl_test_utils::assert_send_sync;
        assert_send_sync::<Artifact<Unverified>>();
        assert_send_sync::<Artifact<ProvenanceVerified>>();
        assert_eq!(std::mem::size_of::<Unverified>(), 0);
        assert_eq!(std::mem::size_of::<ProvenanceVerified>(), 0);
        assert!(
            std::mem::size_of::<Artifact<Unverified>>()
                < std::mem::size_of::<Artifact<ProvenanceVerified>>(),
            "Artifact<Unverified> must not carry placeholder [0u8; 32] digest bytes"
        );

        let expected_digest: [u8; 32] = Sha256::digest(SAMPLE_BINARY).into();
        let expected_sha = compute_sha256_hex(SAMPLE_BINARY);
        let prov = sample_provenance(SAMPLE_BINARY);

        let verified = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec())
            .verify(TRUSTED_BUILDER, &prov)
            .expect("valid provenance must transition to ProvenanceVerified");
        assert_eq!(verified.name(), "edge-gateway");
        assert_eq!(verified.bytes(), SAMPLE_BINARY);
        assert_eq!(verified.sha256_digest(), &expected_digest);
        assert_eq!(verified.sha256_hex(), expected_sha);
        assert_eq!(deploy_verified(&verified), "edge-gateway");

        let tampered = Artifact::new("edge-gateway", b"tampered-binary".to_vec());
        assert_eq!(
            tampered.verify(TRUSTED_BUILDER, &prov),
            Err(PolicyViolation::DigestMismatch)
        );

        let bad_builder = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec());
        assert!(matches!(
            bad_builder.verify("https://evil.example/ci", &prov),
            Err(PolicyViolation::UntrustedBuilder { .. })
        ));

        let mut empty_sbom = prov;
        empty_sbom.sbom.clear();
        let no_sbom = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec());
        assert_eq!(
            no_sbom.verify(TRUSTED_BUILDER, &empty_sbom),
            Err(PolicyViolation::EmptySbom)
        );
    }

    #[test]
    fn artifact_verify_rejects_mismatched_artifact_name_even_when_digest_matches() {
        let prov = sample_provenance(SAMPLE_BINARY);

        let mismatched = Artifact::new("other-service", SAMPLE_BINARY.to_vec());
        assert_eq!(
            mismatched.verify(TRUSTED_BUILDER, &prov),
            Err(PolicyViolation::ArtifactNameMismatch {
                expected: "edge-gateway".into(),
                actual: "other-service".into(),
            })
        );
    }
}
