//! درسا 11.4 و 11.5: التحقق من سياسات عزل Linux (Syscall Allowlist & Capabilities)
//! والتحقق من بصمات سلسلة التوريد (`SBOM` / `SLSA` Provenance).

use std::collections::BTreeSet;
use std::marker::PhantomData;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// أخطاء مخالفة سياسة العزل أو سلسلة التوريد.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyViolation {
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
    DeniedSyscall(String),
    #[error("untrusted SLSA builder: expected '{expected}', got '{actual}'")]
    UntrustedBuilder { expected: String, actual: String },
    #[error("SLSA artifact name mismatch: expected '{expected}', got '{actual}'")]
    ArtifactNameMismatch { expected: String, actual: String },
    #[error("SLSA artifact SHA-256 digest mismatch")]
    DigestMismatch,
    #[error("SBOM must include at least one audited component")]
    EmptySbom,
}

/// سياسة عزل لحاوية/عملية Linux تجمع بين `seccomp` و `Capabilities` و `Cgroups v2`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolationPolicy {
    pub allowed_syscalls: BTreeSet<String>,
    pub drop_all_caps: bool,
    pub read_only_rootfs: bool,
    pub memory_limit_bytes: u64,
    pub pids_limit: u32,
}

impl IsolationPolicy {
    /// سياسة تحصين افتراضية لخدمة معزولة بأقل صلاحيات ممكنة.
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
        .map(String::from)
        .collect();

        Self {
            allowed_syscalls,
            drop_all_caps: true,
            read_only_rootfs: true,
            memory_limit_bytes: 256 * 1024 * 1024,
            pids_limit: 64,
        }
    }

    /// التحقق من استيفاء الحد الأدنى لمتطلبات العزل قبل تشغيل الخدمة.
    pub fn validate_baseline(&self) -> Result<(), PolicyViolation> {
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
        Ok(())
    }

    /// فحص هل استدعاء النظام مسموح في قائمة `seccomp` البيضاء أم لا.
    pub fn check_syscall(&self, syscall: &str) -> Result<(), PolicyViolation> {
        if self.allowed_syscalls.contains(syscall) {
            Ok(())
        } else {
            Err(PolicyViolation::DeniedSyscall(syscall.to_string()))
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

/// حساب بصمة SHA-256 بصيغة ستّ عشرية صغيرة (lowercase hex).
pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// التحقق من إثبات مصدر الثنائي (`SLSA`) وبصمته بـ SHA-256 (مقارنة ثابتة الزمن) ووجود SBOM.
pub fn verify_artifact_provenance(
    artifact_bytes: &[u8],
    builder_id: &str,
    provenance: &SlsaProvenance,
) -> Result<(), PolicyViolation> {
    if provenance.sbom.is_empty() {
        return Err(PolicyViolation::EmptySbom);
    }
    if provenance.trusted_builder.is_empty() || builder_id != provenance.trusted_builder {
        return Err(PolicyViolation::UntrustedBuilder {
            expected: provenance.trusted_builder.clone(),
            actual: builder_id.to_string(),
        });
    }
    let actual_hex = compute_sha256_hex(artifact_bytes);
    let expected_lower = provenance.expected_sha256_hex.to_ascii_lowercase();
    if !bool::from(actual_hex.as_bytes().ct_eq(expected_lower.as_bytes())) {
        return Err(PolicyViolation::DigestMismatch);
    }
    Ok(())
}

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ [`super::ArtifactState`] لحالة مزوّرة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`Artifact`] في الحالات الشرعية المعرّفة داخل الوحدة فقط.
pub trait ArtifactState: sealed::Sealed {}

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

impl ArtifactState for Unverified {}
impl ArtifactState for ProvenanceVerified {}

/// ثنائي محروس بآلة حالة مختومة (`Sealed Typestate`) تمنع نشره قبل اجتياز [`verify_artifact_provenance`].
///
/// استخدام `PhantomData<fn() -> State>` يفصل علامة الحالة عن الملكية فلا يسرّب `!Send`/`!Sync`
/// إلى الهيكل، بينما تمنع `mod sealed` حقن حالات مزوّرة خارج الوحدة:
///
/// ```compile_fail,E0277
/// use level_11_security::policy::ArtifactState;
///
/// struct ForgedState;
/// impl ArtifactState for ForgedState {} // ❌ خطأ ترجمة: السمة مختومة عبر mod sealed الخاص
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
            _state: PhantomData,
        }
    }

    /// يستهلك الثنائي غير المتحقق منه ويتحقق من تطابق `provenance.artifact_name` مع `self.name`
    /// ثم يفوّض التحقق من الباني والبصمة و `SBOM` إلى [`verify_artifact_provenance`]
    /// للانتقال إلى `Artifact<ProvenanceVerified>`.
    pub fn verify(
        self,
        builder_id: &str,
        provenance: &SlsaProvenance,
    ) -> Result<Artifact<ProvenanceVerified>, PolicyViolation> {
        if self.name != provenance.artifact_name {
            return Err(PolicyViolation::ArtifactNameMismatch {
                expected: provenance.artifact_name.clone(),
                actual: self.name,
            });
        }
        verify_artifact_provenance(&self.bytes, builder_id, provenance)?;
        Ok(Artifact {
            name: self.name,
            bytes: self.bytes,
            _state: PhantomData,
        })
    }
}

impl Artifact<ProvenanceVerified> {
    /// يعيد بصمة `SHA-256` المعتمدة للثنائي بصيغة ست عشرية صغيرة.
    pub fn sha256_hex(&self) -> String {
        compute_sha256_hex(&self.bytes)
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
        let policy = IsolationPolicy::hardened_default();
        assert_eq!(policy.validate_baseline(), Ok(()));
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

    #[test]
    fn slsa_provenance_verifies_digest_builder_and_sbom() {
        let binary = b"\x7fELF-mock-release-binary-v1";
        let expected_sha = compute_sha256_hex(binary);
        let prov = SlsaProvenance {
            artifact_name: "edge-gateway".into(),
            expected_sha256_hex: expected_sha.clone(),
            trusted_builder: "https://github.com/actions/runner".into(),
            sbom: vec![SbomComponent {
                name: "snow".into(),
                version: "0.9".into(),
                sha256_hex: expected_sha,
            }],
        };

        assert_eq!(
            verify_artifact_provenance(binary, "https://github.com/actions/runner", &prov),
            Ok(())
        );

        let mut uppercase_digest = prov.clone();
        uppercase_digest.expected_sha256_hex =
            uppercase_digest.expected_sha256_hex.to_ascii_uppercase();
        assert_eq!(
            verify_artifact_provenance(
                binary,
                "https://github.com/actions/runner",
                &uppercase_digest
            ),
            Ok(())
        );

        assert_eq!(
            verify_artifact_provenance(
                b"tampered-binary",
                "https://github.com/actions/runner",
                &prov
            ),
            Err(PolicyViolation::DigestMismatch)
        );
        assert!(matches!(
            verify_artifact_provenance(binary, "https://evil.example/ci", &prov),
            Err(PolicyViolation::UntrustedBuilder { .. })
        ));

        let mut empty_builder = prov.clone();
        empty_builder.trusted_builder.clear();
        assert_eq!(
            verify_artifact_provenance(binary, "", &empty_builder),
            Err(PolicyViolation::UntrustedBuilder {
                expected: String::new(),
                actual: String::new(),
            })
        );

        let mut empty_sbom = prov;
        empty_sbom.sbom.clear();
        assert_eq!(
            verify_artifact_provenance(binary, "https://github.com/actions/runner", &empty_sbom),
            Err(PolicyViolation::EmptySbom)
        );
    }

    #[test]
    fn sealed_artifact_typestate_delegates_provenance_and_preserves_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Artifact<Unverified>>();
        assert_send_sync::<Artifact<ProvenanceVerified>>();
        assert_eq!(std::mem::size_of::<Unverified>(), 0);
        assert_eq!(std::mem::size_of::<ProvenanceVerified>(), 0);

        let binary = b"\x7fELF-mock-release-binary-v1";
        let expected_sha = compute_sha256_hex(binary);
        let prov = SlsaProvenance {
            artifact_name: "edge-gateway".into(),
            expected_sha256_hex: expected_sha.clone(),
            trusted_builder: "https://github.com/actions/runner".into(),
            sbom: vec![SbomComponent {
                name: "snow".into(),
                version: "0.9".into(),
                sha256_hex: expected_sha.clone(),
            }],
        };

        let verified = Artifact::new("edge-gateway", binary.to_vec())
            .verify("https://github.com/actions/runner", &prov)
            .expect("valid provenance must transition to ProvenanceVerified");
        assert_eq!(verified.name(), "edge-gateway");
        assert_eq!(verified.bytes(), binary);
        assert_eq!(verified.sha256_hex(), expected_sha);
        assert_eq!(deploy_verified(&verified), "edge-gateway");

        let tampered = Artifact::new("edge-gateway", b"tampered-binary".to_vec());
        assert_eq!(
            tampered.verify("https://github.com/actions/runner", &prov),
            Err(PolicyViolation::DigestMismatch)
        );

        let bad_builder = Artifact::new("edge-gateway", binary.to_vec());
        assert!(matches!(
            bad_builder.verify("https://evil.example/ci", &prov),
            Err(PolicyViolation::UntrustedBuilder { .. })
        ));

        let mut empty_sbom = prov;
        empty_sbom.sbom.clear();
        let no_sbom = Artifact::new("edge-gateway", binary.to_vec());
        assert_eq!(
            no_sbom.verify("https://github.com/actions/runner", &empty_sbom),
            Err(PolicyViolation::EmptySbom)
        );
    }

    #[test]
    fn artifact_verify_rejects_mismatched_artifact_name_even_when_digest_matches() {
        let binary = b"\x7fELF-mock-release-binary-v1";
        let expected_sha = compute_sha256_hex(binary);
        let prov = SlsaProvenance {
            artifact_name: "edge-gateway".into(),
            expected_sha256_hex: expected_sha.clone(),
            trusted_builder: "https://github.com/actions/runner".into(),
            sbom: vec![SbomComponent {
                name: "snow".into(),
                version: "0.9".into(),
                sha256_hex: expected_sha,
            }],
        };

        let mismatched = Artifact::new("other-service", binary.to_vec());
        assert_eq!(
            mismatched.verify("https://github.com/actions/runner", &prov),
            Err(PolicyViolation::ArtifactNameMismatch {
                expected: "edge-gateway".into(),
                actual: "other-service".into(),
            })
        );
    }
}
