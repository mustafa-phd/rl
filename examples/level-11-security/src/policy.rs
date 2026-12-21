//! درسا 11.4 و 11.5: التحقق من سياسات عزل Linux (Syscall Allowlist & Capabilities)
//! والتحقق من بصمات سلسلة التوريد (`SBOM` / `SLSA` Provenance).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::hardening::constant_time_eq;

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
    if builder_id != provenance.trusted_builder {
        return Err(PolicyViolation::UntrustedBuilder {
            expected: provenance.trusted_builder.clone(),
            actual: builder_id.to_string(),
        });
    }
    let actual_hex = compute_sha256_hex(artifact_bytes);
    let expected_lower = provenance.expected_sha256_hex.to_ascii_lowercase();
    if !constant_time_eq(actual_hex.as_bytes(), expected_lower.as_bytes()) {
        return Err(PolicyViolation::DigestMismatch);
    }
    Ok(())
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

        let mut unbounded_mem = IsolationPolicy::hardened_default();
        unbounded_mem.memory_limit_bytes = 0;
        assert_eq!(
            unbounded_mem.validate_baseline(),
            Err(PolicyViolation::UnboundedMemory)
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

        let mut empty_sbom = prov;
        empty_sbom.sbom.clear();
        assert_eq!(
            verify_artifact_provenance(binary, "https://github.com/actions/runner", &empty_sbom),
            Err(PolicyViolation::EmptySbom)
        );
    }
}
