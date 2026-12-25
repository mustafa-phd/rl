//! الدرس 11.4: سياسة عزل حاوية/عملية Linux (`seccomp` و `Capabilities` و `Cgroups v2`)
//! بآلة حالة مختومة (`Unvalidated` -> `Validated`) مع [`PolicyViolation`].

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::marker::PhantomData;

use serde::{Deserialize, Deserializer, Serialize, de};
use thiserror::Error;

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ سمات الحالة لحالات مزوّرة.
    pub trait Sealed {}
}

/// السقف الأعلى لحجم حمولة إثبات مصدر `SLSA` (`64 KiB`) قبل أي تخصيص على الكومة أو تحقق تشفيري.
pub const MAX_PROVENANCE_PAYLOAD_BYTES: usize = 64 * 1024;

/// السقف الأعلى لعدد استدعاءات النظام المسموحة في قائمة `seccomp` البيضاء.
pub const MAX_ALLOWED_SYSCALLS: usize = 64;

/// السقف الأعلى لطول اسم استدعاء النظام الواحد بالبايت (`ASCII`).
pub const MAX_SYSCALL_NAME_LEN: usize = 64;

/// يتحقّق بصرامة من أن اسم استدعاء النظام يتبع قاعدة معرّفات Linux: `[a-z_][a-z0-9_]*`
/// وطوله بين `1` و [`MAX_SYSCALL_NAME_LEN`] بايت دون بايتات تحكم أو `NUL` أو محارف غير ASCII.
pub fn is_valid_syscall_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SYSCALL_NAME_LEN {
        return false;
    }
    let first_ok = matches!(bytes[0], b'a'..=b'z' | b'_');
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'));
    first_ok && rest_ok
}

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
    #[error("syscall allowlist too large: {actual} entries exceeds max {max}")]
    SyscallAllowlistTooLarge { actual: usize, max: usize },
    #[error("invalid Linux syscall identifier '{0}'")]
    InvalidSyscallName(Cow<'a, str>),
    #[error("syscall '{0}' is denied by seccomp allowlist")]
    DeniedSyscall(Cow<'a, str>),
    #[error("SLSA provenance payload too large: {actual} bytes exceeds max {max} bytes")]
    ProvenanceTooLarge { actual: usize, max: usize },
    #[error("SLSA provenance field '{field}' too large: {actual} bytes exceeds max {max} bytes")]
    ProvenanceFieldTooLarge {
        field: &'static str,
        actual: usize,
        max: usize,
    },
    #[error("SBOM too large: {actual} components exceeds max {max}")]
    SbomTooLarge { actual: usize, max: usize },
    #[error("SLSA provenance Ed25519 signature verification failed")]
    InvalidSignature,
    #[error("untrusted SLSA builder: expected '{expected}', got '{actual}'")]
    UntrustedBuilder {
        expected: Cow<'a, str>,
        actual: Cow<'a, str>,
    },
    #[error("SLSA artifact name mismatch: expected '{expected}', got '{actual}'")]
    ArtifactNameMismatch {
        expected: Cow<'a, str>,
        actual: Cow<'a, str>,
    },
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
            Self::SyscallAllowlistTooLarge { actual, max } => {
                PolicyViolation::SyscallAllowlistTooLarge { actual, max }
            }
            Self::InvalidSyscallName(syscall) => {
                PolicyViolation::InvalidSyscallName(Cow::Owned(syscall.into_owned()))
            }
            Self::DeniedSyscall(syscall) => {
                PolicyViolation::DeniedSyscall(Cow::Owned(syscall.into_owned()))
            }
            Self::ProvenanceTooLarge { actual, max } => {
                PolicyViolation::ProvenanceTooLarge { actual, max }
            }
            Self::ProvenanceFieldTooLarge { field, actual, max } => {
                PolicyViolation::ProvenanceFieldTooLarge { field, actual, max }
            }
            Self::SbomTooLarge { actual, max } => PolicyViolation::SbomTooLarge { actual, max },
            Self::InvalidSignature => PolicyViolation::InvalidSignature,
            Self::UntrustedBuilder { expected, actual } => PolicyViolation::UntrustedBuilder {
                expected: Cow::Owned(expected.into_owned()),
                actual: Cow::Owned(actual.into_owned()),
            },
            Self::ArtifactNameMismatch { expected, actual } => {
                PolicyViolation::ArtifactNameMismatch {
                    expected: Cow::Owned(expected.into_owned()),
                    actual: Cow::Owned(actual.into_owned()),
                }
            }
            Self::DigestMismatch => PolicyViolation::DigestMismatch,
            Self::EmptySbom => PolicyViolation::EmptySbom,
            Self::InvalidSbomComponent { index } => PolicyViolation::InvalidSbomComponent { index },
        }
    }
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

/// غلاف داخلي يفرض سقف [`MAX_SYSCALL_NAME_LEN`] تدفّقيًا قبل نسخ النص إلى الكومة.
struct BoundedSyscallName(Cow<'static, str>);

impl<'de> Deserialize<'de> for BoundedSyscallName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SyscallNameVisitor;

        impl de::Visitor<'_> for SyscallNameVisitor {
            type Value = BoundedSyscallName;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    f,
                    "a syscall name string of at most {MAX_SYSCALL_NAME_LEN} bytes"
                )
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v.len() > MAX_SYSCALL_NAME_LEN {
                    return Err(E::custom(format_args!(
                        "syscall name length {} exceeds max {MAX_SYSCALL_NAME_LEN} bytes",
                        v.len()
                    )));
                }
                Ok(BoundedSyscallName(Cow::Owned(v.to_owned())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                if v.len() > MAX_SYSCALL_NAME_LEN {
                    return Err(E::custom(format_args!(
                        "syscall name length {} exceeds max {MAX_SYSCALL_NAME_LEN} bytes",
                        v.len()
                    )));
                }
                Ok(BoundedSyscallName(Cow::Owned(v)))
            }
        }

        deserializer.deserialize_str(SyscallNameVisitor)
    }
}

/// غلاف داخلي يفرض سقفي [`MAX_ALLOWED_SYSCALLS`] و [`MAX_SYSCALL_NAME_LEN`] تدفّقيًا أثناء
/// `Deserialize` (بما يشمل العناصر المكررة) قبل تخصيص مجموعة غير مقيّدة على الكومة.
struct BoundedSyscallSet(BTreeSet<Cow<'static, str>>);

impl<'de> Deserialize<'de> for BoundedSyscallSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BoundedSyscallSetVisitor;

        impl<'de> de::Visitor<'de> for BoundedSyscallSetVisitor {
            type Value = BoundedSyscallSet;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    f,
                    "a sequence of at most {MAX_ALLOWED_SYSCALLS} syscall names"
                )
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut set = BTreeSet::new();
                let mut seen = 0usize;
                while let Some(BoundedSyscallName(name)) = seq.next_element()? {
                    seen += 1;
                    if seen > MAX_ALLOWED_SYSCALLS {
                        return Err(de::Error::custom(format_args!(
                            "syscall allowlist exceeds max {MAX_ALLOWED_SYSCALLS} entries"
                        )));
                    }
                    set.insert(name);
                }
                Ok(BoundedSyscallSet(set))
            }
        }

        deserializer.deserialize_seq(BoundedSyscallSetVisitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IsolationPolicyWire {
    allowed_syscalls: BoundedSyscallSet,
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
            allowed_syscalls: wire.allowed_syscalls.0,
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
        if self.allowed_syscalls.len() > MAX_ALLOWED_SYSCALLS {
            return Err(PolicyViolation::SyscallAllowlistTooLarge {
                actual: self.allowed_syscalls.len(),
                max: MAX_ALLOWED_SYSCALLS,
            });
        }
        if self
            .allowed_syscalls
            .iter()
            .any(|s| !is_valid_syscall_name(s))
        {
            let bad = self
                .allowed_syscalls
                .into_iter()
                .find(|s| !is_valid_syscall_name(s))
                .expect("invalid syscall was just detected");
            return Err(PolicyViolation::InvalidSyscallName(bad));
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

    #[test]
    fn isolation_policy_serde_rejects_unknown_fields_and_streaming_bounds() {
        let unknown_field_json = r#"{
            "allowed_syscalls": ["read"],
            "drop_all_caps": true,
            "drop_all_cap": false,
            "read_only_rootfs": true,
            "memory_limit_bytes": 65536,
            "pids_limit": 16
        }"#;
        let err = serde_json::from_str::<IsolationPolicy>(unknown_field_json)
            .expect_err("unknown fields must be rejected by deny_unknown_fields");
        assert!(
            err.to_string().contains("unknown field"),
            "unexpected error: {err}"
        );

        // مصفوفة تتجاوز MAX_ALLOWED_SYSCALLS (عناصر فريدة) تُرفض تدفّقيًا
        let too_many_unique: Vec<String> = (0..=MAX_ALLOWED_SYSCALLS)
            .map(|i| format!(r#""sys_{i}""#))
            .collect();
        let oversized_array_json = format!(
            r#"{{"allowed_syscalls":[{}],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
            too_many_unique.join(",")
        );
        let err = serde_json::from_str::<IsolationPolicy>(&oversized_array_json)
            .expect_err("oversized syscall array must fail during streaming Deserialize");
        assert!(
            err.to_string().contains("exceeds max"),
            "unexpected error: {err}"
        );

        // مصفوفة تتجاوز MAX_ALLOWED_SYSCALLS بعناصر مكررة تُرفض تدفّقيًا أيضًا لمنع CPU DoS
        let too_many_dups = std::iter::repeat_n(r#""read""#, MAX_ALLOWED_SYSCALLS + 1)
            .collect::<Vec<_>>()
            .join(",");
        let duplicate_array_json = format!(
            r#"{{"allowed_syscalls":[{too_many_dups}],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
        );
        assert!(
            serde_json::from_str::<IsolationPolicy>(&duplicate_array_json).is_err(),
            "duplicate syscall flood must fail during streaming Deserialize"
        );

        // اسم استدعاء يتجاوز MAX_SYSCALL_NAME_LEN يُرفض تدفّقيًا قبل نسخ النص
        let overlong_name = "a".repeat(MAX_SYSCALL_NAME_LEN + 1);
        let overlong_json = format!(
            r#"{{"allowed_syscalls":["{overlong_name}"],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
        );
        let err = serde_json::from_str::<IsolationPolicy>(&overlong_json)
            .expect_err("overlong syscall name must fail during streaming Deserialize");
        assert!(
            err.to_string().contains("exceeds max"),
            "unexpected error: {err}"
        );

        // الحدّ الدقيق (MAX_ALLOWED_SYSCALLS عنصرًا، واسم بطول MAX_SYSCALL_NAME_LEN) يُقبل ويُحقَّق
        let max_len_name = "a".repeat(MAX_SYSCALL_NAME_LEN);
        let mut exact_entries: Vec<String> = (0..(MAX_ALLOWED_SYSCALLS - 1))
            .map(|i| format!(r#""sys_{i}""#))
            .collect();
        exact_entries.push(format!(r#""{max_len_name}""#));
        let exact_json = format!(
            r#"{{"allowed_syscalls":[{}],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
            exact_entries.join(",")
        );
        let parsed: IsolationPolicy =
            serde_json::from_str(&exact_json).expect("exact boundary allowlist must deserialize");
        let validated = parsed
            .validate_baseline()
            .expect("exact boundary allowlist must validate");
        assert_eq!(validated.check_syscall(&max_len_name), Ok(()));
    }

    #[test]
    fn validate_baseline_rejects_malformed_syscall_names_and_oversized_builder_sets() {
        let invalid_names = [
            "",
            "read\0",
            "read\n",
            "READ",
            "../read",
            "0read",
            "read-file",
            "read write",
            "rèad",
        ];
        for bad in invalid_names {
            let mut set = BTreeSet::new();
            set.insert(Cow::Borrowed(bad));
            let policy = IsolationPolicy::hardened_default().with_allowed_syscalls(set);
            assert_eq!(
                policy.validate_baseline(),
                Err(PolicyViolation::InvalidSyscallName(Cow::Borrowed(bad))),
                "invalid syscall '{bad:?}' must be rejected"
            );
        }

        let overlong = "a".repeat(MAX_SYSCALL_NAME_LEN + 1);
        let mut overlong_set = BTreeSet::new();
        overlong_set.insert(Cow::Owned("a".repeat(MAX_SYSCALL_NAME_LEN + 1)));
        let policy = IsolationPolicy::hardened_default().with_allowed_syscalls(overlong_set);
        assert_eq!(
            policy.validate_baseline(),
            Err(PolicyViolation::InvalidSyscallName(Cow::Owned(overlong)))
        );

        let oversized_set: BTreeSet<Cow<'static, str>> = (0..=MAX_ALLOWED_SYSCALLS)
            .map(|i| Cow::Owned(format!("sys_{i}")))
            .collect();
        let oversized_policy =
            IsolationPolicy::hardened_default().with_allowed_syscalls(oversized_set);
        assert_eq!(
            oversized_policy.validate_baseline(),
            Err(PolicyViolation::SyscallAllowlistTooLarge {
                actual: MAX_ALLOWED_SYSCALLS + 1,
                max: MAX_ALLOWED_SYSCALLS,
            })
        );
    }
}
