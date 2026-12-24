//! درسا 11.4 و 11.5: التحقق من سياسات عزل Linux (Syscall Allowlist & Capabilities)
//! والتحقق من بصمات سلسلة التوريد (`SBOM` / `SLSA` Provenance).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::marker::PhantomData;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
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
    #[error("SLSA provenance Ed25519 signature verification failed")]
    InvalidSignature,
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
            Self::InvalidSignature => PolicyViolation::InvalidSignature,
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

/// نوع الحمولة القياسي في غلاف `DSSE` لبيانات `in-toto` / `SLSA`.
pub const DSSE_SLSA_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

const STACK_PAYLOAD_CAPACITY: usize = 4096;
const STACK_PAE_CAPACITY: usize = STACK_PAYLOAD_CAPACITY + 128;

/// سياسة جذر الثقة المثبَّتة على الخادم (لا تقبل `Deserialize` من المدخلات غير الموثوقة).
///
/// تفصل هذه البنية قرار الثقة (معرّف الباني المعتمد ومفتاح التحقق `Ed25519`) عن
/// إثبات المصدر القادم من الخارج لمنع تزوير الثقة الذاتية.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRootPolicy {
    trusted_builder: String,
    verifying_key: VerifyingKey,
}

impl TrustedRootPolicy {
    /// ينشئ جذر ثقة مثبّتًا يجمع معرّف الباني الموثوق ومفتاح التحقق `Ed25519` المعتمد على الخادم.
    pub fn new(trusted_builder: impl Into<String>, verifying_key: VerifyingKey) -> Self {
        Self {
            trusted_builder: trusted_builder.into(),
            verifying_key,
        }
    }

    /// معرّف الباني الموثوق المثبَّت في سياسة الخادم.
    #[inline]
    pub fn trusted_builder(&self) -> &str {
        &self.trusted_builder
    }

    /// مفتاح التحقق العام `Ed25519` المثبَّت في سياسة الخادم.
    #[inline]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }
}

/// إثبات مصدر بناء مبسّط (`SLSA Provenance`) مرتبط بقائمة `SBOM` (مدخل غير موثوق قبل التحقق التشفيري).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaProvenance {
    pub artifact_name: String,
    pub expected_sha256_hex: String,
    pub builder_id: String,
    pub sbom: Vec<SbomComponent>,
}

mod serde_signature64 {
    use super::{HEX_LOWER, decode_hex_nibble};
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(sig: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        let mut hex = [0u8; 128];
        for (i, &byte) in sig.iter().enumerate() {
            hex[2 * i] = HEX_LOWER[(byte >> 4) as usize];
            hex[2 * i + 1] = HEX_LOWER[(byte & 0x0f) as usize];
        }
        let s = std::str::from_utf8(&hex).expect("hex bytes are always valid UTF-8");
        serializer.serialize_str(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        struct SigVisitor;

        impl<'de> de::Visitor<'de> for SigVisitor {
            type Value = [u8; 64];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 128-character hex-encoded 64-byte Ed25519 signature")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let bytes = v.as_bytes();
                if bytes.len() != 128 {
                    return Err(E::invalid_length(bytes.len(), &self));
                }
                let mut out = [0u8; 64];
                for (i, slot) in out.iter_mut().enumerate() {
                    let hi = decode_hex_nibble(bytes[2 * i])
                        .ok_or_else(|| E::custom("invalid hex digit in Ed25519 signature"))?;
                    let lo = decode_hex_nibble(bytes[2 * i + 1])
                        .ok_or_else(|| E::custom("invalid hex digit in Ed25519 signature"))?;
                    *slot = (hi << 4) | lo;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_str(SigVisitor)
    }
}

/// غلاف إثبات مصدر `SLSA` موقَّع بـ `Ed25519` فوق ترميز `DSSE PAE` للبايتات القانونية للحمولة.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSlsaProvenance {
    pub provenance: SlsaProvenance,
    pub payload_bytes: Vec<u8>,
    #[serde(with = "serde_signature64")]
    pub signature: [u8; 64],
}

impl SignedSlsaProvenance {
    /// ينتج البايتات القانونية الحتمية لإثبات المصدر قبل تغليفها بـ `DSSE PAE`.
    pub fn canonical_payload_bytes(provenance: &SlsaProvenance) -> Vec<u8> {
        let mut out = Vec::new();
        encode_canonical_provenance_vec(provenance, &mut out);
        out
    }

    /// يوقّع إثبات مصدر `SLSA` بمفتاح `Ed25519` خاص عبر ترميز `DSSE PAE`.
    pub fn sign(provenance: SlsaProvenance, signing_key: &SigningKey) -> Self {
        let payload_bytes = Self::canonical_payload_bytes(&provenance);
        let mut pae = Vec::with_capacity(DSSE_SLSA_PAYLOAD_TYPE.len() + payload_bytes.len() + 48);
        write_dsse_pae_vec(DSSE_SLSA_PAYLOAD_TYPE, &payload_bytes, &mut pae);
        let signature = signing_key.sign(&pae).to_bytes();
        Self {
            provenance,
            payload_bytes,
            signature,
        }
    }
}

const CANONICAL_PROVENANCE_PREFIX: &[u8] = b"slsa-provenance-v1\n";

fn write_slice(out: &mut [u8], pos: &mut usize, bytes: &[u8]) -> Option<()> {
    let end = pos.checked_add(bytes.len())?;
    if end > out.len() {
        return None;
    }
    out[*pos..end].copy_from_slice(bytes);
    *pos = end;
    Some(())
}

fn write_len_prefixed_slice(out: &mut [u8], pos: &mut usize, bytes: &[u8]) -> Option<()> {
    let len_bytes = (bytes.len() as u64).to_le_bytes();
    write_slice(out, pos, &len_bytes)?;
    write_slice(out, pos, bytes)
}

fn encode_canonical_provenance_into(provenance: &SlsaProvenance, out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    write_slice(out, &mut pos, CANONICAL_PROVENANCE_PREFIX)?;
    write_len_prefixed_slice(out, &mut pos, provenance.artifact_name.as_bytes())?;
    write_len_prefixed_slice(out, &mut pos, provenance.expected_sha256_hex.as_bytes())?;
    write_len_prefixed_slice(out, &mut pos, provenance.builder_id.as_bytes())?;
    write_slice(out, &mut pos, &(provenance.sbom.len() as u64).to_le_bytes())?;
    for component in &provenance.sbom {
        write_len_prefixed_slice(out, &mut pos, component.name.as_bytes())?;
        write_len_prefixed_slice(out, &mut pos, component.version.as_bytes())?;
        write_len_prefixed_slice(out, &mut pos, component.sha256_hex.as_bytes())?;
    }
    Some(pos)
}

fn write_len_prefixed_vec(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_canonical_provenance_vec(provenance: &SlsaProvenance, out: &mut Vec<u8>) {
    out.extend_from_slice(CANONICAL_PROVENANCE_PREFIX);
    write_len_prefixed_vec(out, provenance.artifact_name.as_bytes());
    write_len_prefixed_vec(out, provenance.expected_sha256_hex.as_bytes());
    write_len_prefixed_vec(out, provenance.builder_id.as_bytes());
    out.extend_from_slice(&(provenance.sbom.len() as u64).to_le_bytes());
    for component in &provenance.sbom {
        write_len_prefixed_vec(out, component.name.as_bytes());
        write_len_prefixed_vec(out, component.version.as_bytes());
        write_len_prefixed_vec(out, component.sha256_hex.as_bytes());
    }
}

fn write_usize_decimal(out: &mut [u8], pos: &mut usize, mut value: usize) -> Option<()> {
    let mut digits = [0u8; 20];
    let mut len = 0usize;
    if value == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while value > 0 {
            digits[len] = b'0' + (value % 10) as u8;
            value /= 10;
            len += 1;
        }
        digits[..len].reverse();
    }
    write_slice(out, pos, &digits[..len])
}

/// يكتب ترميز DSSE Pre-Authentication Encoding (`PAE`) في مخزن مكدّس بلا تخصيص كومة:
/// `DSSEv1 <len(type)> <type> <len(body)> <body>`.
fn write_dsse_pae_into(payload_type: &str, payload: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    write_slice(out, &mut pos, b"DSSEv1 ")?;
    write_usize_decimal(out, &mut pos, payload_type.len())?;
    write_slice(out, &mut pos, b" ")?;
    write_slice(out, &mut pos, payload_type.as_bytes())?;
    write_slice(out, &mut pos, b" ")?;
    write_usize_decimal(out, &mut pos, payload.len())?;
    write_slice(out, &mut pos, b" ")?;
    write_slice(out, &mut pos, payload)?;
    Some(pos)
}

fn write_dsse_pae_vec(payload_type: &str, payload: &[u8], out: &mut Vec<u8>) {
    let mut dec_buf = [0u8; 20];
    out.extend_from_slice(b"DSSEv1 ");
    let mut dec_pos = 0;
    write_usize_decimal(&mut dec_buf, &mut dec_pos, payload_type.len())
        .expect("usize decimal fits in 20 bytes");
    out.extend_from_slice(&dec_buf[..dec_pos]);
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    dec_pos = 0;
    write_usize_decimal(&mut dec_buf, &mut dec_pos, payload.len())
        .expect("usize decimal fits in 20 bytes");
    out.extend_from_slice(&dec_buf[..dec_pos]);
    out.push(b' ');
    out.extend_from_slice(payload);
}

fn verify_provenance_signature(
    signed: &SignedSlsaProvenance,
    policy: &TrustedRootPolicy,
) -> Result<(), PolicyViolation<'static>> {
    // 1. مطابقة البايتات القانونية للحمولة مع الحقول المفكوكة قبل التحقق من التوقيع لمنع فجوة التمثيل المزدوج
    let mut canonical_buf = [0u8; STACK_PAYLOAD_CAPACITY];
    let canonical_matches =
        match encode_canonical_provenance_into(&signed.provenance, &mut canonical_buf) {
            Some(len) => &canonical_buf[..len] == signed.payload_bytes.as_slice(),
            None => {
                let canonical_vec =
                    SignedSlsaProvenance::canonical_payload_bytes(&signed.provenance);
                canonical_vec.as_slice() == signed.payload_bytes.as_slice()
            }
        };
    if !canonical_matches {
        return Err(PolicyViolation::InvalidSignature);
    }

    // 2. التحقق الصارم من توقيع Ed25519 على بايتات DSSE PAE عبر مخزن مكدّس بصفر تخصيص على المسار الساخن
    let signature = Signature::from_bytes(&signed.signature);
    let mut pae_buf = [0u8; STACK_PAE_CAPACITY];
    let verify_result =
        match write_dsse_pae_into(DSSE_SLSA_PAYLOAD_TYPE, &signed.payload_bytes, &mut pae_buf) {
            Some(pae_len) => policy
                .verifying_key()
                .verify_strict(&pae_buf[..pae_len], &signature),
            None => {
                let mut pae_vec = Vec::with_capacity(
                    DSSE_SLSA_PAYLOAD_TYPE.len() + signed.payload_bytes.len() + 48,
                );
                write_dsse_pae_vec(DSSE_SLSA_PAYLOAD_TYPE, &signed.payload_bytes, &mut pae_vec);
                policy.verifying_key().verify_strict(&pae_vec, &signature)
            }
        };
    verify_result.map_err(|_| PolicyViolation::InvalidSignature)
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
    expected_artifact_name: Option<&str>,
    signed: &SignedSlsaProvenance,
    policy: &TrustedRootPolicy,
) -> Result<[u8; 32], PolicyViolation<'static>> {
    // 1. التحقق التشفيري أولًا من توقيع Ed25519 على DSSE PAE قبل فحص أي حقل من الإثبات
    verify_provenance_signature(signed, policy)?;

    let provenance = &signed.provenance;

    // 2. التحقق من هوية الباني الموقَّع ضد سياسة جذر الثقة المثبَّتة على الخادم
    if policy.trusted_builder().is_empty() || provenance.builder_id != policy.trusted_builder() {
        return Err(PolicyViolation::UntrustedBuilder {
            expected: policy.trusted_builder().to_owned(),
            actual: provenance.builder_id.clone(),
        });
    }

    // 3. التحقق من مطابقة اسم الثنائي (عند الاستدعاء عبر Artifact::verify) لمنع استبدال الإثبات
    if let Some(expected_name) = expected_artifact_name
        && expected_name != provenance.artifact_name
    {
        return Err(PolicyViolation::ArtifactNameMismatch {
            expected: expected_name.to_owned(),
            actual: provenance.artifact_name.clone(),
        });
    }

    // 4. التحقق من وجود قائمة SBOM غير فارغة وصلاحية كل مكوّن فيها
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

    // 5. مقارنة بصمة SHA-256 بزمن ثابت على 32 بايت بصفر تخصيص
    let actual: [u8; 32] = Sha256::digest(artifact_bytes).into();
    let Some(expected) = decode_sha256_hex(&provenance.expected_sha256_hex) else {
        return Err(PolicyViolation::DigestMismatch);
    };
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(PolicyViolation::DigestMismatch);
    }
    Ok(actual)
}

/// التحقق من توقيع إثبات مصدر الثنائي (`Ed25519` على `DSSE PAE`) أمام جذر الثقة المثبَّت على الخادم،
/// ثم فحص الباني الموثوق وقائمة `SBOM` وبصمة `SHA-256` بمقارنة ثابتة الزمن بصفر تخصيص.
pub fn verify_artifact_provenance(
    artifact_bytes: &[u8],
    signed: &SignedSlsaProvenance,
    policy: &TrustedRootPolicy,
) -> Result<(), PolicyViolation<'static>> {
    verify_artifact_provenance_digest(artifact_bytes, None, signed, policy).map(|_| ())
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

    /// يستهلك الثنائي غير المتحقق منه ويتحقق أولًا من توقيع `Ed25519` (`DSSE PAE`) أمام
    /// جذر الثقة المثبَّت (`TrustedRootPolicy`) ثم الباني ومطابقة `artifact_name` وقائمة `SBOM`
    /// وبصمة `SHA-256`، ويخزّن البصمة المعتمدة (32 بايت) داخل `Artifact<ProvenanceVerified>`.
    pub fn verify(
        self,
        signed: &SignedSlsaProvenance,
        policy: &TrustedRootPolicy,
    ) -> Result<Artifact<ProvenanceVerified>, PolicyViolation<'static>> {
        let digest =
            verify_artifact_provenance_digest(&self.bytes, Some(&self.name), signed, policy)?;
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

    fn sample_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32])
    }

    fn other_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x99u8; 32])
    }

    fn sample_policy(signing_key: &SigningKey) -> TrustedRootPolicy {
        TrustedRootPolicy::new(TRUSTED_BUILDER, signing_key.verifying_key())
    }

    fn sample_provenance(binary: &[u8]) -> SlsaProvenance {
        SlsaProvenance {
            artifact_name: "edge-gateway".into(),
            expected_sha256_hex: compute_sha256_hex(binary),
            builder_id: TRUSTED_BUILDER.into(),
            sbom: vec![SbomComponent {
                name: "snow".into(),
                version: "0.9".into(),
                sha256_hex: compute_sha256_hex(binary),
            }],
        }
    }

    fn sample_signed_with(
        binary: &[u8],
        signing_key: &SigningKey,
        mutate: impl FnOnce(&mut SlsaProvenance),
    ) -> SignedSlsaProvenance {
        let mut prov = sample_provenance(binary);
        mutate(&mut prov);
        SignedSlsaProvenance::sign(prov, signing_key)
    }

    #[test]
    fn slsa_provenance_verifies_ed25519_signature_digest_builder_and_sbom() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let signed = SignedSlsaProvenance::sign(sample_provenance(SAMPLE_BINARY), &key);

        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &signed, &policy),
            Ok(())
        );

        let uppercase_digest = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.expected_sha256_hex = p.expected_sha256_hex.to_ascii_uppercase();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &uppercase_digest, &policy),
            Ok(())
        );

        let malformed_hex = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.expected_sha256_hex = "not-valid-hex".into();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &malformed_hex, &policy),
            Err(PolicyViolation::DigestMismatch)
        );

        assert_eq!(
            verify_artifact_provenance(b"tampered-binary", &signed, &policy),
            Err(PolicyViolation::DigestMismatch)
        );

        let evil_builder = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.builder_id = "https://evil.example/ci".into();
        });
        assert!(matches!(
            verify_artifact_provenance(SAMPLE_BINARY, &evil_builder, &policy),
            Err(PolicyViolation::UntrustedBuilder { .. })
        ));

        let empty_policy = TrustedRootPolicy::new("", key.verifying_key());
        let empty_builder = sample_signed_with(SAMPLE_BINARY, &key, |p| p.builder_id.clear());
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &empty_builder, &empty_policy),
            Err(PolicyViolation::UntrustedBuilder {
                expected: String::new(),
                actual: String::new(),
            })
        );

        let empty_sbom = sample_signed_with(SAMPLE_BINARY, &key, |p| p.sbom.clear());
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &empty_sbom, &policy),
            Err(PolicyViolation::EmptySbom)
        );
    }

    #[test]
    fn slsa_provenance_rejects_forged_signature_swapped_key_and_tampered_payload() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let signed = SignedSlsaProvenance::sign(sample_provenance(SAMPLE_BINARY), &key);
        let sign_tampered = |mutate: fn(&mut SignedSlsaProvenance)| {
            let mut tampered = SignedSlsaProvenance::sign(sample_provenance(SAMPLE_BINARY), &key);
            mutate(&mut tampered);
            tampered
        };

        // 1. توقيع مزوّر (قلب بت واحد في التوقيع)
        let forged_sig = sign_tampered(|s| s.signature[0] ^= 0x01);
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &forged_sig, &policy),
            Err(PolicyViolation::InvalidSignature)
        );
        assert_eq!(
            Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec()).verify(&forged_sig, &policy),
            Err(PolicyViolation::InvalidSignature)
        );

        // 2. مفتاح تحقق مختلف في سياسة جذر الثقة (Swapped VerifyingKey)
        let wrong_key_policy = sample_policy(&other_signing_key());
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &signed, &wrong_key_policy),
            Err(PolicyViolation::InvalidSignature)
        );
        assert_eq!(
            Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec())
                .verify(&signed, &wrong_key_policy),
            Err(PolicyViolation::InvalidSignature)
        );

        // 3. تلاعب ببايتات الحمولة الخام (payload_bytes)
        let tampered_payload = sign_tampered(|s| s.payload_bytes[0] ^= 0xFF);
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &tampered_payload, &policy),
            Err(PolicyViolation::InvalidSignature)
        );

        // 4. تعديل حقول provenance دون إعادة توقيع (فجوة التمثيل المزدوج)
        let mut mutated_struct = sign_tampered(|s| {
            s.provenance.expected_sha256_hex = compute_sha256_hex(b"attacker-binary");
        });
        assert_eq!(
            verify_artifact_provenance(b"attacker-binary", &mutated_struct, &policy),
            Err(PolicyViolation::InvalidSignature)
        );

        // 5. إعادة ترميز payload_bytes لحمولة معدَّلة مع إبقاء التوقيع القديم تفشل في verify_strict
        mutated_struct.payload_bytes =
            SignedSlsaProvenance::canonical_payload_bytes(&mutated_struct.provenance);
        assert_eq!(
            verify_artifact_provenance(b"attacker-binary", &mutated_struct, &policy),
            Err(PolicyViolation::InvalidSignature)
        );

        // 6. فحص التوقيع يُنفَّذ قبل فحص artifact_name و builder_id و sbom
        let mut forged_with_bad_fields = signed;
        forged_with_bad_fields.provenance.artifact_name = "other-service".into();
        forged_with_bad_fields.provenance.builder_id = "https://evil.example/ci".into();
        forged_with_bad_fields.provenance.sbom.clear();
        forged_with_bad_fields.payload_bytes =
            SignedSlsaProvenance::canonical_payload_bytes(&forged_with_bad_fields.provenance);
        assert_eq!(
            Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec())
                .verify(&forged_with_bad_fields, &policy),
            Err(PolicyViolation::InvalidSignature)
        );
    }

    #[test]
    fn signed_slsa_provenance_serde_roundtrip() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let signed = SignedSlsaProvenance::sign(sample_provenance(SAMPLE_BINARY), &key);
        let json = serde_json::to_string(&signed).expect("serialize signed provenance");
        let parsed: SignedSlsaProvenance =
            serde_json::from_str(&json).expect("deserialize signed provenance");
        assert_eq!(parsed, signed);
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &parsed, &policy),
            Ok(())
        );
    }

    #[test]
    fn slsa_provenance_rejects_malformed_sbom_components() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);

        let empty_name = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom[0].name.clear();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &empty_name, &policy),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let whitespace_name = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom[0].name = " \t\n ".into();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &whitespace_name, &policy),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let empty_version = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom[0].version.clear();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &empty_version, &policy),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let whitespace_version = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom[0].version = "   ".into();
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &whitespace_version, &policy),
            Err(PolicyViolation::InvalidSbomComponent { index: 0 })
        );

        let bad_sha = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.sbom.push(SbomComponent {
                name: "sha2".into(),
                version: "0.10".into(),
                sha256_hex: "not-valid-sha256-hex".into(),
            });
        });
        assert_eq!(
            verify_artifact_provenance(SAMPLE_BINARY, &bad_sha, &policy),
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

        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let expected_digest: [u8; 32] = Sha256::digest(SAMPLE_BINARY).into();
        let expected_sha = compute_sha256_hex(SAMPLE_BINARY);
        let signed = SignedSlsaProvenance::sign(sample_provenance(SAMPLE_BINARY), &key);

        let verified = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec())
            .verify(&signed, &policy)
            .expect("valid provenance must transition to ProvenanceVerified");
        assert_eq!(verified.name(), "edge-gateway");
        assert_eq!(verified.bytes(), SAMPLE_BINARY);
        assert_eq!(verified.sha256_digest(), &expected_digest);
        assert_eq!(verified.sha256_hex(), expected_sha);
        assert_eq!(deploy_verified(&verified), "edge-gateway");

        let tampered = Artifact::new("edge-gateway", b"tampered-binary".to_vec());
        assert_eq!(
            tampered.verify(&signed, &policy),
            Err(PolicyViolation::DigestMismatch)
        );

        let bad_builder_signed = sample_signed_with(SAMPLE_BINARY, &key, |p| {
            p.builder_id = "https://evil.example/ci".into();
        });
        let bad_builder = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec());
        assert!(matches!(
            bad_builder.verify(&bad_builder_signed, &policy),
            Err(PolicyViolation::UntrustedBuilder { .. })
        ));

        let empty_sbom = sample_signed_with(SAMPLE_BINARY, &key, |p| p.sbom.clear());
        let no_sbom = Artifact::new("edge-gateway", SAMPLE_BINARY.to_vec());
        assert_eq!(
            no_sbom.verify(&empty_sbom, &policy),
            Err(PolicyViolation::EmptySbom)
        );
    }

    #[test]
    fn artifact_verify_rejects_mismatched_artifact_name_even_when_digest_matches() {
        let key = sample_signing_key();
        let policy = sample_policy(&key);
        let signed = SignedSlsaProvenance::sign(sample_provenance(SAMPLE_BINARY), &key);

        let mismatched = Artifact::new("other-service", SAMPLE_BINARY.to_vec());
        assert_eq!(
            mismatched.verify(&signed, &policy),
            Err(PolicyViolation::ArtifactNameMismatch {
                expected: "other-service".into(),
                actual: "edge-gateway".into(),
            })
        );
    }
}
