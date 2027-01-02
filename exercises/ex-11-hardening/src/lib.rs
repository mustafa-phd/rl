//! # مختبر المستوى 11: الهندسة العكسية والتحصين والعزل وأمن سلسلة التوريد (`RE, Hardening, Isolation & SLSA`)
//!
//! الهدف: تطبيق أربع ركائز أمنية من المستوى 11 (الدروس 11.1–11.5) دون تبعيات خارجية وبلا `unsafe`
//! (مع التفويض إلى `stack_buf_primitives::volatile_zeroize` المدقَّقة لتصفير الذاكرة):
//! 1. **الهندسة العكسية وبصمات ABI (درس 11.1):** `rotl32`، `ManglingScheme`/`classify_rust_symbol`، و`VtableHeader`/`parse_vtable_header`.
//! 2. **تحصين الذاكرة والنقل الآمن و`HSM` (درسا 11.2 و 11.3):** `verify_pinned_fingerprint`، `array_index_mask_nospec`، `spectre_safe_get`، `SecretBuf`، ووحدة [`hsm_transport`] (`src/hsm_transport.rs`: `HsmKeyHandle`، `HsmQuotaVault`، `TransportHandshakePolicy`، و`verify_noise_peer_pin`).
//! 3. **عزل Linux وضبط الموارد (درس 11.4):** `CgroupV2::try_admit` و`IsolationPolicy`.
//! 4. **أمن سلسلة التوريد والمراقبة (درس 11.5):** بوابة `SLSA` (`Artifact<Unverified>` -> `Artifact<ProvenanceVerified>`) و`traceparent` (`child_traceparent`).
//! 5. **مشروع المرحلة ([`milestone`]):** `HardenedReleaseGate` (`Pending -> Attested -> Admitted`).
//! 6. **تدريبات المترجم (`drills/`):** 5 ملفات مستقلّة يختبرها `drills_compile_and_pass` تحت `rustc --edition 2024 -D warnings`.
//!
//! > **التمييز المنهجي عن `ex-09-constant-time`:** يمتلك المختبر `exercises/ex-09-constant-time`
//! > (درس 9.2) المرجع الأساسي لبدائيات التشفير العامة (`ct_eq`، `ct_select`، `zeroize_bytes`،
//! > والمخزن المملوك ثابت الطول `SecretBuf<const N: usize>` عبر `write_volatile`). أما هذا المختبر
//! > فيعمل تحت `#![forbid(unsafe_code)]` ويركّز على طبقة المستوى 11: التحقق من البصمات المثبّتة
//! > (`Noise_IK`/`SLSA` عبر `verify_pinned_fingerprint`)، قناع `spectre_safe_get`، وحارس الشريحة
//! > المستعارة `SecretBuf<'a>` الذي يفوّض التصفير إلى `stack_buf_primitives::volatile_zeroize`
//! > المعزولة والمدقَّقة بـ Miri. في الإنتاج استخدم دائمًا `subtle` و `zeroize`.
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening
//! ```

#![forbid(unsafe_code)]

use stack_buf_primitives as _;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;

pub mod hsm_transport;
pub mod milestone;

mod cgroup;
mod symbol_and_vtable;

pub use cgroup::CgroupV2;
pub use symbol_and_vtable::{
    ManglingScheme, VtableHeader, classify_rust_symbol, parse_vtable_header,
    recover_stripped_vault_key, rotl32,
};

// ============================================================================
// الركيزة 2 (درسا 11.2 و 11.3): تحصين الذاكرة ونظافة المفاتيح
// ============================================================================

/// قارن بصمتين مثبَّتتين بطول ثابت 32 بايت (`Noise_IK` / TLS Pinning وبصمات `SLSA` في `Artifact::verify`)
/// بزمن ثابت دون خروج مبكر عند أول بايت مختلف.
///
/// استخدام طول ثابت `&[u8; 32]` يمنع فئة كاملة من أخطاء الطول المتغيّر والتمرير العرضي
/// لبصمات مقطوعة وقت الترجمة.
///
/// **الترابط والحدّ التعليمي:** للبدائيات التشفيرية العامة (`ct_eq`/`ct_select`) راجع مختبر
/// `exercises/ex-09-constant-time` (درس 9.2). في الإنتاج اعتمد مباشرةً على `subtle::ConstantTimeEq`.
pub fn verify_pinned_fingerprint(_expected: &[u8; 32], _received: &[u8; 32]) -> bool {
    todo!("قارن البصمتين بطول 32 بايت بزمن ثابت دون خروج مبكر عند اختلاف البايتات")
}

/// احسب قناع حدود خاليًا من الفروع وفق خوارزمية نواة Linux (`array_index_mask_nospec`).
///
/// - عند `index < size` (مع `size <= isize::MAX as usize`) أعد `usize::MAX` (`!0usize`).
/// - عند `size == 0` أو `index >= size` (بما يشمل `usize::MAX` و `(isize::MAX as usize) + 1`) أعد `0`.
/// - امنع المُحسِّن من اختزال القناع عبر حاجز اعتمادية بيانات مناسب (`black_box`).
pub fn array_index_mask_nospec(_index: usize, _size: usize) -> usize {
    todo!("احسب قناع حدود نواة Linux الخالي من الفروع لكل الحالات الحدية")
}

/// قراءة آمنة من أي شريحة `&[u8]` عبر دالة قناع حدود قابلة للاختبار (`mask_fn`)
/// للتحقق من تنفيذ التقييد البتّي ضد التنفيذ التخميني (**Spectre v1**).
///
/// - ارفض الشريحة الفارغة أو أي فهرس يساوي طول الشريحة أو يتجاوزه بإعادة `None` دون `panic!`.
/// - عند صلاحية الفهرس، استدعِ `mask_fn` بالفهرس وطول الشريحة، ثم قيّد الفهرس بالقناع الناتج
///   عبر عملية `AND` البتّية قبل القراءة من الشريحة.
pub fn spectre_safe_get_with_mask<F>(_buf: &[u8], _idx: usize, _mask_fn: F) -> Option<u8>
where
    F: FnOnce(usize, usize) -> usize,
{
    todo!("طبّق فحص الحدود ثم قيّد الفهرس بالقناع الناتج من mask_fn قبل القراءة")
}

/// قراءة آمنة من أي شريحة `&[u8]` مع قناع حدود نواة Linux ضد التنفيذ التخميني (**Spectre v1**).
///
/// - تفوّض التنفيذ إلى [`spectre_safe_get_with_mask`] باستخدام [`array_index_mask_nospec`].
///
/// **حدّ تعليمي:** `black_box` يمنع اختزال المُحسِّن؛ في أنوية الإنتاج (`unsafe`) يُدعَّم بحاجز عتادي (`sbb`/`cmov` أو `csdb`).
pub fn spectre_safe_get(buf: &[u8], idx: usize) -> Option<u8> {
    spectre_safe_get_with_mask(buf, idx, array_index_mask_nospec)
}

/// حارس نطاق مستعار (`Borrowed RAII Guard`) يغلف شريحة بايتات مملوكة للمستدعي (`&'a mut [u8]`)
/// لحجبها في `Debug` وتصفيرها تلقائيًا عند `Drop` عبر `stack_buf_primitives::volatile_zeroize`
/// مع الحفاظ الصارم على `#![forbid(unsafe_code)]` داخل هذه الحزمة.
///
/// **التمييز عن `ex-09-constant-time::SecretBuf<const N: usize>`:** يمتلك مختبر المستوى 9
/// حاوية مفتاح مملوكة ثابتة الطول تنفّذ `core::ptr::write_volatile` مباشرةً؛ أما هذا النوع
/// فيحافظ على `#![forbid(unsafe_code)]` ويفوّض المسح المقاوم لحذف الكتابة الميتة (`DSE`) إلى
/// الدالة المدقَّقة `stack_buf_primitives::volatile_zeroize` (التي تعزل `write_volatile`
/// متبوعًا بـ `compiler_fence(Ordering::SeqCst)`). وفي الإنتاج استخدم `zeroize::Zeroizing`.
pub struct SecretBuf<'a> {
    bytes: &'a mut [u8],
}

impl<'a> SecretBuf<'a> {
    /// أنشئ حارسًا سرّيًا يملك استعارة حصرية لشريحة البايتات الحساسة.
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes }
    }

    /// أعد قراءة البايتات الحساسة دون نسخها.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes
    }
}

impl fmt::Debug for SecretBuf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // ثابت مكسور عمدًا: لا يحجب المحتوى بالصيغة المطلوبة بعد!
        // المطلوب: حجب المحتوى بالكامل بالصيغة "SecretBuf([REDACTED])" دون قراءة `self.bytes`.
        f.write_str("SecretBuf(TODO)")
    }
}

impl Drop for SecretBuf<'_> {
    fn drop(&mut self) {
        // ثابت مكسور عمدًا: يترك البايتات السرية في الذاكرة بعد انتهاء العمر!
        // المطلوب: تفويض التصفير المقاوم لـ DSE إلى `stack_buf_primitives::volatile_zeroize(self.bytes)`
        // مع الحفاظ على `#![forbid(unsafe_code)]` في هذه الحزمة.
        let _ = &mut self.bytes;
    }
}

// ============================================================================
// الركيزة 3 (درس 11.4): عزل Linux وضبط الموارد (`Cgroups v2` و `seccomp`)
// ============================================================================

/// سبب رفض طلب حجز الموارد في `Cgroups v2`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupError {
    /// تجاوز سقف الذاكرة (`memory.max`) أو فيضان عددي عند الجمع.
    MemoryLimitExceeded,
    /// تجاوز سقف عدد العمليات (`pids.max`) أو فيضان عددي عند الجمع.
    PidsLimitExceeded,
}

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ [`super::PolicyState`] أو [`super::ArtifactState`] لحالة مزوّرة.
    pub trait Sealed {}
}

/// السقف الأعلى لعدد استدعاءات النظام المسموحة في قائمة `seccomp` البيضاء.
pub const MAX_ALLOWED_SYSCALLS: usize = 64;

/// السقف الأعلى لطول اسم استدعاء النظام الواحد بالبايت (`ASCII`).
pub const MAX_SYSCALL_NAME_LEN: usize = 64;

/// مخالفة سياسة العزل أو قائمة `seccomp` البيضاء.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyViolation<'a> {
    CapabilitiesNotDropped,
    WritableRootfs,
    UnboundedMemory,
    UnboundedPids,
    EmptySyscallAllowlist,
    SyscallAllowlistTooLarge {
        actual: usize,
        max: usize,
    },
    InvalidSyscallName(Cow<'a, str>),
    DeniedSyscall(Cow<'a, str>),
    InvalidSignature,
    UntrustedBuilder {
        expected: Cow<'a, str>,
        actual: Cow<'a, str>,
    },
    ArtifactNameMismatch {
        expected: Cow<'a, str>,
        actual: Cow<'a, str>,
    },
    DigestMismatch,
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
        }
    }
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`IsolationPolicy`] في الحالات الشرعية المعرّفة داخل الحزمة فقط.
pub trait PolicyState: sealed::Sealed {}

/// حالة سياسة عزل قبل اجتياز التحقق من الحد الأدنى للتحصين (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unvalidated(());

/// حالة سياسة عزل اجتازت [`IsolationPolicy::validate_baseline`] (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use ex_11_hardening::Validated;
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

/// سياسة عزل أساسية لعملية Linux (`Capabilities` + `rootfs` + `Cgroups v2` + `seccomp`)
/// بآلة حالة مختومة (`Unvalidated` -> `Validated`) تمنع فحص `seccomp` قبل التحقق من خط الأساس.
///
/// ```compile_fail,E0599
/// use ex_11_hardening::IsolationPolicy;
///
/// let unvalidated = IsolationPolicy::hardened_default();
/// // ❌ خطأ ترجمة E0599: check_syscall متاحة فقط على IsolationPolicy<Validated>
/// let _ = unvalidated.check_syscall("read");
/// ```
///
/// ```compile_fail,E0277
/// use ex_11_hardening::PolicyState;
///
/// struct ForgedPolicyState;
/// // ❌ خطأ ترجمة E0277: السمة مختومة عبر `mod sealed` الخاص لمنع تزوير حالات جديدة
/// impl PolicyState for ForgedPolicyState {}
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationPolicy<State: PolicyState = Unvalidated> {
    allowed_syscalls: BTreeSet<Cow<'static, str>>,
    drop_all_caps: bool,
    read_only_rootfs: bool,
    memory_limit_bytes: u64,
    pids_limit: u32,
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

impl IsolationPolicy<Unvalidated> {
    /// سياسة تحصين افتراضية بأقل صلاحيات ممكنة تستعير أسماء الـ syscalls الثابتة دون تخصيص نصي.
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

    /// يستهلك السياسة غير المتحقق منها ويتحقق من استيفاء جميع ضوابط العزل الأساسية
    /// للانتقال إلى [`IsolationPolicy<Validated>`].
    ///
    /// الترتيب الإلزامي للتحقق:
    /// 1. إسقاط القدرات (`drop_all_caps`) -> `CapabilitiesNotDropped`.
    /// 2. نظام ملفات جذري للقراءة فقط (`read_only_rootfs`) -> `WritableRootfs`.
    /// 3. سقف ذاكرة غير صفري (`memory_limit_bytes > 0`) -> `UnboundedMemory`.
    /// 4. سقف عمليات غير صفري (`pids_limit > 0`) -> `UnboundedPids`.
    /// 5. قائمة `seccomp` غير فارغة -> `EmptySyscallAllowlist`.
    /// 6. عدد العناصر لا يتجاوز [`MAX_ALLOWED_SYSCALLS`] -> `SyscallAllowlistTooLarge { actual, max }`.
    /// 7. كل اسم استدعاء في القائمة يتبع قاعدة معرّفات Linux الصارمة `[a-z_][a-z0-9_]*`
    ///    وبطول `1..=MAX_SYSCALL_NAME_LEN` بايت (رافضًا النص الفارغ وبايتات `NUL`/التحكم والأحرف
    ///    الكبيرة والمسارات وغير ASCII) -> `InvalidSyscallName`.
    pub fn validate_baseline(self) -> Result<IsolationPolicy<Validated>, PolicyViolation<'static>> {
        todo!(
            "تحقق من ضوابط العزل الأساسية وسقف MAX_ALLOWED_SYSCALLS وصلاحية معرّفات [a-z_][a-z0-9_]* ثم انتقل إلى IsolationPolicy<Validated>"
        )
    }
}

impl IsolationPolicy<Validated> {
    /// افحص هل استدعاء النظام (`syscall`) موجود في قائمة `seccomp` البيضاء أم مرفوض بصفر تخصيص
    /// (متاح فقط بعد [`IsolationPolicy::validate_baseline`]).
    pub fn check_syscall<'a>(&self, _syscall: &'a str) -> Result<(), PolicyViolation<'a>> {
        todo!(
            "افحص استدعاء النظام مقابل قائمة seccomp البيضاء وأعد DeniedSyscall مستعارة عند الرفض"
        )
    }
}

// ============================================================================
// الركيزة 4 (درس 11.5): إثبات مصدر `SLSA` بـ Typestate ومحلّل W3C `traceparent`
// ============================================================================

pub mod provenance;
pub use provenance::{
    DSSE_SLSA_PAYLOAD_TYPE, MAX_PROVENANCE_PAYLOAD_BYTES, Signature, SignedSlsaProvenance,
    SigningKey, TrustedRootPolicy, VerifyingKey, sign_slsa_attestation, with_dsse_pae_bounded,
};

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`Artifact`] وتحدّد نوع البصمة (`()` قبل التحقق، و`[u8; 32]` بعده).
///
/// ```compile_fail,E0277
/// use ex_11_hardening::ArtifactState;
/// struct ForgedArtifactState;
/// impl ArtifactState for ForgedArtifactState { type Digest = (); }
/// ```
pub trait ArtifactState: sealed::Sealed {
    /// نوع البصمة المخزَّنة في هذه الحالة.
    type Digest: fmt::Debug + PartialEq + Eq;
}

/// حالة حزمة برمجية قبل التحقق من إثبات مصدر `SLSA` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug)]
pub struct Unverified(());

/// حالة حزمة برمجية اجتازت التحقق من الباني الموثوق وبصمة `SHA-256`.
///
/// ```compile_fail,E0423
/// use ex_11_hardening::ProvenanceVerified;
/// let _forged = ProvenanceVerified(());
/// ```
#[derive(Debug)]
pub struct ProvenanceVerified(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for ProvenanceVerified {}
impl ArtifactState for Unverified {
    type Digest = ();
}
impl ArtifactState for ProvenanceVerified {
    type Digest = [u8; 32];
}

/// ثنائي محروس بنمط `Typestate` مختوم يمنع نشره قبل اجتياز التحقق من `SLSA`.
///
/// ```compile_fail,E0599
/// use ex_11_hardening::Artifact;
/// let raw = Artifact::new("edge-gw", b"\x7fELF-unverified".to_vec());
/// let _name = raw.name();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Artifact<S: ArtifactState> {
    name: String,
    bytes: Vec<u8>,
    digest: S::Digest,
    _state: PhantomData<fn() -> S>,
}

impl<S: ArtifactState> Artifact<S> {
    /// بايتات الثنائي الخام.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Artifact<Unverified> {
    /// أنشئ حزمة غير متحقق منها بعد بالاسم وبايتات الثنائي الخام.
    pub fn new(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            bytes: bytes.into(),
            digest: (),
            _state: PhantomData,
        }
    }

    /// تحقّق أولًا من التوقيع التشفيري غير المتماثل `Ed25519` أمام [`TrustedRootPolicy`]
    /// عبر [`with_dsse_pae_bounded`] و[`VerifyingKey::verify_strict`] على بايتات `DSSE PAE`
    /// (`Verify-Before-Trust`)، ثم تحقّق بالترتيب من اسم الثنائي والباني الموثوق (غير الفارغ)
    /// وبصمة `SHA-256` للبايتات (`sha2::Sha256::digest`) عبر [`verify_pinned_fingerprint`]
    /// بزمن ثابت للانتقال إلى `Artifact<ProvenanceVerified>`.
    pub fn verify(
        self,
        _signed: &SignedSlsaProvenance,
        _policy: &TrustedRootPolicy,
    ) -> Result<Artifact<ProvenanceVerified>, PolicyViolation<'static>> {
        let _ = (&self.name, &self.bytes, &self.digest);
        todo!(
            "تحقق من توقيع Ed25519 عبر verify_strict فوق DSSE PAE ثم ثوابت SLSA وبصمة SHA-256 بزمن ثابت"
        )
    }
}

impl Artifact<ProvenanceVerified> {
    /// اسم الثنائي المتحقق منه.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// بصمة `SHA-256` المعتمدة للثنائي (32 بايت).
    pub fn sha256_digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// بوابة نشر لا تقبل وقت الترجمة إلا ثنائيًا في حالة `Artifact<ProvenanceVerified>`.
///
/// ```compile_fail,E0308
/// use ex_11_hardening::{Artifact, deploy_verified};
/// let raw = Artifact::new("edge-gw", b"\x7fELF-unverified".to_vec());
/// let _ = deploy_verified(&raw);
/// ```
pub fn deploy_verified(artifact: &Artifact<ProvenanceVerified>) -> &str {
    artifact.name()
}

/// ترويسة `traceparent` بطول ثابت (55 بايت ASCII) محفوظة بالكامل على المكدّس دون تخصيص كومة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceparentHeader(stack_buf_primitives::FixedAscii<55>);

impl TraceparentHeader {
    /// يعيد الترويسة كشريحة نصية `&str` بزمن `O(1)` وبصفر تخصيص وبلا `unsafe` أو `panic!`.
    #[inline]
    pub const fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for TraceparentHeader {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::ops::Deref for TraceparentHeader {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for TraceparentHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<&str> for TraceparentHeader {
    #[inline]
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// سياق تتبّع موزَّع وفق معيار **W3C Trace Context Level 1 (`traceparent`)** محفوظ بالكامل على المكدّس (`Copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceContext {
    trace_id: stack_buf_primitives::FixedAscii<32>,
    parent_id: stack_buf_primitives::FixedAscii<16>,
    flags: stack_buf_primitives::FixedAscii<2>,
}

/// حلّل ترويسة W3C `traceparent` بصيغة `00-<trace-id>-<parent-id>-<flags>` دون `panic!`
/// ودون أي تخصيص على الكومة.
///
/// يلتزم بصرامة مواصفة **W3C Trace Context Level 1** (الإصدار `00`، 4 أجزاء بالضبط، محارف ست عشرية
/// صغيرة فقط `0-9`/`a-f`، ورفض المعرّفات الصفرية بالكامل).
pub fn parse_traceparent(_header: &str) -> Option<TraceContext> {
    todo!("حلّل ترويسة W3C traceparent بصرامة كاملة دون panic أو تخصيص كومة")
}

impl TraceContext {
    /// يعيد معرّف التتبّع (`trace-id`) كشريحة `&str` بطول 32 محرفًا بزمن `O(1)` دون تخصيص أو `panic!`.
    #[inline]
    pub const fn trace_id(&self) -> &str {
        self.trace_id.as_str()
    }

    /// يعيد معرّف المقطع الأب (`parent-id`) كشريحة `&str` بطول 16 محرفًا بزمن `O(1)` دون تخصيص أو `panic!`.
    #[inline]
    pub const fn parent_id(&self) -> &str {
        self.parent_id.as_str()
    }

    /// يعيد أعلام التتبّع (`trace-flags`) كشريحة `&str` بطول محرفين بزمن `O(1)` دون تخصيص أو `panic!`.
    #[inline]
    pub const fn flags(&self) -> &str {
        self.flags.as_str()
    }

    /// أنشئ ترويسة `traceparent` لمقطع فرعي جديد على المكدّس ([`TraceparentHeader`]) يحافظ على
    /// `trace_id` و `flags` ويستبدل `parent_id` بعد التحقق من صلاحية `child_span_id`
    /// (16 محرفًا ست عشريًا صغيرًا غير صفري).
    pub fn child_traceparent(&self, _child_span_id: &str) -> Option<TraceparentHeader> {
        todo!("تحقق من صلاحية child_span_id وأنتج ترويسة المقطع الفرعي على المكدّس بصفر تخصيص")
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "lib_policy_tests.rs"]
mod policy_tests;
