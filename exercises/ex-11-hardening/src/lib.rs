//! # مختبر المستوى 11: الهندسة العكسية والتحصين والعزل وأمن سلسلة التوريد (`RE, Hardening, Isolation & SLSA`)
//!
//! الهدف: تطبيق أربع ركائز أمنية من المستوى 11 (الدروس 11.1–11.5) دون تبعيات خارجية وبلا `unsafe`
//! (مع التفويض إلى `stack_buf_primitives::volatile_zeroize` المدقَّقة لتصفير الذاكرة):
//! 1. **الهندسة العكسية وبصمات ABI (درس 11.1):**
//!    `rotl32`، تصنيف تشويه الرموز (`ManglingScheme` و `classify_rust_symbol`)،
//!    وفك ترويسة جدول الدوال الافتراضية (`VtableHeader` و `parse_vtable_header`).
//! 2. **تحصين الذاكرة ونظافة المفاتيح (درسا 11.2 و 11.3):**
//!    `verify_pinned_fingerprint`، `array_index_mask_nospec`، `spectre_safe_get`، و `SecretBuf` (حجب `Debug` وتصفير عند `Drop`).
//! 3. **عزل Linux وضبط الموارد (درس 11.4):**
//!    `CgroupV2::try_admit` (بمنع الفيضان والتراجع الذرّي) و `IsolationPolicy` (قائمة `seccomp` البيضاء وثوابت العزل).
//! 4. **أمن سلسلة التوريد والمراقبة الموزَّعة (درس 11.5):**
//!    بوابة `Typestate` للتحقق من `SLSA` (`Artifact<Unverified>` -> `Artifact<ProvenanceVerified>`)
//!    ومحلّل ترويسة W3C `traceparent` مع نشر المقطع الفرعي (`child_traceparent`).
//! 5. **مشروع المرحلة غير المحلول ([`milestone`]):** بوابة النشر والعزل المتكاملة
//!    `HardenedReleaseGate` (`Pending -> Attested -> Admitted`).
//! 6. **تدريبات تشخيص أخطاء المترجم (`drills/`):** 5 ملفات Rustlings-style مستقلة (`01` حتى `05`)
//!    يختبرها `drills_compile_and_pass` تحت `rustc --edition 2024 -D warnings`.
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

pub mod milestone;

// ============================================================================
// الركيزة 1 (درس 11.1): الهندسة العكسية وبصمات ABI وتشويه الرموز وترويسة Vtable
// ============================================================================

/// دوّر القيمة `x` يسارًا بمقدار `n` بت مع التفاف الإزاحة بتردّد 32 (`n % 32`).
///
/// - **ملاحظة (Rust 2024):** في ثنائي مستقل أو حدّ FFI نستخدم `#[unsafe(no_mangle)] pub extern "C"`
///   لتثبيت الرمز واتفاقية الاستدعاء، لكنها مستبعدة هنا لأن الحزمة تفرض `#![forbid(unsafe_code)]`.
pub fn rotl32(_x: u32, _n: u32) -> u32 {
    todo!("دوّر القيمة يسارًا مع التفاف الإزاحة بتردّد 32")
}

/// مخطّط تشويه رموز Rust (`Symbol Mangling Scheme`) في ثنائيات `ELF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManglingScheme {
    /// التشويه التقليدي (`legacy`) المشتق من Itanium C++ بالبادئة `_ZN`.
    Legacy,
    /// التشويه الحديث (`v0`، RFC 2603) بالبادئة `_R` متبوعةً بوسم المسار (مثل `_RNv` أو `_RINv` أو `_RNC`).
    V0,
    /// رمز غير مشوّه أو لا يتبع بادئتي Rust القياسيتين.
    Unknown,
}

/// صنّف اسم رمز ثنائي حسب بنية تشويه رموز Rust.
///
/// - يميّز بين `Legacy` (`_ZN...`) و `V0` وفق **RFC 2603** (بادئة `_R` متبوعةً ببنية مسار صالحة،
///   وليس رموز C الخام مثل `_READ` أو `_RESET` أو `_RUNTIME_INIT`) و `Unknown`.
///
/// > **ملاحظة:** هذه الدالة استدلال تصنيف سريع (`fast classification heuristic`) يُستخدم قبل
/// > فك التشويه الكامل عبر `rustfilt` أو حزمة `rustc-demangle`.
pub fn classify_rust_symbol(_symbol: &str) -> ManglingScheme {
    todo!("صنّف الرمز بين Legacy و V0 وفق RFC 2603 و Unknown")
}

/// ترويسة جدول الدوال الافتراضية (`Vtable Header`) على معمارية 64-بت (أول 24 بايت في `.data.rel.ro`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtableHeader {
    /// مؤشر دالة الهدم `drop_in_place::<T>` عند الإزاحة `+0x00`.
    pub drop_ptr: u64,
    /// حجم النوع الملموس بالبايت (`size_of::<T>`) عند الإزاحة `+0x08`.
    pub size: u64,
    /// محاذاة النوع بالبايت (`align_of::<T>`) عند الإزاحة `+0x10` (يجب أن تكون قوة للعدد 2).
    pub align: u64,
}

/// فكّ ترميز ترويسة `VtableHeader` من شريحة بطول **24 بايت بالضبط** بترتيب Little-Endian دون `panic!`.
///
/// - ارفض أي شريحة يختلف طولها عن 24 بايت أو أي محاذاة ليست قوة للعدد 2 بإعادة `None`.
pub fn parse_vtable_header(_bytes: &[u8]) -> Option<VtableHeader> {
    todo!("فكّ ترويسة VtableHeader بطول 24 بايت LE وتحقق من ثوابت المحاذاة")
}

// ============================================================================
// الركيزة 2 (درسا 11.2 و 11.3): تحصين الذاكرة ونظافة المفاتيح
// ============================================================================

/// قارن بصمتين مثبَّتتين (`Noise_IK` / TLS Pinning وبصمات `SLSA` في `Artifact::verify`)
/// بزمن ثابت دون خروج مبكر عند أول بايت مختلف.
///
/// **الترابط والحدّ التعليمي:** للبدائيات التشفيرية العامة (`ct_eq`/`ct_select`) راجع مختبر
/// `exercises/ex-09-constant-time` (درس 9.2). في الإنتاج اعتمد مباشرةً على `subtle::ConstantTimeEq`.
pub fn verify_pinned_fingerprint(_expected: &[u8], _received: &[u8]) -> bool {
    todo!("قارن البصمتين بزمن ثابت دون خروج مبكر عند اختلاف البايتات")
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
        // ثابت مكسور عمدًا: يسرّب بايتات السر في سجلات التنقيح!
        // المطلوب: حجب المحتوى بالكامل بالصيغة "SecretBuf([REDACTED])".
        f.debug_tuple("SecretBuf").field(&self.bytes).finish()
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

/// نموذج ضبط موارد `Cgroups v2` بسقفين صارمين للذاكرة والعمليات.
///
/// > **ملاحظة وحدات Linux:** في واجهة نواة Linux الحقيقية (`cgroupfs`) يُقاس `memory.max`
/// > بـ **البايت (bytes)** وليس بالكيلوبايت (`KiB`) كما في هذا المحاكي التعليمي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupV2 {
    mem_max_kb: u64,
    pids_max: u32,
    mem_used_kb: u64,
    pids_used: u32,
}

impl CgroupV2 {
    /// أنشئ مجموعة عزل فارغة بسقف ذاكرة (`mem_max_kb`) وسقف عمليات (`pids_max`).
    pub const fn new(mem_max_kb: u64, pids_max: u32) -> Self {
        Self {
            mem_max_kb,
            pids_max,
            mem_used_kb: 0,
            pids_used: 0,
        }
    }

    /// سقف الذاكرة المسموح به بالكيلوبايت (`KiB`) في هذا المحاكي (`memory.max` في نواة Linux `cgroupfs` يُقاس بـ **البايت**).
    pub const fn mem_max_kb(&self) -> u64 {
        self.mem_max_kb
    }

    /// سقف العمليات المسموح به.
    pub const fn pids_max(&self) -> u32 {
        self.pids_max
    }

    /// الذاكرة المستهلكة حاليًا بالكيلوبايت.
    pub const fn mem_used_kb(&self) -> u64 {
        self.mem_used_kb
    }

    /// عدد العمليات المستهلك حاليًا.
    pub const fn pids_used(&self) -> u32 {
        self.pids_used
    }

    /// احجز ذاكرة (`kb`) وعمليات (`pids`) بشكل ذرّي وآمن من الفيضان.
    ///
    /// - افحص سقف الذاكرة أولًا ثم سقف العمليات (مع حماية الفيضان العددي).
    /// - **تراجع ذرّي:** لا تعدّل أي عدّاد داخلي إلا بعد نجاح الفحصين معًا.
    pub fn try_admit(&mut self, _kb: u64, _pids: u32) -> Result<(), CgroupError> {
        todo!("نفّذ الحجز الذرّي الآمن من الفيضان لسقفي الذاكرة والعمليات")
    }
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
    SyscallAllowlistTooLarge { actual: usize, max: usize },
    InvalidSyscallName(Cow<'a, str>),
    DeniedSyscall(Cow<'a, str>),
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

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`Artifact`] في الحالات الشرعية المعرّفة داخل الحزمة فقط.
///
/// ```compile_fail,E0277
/// use ex_11_hardening::ArtifactState;
///
/// struct ForgedState;
/// // ❌ خطأ ترجمة E0277: السمة مختومة عبر `mod sealed` الخاص لمنع تزوير حالات جديدة
/// impl ArtifactState for ForgedState {}
/// ```
pub trait ArtifactState: sealed::Sealed {}

/// حالة حزمة برمجية قبل التحقق من إثبات مصدر `SLSA` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug)]
pub struct Unverified(());

/// حالة حزمة برمجية اجتازت التحقق من الباني الموثوق وبصمة `SHA-256` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use ex_11_hardening::ProvenanceVerified;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = ProvenanceVerified(());
/// ```
#[derive(Debug)]
pub struct ProvenanceVerified(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for ProvenanceVerified {}

impl ArtifactState for Unverified {}
impl ArtifactState for ProvenanceVerified {}

/// خطأ التحقق من إثبات مصدر `SLSA`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceError {
    /// اسم الثنائي لا يطابق الاسم المثبَّت في إثبات المصدر (منع استبدال الإثبات `Provenance Substitution`).
    ArtifactNameMismatch,
    /// الباني (Builder) لا يطابق الهوية الموثوقة في الإثبات أو أن الهوية الموثوقة فارغة.
    UntrustedBuilder,
    /// بصمة الثنائي لا تطابق البصمة المتوقعة أو أنها فارغة.
    DigestMismatch,
}

/// إثبات مصدر بناء مبسّط (`SLSA Attestation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlsaAttestation {
    pub artifact_name: &'static str,
    pub expected_sha256: &'static str,
    pub trusted_builder: &'static str,
}

/// ثنائي محروس بنمط `Typestate` مختوم يمنع نشره قبل اجتياز التحقق من `SLSA`.
///
/// ```compile_fail,E0599
/// use ex_11_hardening::Artifact;
///
/// let raw = Artifact::new("edge-gw", "abcd");
/// // ❌ خطأ ترجمة E0599: لا يمكن استدعاء `name` على ثنائي لم يجتز التحقق من `SLSA`
/// let _name = raw.name();
/// ```
#[derive(Debug)]
pub struct Artifact<S: ArtifactState> {
    name: &'static str,
    sha256: &'static str,
    _state: PhantomData<fn() -> S>,
}

impl Artifact<Unverified> {
    /// أنشئ حزمة غير متحقق منها بعد بالاسم وبصمة `SHA-256`.
    pub const fn new(name: &'static str, sha256: &'static str) -> Self {
        Self {
            name,
            sha256,
            _state: PhantomData,
        }
    }

    /// تحقّق من تطابق اسم الثنائي والباني الموثوق (غير الفارغ) وبصمة الثنائي (غير الفارغة وبزمن ثابت)
    /// بالترتيب، للانتقال إلى `Artifact<ProvenanceVerified>`.
    pub fn verify(
        self,
        _att: &SlsaAttestation,
        _builder: &str,
    ) -> Result<Artifact<ProvenanceVerified>, ProvenanceError> {
        todo!("تحقق من ثوابت SLSA بالترتيب وانتقل إلى Artifact<ProvenanceVerified>")
    }
}

impl Artifact<ProvenanceVerified> {
    /// اسم الثنائي المتحقق منه.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// بصمة `SHA-256` المعتمدة للثنائي.
    pub const fn sha256(&self) -> &'static str {
        self.sha256
    }
}

/// بوابة نشر لا تقبل وقت الترجمة إلا ثنائيًا في حالة `Artifact<ProvenanceVerified>`.
///
/// ```compile_fail,E0308
/// use ex_11_hardening::{Artifact, deploy_verified};
///
/// let raw = Artifact::new("edge-gw", "abcd");
/// // ❌ خطأ ترجمة E0308: لا يمكن تمرير ثنائي `Unverified` إلى بوابة النشر المحروسة
/// let _ = deploy_verified(&raw);
/// ```
pub const fn deploy_verified(artifact: &Artifact<ProvenanceVerified>) -> &'static str {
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
mod tests {
    use super::*;

    #[test]
    fn rotl32_rotates_bits_and_wraps_shift_amount() {
        let ast = ex_guard_kit::ParsedSource::parse(include_str!("lib.rs"))
            .expect("lib.rs must parse cleanly");
        ast.assert_non_exhaustive(
            "src/lib.rs",
            &["CgroupError", "PolicyViolation", "ProvenanceError"],
        )
        .expect("حارس #[non_exhaustive] على تعدادات أخطاء src/lib.rs");
        ast.assert_newtype_private("src/lib.rs", "TraceparentHeader")
            .expect("حارس تغليف Newtype على TraceparentHeader في src/lib.rs");

        assert_eq!(rotl32(0x8000_0001, 1), 0x0000_0003);
        assert_eq!(rotl32(0x8000_0001, 33), 0x0000_0003);
        assert_eq!(rotl32(0x0000_0001, 31), 0x8000_0000);
        assert_eq!(rotl32(0x8000_0000, 1), 0x0000_0001);
        assert_eq!(rotl32(0x1234_5678, 8), 0x3456_7812);
        assert_eq!(rotl32(0x1234_5678, 100), 0x2345_6781);
        assert_eq!(rotl32(0xDEAD_BEEF, 0), 0xDEAD_BEEF);
        assert_eq!(rotl32(0xDEAD_BEEF, 32), 0xDEAD_BEEF);
    }

    #[test]
    fn classify_rust_symbol_distinguishes_legacy_v0_and_unknown() {
        assert_eq!(
            classify_rust_symbol("_ZN4core3fmt5write17h1234567890abcdefE"),
            ManglingScheme::Legacy
        );
        assert_eq!(classify_rust_symbol("_ZN"), ManglingScheme::Legacy);
        assert_eq!(
            classify_rust_symbol("_RNvCs1234_7mycrate8fast_xor"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RINvCs1234_7mycrate7genericmE"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RNCNvCs1234_7mycrate4main0"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RICs1234_7mycrate3fooE"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RCs1234_7mycrate"),
            ManglingScheme::V0
        );
        assert_eq!(classify_rust_symbol("_RC7mycrate"), ManglingScheme::V0);
        assert_eq!(
            classify_rust_symbol("_RMCs1234_7mycrate3Foo"),
            ManglingScheme::V0
        );
        assert_eq!(
            classify_rust_symbol("_RYOhCs1234_7mycrate5Trait"),
            ManglingScheme::V0
        );
        // رموز C تبدأ بـ `_R` أو بادئات ناقصة لا يجوز تصنيفها خطأً كـ `V0`
        assert_eq!(classify_rust_symbol("_READ"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_RESET"), ManglingScheme::Unknown);
        assert_eq!(
            classify_rust_symbol("_RUNTIME_INIT"),
            ManglingScheme::Unknown
        );
        assert_eq!(classify_rust_symbol("_RINIT"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_RC_INIT"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_R"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_RN"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("fast_xor"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_Z3fooi"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol("_"), ManglingScheme::Unknown);
        assert_eq!(classify_rust_symbol(""), ManglingScheme::Unknown);
    }

    #[test]
    fn parse_vtable_header_decodes_le_fields_and_validates_alignment() {
        let mut raw = [0u8; 24];
        raw[0..8].copy_from_slice(&0x0000_5555_5555_1234u64.to_le_bytes());
        raw[8..16].copy_from_slice(&8u64.to_le_bytes());
        raw[16..24].copy_from_slice(&8u64.to_le_bytes());
        assert_eq!(
            parse_vtable_header(&raw),
            Some(VtableHeader {
                drop_ptr: 0x0000_5555_5555_1234,
                size: 8,
                align: 8,
            })
        );

        // نوع صفري الحجم (ZST): size = 0 ومحاذاة صالحة = 1 (قوة للعدد 2)
        let mut zst = [0u8; 24];
        zst[16..24].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(
            parse_vtable_header(&zst),
            Some(VtableHeader {
                drop_ptr: 0,
                size: 0,
                align: 1,
            })
        );

        // شرائح أقصر أو أطول من 24 بايت تُرفض دون panic!
        assert_eq!(parse_vtable_header(&[]), None);
        assert_eq!(parse_vtable_header(&raw[..23]), None);
        let mut too_long = [0u8; 25];
        too_long[..24].copy_from_slice(&raw);
        assert_eq!(parse_vtable_header(&too_long), None);

        // محاذاة صفرية أو ليست قوة للعدد 2 تُرفض، بينما قوى العدد 2 الكبيرة تُقبل
        let mut big_align = raw;
        big_align[16..24].copy_from_slice(&(1u64 << 63).to_le_bytes());
        assert_eq!(
            parse_vtable_header(&big_align).map(|h| h.align),
            Some(1u64 << 63)
        );

        let mut zero_align = raw;
        zero_align[16..24].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(parse_vtable_header(&zero_align), None);

        for bad in [3u64, 6, 12, u64::MAX] {
            let mut bad_align = raw;
            bad_align[16..24].copy_from_slice(&bad.to_le_bytes());
            assert_eq!(parse_vtable_header(&bad_align), None);
        }
    }

    #[test]
    fn verify_pinned_fingerprint_compares_bytes_and_lengths() {
        assert!(verify_pinned_fingerprint(b"", b""));
        assert!(!verify_pinned_fingerprint(b"", b"\0"));
        assert!(verify_pinned_fingerprint(
            b"pinned-ed25519-fp",
            b"pinned-ed25519-fp"
        ));
        assert!(!verify_pinned_fingerprint(
            b"pinned-ed25519-fp",
            b"Xinned-ed25519-fp"
        ));
        assert!(!verify_pinned_fingerprint(
            b"pinned-ed25519-fp",
            b"pinned-Xd25519-fp"
        ));
        assert!(!verify_pinned_fingerprint(
            b"pinned-ed25519-fp",
            b"pinned-ed25519-fX"
        ));
        assert!(!verify_pinned_fingerprint(b"short", b"longer"));
        assert!(!verify_pinned_fingerprint(b"abc", b"abcd"));
    }

    #[test]
    fn array_index_mask_nospec_handles_empty_bounds_and_high_bit_indices() {
        let sign_bit = (isize::MAX as usize) + 1;

        for idx in [
            0,
            1,
            isize::MAX as usize,
            sign_bit,
            usize::MAX - 1,
            usize::MAX,
        ] {
            assert_eq!(array_index_mask_nospec(idx, 0), 0);
        }

        for size in [1usize, 2, 3, 5, 8, 17] {
            assert_eq!(array_index_mask_nospec(0, size), usize::MAX);
            assert_eq!(array_index_mask_nospec(size - 1, size), usize::MAX);
            assert_eq!(array_index_mask_nospec(size, size), 0);
            assert_eq!(array_index_mask_nospec(size + 1, size), 0);
            assert_eq!(array_index_mask_nospec(isize::MAX as usize, size), 0);
            assert_eq!(array_index_mask_nospec(sign_bit, size), 0);
            assert_eq!(array_index_mask_nospec(usize::MAX - 1, size), 0);
            assert_eq!(array_index_mask_nospec(usize::MAX, size), 0);
        }
    }

    #[test]
    fn spectre_safe_get_masks_in_bounds_and_rejects_out_of_bounds() {
        use std::cell::Cell;

        let sign_bit = (isize::MAX as usize) + 1;

        let empty: &[u8] = &[];
        assert_eq!(spectre_safe_get(empty, 0), None);
        assert_eq!(spectre_safe_get(empty, usize::MAX), None);

        let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
        assert_eq!(spectre_safe_get(&sbox, 0), Some(0x63));
        assert_eq!(spectre_safe_get(&sbox, 3), Some(0x7B));
        assert_eq!(spectre_safe_get(&sbox, 7), Some(0xC5));
        assert_eq!(spectre_safe_get(&sbox, 8), None);
        assert_eq!(spectre_safe_get(&sbox, sign_bit), None);
        assert_eq!(spectre_safe_get(&sbox, usize::MAX), None);

        // مسبار قناع (`Probe Mask`): يُثبت أن القناع يُستدعى فعليًا بالوسيطين `(idx, buf.len())`
        // ويُطبَّق على الفهرس عبر `AND` البتّية، بحيث يفشل أي اختصار ساذج مثل `buf.get(idx).copied()`.
        let calls = Cell::new(0usize);
        let seen = Cell::new((usize::MAX, usize::MAX));
        let masked_zero = spectre_safe_get_with_mask(&sbox, 3, |idx, len| {
            calls.set(calls.get() + 1);
            seen.set((idx, len));
            0
        });
        assert_eq!(calls.get(), 1);
        assert_eq!(seen.get(), (3, sbox.len()));
        assert_eq!(masked_zero, Some(sbox[0]));

        let masked_one = spectre_safe_get_with_mask(&sbox, 3, |idx, len| {
            calls.set(calls.get() + 1);
            assert_eq!((idx, len), (3, sbox.len()));
            1
        });
        assert_eq!(calls.get(), 2);
        assert_eq!(masked_one, Some(sbox[1]));

        let masked_all = spectre_safe_get_with_mask(&sbox, 3, |idx, len| {
            calls.set(calls.get() + 1);
            assert_eq!((idx, len), (3, sbox.len()));
            usize::MAX
        });
        assert_eq!(calls.get(), 3);
        assert_eq!(masked_all, Some(sbox[3]));

        assert_eq!(
            spectre_safe_get_with_mask(empty, 0, |_, _| usize::MAX),
            None
        );
        assert_eq!(
            spectre_safe_get_with_mask(&sbox, sbox.len(), |_, _| usize::MAX),
            None
        );

        let odd = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        assert_eq!(spectre_safe_get(&odd, 0), Some(0xAA));
        assert_eq!(spectre_safe_get(&odd, 4), Some(0xEE));
        assert_eq!(spectre_safe_get(&odd, 5), None);
        assert_eq!(spectre_safe_get(&odd, sign_bit), None);
        assert_eq!(spectre_safe_get(&odd, usize::MAX), None);
    }

    #[test]
    fn secret_buf_redacts_debug_and_zeroizes_on_drop() {
        let mut backing = [0xDE, 0xAD, 0xBE, 0xEF];
        {
            let secret = SecretBuf::new(&mut backing);
            assert_eq!(secret.as_bytes(), &[0xDE, 0xAD, 0xBE, 0xEF]);
            let dbg = format!("{secret:?}");
            let pretty = format!("{secret:#?}");
            assert_eq!(dbg, "SecretBuf([REDACTED])");
            assert_eq!(pretty, "SecretBuf([REDACTED])");
            assert!(!dbg.contains("222")); // 0xDE == 222 لا يجب أن يتسرّب
        }
        assert_eq!(backing, [0u8; 4]);

        let mut empty: [u8; 0] = [];
        {
            let secret = SecretBuf::new(&mut empty);
            assert_eq!(secret.as_bytes(), &[]);
            assert_eq!(format!("{secret:?}"), "SecretBuf([REDACTED])");
        }
    }

    #[test]
    fn cgroup_v2_enforces_limits_prevents_overflow_and_rolls_back_atomically() {
        let mut cg = CgroupV2::new(65_536, 16);
        assert_eq!((cg.mem_max_kb(), cg.pids_max()), (65_536, 16));

        assert_eq!(cg.try_admit(8_192, 4), Ok(()));
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

        // تجاوز سقف الذاكرة: يُرفض دون تغيير أي عدّاد
        assert_eq!(
            cg.try_admit(60_000, 1),
            Err(CgroupError::MemoryLimitExceeded)
        );
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

        // فيضان u64 في الذاكرة: يُرفض بأمان
        assert_eq!(
            cg.try_admit(u64::MAX, 0),
            Err(CgroupError::MemoryLimitExceeded)
        );
        assert_eq!(
            cg.try_admit(u64::MAX - 8_191, 0),
            Err(CgroupError::MemoryLimitExceeded)
        );

        // تراجع ذرّي: الذاكرة صالحة (1024) لكن pids تتجاوز السقف أو تفيض -> لا تتغير الذاكرة!
        assert_eq!(cg.try_admit(1_024, 13), Err(CgroupError::PidsLimitExceeded));
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));
        assert_eq!(
            cg.try_admit(1_024, u32::MAX),
            Err(CgroupError::PidsLimitExceeded)
        );
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

        // الوصول الدقيق إلى الحدّين الأقصيين ينجح، والحجز الصفري ينجح حتى عند الامتلاء
        assert_eq!(cg.try_admit(65_536 - 8_192, 12), Ok(()));
        assert_eq!((cg.mem_used_kb(), cg.pids_used()), (65_536, 16));
        assert_eq!(cg.try_admit(0, 0), Ok(()));
        assert_eq!(cg.try_admit(1, 1), Err(CgroupError::MemoryLimitExceeded));
    }

    #[test]
    fn isolation_policy_validates_baseline_and_seccomp_allowlist() {
        use rl_test_utils::assert_send_sync;
        assert_send_sync::<IsolationPolicy<Unvalidated>>();
        assert_send_sync::<IsolationPolicy<Validated>>();
        assert_eq!(std::mem::size_of::<Unvalidated>(), 0);
        assert_eq!(std::mem::size_of::<Validated>(), 0);

        let unvalidated = IsolationPolicy::hardened_default();
        assert!(
            unvalidated
                .allowed_syscalls()
                .iter()
                .all(|s| matches!(s, Cow::Borrowed(_)))
        );

        let policy = unvalidated
            .validate_baseline()
            .expect("يجب أن تجتاز السياسة الافتراضية المحصّنة فحص خط الأساس");
        assert_eq!(policy.check_syscall("read"), Ok(()));
        assert_eq!(policy.check_syscall("exit_group"), Ok(()));
        assert_eq!(
            policy.check_syscall("ptrace"),
            Err(PolicyViolation::DeniedSyscall(Cow::Borrowed("ptrace")))
        );
        assert_eq!(
            policy.check_syscall("io_uring_setup"),
            Err(PolicyViolation::DeniedSyscall(Cow::Borrowed(
                "io_uring_setup"
            )))
        );

        let no_caps = IsolationPolicy::hardened_default().with_drop_all_caps(false);
        assert_eq!(
            no_caps.validate_baseline(),
            Err(PolicyViolation::CapabilitiesNotDropped)
        );

        let writable = IsolationPolicy::hardened_default().with_read_only_rootfs(false);
        assert_eq!(
            writable.validate_baseline(),
            Err(PolicyViolation::WritableRootfs)
        );

        let unbounded_mem = IsolationPolicy::hardened_default().with_memory_limit_bytes(0);
        assert_eq!(
            unbounded_mem.validate_baseline(),
            Err(PolicyViolation::UnboundedMemory)
        );

        let unbounded_pids = IsolationPolicy::hardened_default().with_pids_limit(0);
        assert_eq!(
            unbounded_pids.validate_baseline(),
            Err(PolicyViolation::UnboundedPids)
        );

        let empty_seccomp =
            IsolationPolicy::hardened_default().with_allowed_syscalls(BTreeSet::new());
        assert_eq!(
            empty_seccomp.validate_baseline(),
            Err(PolicyViolation::EmptySyscallAllowlist)
        );

        // رفض أسماء استدعاءات النظام المشوّهة أو الفارغة أو غير المتوافقة مع [a-z_][a-z0-9_]*
        for bad_name in [
            "",
            "read\0",
            "read\n",
            "READ",
            "../read",
            "0read",
            "read-file",
            "rèad",
        ] {
            let mut set = BTreeSet::new();
            set.insert(Cow::Borrowed(bad_name));
            let policy = IsolationPolicy::hardened_default().with_allowed_syscalls(set);
            assert_eq!(
                policy.validate_baseline(),
                Err(PolicyViolation::InvalidSyscallName(Cow::Borrowed(bad_name)))
            );
        }

        let overlong = "a".repeat(MAX_SYSCALL_NAME_LEN + 1);
        let mut overlong_set = BTreeSet::new();
        overlong_set.insert(Cow::Owned("a".repeat(MAX_SYSCALL_NAME_LEN + 1)));
        assert_eq!(
            IsolationPolicy::hardened_default()
                .with_allowed_syscalls(overlong_set)
                .validate_baseline(),
            Err(PolicyViolation::InvalidSyscallName(Cow::Owned(overlong)))
        );

        let oversized_set: BTreeSet<Cow<'static, str>> = (0..=MAX_ALLOWED_SYSCALLS)
            .map(|i| Cow::Owned(format!("sys_{i}")))
            .collect();
        assert_eq!(
            IsolationPolicy::hardened_default()
                .with_allowed_syscalls(oversized_set)
                .validate_baseline(),
            Err(PolicyViolation::SyscallAllowlistTooLarge {
                actual: MAX_ALLOWED_SYSCALLS + 1,
                max: MAX_ALLOWED_SYSCALLS,
            })
        );

        // الحدّ الدقيق (MAX_ALLOWED_SYSCALLS عنصرًا واسم بطول MAX_SYSCALL_NAME_LEN) يُقبل
        let max_len_name = "a".repeat(MAX_SYSCALL_NAME_LEN);
        let mut exact_set: BTreeSet<Cow<'static, str>> = (0..(MAX_ALLOWED_SYSCALLS - 1))
            .map(|i| Cow::Owned(format!("sys_{i}")))
            .collect();
        exact_set.insert(Cow::Owned("a".repeat(MAX_SYSCALL_NAME_LEN)));
        let exact_validated = IsolationPolicy::hardened_default()
            .with_allowed_syscalls(exact_set)
            .validate_baseline()
            .expect("يجب قبول القائمة عند الحد الأقصى الصالح تمامًا");
        assert_eq!(exact_validated.check_syscall(&max_len_name), Ok(()));
    }

    #[test]
    fn slsa_artifact_typestate_verifies_builder_and_digest_before_deploy() {
        use rl_test_utils::assert_send_sync;
        assert_send_sync::<Artifact<Unverified>>();
        assert_send_sync::<Artifact<ProvenanceVerified>>();

        let att = SlsaAttestation {
            artifact_name: "edge-gw",
            expected_sha256: "e3b0c44298fc1c149afbf4c8996fb924",
            trusted_builder: "github-actions-slsa3",
        };

        let wrong_name = Artifact::new("other-service", "e3b0c44298fc1c149afbf4c8996fb924");
        assert_eq!(
            wrong_name.verify(&att, "github-actions-slsa3").unwrap_err(),
            ProvenanceError::ArtifactNameMismatch
        );

        let bad_builder = Artifact::new("edge-gw", "e3b0c44298fc1c149afbf4c8996fb924");
        assert_eq!(
            bad_builder.verify(&att, "untrusted-ci").unwrap_err(),
            ProvenanceError::UntrustedBuilder
        );

        let empty_builder_att = SlsaAttestation {
            artifact_name: "edge-gw",
            expected_sha256: "e3b0c44298fc1c149afbf4c8996fb924",
            trusted_builder: "",
        };
        let empty_builder_art = Artifact::new("edge-gw", "e3b0c44298fc1c149afbf4c8996fb924");
        assert_eq!(
            empty_builder_art
                .verify(&empty_builder_att, "")
                .unwrap_err(),
            ProvenanceError::UntrustedBuilder
        );

        let bad_digest = Artifact::new("edge-gw", "00000000000000000000000000000000");
        assert_eq!(
            bad_digest.verify(&att, "github-actions-slsa3").unwrap_err(),
            ProvenanceError::DigestMismatch
        );

        let empty_att = SlsaAttestation {
            artifact_name: "edge-gw",
            expected_sha256: "",
            trusted_builder: "github-actions-slsa3",
        };
        let empty_art = Artifact::new("edge-gw", "");
        assert_eq!(
            empty_art
                .verify(&empty_att, "github-actions-slsa3")
                .unwrap_err(),
            ProvenanceError::DigestMismatch
        );

        let raw = Artifact::new("edge-gw", "e3b0c44298fc1c149afbf4c8996fb924");
        let verified = raw
            .verify(&att, "github-actions-slsa3")
            .expect("يجب أن ينجح التحقق عند تطابق اسم الثنائي والباني والبصمة");
        assert_eq!(verified.sha256(), "e3b0c44298fc1c149afbf4c8996fb924");
        assert_eq!(deploy_verified(&verified), "edge-gw");
    }

    #[test]
    fn traceparent_parses_w3c_header_and_propagates_child_span() {
        use rl_test_utils::assert_copy;
        assert_copy::<TraceContext>();
        assert_copy::<TraceparentHeader>();

        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let ctx = parse_traceparent(valid).expect("ترويسة W3C صالحة");
        let copied = ctx;
        assert_eq!(copied, ctx);
        assert_eq!(ctx.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.parent_id(), "00f067aa0ba902b7");
        assert_eq!(ctx.flags(), "01");

        // نشر المقطع الفرعي يحافظ على trace_id و flags ويحدّث parent_id على المكدّس بصفر تخصيص
        let child = ctx
            .child_traceparent("b7ad6b7169203331")
            .expect("مقطع فرعي صالح");
        let copied_child = child;
        assert_eq!(copied_child, child);
        let expected_child = "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01";
        assert_eq!(child, expected_child);
        assert_eq!(child.as_str(), expected_child);
        assert_eq!(child.as_ref(), expected_child);
        assert_eq!(&*child, expected_child);
        assert_eq!(
            ctx.child_traceparent("b7ad6b7169203331").as_deref(),
            Some(expected_child)
        );

        // ترويسة غير مأخوذة كعينة (flags = "00") صالحة وتُحافظ على "00" عند النشر
        let unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
        let unsampled_ctx =
            parse_traceparent(unsampled).expect("ترويسة W3C غير مأخوذة كعينة صالحة");
        assert_eq!(unsampled_ctx.flags(), "00");
        assert_eq!(
            unsampled_ctx
                .child_traceparent("b7ad6b7169203331")
                .as_deref(),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-00")
        );

        // رفض معرّف مقطع فرعي صفري أو بأحرف كبيرة أو غير ست عشرية أو بطول خاطئ
        assert_eq!(ctx.child_traceparent("0000000000000000"), None);
        assert_eq!(ctx.child_traceparent("B7AD6B7169203331"), None);
        assert_eq!(ctx.child_traceparent("b7ad6b716920333g"), None);
        assert_eq!(ctx.child_traceparent("short"), None);

        // حالات مرفوضة وفق W3C Trace Context Level 1
        assert_eq!(parse_traceparent(""), None);
        assert_eq!(
            parse_traceparent(" 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 "),
            None
        );
        assert_eq!(
            parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e473z-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0F"),
            None
        );
        assert_eq!(
            parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
            None
        );
        assert_eq!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\n"),
            None
        );
        assert_eq!(
            parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            None
        );
    }
}
