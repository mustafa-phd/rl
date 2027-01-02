//! أنواع المجال والأخطاء وإعدادات مجمّع العمّال وتقارير التشغيل للطابور الدائم.

use super::checkpoint::{
    MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_JOBS, MAX_WAL_BYTES, SNAPSHOT_HEADER_OVERHEAD_BYTES,
    SNAPSHOT_JOB_FIXED_OVERHEAD_BYTES,
};
use super::wal::{MAX_WAL_FRAME_LEN, WAL_FRAME_CRC_BYTES, WAL_FRAME_LEN_BYTES};
use std::fmt;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

macro_rules! define_non_zero_u64_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(NonZeroU64);

        impl $name {
            /// بناء قيمة غير صفرية من رقم خام، أو إرجاع `None` عند `0`.
            pub const fn new(raw: u64) -> Option<Self> {
                match NonZeroU64::new(raw) { Some(nz) => Some(Self(nz)), None => None }
            }
            /// بناء القيمة مباشرةً من [`NonZeroU64`].
            pub const fn from_non_zero(raw: NonZeroU64) -> Self { Self(raw) }
            /// استخراج القيمة الرقمية الخام.
            pub const fn get(self) -> u64 { self.0.get() }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
        }
    };
}

define_non_zero_u64_id!(
    /// معرّف مهمّة فريد وغير صفري يمنع الخلط مع [`LeaseToken`] (`Option<JobId>` بحجم 8 بايت).
    JobId
);

define_non_zero_u64_id!(
    /// رمز تسييج (`Fencing Token`) غير صفري لعقد إيجار مهمّة (`Option<LeaseToken>` بحجم 8 بايت).
    LeaseToken
);

const _: () = {
    assert!(std::mem::size_of::<Option<JobId>>() == std::mem::size_of::<u64>());
    assert!(std::mem::size_of::<Option<LeaseToken>>() == std::mem::size_of::<u64>());
};

/// مدة زمنية غير صفرية مضمونة عند البناء تمنع تمرير [`Duration::ZERO`] إلى مؤقّتات Tokio
/// مثل `tokio::time::interval_at` (التي تطلق `panic!` على الفترة الصفرية).
///
/// ```
/// use level_04_tokio::durable_queue::NonZeroDuration;
/// use std::time::Duration;
///
/// assert_eq!(NonZeroDuration::new(Duration::ZERO), None);
/// let interval = NonZeroDuration::from_millis(50).expect("50ms is non-zero");
/// assert_eq!(interval.get(), Duration::from_millis(50));
/// ```
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroDuration(Duration);

impl NonZeroDuration {
    /// بناء مدة غير صفرية من [`Duration`]، أو `None` عند [`Duration::ZERO`].
    pub const fn new(duration: Duration) -> Option<Self> {
        if duration.is_zero() {
            None
        } else {
            Some(Self(duration))
        }
    }
    /// بناء مدة غير صفرية من عدد الملي-ثواني، أو `None` عند `0`.
    pub const fn from_millis(millis: u64) -> Option<Self> {
        Self::new(Duration::from_millis(millis))
    }
    /// بناء مدة غير صفرية من عدد الثواني، أو `None` عند `0`.
    pub const fn from_secs(secs: u64) -> Option<Self> {
        Self::new(Duration::from_secs(secs))
    }
    /// استخراج القيمة الداخلية [`Duration`].
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// السقف الأعلى لعدد سجلات WAL، حجم WAL (128 MiB)، وعدد السجلات النهائية المحتفظ بها بعد الضغط.
pub const MAX_COMPACTION_WAL_ENTRIES: usize = 1_000_000;
pub const MAX_COMPACTION_WAL_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_RETAINED_TERMINAL_JOBS_LIMIT: usize = 1_000_000;

/// أخطاء التحقق عند بناء [`CompactionPolicy`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CompactionPolicyError {
    #[error("max_wal_entries must be greater than zero")]
    ZeroMaxWalEntries,
    #[error("max_wal_bytes must be greater than zero")]
    ZeroMaxWalBytes,
    #[error("max_wal_entries ({value}) exceeds maximum allowed ({max})")]
    MaxWalEntriesTooLarge { value: usize, max: usize },
    #[error("max_wal_bytes ({value}) exceeds maximum allowed ({max})")]
    MaxWalBytesTooLarge { value: u64, max: u64 },
    #[error("max_retained_terminal_jobs ({value}) exceeds maximum allowed ({max})")]
    MaxRetainedTerminalJobsTooLarge { value: usize, max: usize },
}

/// سياسة ضغط نقاط التحقّق (`Checkpoint Compaction`) والاحتفاظ المحدود بالسجلات النهائية.
///
/// الحقول خاصة ومحقَّقة عند البناء عبر [`CompactionPolicy::new`] لمنع الحدود الصفرية أو
/// غير المحدودة (`usize::MAX` / `u64::MAX`) التي تعطّل الضغط أو تستنزف الذاكرة:
///
/// ```compile_fail,E0451
/// use level_04_tokio::durable_queue::CompactionPolicy;
///
/// // ❌ خطأ ترجمة E0451: حقول CompactionPolicy خاصة ولا يمكن بناؤها مباشرة دون المرور عبر new
/// let _forged = CompactionPolicy {
///     max_wal_entries: 0,
///     max_wal_bytes: 0,
///     max_retained_terminal_jobs: usize::MAX,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionPolicy {
    max_wal_entries: usize,
    max_wal_bytes: u64,
    max_retained_terminal_jobs: usize,
}

macro_rules! impl_getters {
    ($($vis:vis const fn $name:ident -> $ty:ty;)*) => {
        $($vis const fn $name(&self) -> $ty { self.$name })*
    };
}

impl CompactionPolicy {
    /// ينشئ سياسة ضغط نقاط تحقّق صالحة ضمن السقوف العليا المقرّرة.
    pub const fn new(
        max_wal_entries: usize,
        max_wal_bytes: u64,
        max_retained_terminal_jobs: usize,
    ) -> Result<Self, CompactionPolicyError> {
        use CompactionPolicyError as E;
        let (e, b, t) = (max_wal_entries, max_wal_bytes, max_retained_terminal_jobs);
        match (e, b, t) {
            (0, _, _) => Err(E::ZeroMaxWalEntries),
            (v, _, _) if v > MAX_COMPACTION_WAL_ENTRIES => Err(E::MaxWalEntriesTooLarge {
                value: v,
                max: MAX_COMPACTION_WAL_ENTRIES,
            }),
            (_, 0, _) => Err(E::ZeroMaxWalBytes),
            (_, v, _) if v > MAX_COMPACTION_WAL_BYTES => Err(E::MaxWalBytesTooLarge {
                value: v,
                max: MAX_COMPACTION_WAL_BYTES,
            }),
            (_, _, v) if v > MAX_RETAINED_TERMINAL_JOBS_LIMIT => {
                Err(E::MaxRetainedTerminalJobsTooLarge {
                    value: v,
                    max: MAX_RETAINED_TERMINAL_JOBS_LIMIT,
                })
            }
            _ => Ok(Self {
                max_wal_entries: e,
                max_wal_bytes: b,
                max_retained_terminal_jobs: t,
            }),
        }
    }
    impl_getters! {
        pub const fn max_wal_entries -> usize;
        pub const fn max_wal_bytes -> u64;
        pub const fn max_retained_terminal_jobs -> usize;
    }
}

impl Default for CompactionPolicy {
    fn default() -> Self {
        Self {
            max_wal_entries: 256,
            max_wal_bytes: 256 * 1024,
            max_retained_terminal_jobs: 1_024,
        }
    }
}

/// أخطاء التحقق عند بناء [`AdmissionLimits`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdmissionLimitsError {
    #[error("max_active_jobs must be greater than zero")]
    ZeroMaxActiveJobs,
    #[error("max_key_bytes must be greater than zero")]
    ZeroMaxKeyBytes,
    #[error("max_payload_bytes must be greater than zero")]
    ZeroMaxPayloadBytes,
    #[error("max_total_live_bytes must be greater than zero")]
    ZeroMaxTotalLiveBytes,
    #[error("max_active_jobs ({value}) must be < MAX_SNAPSHOT_JOBS ({max})")]
    ExceedsMaxSnapshotJobs { value: usize, max: usize },
    #[error("worst-case snapshot ({bytes} B) must be < MAX_SNAPSHOT_BYTES ({max})")]
    ExceedsMaxSnapshotBytes { bytes: usize, max: usize },
    #[error("single WAL enqueue frame ({bytes} B) exceeds recovery ceiling ({max})")]
    ExceedsMaxWalFrame { bytes: usize, max: usize },
}

pub(super) const WAL_ENQUEUE_BODY_FIXED_BYTES: usize = 46;

/// حدود القبول الموحّدة على `enqueue` والمشتقّة أدنى من سقوف الاسترداد (`MAX_SNAPSHOT_*` و`MAX_WAL_BYTES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionLimits {
    max_active_jobs: usize,
    max_key_bytes: usize,
    max_payload_bytes: usize,
    max_total_live_bytes: usize,
}

const DEFAULT_ADMISSION_LIMITS: AdmissionLimits =
    match AdmissionLimits::new(100_000, 1_024, 1024 * 1024, 32 * 1024 * 1024) {
        Ok(limits) => limits,
        Err(_) => panic!("default AdmissionLimits must satisfy recovery bounds"),
    };

impl AdmissionLimits {
    /// بناء حدود قبول محقَّقة تضمن بقاء كل حالة مقبولة أدنى من سقوف نقطة التحقّق وسجل `WAL`.
    pub const fn new(
        max_active_jobs: usize,
        max_key_bytes: usize,
        max_payload_bytes: usize,
        max_total_live_bytes: usize,
    ) -> Result<Self, AdmissionLimitsError> {
        use AdmissionLimitsError as E;
        let worst_snap = SNAPSHOT_HEADER_OVERHEAD_BYTES.saturating_add(max_total_live_bytes);
        let wal_body = WAL_ENQUEUE_BODY_FIXED_BYTES
            .saturating_add(max_key_bytes)
            .saturating_add(max_payload_bytes);
        let wal_frame = wal_body
            .saturating_add(WAL_FRAME_LEN_BYTES)
            .saturating_add(WAL_FRAME_CRC_BYTES);
        match (
            max_active_jobs,
            max_key_bytes,
            max_payload_bytes,
            max_total_live_bytes,
        ) {
            (0, _, _, _) => Err(E::ZeroMaxActiveJobs),
            (_, 0, _, _) => Err(E::ZeroMaxKeyBytes),
            (_, _, 0, _) => Err(E::ZeroMaxPayloadBytes),
            (_, _, _, 0) => Err(E::ZeroMaxTotalLiveBytes),
            (value, _, _, _) if value >= MAX_SNAPSHOT_JOBS => Err(E::ExceedsMaxSnapshotJobs {
                value,
                max: MAX_SNAPSHOT_JOBS,
            }),
            _ if worst_snap >= MAX_SNAPSHOT_BYTES => Err(E::ExceedsMaxSnapshotBytes {
                bytes: worst_snap,
                max: MAX_SNAPSHOT_BYTES,
            }),
            _ if wal_body > MAX_WAL_FRAME_LEN || (wal_frame as u64) >= MAX_WAL_BYTES => {
                Err(E::ExceedsMaxWalFrame {
                    bytes: wal_body,
                    max: MAX_WAL_FRAME_LEN,
                })
            }
            _ => Ok(Self {
                max_active_jobs,
                max_key_bytes,
                max_payload_bytes,
                max_total_live_bytes,
            }),
        }
    }

    impl_getters! {
        pub const fn max_active_jobs -> usize;
        pub const fn max_key_bytes -> usize;
        pub const fn max_payload_bytes -> usize;
        pub const fn max_total_live_bytes -> usize;
    }

    pub const fn serialized_enqueue_bytes(key_len: usize, payload_len: usize) -> usize {
        SNAPSHOT_JOB_FIXED_OVERHEAD_BYTES
            .saturating_add(key_len)
            .saturating_add(payload_len)
    }

    pub const fn wal_enqueue_frame_bytes(key_len: usize, payload_len: usize) -> u64 {
        (WAL_FRAME_LEN_BYTES + WAL_ENQUEUE_BODY_FIXED_BYTES + WAL_FRAME_CRC_BYTES)
            .saturating_add(key_len)
            .saturating_add(payload_len) as u64
    }
}

impl Default for AdmissionLimits {
    fn default() -> Self {
        DEFAULT_ADMISSION_LIMITS
    }
}

/// حالة المهمة داخل المخزن الدائم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobStatus {
    Queued,
    Leased {
        owner: Arc<str>,
        lease_token: LeaseToken,
        locked_until: Instant,
    },
    Completed,
    DeadLetter {
        last_error: Arc<str>,
    },
}

/// سجل مهمة واحدة في المخزن الدائم.
#[derive(Debug, Clone)]
pub struct JobRecord {
    pub id: JobId,
    pub idempotency_key: Arc<str>,
    pub payload: Arc<str>,
    pub status: JobStatus,
    pub attempts: u32,
    pub max_attempts: NonZeroU32,
    pub run_at: Instant,
}

/// عقد إيجار مهمة أفيني غير قابل للاستنساخ مُسلَّم لعامل واحد.
#[derive(Debug, PartialEq, Eq)]
pub struct LeasedJob {
    id: JobId,
    idempotency_key: Arc<str>,
    payload: Arc<str>,
    lease_token: LeaseToken,
    attempt: u32,
    max_attempts: NonZeroU32,
}

impl LeasedJob {
    pub(super) fn new(
        id: JobId,
        idempotency_key: Arc<str>,
        payload: Arc<str>,
        lease_token: LeaseToken,
        attempt: u32,
        max_attempts: NonZeroU32,
    ) -> Self {
        Self {
            id,
            idempotency_key,
            payload,
            lease_token,
            attempt,
            max_attempts,
        }
    }
    impl_getters! {
        pub const fn id -> JobId;
        pub const fn attempt -> u32;
        pub const fn max_attempts -> NonZeroU32;
        pub(crate) const fn lease_token -> LeaseToken;
    }
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }
    pub fn payload(&self) -> &str {
        &self.payload
    }
    /// ينشئ عرضًا للقراءة فقط خاليًا من `lease_token` لتمريره إلى معالج العامل.
    pub fn delivery(&self) -> JobDelivery {
        JobDelivery {
            id: self.id,
            idempotency_key: Arc::clone(&self.idempotency_key),
            payload: Arc::clone(&self.payload),
            attempt: self.attempt,
            max_attempts: self.max_attempts,
        }
    }
}

/// بيانات توصيل المهمة للقراءة فقط المُمرَّرة إلى معالج مجمّع العمّال دون رمز التسييج (`LeaseToken`)،
/// فلا يستطيع المعالج استدعاء انتقالات المخزن النهائية مباشرةً.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobDelivery {
    pub id: JobId,
    pub idempotency_key: Arc<str>,
    pub payload: Arc<str>,
    pub attempt: u32,
    pub max_attempts: NonZeroU32,
}

/// نتيجة محاولة إدراج مهمة بمفتاح عدم تكرار.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Enqueued(JobId),
    Duplicate(JobId),
}

/// نتيجة تسجيل فشل محاولة تنفيذ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOutcome {
    Rescheduled,
    MovedToDlq,
    StaleLeaseIgnored,
}

/// نتيجة نقل مهمة مباشرةً إلى طابور الرسائل الميتة (`DLQ`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadLetterOutcome {
    MovedToDlq,
    StaleLeaseIgnored,
}

/// خطأ تنفيذ مهمة مُصنّف دلاليًا يحدّد مسار المعالجة في مجمّع العمّال.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JobError {
    #[error("transient job error: {0}")]
    Transient(String),
    #[error("permanent job error: {0}")]
    Permanent(String),
    #[error("job cancelled for graceful shutdown")]
    CancelledForShutdown,
}

/// أخطاء البنية التحتية لمخزن الطابور الدائم (معزولة صراحةً عن [`JobError`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    #[error("job id space exhausted (u64::MAX)")]
    JobIdExhausted,
    #[error("lease token space exhausted (u64::MAX)")]
    LeaseTokenExhausted,
    #[error("WAL sequence space exhausted (u64::MAX)")]
    WalSequenceExhausted,
    #[error("system wall clock unavailable or out of representable epoch range")]
    ClockUnavailable,
    #[error("durable store persistence error: {0}")]
    Persistence(String),
    #[error("checkpoint renamed and committed in memory, but parent directory sync failed: {0}")]
    PostRenameDirSync(String),
    #[error("active job queue is full ({active_jobs}/{max_active_jobs})")]
    QueueFull {
        active_jobs: usize,
        max_active_jobs: usize,
    },
    #[error("idempotency key length ({len} bytes) exceeds max_key_bytes ({max})")]
    KeyTooLarge { len: usize, max: usize },
    #[error("payload length ({len} bytes) exceeds max_payload_bytes ({max})")]
    PayloadTooLarge { len: usize, max: usize },
    #[error(
        "live bytes ({current_bytes} + {entry_bytes}) exceed max_total_live_bytes ({max_bytes})"
    )]
    LiveByteBudgetExceeded {
        current_bytes: usize,
        entry_bytes: usize,
        max_bytes: usize,
    },
    #[error("durable store internal lock poisoned")]
    StatePoisoned,
}

/// حالة صحة ضغط نقاط التحقّق (`Checkpoint Compaction`) للمخزن الدائم.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CompactionHealth {
    pub last_error: Option<StoreError>,
    pub consecutive_failures: usize,
    pub next_retry_wal_entries: usize,
    pub next_retry_wal_bytes: u64,
}

impl CompactionHealth {
    pub const fn is_healthy(&self) -> bool {
        self.last_error.is_none() && self.consecutive_failures == 0
    }
}

/// أخطاء التحقق عند بناء [`WorkerPoolConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WorkerPoolConfigError {
    #[error("lease_duration must be greater than zero")]
    ZeroLeaseDuration,
    #[error("heartbeat_interval must be greater than zero")]
    ZeroHeartbeatInterval,
    #[error(
        "heartbeat_interval ({heartbeat_interval:?}) must be < lease_duration ({lease_duration:?})"
    )]
    HeartbeatNotShorterThanLease {
        heartbeat_interval: Duration,
        lease_duration: Duration,
    },
    #[error("base_backoff ({base_backoff:?}) must be <= max_backoff ({max_backoff:?})")]
    BaseBackoffExceedsMax {
        base_backoff: Duration,
        max_backoff: Duration,
    },
}

/// إعدادات مجمّع العمّال المحدود للطابور الدائم بحقول مغلّفة وثوابت مُحقَّقة عند البناء.
#[derive(Debug, Clone)]
pub struct WorkerPoolConfig {
    worker_id: Arc<str>,
    max_concurrency: NonZeroUsize,
    lease_duration: NonZeroDuration,
    heartbeat_interval: NonZeroDuration,
    base_backoff: Duration,
    max_backoff: Duration,
    shutdown_grace: Duration,
}

impl WorkerPoolConfig {
    /// بناء إعدادات صالحة لمجمّع العمّال مع فرض `0 < heartbeat_interval < lease_duration` و`base_backoff <= max_backoff`.
    pub fn try_new(
        worker_id: impl Into<Arc<str>>,
        max_concurrency: NonZeroUsize,
        lease_duration: Duration,
        heartbeat_interval: Duration,
        base_backoff: Duration,
        max_backoff: Duration,
        shutdown_grace: Duration,
    ) -> Result<Self, WorkerPoolConfigError> {
        use WorkerPoolConfigError as E;
        let lease_duration = NonZeroDuration::new(lease_duration).ok_or(E::ZeroLeaseDuration)?;
        let heartbeat_interval =
            NonZeroDuration::new(heartbeat_interval).ok_or(E::ZeroHeartbeatInterval)?;
        if heartbeat_interval >= lease_duration {
            return Err(E::HeartbeatNotShorterThanLease {
                heartbeat_interval: heartbeat_interval.get(),
                lease_duration: lease_duration.get(),
            });
        }
        if base_backoff > max_backoff {
            return Err(E::BaseBackoffExceedsMax {
                base_backoff,
                max_backoff,
            });
        }
        Ok(Self {
            worker_id: worker_id.into(),
            max_concurrency,
            lease_duration,
            heartbeat_interval,
            base_backoff,
            max_backoff,
            shutdown_grace,
        })
    }
    pub fn worker_id(&self) -> &Arc<str> {
        &self.worker_id
    }
    impl_getters! {
        pub const fn max_concurrency -> NonZeroUsize;
        pub const fn lease_duration -> NonZeroDuration;
        pub const fn heartbeat_interval -> NonZeroDuration;
        pub const fn base_backoff -> Duration;
        pub const fn max_backoff -> Duration;
        pub const fn shutdown_grace -> Duration;
    }
}

/// سبب إنهاء حلقة السحب في [`super::run_bounded_worker_pool`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum PoolTermination {
    #[default]
    GracefulShutdown,
    StoreError(StoreError),
}

/// نتيجة تشغيل مجمّع العمّال حتى الإيقاف الآمن أو توقّف المخزن.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WorkerRunReport {
    pub completed: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub released_on_shutdown: usize,
    pub fenced_stale_lease: usize,
    pub store_errors: usize,
    pub panicked: usize,
    pub aborted: usize,
    pub termination: PoolTermination,
    pub last_task_store_error: Option<StoreError>,
}

impl WorkerRunReport {
    /// استعارة آخر [`StoreError`] مُسجَّل دون نسخ (`clone`).
    pub fn last_store_error(&self) -> Option<&StoreError> {
        self.last_task_store_error
            .as_ref()
            .or(match &self.termination {
                PoolTermination::StoreError(err) => Some(err),
                PoolTermination::GracefulShutdown => None,
            })
    }
}
