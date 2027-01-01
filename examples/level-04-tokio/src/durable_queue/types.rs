//! أنواع المجال والأخطاء وإعدادات مجمّع العمّال وتقارير التشغيل للطابور الدائم.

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
                match NonZeroU64::new(raw) {
                    Some(nz) => Some(Self(nz)),
                    None => None,
                }
            }

            /// بناء القيمة مباشرةً من [`NonZeroU64`].
            pub const fn from_non_zero(raw: NonZeroU64) -> Self {
                Self(raw)
            }

            /// استخراج القيمة الرقمية الخام.
            pub const fn get(self) -> u64 {
                self.0.get()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

define_non_zero_u64_id!(
    /// معرّف مهمّة فريد وغير صفري ومكتوب النوع يمنع الخلط الصامت مع [`LeaseToken`] عند وقت الترجمة
    /// ويفعّل تحسين الفجوة (`Niche Optimization`) ليبقى `Option<JobId>` بحجم `u64` واحد (8 بايت).
    JobId
);

define_non_zero_u64_id!(
    /// رمز تسييج (`Fencing Token`) غير صفري لعقد إيجار مهمّة يمنع الخلط الصامت مع [`JobId`]
    /// عند وقت الترجمة ويفعّل تحسين الفجوة (`Option<LeaseToken>` بحجم 8 بايت).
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
    /// بناء مدة غير صفرية من [`Duration`]، أو إرجاع `None` عند [`Duration::ZERO`].
    pub const fn new(duration: Duration) -> Option<Self> {
        if duration.is_zero() {
            None
        } else {
            Some(Self(duration))
        }
    }

    /// بناء مدة غير صفرية من عدد الملي-ثواني، أو إرجاع `None` عند `0`.
    pub const fn from_millis(millis: u64) -> Option<Self> {
        Self::new(Duration::from_millis(millis))
    }

    /// بناء مدة غير صفرية من عدد الثواني، أو إرجاع `None` عند `0`.
    pub const fn from_secs(secs: u64) -> Option<Self> {
        Self::new(Duration::from_secs(secs))
    }

    /// استخراج القيمة الداخلية [`Duration`] المضمونة أنها أكبر من الصفر.
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// السقف الأعلى المسموح به لعدد سجلات WAL قبل الضغط التلقائي.
pub const MAX_COMPACTION_WAL_ENTRIES: usize = 1_000_000;

/// السقف الأعلى المسموح به لحجم ملف WAL بالبايت قبل الضغط التلقائي (128 ميجابايت).
pub const MAX_COMPACTION_WAL_BYTES: u64 = 128 * 1024 * 1024;

/// السقف الأعلى المسموح به لعدد السجلات النهائية المحتفظ بها بعد الضغط.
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
    /// عدد سجلات WAL قبل تشغيل ضغط نقطة تحقّق ذرّية تلقائيًا.
    max_wal_entries: usize,
    /// حجم ملف WAL بالبايت قبل تشغيل ضغط نقطة تحقّق ذرّية تلقائيًا.
    max_wal_bytes: u64,
    /// الحد الأقصى لعدد السجلات النهائية (`Completed` و `DeadLetter`) المحتفظ بها بعد الضغط.
    max_retained_terminal_jobs: usize,
}

impl CompactionPolicy {
    /// ينشئ سياسة ضغط نقاط تحقّق صالحة مع التحقق من عدم كون عتبات WAL صفرية
    /// وعدم تجاوز السقوف العليا ([`MAX_COMPACTION_WAL_ENTRIES`]، [`MAX_COMPACTION_WAL_BYTES`]،
    /// [`MAX_RETAINED_TERMINAL_JOBS_LIMIT`]).
    pub const fn new(
        max_wal_entries: usize,
        max_wal_bytes: u64,
        max_retained_terminal_jobs: usize,
    ) -> Result<Self, CompactionPolicyError> {
        if max_wal_entries == 0 {
            return Err(CompactionPolicyError::ZeroMaxWalEntries);
        }
        if max_wal_entries > MAX_COMPACTION_WAL_ENTRIES {
            return Err(CompactionPolicyError::MaxWalEntriesTooLarge {
                value: max_wal_entries,
                max: MAX_COMPACTION_WAL_ENTRIES,
            });
        }
        if max_wal_bytes == 0 {
            return Err(CompactionPolicyError::ZeroMaxWalBytes);
        }
        if max_wal_bytes > MAX_COMPACTION_WAL_BYTES {
            return Err(CompactionPolicyError::MaxWalBytesTooLarge {
                value: max_wal_bytes,
                max: MAX_COMPACTION_WAL_BYTES,
            });
        }
        if max_retained_terminal_jobs > MAX_RETAINED_TERMINAL_JOBS_LIMIT {
            return Err(CompactionPolicyError::MaxRetainedTerminalJobsTooLarge {
                value: max_retained_terminal_jobs,
                max: MAX_RETAINED_TERMINAL_JOBS_LIMIT,
            });
        }
        Ok(Self {
            max_wal_entries,
            max_wal_bytes,
            max_retained_terminal_jobs,
        })
    }

    /// يعيد عدد سجلات WAL قبل تشغيل الضغط التلقائي.
    pub const fn max_wal_entries(&self) -> usize {
        self.max_wal_entries
    }

    /// يعيد حجم ملف WAL بالبايت قبل تشغيل الضغط التلقائي.
    pub const fn max_wal_bytes(&self) -> u64 {
        self.max_wal_bytes
    }

    /// يعيد الحد الأقصى لعدد السجلات النهائية المحتفظ بها بعد الضغط.
    pub const fn max_retained_terminal_jobs(&self) -> usize {
        self.max_retained_terminal_jobs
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

/// حالة المهمة داخل المخزن الدائم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobStatus {
    /// جاهزة للسحب عند حلول `run_at`.
    Queued,
    /// محجوزة مؤقتًا لعامل محدد حتى `locked_until` مع رمز تسييج `lease_token`.
    Leased {
        owner: Arc<str>,
        lease_token: LeaseToken,
        locked_until: Instant,
    },
    /// اكتمل تنفيذها وتأكيدها بنجاح.
    Completed,
    /// نُقلت إلى طابور الرسائل الميتة (DLQ) بعد استنفاد المحاولات أو خطأ دائم.
    DeadLetter { last_error: Arc<str> },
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
///
/// يفرض نظام الأنواع استهلاك هذا المقبض بالقيمة في انتقال نهائي واحد فقط
/// (`ack_completed` أو `fail_or_dlq` أو `dead_letter` أو `release_lease`)،
/// بينما يقتصر التمديد الدوري (`renew_lease`) على الاستعارة المشتركة `&LeasedJob`.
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

    /// يعيد معرّف المهمة المستأجَرة.
    pub const fn id(&self) -> JobId {
        self.id
    }

    /// يستعير مفتاح عدم التكرار للمهمة.
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    /// يستعير حمولة المهمة.
    pub fn payload(&self) -> &str {
        &self.payload
    }

    /// يعيد رقم المحاولة الحالية (يبدأ من `1`).
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// يعيد الحد الأقصى لعدد المحاولات المسموح بها.
    pub const fn max_attempts(&self) -> NonZeroU32 {
        self.max_attempts
    }

    /// يعيد رمز التسييج الداخلي داخل الحزمة فقط لمنع التزوير أو الانتقالات المزدوجة خارج المخزن.
    pub(crate) const fn lease_token(&self) -> LeaseToken {
        self.lease_token
    }

    /// ينشئ عرضًا للقراءة فقط خاليًا من `lease_token` لتمرير بيانات المهمة إلى معالج العامل
    /// مع بقاء ملكية [`LeasedJob`] الحصرية لدى حلقة العامل للتمديد والإنهاء.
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

/// خطأ تنفيذ مهمة مُصنّف دلاليًا يحدّد مسار المعالجة في مجمّع العمّال دون عقود نصية سحرية.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum JobError {
    /// خطأ مؤقت قابل لإعادة المحاولة مع تراجع أُسّي (`Exponential Backoff`).
    #[error("transient job error: {0}")]
    Transient(String),
    /// خطأ دائم غير قابل للتعافي ينقل المهمة مباشرةً إلى طابور الرسائل الميتة (`DLQ`).
    #[error("permanent job error: {0}")]
    Permanent(String),
    /// إلغاء تعاوني استجابةً لإيقاف المجمّع الآمن (`Graceful Shutdown`) لتحرير عقد الإيجار مبكرًا.
    #[error("job cancelled for graceful shutdown")]
    CancelledForShutdown,
}

/// أخطاء البنية التحتية لمخزن الطابور الدائم (معزولة صراحةً عن أخطاء منطق المعالج [`JobError`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// استنفاد حيّز معرّفات المهام (`JobId` بلغ `u64::MAX`).
    #[error("job id space exhausted (u64::MAX)")]
    JobIdExhausted,
    /// استنفاد حيّز رموز التسييج (`LeaseToken` بلغ `u64::MAX`).
    #[error("lease token space exhausted (u64::MAX)")]
    LeaseTokenExhausted,
    /// استنفاد حيّز أرقام تسلسل سجل الكتابة المسبقة (`wal_seq` بلغ `u64::MAX`).
    #[error("WAL sequence space exhausted (u64::MAX)")]
    WalSequenceExhausted,
    /// تعذّر قراءة ساعة النظام الجدارية بأمان (مثل تراجعها إلى ما قبل حقبة Unix أو تجاوز نطاق `u64` بالملي-ثانية).
    #[error("system wall clock unavailable or out of representable epoch range")]
    ClockUnavailable,
    /// فشل في الحفظ الدائم على القرص (WAL أو نقطة التحقّق قبل `rename`) أو التحقق من سلامة البيانات المستردّة.
    #[error("durable store persistence error: {0}")]
    Persistence(String),
    /// نجح استبدال ملف نقطة التحقّق ذرّيًا (`rename`) وتطابقت الذاكرة معه، لكن فشل `dir.sync_all()`.
    #[error("checkpoint renamed and committed in memory, but parent directory sync failed: {0}")]
    PostRenameDirSync(String),
}

/// حالة صحة ضغط نقاط التحقّق (`Checkpoint Compaction`) للمخزن الدائم.
///
/// تُسجَّل أخطاء الضغط التلقائي اللاحق لتثبيت `WAL` هنا دون إسقاط نتيجة المعاملة الملتزَم بها،
/// مع عتبات تهدئة (`Retry Cooldown`) تمنع تكرار ترميز اللقطة عند كل كتابة لاحقة أثناء العطل،
/// وتُمسح تلقائيًا فور نجاح ضغط لاحق أو استدعاء [`super::DurableJobStore::sync_to_disk`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CompactionHealth {
    /// آخر خطأ وقع أثناء ضغط نقطة التحقّق، أو `None` إذا كان آخر ضغط سليمًا.
    pub last_error: Option<StoreError>,
    /// عدد حالات فشل الضغط المتتالية منذ آخر ضغط ناجح.
    pub consecutive_failures: usize,
    /// عتبة عدد سجلات `WAL` المطلوبة قبل إعادة محاولة الضغط التلقائي بعد فشل سابق (`0` عند السلامة).
    pub next_retry_wal_entries: usize,
    /// عتبة حجم ملف `WAL` بالبايت المطلوبة قبل إعادة محاولة الضغط التلقائي بعد فشل سابق (`0` عند السلامة).
    pub next_retry_wal_bytes: u64,
}

impl CompactionHealth {
    /// يعيد `true` عندما لا يوجد خطأ ضغط معلّق ولم تُسجَّل إخفاقات متتالية.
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
        "heartbeat_interval ({heartbeat_interval:?}) must be strictly less than lease_duration ({lease_duration:?})"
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
    /// بناء إعدادات صالحة لمجمّع العمّال مع فرض:
    /// - `lease_duration > 0` و`heartbeat_interval > 0`،
    /// - `heartbeat_interval < lease_duration` لمنع انتهاء الإيجار قبل أول نبضة قلب،
    /// - `base_backoff <= max_backoff`.
    pub fn try_new(
        worker_id: impl Into<Arc<str>>,
        max_concurrency: NonZeroUsize,
        lease_duration: Duration,
        heartbeat_interval: Duration,
        base_backoff: Duration,
        max_backoff: Duration,
        shutdown_grace: Duration,
    ) -> Result<Self, WorkerPoolConfigError> {
        let lease_duration =
            NonZeroDuration::new(lease_duration).ok_or(WorkerPoolConfigError::ZeroLeaseDuration)?;
        let heartbeat_interval = NonZeroDuration::new(heartbeat_interval)
            .ok_or(WorkerPoolConfigError::ZeroHeartbeatInterval)?;
        if heartbeat_interval >= lease_duration {
            return Err(WorkerPoolConfigError::HeartbeatNotShorterThanLease {
                heartbeat_interval: heartbeat_interval.get(),
                lease_duration: lease_duration.get(),
            });
        }
        if base_backoff > max_backoff {
            return Err(WorkerPoolConfigError::BaseBackoffExceedsMax {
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

    pub fn max_concurrency(&self) -> NonZeroUsize {
        self.max_concurrency
    }

    pub fn lease_duration(&self) -> NonZeroDuration {
        self.lease_duration
    }

    pub fn heartbeat_interval(&self) -> NonZeroDuration {
        self.heartbeat_interval
    }

    pub fn base_backoff(&self) -> Duration {
        self.base_backoff
    }

    pub fn max_backoff(&self) -> Duration {
        self.max_backoff
    }

    pub fn shutdown_grace(&self) -> Duration {
        self.shutdown_grace
    }
}

/// سبب إنهاء حلقة السحب في [`super::run_bounded_worker_pool`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum PoolTermination {
    /// إيقاف آمن استجابةً لإلغاء `CancellationToken` أو إغلاق `Semaphore`.
    #[default]
    GracefulShutdown,
    /// توقّف سحب المهام الجديدة بسبب خطأ في المخزن الدائم أثناء `claim_next`.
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
    /// آخر خطأ مخزن وقع داخل مهمة عاملة منفصلة (دون نسخ خطأ `termination` عند تعثر `claim_next`).
    pub last_task_store_error: Option<StoreError>,
}

impl WorkerRunReport {
    /// استعارة آخر [`StoreError`] مُسجَّل سواء وقع في مهمة عاملة أو أوقف حلقة السحب في `termination`
    /// دون أي نسخ (`clone`) مكرر لخطأ المخزن.
    pub fn last_store_error(&self) -> Option<&StoreError> {
        self.last_task_store_error
            .as_ref()
            .or(match &self.termination {
                PoolTermination::StoreError(err) => Some(err),
                PoolTermination::GracefulShutdown => None,
            })
    }
}
