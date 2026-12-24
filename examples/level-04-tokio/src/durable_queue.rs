//! آلة حالة لطابور مهام دائم (`Durable Job Queue`) + مجمّع عمّال محدود (`BoundedQueueWorker`).
//!
//! يمثّل هذا الوحدة المعمارية الإنتاجية لطوابير المهام المدعومة بقاعدة بيانات (مثل PostgreSQL
//! `FOR UPDATE SKIP LOCKED` أو SQLite/`libsql` مع `BEGIN IMMEDIATE`):
//! - **عدم التكرار (`Idempotency Keys`)**: فهرس فريد يمنع إدراج نفس المهمة مرتين.
//! - **التسليم مرة واحدة على الأقل + عقود الإيجار (`Leases` / `locked_until`)**: استرداد المهام
//!   إذا انهار العامل (`SIGKILL`/`OOMKill`)، مع **رمز تسييج (`lease_token`)** يرفض أي `ACK` متأخر
//!   من عامل قديم (Zombie Worker).
//! - **تمديد الإيجار الدوري (`Heartbeat Renewal`)**: يحمي المهام البطيئة المشروعة من الاسترداد المبكر.
//! - **تراجع أُسّي مع تشتيت كامل (`Exponential Backoff + Full Jitter`)** و**طابور الرسائل الميتة (`DLQ`)**
//!   بعد استنفاد `max_attempts`.
//! - **مجمّع عمّال محدود وإيقاف آمن (`Semaphore` + `JoinSet` + `CancellationToken`)**: إيقاف سحب
//!   عقود جديدة عند `SIGTERM` وتصريف المهام الجارية أو تحرير عقودها صراحةً دون فقدان صامت.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

/// معرّف مهمّة فريد ومكتوب النوع يمنع الخلط الصامت مع [`LeaseToken`] عند وقت الترجمة.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobId(u64);

impl JobId {
    /// بناء معرّف مهمّة من قيمة رقمية خام.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// استخراج القيمة الرقمية الخام لمعرّف المهمّة.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// رمز تسييج (`Fencing Token`) لعقد إيجار مهمّة يمنع الخلط الصامت مع [`JobId`] عند وقت الترجمة.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseToken(u64);

impl LeaseToken {
    /// بناء رمز تسييج من قيمة رقمية خام.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// استخراج القيمة الرقمية الخام لرمز التسييج.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for LeaseToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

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
    DeadLetter { last_error: String },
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

/// عقد إيجار مهمة مُسلَّمة لعامل واحد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeasedJob {
    pub id: JobId,
    pub idempotency_key: Arc<str>,
    pub payload: Arc<str>,
    pub lease_token: LeaseToken,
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

#[derive(Default)]
struct StoreInner {
    next_id: u64,
    next_lease_token: u64,
    queued_index: BTreeSet<(Instant, JobId)>,
    leased_index: BTreeSet<(Instant, JobId)>,
    jobs: HashMap<JobId, JobRecord>,
    by_idempotency_key: HashMap<Arc<str>, JobId>,
}

/// مخزن طابور دائم داخل الذاكرة يحاكي دلالات ACID والقيود الفريدة (`UNIQUE`) وعقود الإيجار (`SKIP LOCKED`).
#[derive(Clone, Default)]
pub struct DurableJobStore {
    inner: Arc<Mutex<StoreInner>>,
    notify: Arc<Notify>,
    #[cfg(test)]
    completion_notify: Arc<Notify>,
}

impl DurableJobStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// إدراج مهمة جديدة مع فرض فهرس فريد على `idempotency_key` (كالكتابة داخل نفس معاملة Outbox).
    ///
    /// يتحقّق من التكرار تحت القفل عبر `idempotency_key.as_ref()` قبل تحويل `idempotency_key`
    /// أو `payload` إلى `Arc<str>` لتفادي أي تخصيص كومة على الإدراجات المكررة.
    pub fn enqueue(
        &self,
        idempotency_key: impl AsRef<str> + Into<Arc<str>>,
        payload: impl Into<Arc<str>>,
        max_attempts: NonZeroU32,
        now: Instant,
    ) -> EnqueueOutcome {
        let id = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);

            if let Some(&existing_id) = inner.by_idempotency_key.get(idempotency_key.as_ref()) {
                return EnqueueOutcome::Duplicate(existing_id);
            }

            let key: Arc<str> = idempotency_key.into();
            let payload: Arc<str> = payload.into();
            inner.next_id += 1;
            let id = JobId::new(inner.next_id);
            let record = JobRecord {
                id,
                idempotency_key: Arc::clone(&key),
                payload,
                status: JobStatus::Queued,
                attempts: 0,
                max_attempts,
                run_at: now,
            };
            inner.by_idempotency_key.insert(key, id);
            inner.jobs.insert(id, record);
            inner.queued_index.insert((now, id));
            id
        };
        self.notify.notify_one();
        EnqueueOutcome::Enqueued(id)
    }

    /// سحب ذرّي للمهمة التالية الجاهزة (`Queued` مع `run_at <= now` أو `Leased` منتهي الإيجار `locked_until <= now`
    /// بشرط `attempts < max_attempts`؛ أمّا العقود المنتهية التي استنفدت محاولاتها فتنتقل مباشرةً إلى `DeadLetter`).
    ///
    /// يعمل بزمن `O(log M)` فوق الفهارس النشطة فقط (`queued_index` و`leased_index`) دون مسح السجلات المكتملة أو الميتة.
    pub fn claim_next(
        &self,
        worker_id: impl Into<Arc<str>>,
        lease_duration: Duration,
        now: Instant,
    ) -> Option<LeasedJob> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut candidate_id = None;

        // 1) فحص العقود النشطة المنتهية أولًا (تُسترد أو تُنقل نهائيًا إلى DLQ وتُزال من الفهرس النشط)
        while let Some(&(locked_until, id)) = inner.leased_index.first() {
            if locked_until > now {
                break;
            }
            inner.leased_index.pop_first();
            let Some(job) = inner.jobs.get_mut(&id) else {
                continue;
            };
            if job.attempts >= job.max_attempts.get() {
                job.status = JobStatus::DeadLetter {
                    last_error: format!(
                        "lease expired after exhausting max_attempts ({})",
                        job.max_attempts
                    ),
                };
            } else {
                candidate_id = Some(id);
                break;
            }
        }

        // 2) إذا لم يوجد عقد منتهٍ قابل للاسترداد، نسحب أقرب مهمة جاهزة من الفهرس النشط للطابور
        if candidate_id.is_none()
            && let Some(&(run_at, id)) = inner.queued_index.first()
            && run_at <= now
        {
            inner.queued_index.pop_first();
            candidate_id = Some(id);
        }

        let candidate_id = candidate_id?;
        inner.next_lease_token += 1;
        let lease_token = LeaseToken::new(inner.next_lease_token);
        let locked_until = now + lease_duration;
        let leased_job = {
            let job = inner.jobs.get_mut(&candidate_id)?;
            job.attempts += 1;
            job.status = JobStatus::Leased {
                owner: worker_id.into(),
                lease_token,
                locked_until,
            };
            LeasedJob {
                id: job.id,
                idempotency_key: Arc::clone(&job.idempotency_key),
                payload: Arc::clone(&job.payload),
                lease_token,
                attempt: job.attempts,
                max_attempts: job.max_attempts,
            }
        };
        inner.leased_index.insert((locked_until, candidate_id));

        Some(leased_job)
    }

    /// تمديد إيجار مهمة جارية (`Heartbeat`) بشرط تطابق رمز التسييج `lease_token`.
    pub fn renew_lease(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        lease_duration: Duration,
        now: Instant,
    ) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let new_locked_until = now + lease_duration;
        let old_locked_until = {
            let Some(job) = inner.jobs.get_mut(&job_id) else {
                return false;
            };
            match &mut job.status {
                JobStatus::Leased {
                    lease_token: active_token,
                    locked_until,
                    ..
                } if *active_token == lease_token => {
                    let old = *locked_until;
                    *locked_until = new_locked_until;
                    old
                }
                _ => return false,
            }
        };
        inner.leased_index.remove(&(old_locked_until, job_id));
        inner.leased_index.insert((new_locked_until, job_id));
        true
    }

    /// تأكيد اكتمال المهمة بعد حفظ الأثر الجانبي (`ACK after commit`) مع تسييج `lease_token`.
    ///
    /// يرفض المترجم تبديل المعاملَين `(lease_token, job_id)` عند وقت الترجمة بفضل نوعَي
    /// [`JobId`] و[`LeaseToken`]:
    ///
    /// ```compile_fail,E0308
    /// use level_04_tokio::durable_queue::DurableJobStore;
    /// use std::num::NonZeroU32;
    /// use std::time::{Duration, Instant};
    ///
    /// let store = DurableJobStore::new();
    /// let now = Instant::now();
    /// store.enqueue("k", "p", const { NonZeroU32::new(1).unwrap() }, now);
    /// let leased = store.claim_next("w", Duration::from_secs(5), now).unwrap();
    /// let _ = store.ack_completed(leased.lease_token, leased.id);
    /// ```
    pub fn ack_completed(&self, job_id: JobId, lease_token: LeaseToken) -> bool {
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let old_locked_until = {
                let Some(job) = inner.jobs.get_mut(&job_id) else {
                    return false;
                };
                match &job.status {
                    JobStatus::Leased {
                        lease_token: active_token,
                        locked_until,
                        ..
                    } if *active_token == lease_token => {
                        let old = *locked_until;
                        job.status = JobStatus::Completed;
                        old
                    }
                    _ => return false,
                }
            };
            inner.leased_index.remove(&(old_locked_until, job_id));
        }
        #[cfg(test)]
        self.completion_notify.notify_waiters();
        true
    }

    /// تسجيل فشل محاولة: إعادة الجدولة بتراجع أُسّي أو النقل إلى DLQ عند بلوغ `max_attempts`.
    pub fn fail_or_dlq(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        error_msg: impl Into<String>,
        backoff_delay: Duration,
        now: Instant,
    ) -> FailOutcome {
        let outcome = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let old_locked_until = {
                let Some(job) = inner.jobs.get(&job_id) else {
                    return FailOutcome::StaleLeaseIgnored;
                };
                match &job.status {
                    JobStatus::Leased {
                        lease_token: active_token,
                        locked_until,
                        ..
                    } if *active_token == lease_token => *locked_until,
                    _ => return FailOutcome::StaleLeaseIgnored,
                }
            };
            inner.leased_index.remove(&(old_locked_until, job_id));

            let Some(job) = inner.jobs.get_mut(&job_id) else {
                return FailOutcome::StaleLeaseIgnored;
            };
            if job.attempts >= job.max_attempts.get() {
                job.status = JobStatus::DeadLetter {
                    last_error: error_msg.into(),
                };
                FailOutcome::MovedToDlq
            } else {
                let run_at = now + backoff_delay;
                job.status = JobStatus::Queued;
                job.run_at = run_at;
                inner.queued_index.insert((run_at, job_id));
                FailOutcome::Rescheduled
            }
        };
        self.notify.notify_one();
        outcome
    }

    /// نقل فوري لمهمة إلى طابور الرسائل الميتة (`DLQ`) عند خطأ دائم دون استهلاك المحاولات المتبقية،
    /// مع فرض تسييج `lease_token`.
    pub fn dead_letter(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        error_msg: impl Into<String>,
    ) -> DeadLetterOutcome {
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let old_locked_until = {
                let Some(job) = inner.jobs.get_mut(&job_id) else {
                    return DeadLetterOutcome::StaleLeaseIgnored;
                };
                match &job.status {
                    JobStatus::Leased {
                        lease_token: active_token,
                        locked_until,
                        ..
                    } if *active_token == lease_token => {
                        let old = *locked_until;
                        job.status = JobStatus::DeadLetter {
                            last_error: error_msg.into(),
                        };
                        old
                    }
                    _ => return DeadLetterOutcome::StaleLeaseIgnored,
                }
            };
            inner.leased_index.remove(&(old_locked_until, job_id));
        }
        self.notify.notify_one();
        DeadLetterOutcome::MovedToDlq
    }

    /// تحرير مبكر لعقد الإيجار عند الإيقاف الآمن (`Graceful Shutdown`) دون احتساب محاولة فاشلة جديدة.
    pub fn release_lease(&self, job_id: JobId, lease_token: LeaseToken, now: Instant) -> bool {
        let released = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let old_locked_until = {
                let Some(job) = inner.jobs.get_mut(&job_id) else {
                    return false;
                };
                match &job.status {
                    JobStatus::Leased {
                        lease_token: active_token,
                        locked_until,
                        ..
                    } if *active_token == lease_token => {
                        let old = *locked_until;
                        job.attempts = job.attempts.saturating_sub(1);
                        job.status = JobStatus::Queued;
                        job.run_at = now;
                        old
                    }
                    _ => return false,
                }
            };
            inner.leased_index.remove(&(old_locked_until, job_id));
            inner.queued_index.insert((now, job_id));
            true
        };
        if released {
            self.notify.notify_one();
        }
        released
    }

    /// أقرب موعد استحقاق في الفهارس النشطة (`run_at` لمهمة مجدولة أو `locked_until` لعقد نشط).
    /// يعيد `None` عند فراغ الطابور النشط لتمكين العامل الخامل من الانتظار الصامت عبر `Notify`.
    pub fn next_wake_deadline(&self) -> Option<Instant> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let next_queued = inner.queued_index.first().map(|&(t, _)| t);
        let next_leased = inner.leased_index.first().map(|&(t, _)| t);
        match (next_queued, next_leased) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// مستقبل إشعار يُوقِظ العامل فورًا عند إدراج أو تحرير أو إعادة جدولة مهمة.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    /// قراءة لقطة من سجل مهمة لأغراض الفحص والاختبار.
    pub fn get_job(&self, job_id: JobId) -> Option<JobRecord> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.jobs.get(&job_id).cloned()
    }

    #[cfg(test)]
    async fn wait_for_completed(&self, job_id: JobId, timeout: Duration) {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.completion_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if matches!(
                    self.get_job(job_id).map(|job| job.status),
                    Some(JobStatus::Completed)
                ) {
                    return;
                }
                notified.await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("job {job_id} was not acknowledged as Completed within {timeout:?}")
        });
    }
}

/// حساب التراجع الأُسّي مع التشتيت الكامل (`Exponential Backoff + Full Jitter`):
/// `delay = jitter_fraction * min(cap, base * 2^(attempt - 1))`.
pub fn full_jitter_backoff(
    base: Duration,
    cap: Duration,
    attempt: u32,
    jitter_seed: u64,
) -> Duration {
    let shift = attempt.saturating_sub(1).min(20);
    let factor = 1u32 << shift;
    let max_delay = base.saturating_mul(factor).min(cap);
    let max_millis = u64::try_from(max_delay.as_millis()).unwrap_or(u64::MAX);
    if max_millis == 0 {
        return Duration::ZERO;
    }
    // خلط حتمي خفيف (SplitMix64 خطوة واحدة) لتوزيع التشتيت في النطاق [0, max_millis]
    let mixed = jitter_seed
        .wrapping_add(0x9E37_79B9_7F4A_7C15)
        .wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mixed = mixed ^ (mixed >> 31);
    let jitter_ms = u64::try_from(u128::from(mixed) % (u128::from(max_millis) + 1))
        .expect("remainder modulo u128::from(max_millis) + 1 always fits in u64");
    Duration::from_millis(jitter_ms)
}

/// إعدادات مجمّع العمّال المحدود للطابور الدائم.
#[derive(Debug, Clone)]
pub struct WorkerPoolConfig {
    pub worker_id: Arc<str>,
    pub max_concurrency: NonZeroUsize,
    pub lease_duration: Duration,
    pub heartbeat_interval: NonZeroDuration,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub shutdown_grace: Duration,
}

/// نتيجة تشغيل مجمّع العمّال حتى الإيقاف الآمن.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WorkerRunReport {
    pub completed: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub released_on_shutdown: usize,
    pub fenced_stale_lease: usize,
}

#[derive(Debug, Clone, Copy)]
enum TaskOutcome {
    Completed,
    Retried,
    DeadLettered,
    ReleasedOnShutdown,
    FencedStaleLease,
}

struct PoolContext<H> {
    store: DurableJobStore,
    handler: H,
    cancel: CancellationToken,
    config: WorkerPoolConfig,
}

/// تشغيل مجمّع عمّال محدود (`Arc<Semaphore>` + `JoinSet` + `CancellationToken`) فوق `DurableJobStore`.
///
/// يضمن:
/// 1. عدم سحب أي عقد إيجار قبل حيازة تصريح `OwnedSemaphorePermit` (لا تراكم عقود بلا عمّال).
/// 2. تمديد إيجار المهمة دوريًا (`heartbeat_interval`) داخل نفس مهمة `JoinSet` عبر `tokio::select!`
///    المهيكل دون مهام خلفية منفصلة، فيتوقف تلقائيًا عند الاكتمال أو الإلغاء أو `panic`.
/// 3. تصنيف أخطاء المعالج صراحةً عبر [`JobError`]، وعند تفعيل `cancel` (`SIGTERM`): التوقف فورًا
///    عن سحب عقود جديدة وانتظار المهام الجارية ضمن `shutdown_grace` أو تحرير عقودها صراحةً.
pub async fn run_bounded_worker_pool<H, Fut>(
    store: DurableJobStore,
    config: WorkerPoolConfig,
    cancel: CancellationToken,
    handler: H,
) -> WorkerRunReport
where
    H: Fn(LeasedJob, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(config.max_concurrency.get()));
    let ctx = Arc::new(PoolContext {
        store,
        handler,
        cancel,
        config,
    });
    let mut join_set: JoinSet<TaskOutcome> = JoinSet::new();
    let mut report = WorkerRunReport::default();

    // المرحلة 1: حلقة السحب المقيّدة بتصاريح Semaphore وإشارة الإيقاف
    loop {
        // حصد أي مهام مكتملة حتى لا ينمو JoinSet بلا حدود
        while let Some(joined) = join_set.try_join_next() {
            if let Ok(outcome) = joined {
                record_outcome(&mut report, outcome);
            }
        }

        let permit = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => break,
            acquired = Arc::clone(&semaphore).acquire_owned() => match acquired {
                Ok(p) => p,
                Err(_) => break,
            },
        };

        // تسجيل الاهتمام بالإشعار قبل فحص المخزن لمنع أي فقدان للإيقاظ (Lost Wakeup)
        let notified = ctx.store.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let Some(job) = ctx.store.claim_next(
            Arc::clone(&ctx.config.worker_id),
            ctx.config.lease_duration,
            Instant::now(),
        ) else {
            // لا توجد مهام جاهزة الآن: نحرّر التصريح فورًا وننتظر Notify أو أقرب موعد استحقاق دون polling ثابت
            drop(permit);
            match ctx.store.next_wake_deadline() {
                Some(deadline) => {
                    let wake_at = tokio::time::Instant::from_std(deadline);
                    tokio::select! {
                        biased;
                        _ = ctx.cancel.cancelled() => break,
                        _ = &mut notified => continue,
                        _ = tokio::time::sleep_until(wake_at) => continue,
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = ctx.cancel.cancelled() => break,
                        _ = &mut notified => continue,
                    }
                }
            }
        };

        let ctx = Arc::clone(&ctx);

        join_set.spawn(async move {
            let _permit = permit; // يتحرر تلقائيًا عند اكتمال المهمة أو إلغائها
            let job_id = job.id;
            let lease_token = job.lease_token;
            let attempt = job.attempt;
            let job_cancel = ctx.cancel.child_token();

            // تمديد الإيجار المضمّن (Structured Inline Heartbeat) داخل نفس مهمة JoinSet دون مهام منفصلة
            let handler_fut = (ctx.handler)(job, job_cancel.clone());
            tokio::pin!(handler_fut);

            let hb_interval = ctx.config.heartbeat_interval.get();
            let mut heartbeat =
                tokio::time::interval_at(tokio::time::Instant::now() + hb_interval, hb_interval);
            heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

            let mut lease_lost = false;
            let result = loop {
                tokio::select! {
                    biased;
                    res = &mut handler_fut => break res,
                    _ = heartbeat.tick(), if !lease_lost => {
                        if !ctx.store.renew_lease(
                            job_id,
                            lease_token,
                            ctx.config.lease_duration,
                            Instant::now(),
                        ) {
                            // فقدان الإيجار يُلغي الرمز الفرعي لهذه المهمة فقط دون التأثير في المهام الشقيقة
                            lease_lost = true;
                            job_cancel.cancel();
                        }
                    }
                }
            };

            match result {
                Ok(()) => {
                    if ctx.store.ack_completed(job_id, lease_token) {
                        TaskOutcome::Completed
                    } else {
                        TaskOutcome::FencedStaleLease
                    }
                }
                Err(JobError::CancelledForShutdown) => {
                    if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else if ctx.cancel.is_cancelled() {
                        if ctx.store.release_lease(job_id, lease_token, Instant::now()) {
                            TaskOutcome::ReleasedOnShutdown
                        } else {
                            TaskOutcome::FencedStaleLease
                        }
                    } else {
                        // إعادة CancelledForShutdown خارج إيقاف المجمّع تُعامَل كفشل مؤقت لمنع التكرار بلا محاولات
                        let delay = full_jitter_backoff(
                            ctx.config.base_backoff,
                            ctx.config.max_backoff,
                            attempt,
                            job_id.get().wrapping_mul(31) ^ u64::from(attempt),
                        );
                        match ctx.store.fail_or_dlq(
                            job_id,
                            lease_token,
                            JobError::CancelledForShutdown.to_string(),
                            delay,
                            Instant::now(),
                        ) {
                            FailOutcome::MovedToDlq => TaskOutcome::DeadLettered,
                            FailOutcome::Rescheduled => TaskOutcome::Retried,
                            FailOutcome::StaleLeaseIgnored => TaskOutcome::FencedStaleLease,
                        }
                    }
                }
                Err(JobError::Permanent(err)) => {
                    if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else {
                        match ctx.store.dead_letter(job_id, lease_token, err) {
                            DeadLetterOutcome::MovedToDlq => TaskOutcome::DeadLettered,
                            DeadLetterOutcome::StaleLeaseIgnored => TaskOutcome::FencedStaleLease,
                        }
                    }
                }
                Err(JobError::Transient(err)) => {
                    if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else {
                        let delay = full_jitter_backoff(
                            ctx.config.base_backoff,
                            ctx.config.max_backoff,
                            attempt,
                            job_id.get().wrapping_mul(31) ^ u64::from(attempt),
                        );
                        match ctx
                            .store
                            .fail_or_dlq(job_id, lease_token, err, delay, Instant::now())
                        {
                            FailOutcome::MovedToDlq => TaskOutcome::DeadLettered,
                            FailOutcome::Rescheduled => TaskOutcome::Retried,
                            FailOutcome::StaleLeaseIgnored => TaskOutcome::FencedStaleLease,
                        }
                    }
                }
            }
        });
    }

    // المرحلة 2: تصريف المهام الجارية ضمن مهلة الإيقاف الآمن (Shutdown Grace Window)
    let _ = tokio::time::timeout(ctx.config.shutdown_grace, async {
        while let Some(joined) = join_set.join_next().await {
            if let Ok(outcome) = joined {
                record_outcome(&mut report, outcome);
            }
        }
    })
    .await;

    // إذا تجاوزت مهمة مهلة الإيقاف نوقفها (وعقد إيجارها سينتهي تلقائيًا بعد locked_until)
    join_set.abort_all();
    while join_set.join_next().await.is_some() {}

    report
}

fn record_outcome(report: &mut WorkerRunReport, outcome: TaskOutcome) {
    match outcome {
        TaskOutcome::Completed => report.completed += 1,
        TaskOutcome::Retried => report.retried += 1,
        TaskOutcome::DeadLettered => report.dead_lettered += 1,
        TaskOutcome::ReleasedOnShutdown => report.released_on_shutdown += 1,
        TaskOutcome::FencedStaleLease => report.fenced_stale_lease += 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const ATTEMPTS_2: NonZeroU32 = NonZeroU32::new(2).unwrap();
    const ATTEMPTS_3: NonZeroU32 = NonZeroU32::new(3).unwrap();
    const CONCURRENCY_1: NonZeroUsize = NonZeroUsize::MIN;
    const CONCURRENCY_2: NonZeroUsize = NonZeroUsize::new(2).unwrap();
    const HEARTBEAT_20MS: NonZeroDuration = NonZeroDuration::from_millis(20).unwrap();
    const HEARTBEAT_15S: NonZeroDuration = NonZeroDuration::from_secs(15).unwrap();
    const HEARTBEAT_30S: NonZeroDuration = NonZeroDuration::from_secs(30).unwrap();
    const HEARTBEAT_60S: NonZeroDuration = NonZeroDuration::from_secs(60).unwrap();

    #[test]
    fn idempotency_key_deduplicates_duplicate_enqueues() {
        let store = DurableJobStore::new();
        let now = Instant::now();

        let first = store.enqueue("order:1001:receipt", "payload-a", ATTEMPTS_3, now);
        let second = store.enqueue("order:1001:receipt", "payload-a-dup", ATTEMPTS_3, now);

        assert_eq!(first, EnqueueOutcome::Enqueued(JobId::new(1)));
        assert_eq!(second, EnqueueOutcome::Duplicate(JobId::new(1)));
    }

    #[test]
    fn duplicate_enqueue_performs_zero_arc_str_allocations() {
        struct ForbidArcConversion(&'static str);

        impl AsRef<str> for ForbidArcConversion {
            fn as_ref(&self) -> &str {
                self.0
            }
        }

        impl From<ForbidArcConversion> for Arc<str> {
            fn from(_: ForbidArcConversion) -> Self {
                panic!("duplicate enqueue must not convert key or payload into Arc<str>")
            }
        }

        let store = DurableJobStore::new();
        let now = Instant::now();
        let initial_key: Arc<str> = Arc::from("order:zero-alloc");
        let initial_payload: Arc<str> = Arc::from("payload-original");

        let first = store.enqueue(
            Arc::clone(&initial_key),
            Arc::clone(&initial_payload),
            ATTEMPTS_3,
            now,
        );
        assert_eq!(first, EnqueueOutcome::Enqueued(JobId::new(1)));

        let duplicate = store.enqueue(
            ForbidArcConversion("order:zero-alloc"),
            ForbidArcConversion("payload-ignored"),
            ATTEMPTS_3,
            now,
        );
        assert_eq!(duplicate, EnqueueOutcome::Duplicate(JobId::new(1)));

        let stored = store.get_job(JobId::new(1)).unwrap();
        assert!(Arc::ptr_eq(&stored.idempotency_key, &initial_key));
        assert!(Arc::ptr_eq(&stored.payload, &initial_payload));
    }

    #[test]
    fn expired_lease_is_reclaimed_and_stale_worker_ack_is_fenced() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(10);

        store.enqueue("invoice:42", "send-email", ATTEMPTS_3, t0);

        // 1) العامل الأول يسحب المهمة ثم "يتعطل" دون ACK
        let lease1 = store.claim_next("worker-a", lease, t0).unwrap();
        assert_eq!(lease1.attempt, 1);

        // قبل انتهاء الإيجار لا يمكن لعامل آخر سحبها
        assert!(
            store
                .claim_next("worker-b", lease, t0 + Duration::from_secs(5))
                .is_none()
        );

        // 2) بعد انتهاء locked_until يستردها العامل الثاني برمز تسييج جديد
        let t_reclaim = t0 + Duration::from_secs(11);
        let lease2 = store.claim_next("worker-b", lease, t_reclaim).unwrap();
        assert_eq!(lease2.id, lease1.id);
        assert_eq!(lease2.attempt, 2);
        assert_ne!(lease2.lease_token, lease1.lease_token);

        // 3) لو عاد العامل الأول المتأخر (Zombie) وحاول تجديد الإيجار أو التأكيد يُرفض برمز التسييج
        assert!(!store.renew_lease(lease1.id, lease1.lease_token, lease, t_reclaim));
        assert!(!store.ack_completed(lease1.id, lease1.lease_token));

        // 4) العامل الثاني يؤكد الاكتمال بنجاح
        assert!(store.ack_completed(lease2.id, lease2.lease_token));
        assert_eq!(
            store.get_job(lease2.id).unwrap().status,
            JobStatus::Completed
        );
    }

    #[test]
    fn heartbeat_renewal_prevents_premature_reclaim_of_slow_job() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(10);

        store.enqueue("video:transcode:9", "4k.mp4", ATTEMPTS_3, t0);
        let claimed = store.claim_next("worker-slow", lease, t0).unwrap();

        // عند الثانية 7 يمدّد العامل الحي إيجاره 10 ثوانٍ إضافية (حتى الثانية 17)
        let t_hb = t0 + Duration::from_secs(7);
        assert!(store.renew_lease(claimed.id, claimed.lease_token, lease, t_hb));

        // عند الثانية 12 (بعد الإيجار الأصلي 10s لكن قبل 17s) لا تُسترد المهمة
        assert!(
            store
                .claim_next("worker-other", lease, t0 + Duration::from_secs(12))
                .is_none()
        );
    }

    #[test]
    fn transient_failures_retry_with_backoff_then_move_to_dlq_after_max_attempts() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(5);

        store.enqueue("poison:7", "malformed-json", ATTEMPTS_2, t0);

        // المحاولة 1: تفشل فتُعاد جدولتها مع تراجع أُسّي
        let j1 = store.claim_next("worker-1", lease, t0).unwrap();
        let backoff = full_jitter_backoff(
            Duration::from_millis(100),
            Duration::from_secs(5),
            j1.attempt,
            42,
        );
        assert!(backoff <= Duration::from_millis(100));
        assert_eq!(
            store.fail_or_dlq(j1.id, j1.lease_token, "transient 503", backoff, t0),
            FailOutcome::Rescheduled
        );

        // المحاولة 2 (الأخيرة): تفشل فتنتقل إلى DLQ
        let t_retry = t0 + backoff + Duration::from_millis(1);
        let j2 = store.claim_next("worker-1", lease, t_retry).unwrap();
        assert_eq!(j2.attempt, 2);
        assert_eq!(
            store.fail_or_dlq(
                j2.id,
                j2.lease_token,
                "invalid schema",
                Duration::ZERO,
                t_retry
            ),
            FailOutcome::MovedToDlq
        );

        assert_eq!(
            store.get_job(j2.id).unwrap().status,
            JobStatus::DeadLetter {
                last_error: "invalid schema".to_string()
            }
        );
        // لم تعد تُسحب من الطابور
        assert!(
            store
                .claim_next("worker-1", lease, t_retry + Duration::from_secs(60))
                .is_none()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn graceful_shutdown_drains_inflight_and_releases_cancelled_leases() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store.enqueue("job:ok", "fast", ATTEMPTS_3, now);
        store.enqueue("job:slow-cancel", "wait-for-shutdown", ATTEMPTS_3, now);

        let cancel = CancellationToken::new();
        let started_slow = Arc::new(Notify::new());
        let completed_fast = Arc::new(Notify::new());
        let seen = Arc::new(AtomicUsize::new(0));

        let started_slow_h = Arc::clone(&started_slow);
        let completed_fast_h = Arc::clone(&completed_fast);
        let seen_h = Arc::clone(&seen);

        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-1"),
            max_concurrency: CONCURRENCY_2,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: HEARTBEAT_20MS,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(100),
            shutdown_grace: Duration::from_secs(2),
        };

        let store_clone = store.clone();
        let cancel_clone = cancel.clone();
        let worker_task = tokio::spawn(async move {
            run_bounded_worker_pool(store_clone, config, cancel_clone, move |job, stop| {
                let started_slow = Arc::clone(&started_slow_h);
                let completed_fast = Arc::clone(&completed_fast_h);
                let seen = Arc::clone(&seen_h);
                async move {
                    seen.fetch_add(1, Ordering::AcqRel);
                    if job.payload.as_ref() == "fast" {
                        completed_fast.notify_one();
                        Ok(())
                    } else {
                        started_slow.notify_one();
                        stop.cancelled().await;
                        Err(JobError::CancelledForShutdown)
                    }
                }
            })
            .await
        });

        // ننتظر اكتمال المهمة السريعة ودخول المهمة البطيئة قيد التنفيذ ثم نُطلق إشارة الإيقاف
        completed_fast.notified().await;
        started_slow.notified().await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_eq!(report.completed, 1);
        assert_eq!(report.released_on_shutdown, 1);
        assert_eq!(seen.load(Ordering::Acquire), 2);

        // المهمة التي أُلغيت أثناء الإيقاف حُرِّر عقدها وعادت إلى Queued لتسحبها عقدة أخرى فورًا بلا فقدان
        assert_eq!(
            store.get_job(JobId::new(1)).unwrap().status,
            JobStatus::Completed
        );
        assert_eq!(
            store.get_job(JobId::new(2)).unwrap().status,
            JobStatus::Queued
        );
        assert_eq!(store.get_job(JobId::new(2)).unwrap().attempts, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aborted_worker_after_shutdown_grace_stops_heartbeat_and_allows_reclaim() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store.enqueue("job:hung-abort", "hang", ATTEMPTS_3, now);

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);

        let lease_duration = Duration::from_millis(120);
        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-hung"),
            max_concurrency: CONCURRENCY_1,
            lease_duration,
            heartbeat_interval: HEARTBEAT_20MS,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_millis(40),
        };

        let store_clone = store.clone();
        let cancel_clone = cancel.clone();
        let worker_task = tokio::spawn(async move {
            run_bounded_worker_pool(store_clone, config, cancel_clone, move |_job, _stop| {
                let started = Arc::clone(&started_h);
                async move {
                    started.notify_one();
                    // تجاهل إشارة الإيقاف لمحاكاة مهمة معلّقة تتجاوز shutdown_grace وتُوقف عبر abort_all()
                    std::future::pending::<Result<(), JobError>>().await
                }
            })
            .await
        });

        started.notified().await;
        cancel.cancel();
        let _report = worker_task.await.unwrap();

        // بعد إيقاف العامل يُسقط مؤقّت نبض القلب المضمّن تلقائيًا فينتهي العقد وتُسترد المهمة
        tokio::time::sleep(lease_duration + Duration::from_millis(60)).await;
        let reclaimed = store
            .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
            .expect("aborted job lease should expire once heartbeat stops");
        assert_eq!(reclaimed.id, JobId::new(1));
        assert_eq!(reclaimed.attempt, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn panicking_handler_stops_heartbeat_and_allows_reclaim() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store.enqueue("job:panic-handler", "boom", ATTEMPTS_3, now);

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);

        let lease_duration = Duration::from_millis(120);
        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-panic"),
            max_concurrency: CONCURRENCY_1,
            lease_duration,
            heartbeat_interval: HEARTBEAT_20MS,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_millis(200),
        };

        let store_clone = store.clone();
        let cancel_clone = cancel.clone();
        let worker_task = tokio::spawn(async move {
            run_bounded_worker_pool(store_clone, config, cancel_clone, move |_job, _stop| {
                let started = Arc::clone(&started_h);
                async move {
                    started.notify_one();
                    panic!("simulated worker handler panic");
                }
            })
            .await
        });

        started.notified().await;
        cancel.cancel();
        let _report = worker_task.await.unwrap();

        // تفكيك المكدس عند panic يُسقط مؤقّت نبض القلب المضمّن فورًا فينتهي عقد الإيجار للاسترداد الآمن
        tokio::time::sleep(lease_duration + Duration::from_millis(60)).await;
        let reclaimed = store
            .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
            .expect("panicked job lease should expire once heartbeat stops");
        assert_eq!(reclaimed.id, JobId::new(1));
        assert_eq!(reclaimed.attempt, 2);
    }

    #[test]
    fn expired_lease_moves_to_dlq_at_max_attempts_instead_of_reclaiming_forever() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(5);

        store.enqueue("poison:expired", "crash-loop", ATTEMPTS_2, t0);
        store.enqueue(
            "healthy:next",
            "ok",
            ATTEMPTS_2,
            t0 + Duration::from_secs(12),
        );

        // المحاولة 1: يُسحب العقد ثم ينهار العامل دون fail_or_dlq
        let j1 = store.claim_next("worker-1", lease, t0).unwrap();
        assert_eq!(j1.id, JobId::new(1));
        assert_eq!(j1.attempt, 1);

        // المحاولة 2 (الأخيرة): ينتهي العقد فتُسترد المهمة ثم ينهار العامل مجددًا
        let t1 = t0 + Duration::from_secs(6);
        let j2 = store.claim_next("worker-2", lease, t1).unwrap();
        assert_eq!(j2.id, JobId::new(1));
        assert_eq!(j2.attempt, 2);

        // المحاولة 3: انتهى العقد وقد بلغت attempts == max_attempts (2)، فتنتقل إلى DLQ ويستمر المسح للمهمة التالية
        let t2 = t1 + Duration::from_secs(6);
        let next = store.claim_next("worker-3", lease, t2).unwrap();
        assert_eq!(next.id, JobId::new(2));
        assert_eq!(next.attempt, 1);

        let poison = store.get_job(JobId::new(1)).unwrap();
        assert_eq!(poison.attempts, 2);
        assert!(matches!(
            poison.status,
            JobStatus::DeadLetter { ref last_error } if !last_error.is_empty()
        ));

        assert!(store.ack_completed(next.id, next.lease_token));
        assert!(
            store
                .claim_next("worker-3", lease, t2 + Duration::from_secs(60))
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lease_loss_cancels_only_affected_job_child_token_not_siblings() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store.enqueue("job:victim", "victim", ATTEMPTS_3, now);
        store.enqueue("job:sibling", "sibling", ATTEMPTS_3, now);

        let cancel = CancellationToken::new();
        let victim_started = Arc::new(Notify::new());
        let sibling_started = Arc::new(Notify::new());
        let victim_cancelled = Arc::new(Notify::new());
        let sibling_done = Arc::new(Notify::new());
        let sibling_saw_cancel = Arc::new(AtomicBool::new(false));

        let victim_started_h = Arc::clone(&victim_started);
        let sibling_started_h = Arc::clone(&sibling_started);
        let victim_cancelled_h = Arc::clone(&victim_cancelled);
        let sibling_done_h = Arc::clone(&sibling_done);
        let sibling_saw_cancel_h = Arc::clone(&sibling_saw_cancel);

        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-1"),
            max_concurrency: CONCURRENCY_2,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: HEARTBEAT_20MS,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_secs(2),
        };

        let store_clone = store.clone();
        let cancel_clone = cancel.clone();
        let worker_task = tokio::spawn(async move {
            run_bounded_worker_pool(store_clone, config, cancel_clone, move |job, stop| {
                let victim_started = Arc::clone(&victim_started_h);
                let sibling_started = Arc::clone(&sibling_started_h);
                let victim_cancelled = Arc::clone(&victim_cancelled_h);
                let sibling_done = Arc::clone(&sibling_done_h);
                let sibling_saw_cancel = Arc::clone(&sibling_saw_cancel_h);
                async move {
                    if job.payload.as_ref() == "victim" {
                        victim_started.notify_one();
                        stop.cancelled().await;
                        victim_cancelled.notify_one();
                        Err(JobError::Transient("lease_lost".to_string()))
                    } else {
                        sibling_started.notify_one();
                        victim_cancelled.notified().await;
                        sibling_saw_cancel.store(stop.is_cancelled(), Ordering::Release);
                        sibling_done.notify_one();
                        Ok(())
                    }
                }
            })
            .await
        });

        // ننتظر دخول المهمتين معًا قيد التنفيذ
        victim_started.notified().await;
        sibling_started.notified().await;

        // يسترد عامل آخر عقد المهمة الأولى (id=1) فقط برمز تسييج جديد بينما تبقى المهمة الشقيقة (id=2) سليمة
        let reclaimed = store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(60),
            )
            .expect("victim job should be reclaimed");
        assert_eq!(reclaimed.id, JobId::new(1));

        // نبض القلب يكتشف renew_lease == false ويلغي الرمز الفرعي للضحية فقط، فتكمل الشقيقة بنجاح
        tokio::time::timeout(Duration::from_secs(2), sibling_done.notified())
            .await
            .expect("sibling job should complete after victim child token is cancelled");

        assert!(
            !cancel.is_cancelled(),
            "pool-wide cancellation token must remain active on single-job lease loss"
        );
        assert!(
            !sibling_saw_cancel.load(Ordering::Acquire),
            "sibling job child token must not be cancelled when another job loses its lease"
        );

        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                completed: 1,
                retried: 0,
                dead_lettered: 0,
                released_on_shutdown: 0,
                fenced_stale_lease: 1,
            }
        );
        assert_eq!(
            store.get_job(JobId::new(2)).unwrap().status,
            JobStatus::Completed
        );
        assert!(matches!(
            store.get_job(JobId::new(1)).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner.as_ref() == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_lease_on_ack_completed_counts_as_fenced_only() {
        let store = DurableJobStore::new();
        store.enqueue("job:stale-ack", "ack", ATTEMPTS_3, Instant::now());

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());

        let started_h = Arc::clone(&started);
        let proceed_h = Arc::clone(&proceed);
        let done_h = Arc::clone(&done);

        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-1"),
            max_concurrency: CONCURRENCY_1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: HEARTBEAT_60S,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_secs(2),
        };

        let store_clone = store.clone();
        let cancel_clone = cancel.clone();
        let worker_task = tokio::spawn(async move {
            run_bounded_worker_pool(store_clone, config, cancel_clone, move |_job, _stop| {
                let started = Arc::clone(&started_h);
                let proceed = Arc::clone(&proceed_h);
                let done = Arc::clone(&done_h);
                async move {
                    started.notify_one();
                    proceed.notified().await;
                    done.notify_one();
                    Ok(())
                }
            })
            .await
        });

        started.notified().await;
        let reclaimed = store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(60),
            )
            .expect("job should be reclaimed before stale ack");
        assert_eq!(reclaimed.id, JobId::new(1));

        proceed.notify_one();
        done.notified().await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                completed: 0,
                retried: 0,
                dead_lettered: 0,
                released_on_shutdown: 0,
                fenced_stale_lease: 1,
            }
        );
        assert!(matches!(
            store.get_job(JobId::new(1)).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner.as_ref() == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_lease_on_release_lease_counts_as_fenced_not_released_on_shutdown() {
        let store = DurableJobStore::new();
        store.enqueue("job:stale-release", "release", ATTEMPTS_3, Instant::now());

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);

        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-1"),
            max_concurrency: CONCURRENCY_1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: HEARTBEAT_60S,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_secs(2),
        };

        let store_clone = store.clone();
        let cancel_clone = cancel.clone();
        let worker_task = tokio::spawn(async move {
            run_bounded_worker_pool(store_clone, config, cancel_clone, move |_job, stop| {
                let started = Arc::clone(&started_h);
                async move {
                    started.notify_one();
                    stop.cancelled().await;
                    Err(JobError::CancelledForShutdown)
                }
            })
            .await
        });

        started.notified().await;
        let reclaimed = store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(60),
            )
            .expect("job should be reclaimed before shutdown release");
        assert_eq!(reclaimed.id, JobId::new(1));

        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                completed: 0,
                retried: 0,
                dead_lettered: 0,
                released_on_shutdown: 0,
                fenced_stale_lease: 1,
            }
        );
        assert!(matches!(
            store.get_job(JobId::new(1)).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner.as_ref() == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_lease_on_fail_or_dlq_counts_as_fenced_not_retried() {
        let store = DurableJobStore::new();
        store.enqueue("job:stale-fail", "fail", ATTEMPTS_3, Instant::now());

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());

        let started_h = Arc::clone(&started);
        let proceed_h = Arc::clone(&proceed);
        let done_h = Arc::clone(&done);

        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-1"),
            max_concurrency: CONCURRENCY_1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: HEARTBEAT_60S,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_secs(2),
        };

        let store_clone = store.clone();
        let cancel_clone = cancel.clone();
        let worker_task = tokio::spawn(async move {
            run_bounded_worker_pool(store_clone, config, cancel_clone, move |_job, _stop| {
                let started = Arc::clone(&started_h);
                let proceed = Arc::clone(&proceed_h);
                let done = Arc::clone(&done_h);
                async move {
                    started.notify_one();
                    proceed.notified().await;
                    done.notify_one();
                    Err(JobError::Transient(
                        "transient downstream error".to_string(),
                    ))
                }
            })
            .await
        });

        started.notified().await;
        let reclaimed = store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(60),
            )
            .expect("job should be reclaimed before stale fail_or_dlq");
        assert_eq!(reclaimed.id, JobId::new(1));

        proceed.notify_one();
        done.notified().await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                completed: 0,
                retried: 0,
                dead_lettered: 0,
                released_on_shutdown: 0,
                fenced_stale_lease: 1,
            }
        );
        assert!(matches!(
            store.get_job(JobId::new(1)).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner.as_ref() == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[test]
    fn full_jitter_backoff_handles_u64_max_and_saturating_durations_without_overflow() {
        let u64_max_ms = Duration::from_millis(u64::MAX);
        let u64_max_plus_one_ms = u64_max_ms + Duration::from_millis(1);

        for seed in [0u64, 1, 42, u64::MAX] {
            let at_u64_max = full_jitter_backoff(u64_max_ms, u64_max_ms, 1, seed);
            let at_plus_one =
                full_jitter_backoff(u64_max_plus_one_ms, u64_max_plus_one_ms, 1, seed);
            let at_duration_max = full_jitter_backoff(Duration::MAX, Duration::MAX, 1, seed);

            assert!(at_u64_max <= u64_max_ms);
            assert_eq!(at_plus_one, at_u64_max);
            assert_eq!(at_duration_max, at_u64_max);
        }

        // Verify that a 2^64 ms cap saturates to u64::MAX ms instead of truncating to 0
        let non_zero = full_jitter_backoff(u64_max_plus_one_ms, u64_max_plus_one_ms, 1, 42);
        assert!(non_zero > Duration::ZERO);

        // Sub-millisecond caps still return Duration::ZERO
        assert_eq!(
            full_jitter_backoff(
                Duration::from_micros(500),
                Duration::from_micros(999),
                1,
                42
            ),
            Duration::ZERO
        );
    }

    #[test]
    fn claim_next_stays_constant_work_after_10000_completed_jobs() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(5);

        // 1) إدراج وإكمال 10,000 مهمة لتكديس تاريخ كبير من السجلات المنتهية
        for i in 0..10_000u64 {
            let key = format!("history:{i}");
            let expected_id = JobId::new(i + 1);
            let outcome = store.enqueue(key, "completed-payload", ATTEMPTS_2, t0);
            assert_eq!(outcome, EnqueueOutcome::Enqueued(expected_id));
            let claimed = store.claim_next("worker-hist", lease, t0).unwrap();
            assert_eq!(claimed.id, expected_id);
            assert!(store.ack_completed(claimed.id, claimed.lease_token));
        }

        // التحقق أن الفهارس النشطة فارغة تمامًا رغم وجود 10,000 سجل مكتمل في المخزن
        {
            let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(inner.jobs.len(), 10_000);
            assert!(
                inner.queued_index.is_empty(),
                "completed jobs must not remain in queued_index"
            );
            assert!(
                inner.leased_index.is_empty(),
                "completed jobs must not remain in leased_index"
            );
        }
        assert_eq!(store.next_wake_deadline(), None);

        // 2) إضافة مهمة نشطة واحدة والتحقق من عمل O(log M) ومشاركة Arc<str> دون نسخ سلسل نصية
        let active_key: Arc<str> = Arc::from("active:after-10k");
        let active_payload: Arc<str> = Arc::from("zero-copy-payload");
        let EnqueueOutcome::Enqueued(active_id) = store.enqueue(
            Arc::clone(&active_key),
            Arc::clone(&active_payload),
            ATTEMPTS_2,
            t0,
        ) else {
            panic!("expected new active job to be enqueued");
        };

        let claimed = store.claim_next("worker-active", lease, t0).unwrap();
        assert_eq!(claimed.id, active_id);
        assert!(Arc::ptr_eq(&claimed.idempotency_key, &active_key));
        assert!(Arc::ptr_eq(&claimed.payload, &active_payload));

        {
            let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(inner.queued_index.is_empty());
            assert_eq!(inner.leased_index.len(), 1);
        }

        assert!(store.ack_completed(claimed.id, claimed.lease_token));
        assert_eq!(store.next_wake_deadline(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_worker_pool_wakes_immediately_on_enqueue_release_and_fail_without_polling() {
        let store = DurableJobStore::new();
        assert_eq!(store.next_wake_deadline(), None);

        let cancel = CancellationToken::new();
        let processed_tx = Arc::new(Notify::new());
        let processed_count = Arc::new(AtomicUsize::new(0));

        let processed_tx_h = Arc::clone(&processed_tx);
        let processed_count_h = Arc::clone(&processed_count);

        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-notify"),
            max_concurrency: CONCURRENCY_1,
            lease_duration: Duration::from_secs(30),
            heartbeat_interval: HEARTBEAT_15S,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_secs(1),
        };

        let worker_task = tokio::spawn(run_bounded_worker_pool(
            store.clone(),
            config,
            cancel.clone(),
            move |_job, _stop| {
                let processed_tx = Arc::clone(&processed_tx_h);
                let processed_count = Arc::clone(&processed_count_h);
                async move {
                    processed_count.fetch_add(1, Ordering::AcqRel);
                    processed_tx.notify_one();
                    Ok(())
                }
            },
        ));

        // إتاحة الفرصة للمجمّع ليدخل حالة الانتظار الصامت على Notify (لا يوجد أي مؤقّت polling)
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 1) الإيقاظ الفوري عند enqueue
        let t_enq = Instant::now();
        store.enqueue("wake:enqueue", "p1", ATTEMPTS_3, t_enq);
        tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
            .await
            .expect("idle worker must wake immediately on enqueue");
        assert_eq!(processed_count.load(Ordering::Acquire), 1);
        store
            .wait_for_completed(JobId::new(1), Duration::from_secs(1))
            .await;

        // 2) الإيقاظ الفوري عند release_lease (مهمة مؤجّرة مسبقًا تُحرَّر الآن)
        let t_rel = Instant::now();
        store.enqueue(
            "wake:release",
            "p2",
            ATTEMPTS_3,
            t_rel + Duration::from_secs(60),
        );
        let manual_lease = store
            .claim_next(
                "external-worker",
                Duration::from_secs(60),
                t_rel + Duration::from_secs(60),
            )
            .expect("manual lease for release test");
        assert_eq!(manual_lease.id, JobId::new(2));
        assert!(store.release_lease(manual_lease.id, manual_lease.lease_token, Instant::now()));
        tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
            .await
            .expect("idle worker must wake immediately on release_lease");
        assert_eq!(processed_count.load(Ordering::Acquire), 2);
        store
            .wait_for_completed(JobId::new(2), Duration::from_secs(1))
            .await;

        // 3) الإيقاظ الفوري عند fail_or_dlq (إعادة جدولة بتأخير 0)
        let t_fail = Instant::now();
        store.enqueue(
            "wake:fail",
            "p3",
            ATTEMPTS_3,
            t_fail + Duration::from_secs(60),
        );
        let manual_lease2 = store
            .claim_next(
                "external-worker",
                Duration::from_secs(60),
                t_fail + Duration::from_secs(60),
            )
            .expect("manual lease for fail_or_dlq test");
        assert_eq!(manual_lease2.id, JobId::new(3));
        assert_eq!(
            store.fail_or_dlq(
                manual_lease2.id,
                manual_lease2.lease_token,
                "transient",
                Duration::ZERO,
                Instant::now()
            ),
            FailOutcome::Rescheduled
        );
        tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
            .await
            .expect("idle worker must wake immediately on fail_or_dlq");
        assert_eq!(processed_count.load(Ordering::Acquire), 3);
        store
            .wait_for_completed(JobId::new(3), Duration::from_secs(1))
            .await;

        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_eq!(report.completed, 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_id_arc_str_is_shared_without_allocation_across_claims() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        let worker_id: Arc<str> = Arc::from("worker-zero-alloc");

        store.enqueue("arc:1", "p1", ATTEMPTS_3, now);
        store.enqueue("arc:2", "p2", ATTEMPTS_3, now);

        // 1) تحقق مباشر عبر claim_next مع Arc<str>
        let lease1 = store
            .claim_next(Arc::clone(&worker_id), Duration::from_secs(5), now)
            .expect("first job should be claimed");
        let owner1 = match store.get_job(lease1.id).unwrap().status {
            JobStatus::Leased { owner, .. } => owner,
            other => panic!("expected Leased status, got {other:?}"),
        };
        assert!(
            Arc::ptr_eq(&owner1, &worker_id),
            "claim_next must store Arc<str> without reallocating"
        );
        assert!(store.ack_completed(lease1.id, lease1.lease_token));

        // 2) تحقق عبر run_bounded_worker_pool أن JobStatus::Leased.owner يشارك نفس تخصيص worker_id
        let cancel = CancellationToken::new();
        let checked = Arc::new(Notify::new());
        let checked_h = Arc::clone(&checked);
        let store_check = store.clone();
        let expected_worker_id = Arc::clone(&worker_id);

        let config = WorkerPoolConfig {
            worker_id: Arc::clone(&worker_id),
            max_concurrency: CONCURRENCY_1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: HEARTBEAT_30S,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_secs(1),
        };

        let worker_task = tokio::spawn(run_bounded_worker_pool(
            store.clone(),
            config,
            cancel.clone(),
            move |job, _stop| {
                let checked = Arc::clone(&checked_h);
                let store_check = store_check.clone();
                let expected_worker_id = Arc::clone(&expected_worker_id);
                async move {
                    let owner = match store_check.get_job(job.id).unwrap().status {
                        JobStatus::Leased { owner, .. } => owner,
                        other => panic!("expected Leased status inside handler, got {other:?}"),
                    };
                    assert!(
                        Arc::ptr_eq(&owner, &expected_worker_id),
                        "worker pool must pass configured Arc<str> worker_id without reallocating"
                    );
                    checked.notify_one();
                    Ok(())
                }
            },
        ));

        tokio::time::timeout(Duration::from_secs(1), checked.notified())
            .await
            .expect("pool should claim and inspect second job");
        store
            .wait_for_completed(JobId::new(2), Duration::from_secs(1))
            .await;
        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_eq!(report.completed, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permanent_job_error_moves_directly_to_dlq_and_fences_stale_leases() {
        // 1) اختبار مباشر على المخزن: dead_letter يحترم التسييج وينقل مباشرةً إلى DLQ من المحاولة الأولى
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        store.enqueue("perm:direct", "bad-schema", ATTEMPTS_3, t0);
        let lease = store
            .claim_next("worker-1", Duration::from_secs(5), t0)
            .unwrap();
        assert_eq!(lease.attempt, 1);
        assert_eq!(
            store.dead_letter(
                lease.id,
                LeaseToken::new(lease.lease_token.get() + 99),
                "stale"
            ),
            DeadLetterOutcome::StaleLeaseIgnored
        );
        assert_eq!(
            store.dead_letter(lease.id, lease.lease_token, "invalid schema"),
            DeadLetterOutcome::MovedToDlq
        );
        let rec = store.get_job(lease.id).unwrap();
        assert_eq!(rec.attempts, 1);
        assert_eq!(
            rec.status,
            JobStatus::DeadLetter {
                last_error: "invalid schema".to_string()
            }
        );
        assert!(
            store
                .claim_next(
                    "worker-2",
                    Duration::from_secs(5),
                    t0 + Duration::from_secs(60)
                )
                .is_none()
        );

        // 2) اختبار عبر مجمّع العمّال: JobError::Permanent ينقل إلى DLQ من المحاولة 1 رغم max_attempts == 3
        let pool_store = DurableJobStore::new();
        pool_store.enqueue("perm:pool", "malformed", ATTEMPTS_3, Instant::now());
        let cancel = CancellationToken::new();
        let handled = Arc::new(Notify::new());
        let handled_h = Arc::clone(&handled);

        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-perm"),
            max_concurrency: CONCURRENCY_1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: HEARTBEAT_30S,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_secs(1),
        };

        let worker_task = tokio::spawn(run_bounded_worker_pool(
            pool_store.clone(),
            config,
            cancel.clone(),
            move |_job, _stop| {
                let handled = Arc::clone(&handled_h);
                async move {
                    handled.notify_one();
                    Err(JobError::Permanent("invalid json payload".to_string()))
                }
            },
        ));

        handled.notified().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                completed: 0,
                retried: 0,
                dead_lettered: 1,
                released_on_shutdown: 0,
                fenced_stale_lease: 0,
            }
        );
        let pool_job = pool_store.get_job(JobId::new(1)).unwrap();
        assert_eq!(pool_job.attempts, 1);
        assert_eq!(
            pool_job.status,
            JobStatus::DeadLetter {
                last_error: "invalid json payload".to_string()
            }
        );

        // 3) تسييج JobError::Permanent عند استرداد العقد من عامل آخر قبل عودة المعالج
        let fence_store = DurableJobStore::new();
        fence_store.enqueue("perm:fenced", "malformed", ATTEMPTS_3, Instant::now());
        let fence_cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());

        let started_h = Arc::clone(&started);
        let proceed_h = Arc::clone(&proceed);
        let done_h = Arc::clone(&done);

        let fence_config = WorkerPoolConfig {
            worker_id: Arc::from("node-perm-stale"),
            max_concurrency: CONCURRENCY_1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: HEARTBEAT_60S,
            base_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            shutdown_grace: Duration::from_secs(1),
        };

        let fence_task = tokio::spawn(run_bounded_worker_pool(
            fence_store.clone(),
            fence_config,
            fence_cancel.clone(),
            move |_job, _stop| {
                let started = Arc::clone(&started_h);
                let proceed = Arc::clone(&proceed_h);
                let done = Arc::clone(&done_h);
                async move {
                    started.notify_one();
                    proceed.notified().await;
                    done.notify_one();
                    Err(JobError::Permanent("stale permanent error".to_string()))
                }
            },
        ));

        started.notified().await;
        let reclaimed = fence_store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(60),
            )
            .expect("job should be reclaimed before stale permanent error");

        proceed.notify_one();
        done.notified().await;
        fence_cancel.cancel();

        let fence_report = fence_task.await.unwrap();
        assert_eq!(
            fence_report,
            WorkerRunReport {
                completed: 0,
                retried: 0,
                dead_lettered: 0,
                released_on_shutdown: 0,
                fenced_stale_lease: 1,
            }
        );
        assert!(matches!(
            fence_store.get_job(JobId::new(1)).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner.as_ref() == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_for_shutdown_outside_pool_shutdown_retries_and_exhausts_attempts() {
        let store = DurableJobStore::new();
        store.enqueue(
            "buggy:cancel",
            "spurious-cancel",
            ATTEMPTS_2,
            Instant::now(),
        );

        let cancel = CancellationToken::new();
        let attempts_seen = Arc::new(AtomicUsize::new(0));
        let exhausted = Arc::new(Notify::new());

        let attempts_seen_h = Arc::clone(&attempts_seen);
        let exhausted_h = Arc::clone(&exhausted);

        let config = WorkerPoolConfig {
            worker_id: Arc::from("node-spurious"),
            max_concurrency: CONCURRENCY_1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: HEARTBEAT_30S,
            base_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            shutdown_grace: Duration::from_secs(1),
        };

        let worker_task = tokio::spawn(run_bounded_worker_pool(
            store.clone(),
            config,
            cancel.clone(),
            move |_job, _stop| {
                let attempts_seen = Arc::clone(&attempts_seen_h);
                let exhausted = Arc::clone(&exhausted_h);
                async move {
                    if attempts_seen.fetch_add(1, Ordering::AcqRel) + 1 >= 2 {
                        exhausted.notify_one();
                    }
                    Err(JobError::CancelledForShutdown)
                }
            },
        ));

        tokio::time::timeout(Duration::from_secs(1), exhausted.notified())
            .await
            .expect("spurious CancelledForShutdown must increment attempts and exhaust");
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_eq!(report.released_on_shutdown, 0);
        assert_eq!(report.retried, 1);
        assert_eq!(report.dead_lettered, 1);
        assert_eq!(store.get_job(JobId::new(1)).unwrap().attempts, 2);
        assert!(matches!(
            store.get_job(JobId::new(1)).unwrap().status,
            JobStatus::DeadLetter { .. }
        ));
    }

    #[test]
    fn non_zero_duration_rejects_zero_and_accepts_positive_durations() {
        assert_eq!(NonZeroDuration::new(Duration::ZERO), None);
        assert_eq!(NonZeroDuration::from_millis(0), None);
        assert_eq!(NonZeroDuration::from_secs(0), None);

        let one_ns = NonZeroDuration::new(Duration::from_nanos(1)).expect("1ns is non-zero");
        assert_eq!(one_ns.get(), Duration::from_nanos(1));

        let ms = NonZeroDuration::from_millis(25).expect("25ms is non-zero");
        assert_eq!(ms.get(), Duration::from_millis(25));

        let secs = NonZeroDuration::from_secs(3).expect("3s is non-zero");
        assert_eq!(secs.get(), Duration::from_secs(3));
        assert!(one_ns < ms && ms < secs);
    }
}
