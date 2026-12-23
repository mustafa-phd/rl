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

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// حالة المهمة داخل المخزن الدائم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobStatus {
    /// جاهزة للسحب عند حلول `run_at`.
    Queued,
    /// محجوزة مؤقتًا لعامل محدد حتى `locked_until` مع رمز تسييج `lease_token`.
    Leased {
        owner: String,
        lease_token: u64,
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
    pub id: u64,
    pub idempotency_key: String,
    pub payload: String,
    pub status: JobStatus,
    pub attempts: u32,
    pub max_attempts: u32,
    pub run_at: Instant,
}

/// عقد إيجار مهمة مُسلَّمة لعامل واحد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeasedJob {
    pub id: u64,
    pub idempotency_key: String,
    pub payload: String,
    pub lease_token: u64,
    pub attempt: u32,
    pub max_attempts: u32,
}

/// نتيجة محاولة إدراج مهمة بمفتاح عدم تكرار.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Enqueued(u64),
    Duplicate(u64),
}

/// نتيجة تسجيل فشل محاولة تنفيذ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOutcome {
    Rescheduled,
    MovedToDlq,
    StaleLeaseIgnored,
}

#[derive(Default)]
struct StoreInner {
    next_id: u64,
    next_lease_token: u64,
    order: VecDeque<u64>,
    jobs: HashMap<u64, JobRecord>,
    by_idempotency_key: HashMap<String, u64>,
}

/// مخزن طابور دائم داخل الذاكرة يحاكي دلالات ACID والقيود الفريدة (`UNIQUE`) وعقود الإيجار (`SKIP LOCKED`).
#[derive(Clone, Default)]
pub struct DurableJobStore {
    inner: Arc<Mutex<StoreInner>>,
}

impl DurableJobStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// إدراج مهمة جديدة مع فرض فهرس فريد على `idempotency_key` (كالكتابة داخل نفس معاملة Outbox).
    pub fn enqueue(
        &self,
        idempotency_key: impl Into<String>,
        payload: impl Into<String>,
        max_attempts: u32,
        now: Instant,
    ) -> EnqueueOutcome {
        assert!(max_attempts > 0, "max_attempts must be greater than 0");
        let key = idempotency_key.into();
        let mut inner = self.inner.lock().expect("job store mutex poisoned");

        if let Some(&existing_id) = inner.by_idempotency_key.get(&key) {
            return EnqueueOutcome::Duplicate(existing_id);
        }

        inner.next_id += 1;
        let id = inner.next_id;
        let record = JobRecord {
            id,
            idempotency_key: key.clone(),
            payload: payload.into(),
            status: JobStatus::Queued,
            attempts: 0,
            max_attempts,
            run_at: now,
        };
        inner.by_idempotency_key.insert(key, id);
        inner.jobs.insert(id, record);
        inner.order.push_back(id);
        EnqueueOutcome::Enqueued(id)
    }

    /// سحب ذرّي للمهمة التالية الجاهزة (`Queued` مع `run_at <= now` أو `Leased` منتهي الإيجار `locked_until <= now`
    /// بشرط `attempts < max_attempts`؛ أمّا العقود المنتهية التي استنفدت محاولاتها فتنتقل مباشرةً إلى `DeadLetter`).
    pub fn claim_next(
        &self,
        worker_id: &str,
        lease_duration: Duration,
        now: Instant,
    ) -> Option<LeasedJob> {
        let mut inner = self.inner.lock().expect("job store mutex poisoned");
        let mut candidate_id = None;

        for idx in 0..inner.order.len() {
            let id = inner.order[idx];
            let Some(job) = inner.jobs.get_mut(&id) else {
                continue;
            };
            match &job.status {
                JobStatus::Queued if job.run_at <= now => {
                    candidate_id = Some(id);
                    break;
                }
                JobStatus::Leased { locked_until, .. } if *locked_until <= now => {
                    if job.attempts >= job.max_attempts {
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
                _ => {}
            }
        }

        let candidate_id = candidate_id?;
        inner.next_lease_token += 1;
        let lease_token = inner.next_lease_token;
        let job = inner.jobs.get_mut(&candidate_id)?;
        job.attempts += 1;
        job.status = JobStatus::Leased {
            owner: worker_id.to_string(),
            lease_token,
            locked_until: now + lease_duration,
        };

        Some(LeasedJob {
            id: job.id,
            idempotency_key: job.idempotency_key.clone(),
            payload: job.payload.clone(),
            lease_token,
            attempt: job.attempts,
            max_attempts: job.max_attempts,
        })
    }

    /// تمديد إيجار مهمة جارية (`Heartbeat`) بشرط تطابق رمز التسييج `lease_token`.
    pub fn renew_lease(
        &self,
        job_id: u64,
        lease_token: u64,
        lease_duration: Duration,
        now: Instant,
    ) -> bool {
        let mut inner = self.inner.lock().expect("job store mutex poisoned");
        let Some(job) = inner.jobs.get_mut(&job_id) else {
            return false;
        };
        match &mut job.status {
            JobStatus::Leased {
                lease_token: active_token,
                locked_until,
                ..
            } if *active_token == lease_token => {
                *locked_until = now + lease_duration;
                true
            }
            _ => false,
        }
    }

    /// تأكيد اكتمال المهمة بعد حفظ الأثر الجانبي (`ACK after commit`) مع تسييج `lease_token`.
    pub fn ack_completed(&self, job_id: u64, lease_token: u64) -> bool {
        let mut inner = self.inner.lock().expect("job store mutex poisoned");
        let Some(job) = inner.jobs.get_mut(&job_id) else {
            return false;
        };
        match &job.status {
            JobStatus::Leased {
                lease_token: active_token,
                ..
            } if *active_token == lease_token => {
                job.status = JobStatus::Completed;
                true
            }
            _ => false,
        }
    }

    /// تسجيل فشل محاولة: إعادة الجدولة بتراجع أُسّي أو النقل إلى DLQ عند بلوغ `max_attempts`.
    pub fn fail_or_dlq(
        &self,
        job_id: u64,
        lease_token: u64,
        error_msg: impl Into<String>,
        backoff_delay: Duration,
        now: Instant,
    ) -> FailOutcome {
        let mut inner = self.inner.lock().expect("job store mutex poisoned");
        let Some(job) = inner.jobs.get_mut(&job_id) else {
            return FailOutcome::StaleLeaseIgnored;
        };
        let valid_lease = matches!(
            &job.status,
            JobStatus::Leased {
                lease_token: active_token,
                ..
            } if *active_token == lease_token
        );
        if !valid_lease {
            return FailOutcome::StaleLeaseIgnored;
        }

        if job.attempts >= job.max_attempts {
            job.status = JobStatus::DeadLetter {
                last_error: error_msg.into(),
            };
            FailOutcome::MovedToDlq
        } else {
            job.status = JobStatus::Queued;
            job.run_at = now + backoff_delay;
            FailOutcome::Rescheduled
        }
    }

    /// تحرير مبكر لعقد الإيجار عند الإيقاف الآمن (`Graceful Shutdown`) دون احتساب محاولة فاشلة جديدة.
    pub fn release_lease(&self, job_id: u64, lease_token: u64, now: Instant) -> bool {
        let mut inner = self.inner.lock().expect("job store mutex poisoned");
        let Some(job) = inner.jobs.get_mut(&job_id) else {
            return false;
        };
        match &job.status {
            JobStatus::Leased {
                lease_token: active_token,
                ..
            } if *active_token == lease_token => {
                job.attempts = job.attempts.saturating_sub(1);
                job.status = JobStatus::Queued;
                job.run_at = now;
                true
            }
            _ => false,
        }
    }

    /// قراءة لقطة من سجل مهمة لأغراض الفحص والاختبار.
    pub fn get_job(&self, job_id: u64) -> Option<JobRecord> {
        let inner = self.inner.lock().expect("job store mutex poisoned");
        inner.jobs.get(&job_id).cloned()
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
    pub worker_id: String,
    pub max_concurrency: usize,
    pub lease_duration: Duration,
    pub heartbeat_interval: Duration,
    pub poll_interval: Duration,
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

/// تشغيل مجمّع عمّال محدود (`Arc<Semaphore>` + `JoinSet` + `CancellationToken`) فوق `DurableJobStore`.
///
/// يضمن:
/// 1. عدم سحب أي عقد إيجار قبل حيازة تصريح `OwnedSemaphorePermit` (لا تراكم عقود بلا عمّال).
/// 2. تمديد إيجار المهمة دوريًا (`heartbeat_interval`) أثناء التنفيذ.
/// 3. عند تفعيل `cancel` (`SIGTERM`): التوقف فورًا عن سحب عقود جديدة، وانتظار المهام الجارية ضمن
///    `shutdown_grace`، أو تحرير عقودها صراحةً إذا أُلغيت مبكرًا.
pub async fn run_bounded_worker_pool<H, Fut>(
    store: DurableJobStore,
    config: WorkerPoolConfig,
    cancel: CancellationToken,
    handler: H,
) -> WorkerRunReport
where
    H: Fn(LeasedJob, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), String>> + Send + 'static,
{
    assert!(
        config.max_concurrency > 0,
        "max_concurrency must be greater than 0"
    );

    let semaphore = Arc::new(Semaphore::new(config.max_concurrency));
    let handler = Arc::new(handler);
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
            _ = cancel.cancelled() => break,
            acquired = Arc::clone(&semaphore).acquire_owned() => match acquired {
                Ok(p) => p,
                Err(_) => break,
            },
        };

        let Some(job) = store.claim_next(&config.worker_id, config.lease_duration, Instant::now())
        else {
            // لا توجد مهام جاهزة الآن: نحرّر التصريح فورًا ثم ننتظر poll_interval أو الإلغاء
            drop(permit);
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(config.poll_interval) => continue,
            }
        };

        let store_clone = store.clone();
        let handler_clone = Arc::clone(&handler);
        let pool_cancel = cancel.clone();
        let job_cancel = cancel.child_token();
        let lease_duration = config.lease_duration;
        let heartbeat_interval = config.heartbeat_interval;
        let base_backoff = config.base_backoff;
        let max_backoff = config.max_backoff;

        join_set.spawn(async move {
            let _permit = permit; // يتحرر تلقائيًا عند اكتمال المهمة أو إلغائها
            let job_id = job.id;
            let lease_token = job.lease_token;
            let attempt = job.attempt;

            // مهمة تمديد الإيجار الدورية (Heartbeat) طوال تنفيذ المهمة
            let hb_store = store_clone.clone();
            let hb_stop = CancellationToken::new();
            // حارس RAII يضمن إلغاء نبض القلب فورًا حتى عند abort_all() أو panic داخل المعالج
            let _hb_guard = hb_stop.clone().drop_guard();
            let hb_stop_child = hb_stop.clone();
            let lease_lost = Arc::new(AtomicBool::new(false));
            let hb_lease_lost = Arc::clone(&lease_lost);
            let hb_job_cancel = job_cancel.clone();
            let hb_handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = hb_stop_child.cancelled() => break,
                        _ = tokio::time::sleep(heartbeat_interval) => {
                            if !hb_store.renew_lease(job_id, lease_token, lease_duration, Instant::now()) {
                                // فقدان الإيجار يُلغي الرمز الفرعي لهذه المهمة فقط دون التأثير في المهام الشقيقة
                                hb_lease_lost.store(true, Ordering::Release);
                                hb_job_cancel.cancel();
                                break;
                            }
                        }
                    }
                }
            });

            let result = handler_clone(job, job_cancel.clone()).await;
            hb_stop.cancel();
            let _ = hb_handle.await;

            let lost_lease = lease_lost.load(Ordering::Acquire);
            match result {
                Ok(()) => {
                    if store_clone.ack_completed(job_id, lease_token) {
                        TaskOutcome::Completed
                    } else {
                        TaskOutcome::FencedStaleLease
                    }
                }
                Err(err)
                    if pool_cancel.is_cancelled()
                        && !lost_lease
                        && err == "cancelled_during_shutdown" =>
                {
                    if store_clone.release_lease(job_id, lease_token, Instant::now()) {
                        TaskOutcome::ReleasedOnShutdown
                    } else {
                        TaskOutcome::FencedStaleLease
                    }
                }
                Err(_) if lost_lease => TaskOutcome::FencedStaleLease,
                Err(err) => {
                    let delay = full_jitter_backoff(
                        base_backoff,
                        max_backoff,
                        attempt,
                        job_id.wrapping_mul(31) ^ u64::from(attempt),
                    );
                    match store_clone.fail_or_dlq(job_id, lease_token, err, delay, Instant::now()) {
                        FailOutcome::MovedToDlq => TaskOutcome::DeadLettered,
                        FailOutcome::Rescheduled => TaskOutcome::Retried,
                        FailOutcome::StaleLeaseIgnored => TaskOutcome::FencedStaleLease,
                    }
                }
            }
        });
    }

    // المرحلة 2: تصريف المهام الجارية ضمن مهلة الإيقاف الآمن (Shutdown Grace Window)
    let _ = tokio::time::timeout(config.shutdown_grace, async {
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[test]
    fn idempotency_key_deduplicates_duplicate_enqueues() {
        let store = DurableJobStore::new();
        let now = Instant::now();

        let first = store.enqueue("order:1001:receipt", "payload-a", 3, now);
        let second = store.enqueue("order:1001:receipt", "payload-a-dup", 3, now);

        assert_eq!(first, EnqueueOutcome::Enqueued(1));
        assert_eq!(second, EnqueueOutcome::Duplicate(1));
    }

    #[test]
    fn expired_lease_is_reclaimed_and_stale_worker_ack_is_fenced() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(10);

        store.enqueue("invoice:42", "send-email", 3, t0);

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

        store.enqueue("video:transcode:9", "4k.mp4", 3, t0);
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

        store.enqueue("poison:7", "malformed-json", 2, t0);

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
        store.enqueue("job:ok", "fast", 3, now);
        store.enqueue("job:slow-cancel", "wait-for-shutdown", 3, now);

        let cancel = CancellationToken::new();
        let started_slow = Arc::new(Notify::new());
        let completed_fast = Arc::new(Notify::new());
        let seen = Arc::new(AtomicUsize::new(0));

        let started_slow_h = Arc::clone(&started_slow);
        let completed_fast_h = Arc::clone(&completed_fast);
        let seen_h = Arc::clone(&seen);

        let config = WorkerPoolConfig {
            worker_id: "node-1".to_string(),
            max_concurrency: 2,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: Duration::from_millis(20),
            poll_interval: Duration::from_millis(10),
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
                    if job.payload == "fast" {
                        completed_fast.notify_one();
                        Ok(())
                    } else {
                        started_slow.notify_one();
                        stop.cancelled().await;
                        Err("cancelled_during_shutdown".to_string())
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
        assert_eq!(store.get_job(1).unwrap().status, JobStatus::Completed);
        assert_eq!(store.get_job(2).unwrap().status, JobStatus::Queued);
        assert_eq!(store.get_job(2).unwrap().attempts, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aborted_worker_after_shutdown_grace_stops_heartbeat_and_allows_reclaim() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store.enqueue("job:hung-abort", "hang", 3, now);

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);

        let lease_duration = Duration::from_millis(120);
        let config = WorkerPoolConfig {
            worker_id: "node-hung".to_string(),
            max_concurrency: 1,
            lease_duration,
            heartbeat_interval: Duration::from_millis(20),
            poll_interval: Duration::from_millis(10),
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
                    std::future::pending::<Result<(), String>>().await
                }
            })
            .await
        });

        started.notified().await;
        cancel.cancel();
        let _report = worker_task.await.unwrap();

        // بعد إيقاف العامل يجب أن يتوقف نبض القلب فورًا عبر DropGuard فينتهي العقد وتُسترد المهمة
        tokio::time::sleep(lease_duration + Duration::from_millis(60)).await;
        let reclaimed = store
            .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
            .expect("aborted job lease should expire once heartbeat stops");
        assert_eq!(reclaimed.id, 1);
        assert_eq!(reclaimed.attempt, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn panicking_handler_stops_heartbeat_and_allows_reclaim() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store.enqueue("job:panic-handler", "boom", 3, now);

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);

        let lease_duration = Duration::from_millis(120);
        let config = WorkerPoolConfig {
            worker_id: "node-panic".to_string(),
            max_concurrency: 1,
            lease_duration,
            heartbeat_interval: Duration::from_millis(20),
            poll_interval: Duration::from_millis(10),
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

        // تفكيك المكدس عند panic يُسقط DropGuard فيتوقف نبض القلب وينتهي عقد الإيجار للاسترداد الآمن
        tokio::time::sleep(lease_duration + Duration::from_millis(60)).await;
        let reclaimed = store
            .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
            .expect("panicked job lease should expire once heartbeat stops");
        assert_eq!(reclaimed.id, 1);
        assert_eq!(reclaimed.attempt, 2);
    }

    #[test]
    fn expired_lease_moves_to_dlq_at_max_attempts_instead_of_reclaiming_forever() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(5);

        store.enqueue("poison:expired", "crash-loop", 2, t0);
        store.enqueue("healthy:next", "ok", 2, t0 + Duration::from_secs(12));

        // المحاولة 1: يُسحب العقد ثم ينهار العامل دون fail_or_dlq
        let j1 = store.claim_next("worker-1", lease, t0).unwrap();
        assert_eq!(j1.id, 1);
        assert_eq!(j1.attempt, 1);

        // المحاولة 2 (الأخيرة): ينتهي العقد فتُسترد المهمة ثم ينهار العامل مجددًا
        let t1 = t0 + Duration::from_secs(6);
        let j2 = store.claim_next("worker-2", lease, t1).unwrap();
        assert_eq!(j2.id, 1);
        assert_eq!(j2.attempt, 2);

        // المحاولة 3: انتهى العقد وقد بلغت attempts == max_attempts (2)، فتنتقل إلى DLQ ويستمر المسح للمهمة التالية
        let t2 = t1 + Duration::from_secs(6);
        let next = store.claim_next("worker-3", lease, t2).unwrap();
        assert_eq!(next.id, 2);
        assert_eq!(next.attempt, 1);

        let poison = store.get_job(1).unwrap();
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lease_loss_cancels_only_affected_job_child_token_not_siblings() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store.enqueue("job:victim", "victim", 3, now);
        store.enqueue("job:sibling", "sibling", 3, now);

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
            worker_id: "node-1".to_string(),
            max_concurrency: 2,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: Duration::from_millis(20),
            poll_interval: Duration::from_millis(10),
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
                    if job.payload == "victim" {
                        victim_started.notify_one();
                        stop.cancelled().await;
                        victim_cancelled.notify_one();
                        Err("lease_lost".to_string())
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
        assert_eq!(reclaimed.id, 1);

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
        assert_eq!(store.get_job(2).unwrap().status, JobStatus::Completed);
        assert!(matches!(
            store.get_job(1).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_lease_on_ack_completed_counts_as_fenced_only() {
        let store = DurableJobStore::new();
        store.enqueue("job:stale-ack", "ack", 3, Instant::now());

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());

        let started_h = Arc::clone(&started);
        let proceed_h = Arc::clone(&proceed);
        let done_h = Arc::clone(&done);

        let config = WorkerPoolConfig {
            worker_id: "node-1".to_string(),
            max_concurrency: 1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: Duration::from_secs(60),
            poll_interval: Duration::from_millis(10),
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
        assert_eq!(reclaimed.id, 1);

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
            store.get_job(1).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_lease_on_release_lease_counts_as_fenced_not_released_on_shutdown() {
        let store = DurableJobStore::new();
        store.enqueue("job:stale-release", "release", 3, Instant::now());

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);

        let config = WorkerPoolConfig {
            worker_id: "node-1".to_string(),
            max_concurrency: 1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: Duration::from_secs(60),
            poll_interval: Duration::from_millis(10),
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
                    Err("cancelled_during_shutdown".to_string())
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
        assert_eq!(reclaimed.id, 1);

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
            store.get_job(1).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_lease_on_fail_or_dlq_counts_as_fenced_not_retried() {
        let store = DurableJobStore::new();
        store.enqueue("job:stale-fail", "fail", 3, Instant::now());

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());

        let started_h = Arc::clone(&started);
        let proceed_h = Arc::clone(&proceed);
        let done_h = Arc::clone(&done);

        let config = WorkerPoolConfig {
            worker_id: "node-1".to_string(),
            max_concurrency: 1,
            lease_duration: Duration::from_secs(5),
            heartbeat_interval: Duration::from_secs(60),
            poll_interval: Duration::from_millis(10),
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
                    Err("transient downstream error".to_string())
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
        assert_eq!(reclaimed.id, 1);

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
            store.get_job(1).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner == "node-reclaimer" && lease_token == reclaimed.lease_token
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
}
