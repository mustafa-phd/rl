use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const ATTEMPTS_2: NonZeroU32 = NonZeroU32::new(2).unwrap();
const ATTEMPTS_3: NonZeroU32 = NonZeroU32::new(3).unwrap();
const CONCURRENCY_1: NonZeroUsize = NonZeroUsize::MIN;
const CONCURRENCY_2: NonZeroUsize = NonZeroUsize::new(2).unwrap();

const fn jid(raw: u64) -> JobId {
    JobId::new(raw).expect("test JobId must be non-zero")
}

const fn ltok(raw: u64) -> LeaseToken {
    LeaseToken::new(raw).expect("test LeaseToken must be non-zero")
}

fn test_worker_config(worker_id: impl Into<Arc<str>>) -> WorkerPoolConfig {
    WorkerPoolConfig::try_new(
        worker_id,
        CONCURRENCY_1,
        Duration::from_secs(30),
        Duration::from_secs(5),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(1),
    )
    .expect("default test WorkerPoolConfig must be valid")
}

fn spawn_test_worker<H, Fut>(
    store: &DurableJobStore,
    config: WorkerPoolConfig,
    cancel: &CancellationToken,
    handler: H,
) -> tokio::task::JoinHandle<WorkerRunReport>
where
    H: Fn(LeasedJob, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    tokio::spawn(run_bounded_worker_pool(
        store.clone(),
        config,
        cancel.clone(),
        handler,
    ))
}

async fn reclaim_for_test(store: &DurableJobStore, expect_msg: &str) -> LeasedJob {
    store
        .claim_next(
            "node-reclaimer",
            Duration::from_secs(10),
            Instant::now() + Duration::from_secs(60),
        )
        .await
        .unwrap()
        .expect(expect_msg)
}

fn assert_fenced_reclaimed(
    report: WorkerRunReport,
    store: &DurableJobStore,
    job_id: JobId,
    reclaimed: &LeasedJob,
) {
    assert_eq!(
        report,
        WorkerRunReport {
            fenced_stale_lease: 1,
            ..WorkerRunReport::default()
        }
    );
    assert!(matches!(
        store.get_job(job_id).unwrap().status,
        JobStatus::Leased { ref owner, lease_token, .. }
            if owner.as_ref() == "node-reclaimer" && lease_token == reclaimed.lease_token
    ));
}

#[test]
fn job_id_and_lease_token_reject_zero_and_preserve_niche_size() {
    assert_eq!(JobId::new(0), None);
    assert_eq!(LeaseToken::new(0), None);
    assert_eq!(jid(1).get(), 1);
    assert_eq!(ltok(7).get(), 7);
    assert_eq!(
        std::mem::size_of::<Option<JobId>>(),
        std::mem::size_of::<u64>()
    );
    assert_eq!(
        std::mem::size_of::<Option<LeaseToken>>(),
        std::mem::size_of::<u64>()
    );
}

#[test]
fn worker_pool_config_try_new_rejects_invalid_durations() {
    assert_eq!(
        WorkerPoolConfig::try_new(
            "w",
            CONCURRENCY_1,
            Duration::ZERO,
            Duration::from_millis(50),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .unwrap_err(),
        WorkerPoolConfigError::ZeroLeaseDuration
    );
    assert_eq!(
        WorkerPoolConfig::try_new(
            "w",
            CONCURRENCY_1,
            Duration::from_secs(5),
            Duration::ZERO,
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .unwrap_err(),
        WorkerPoolConfigError::ZeroHeartbeatInterval
    );
    assert_eq!(
        WorkerPoolConfig::try_new(
            "w",
            CONCURRENCY_1,
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .unwrap_err(),
        WorkerPoolConfigError::HeartbeatNotShorterThanLease {
            heartbeat_interval: Duration::from_secs(5),
            lease_duration: Duration::from_secs(5),
        }
    );
    assert_eq!(
        WorkerPoolConfig::try_new(
            "w",
            CONCURRENCY_1,
            Duration::from_secs(5),
            Duration::from_secs(10),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .unwrap_err(),
        WorkerPoolConfigError::HeartbeatNotShorterThanLease {
            heartbeat_interval: Duration::from_secs(10),
            lease_duration: Duration::from_secs(5),
        }
    );
    assert_eq!(
        WorkerPoolConfig::try_new(
            "w",
            CONCURRENCY_1,
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_millis(100),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .unwrap_err(),
        WorkerPoolConfigError::BaseBackoffExceedsMax {
            base_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(50),
        }
    );

    let valid = WorkerPoolConfig::try_new(
        "w-valid",
        CONCURRENCY_2,
        Duration::from_secs(5),
        Duration::from_secs(1),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(2),
    )
    .expect("valid WorkerPoolConfig");
    assert_eq!(valid.worker_id().as_ref(), "w-valid");
    assert_eq!(valid.max_concurrency(), CONCURRENCY_2);
    assert_eq!(valid.lease_duration().get(), Duration::from_secs(5));
    assert_eq!(valid.heartbeat_interval().get(), Duration::from_secs(1));
    assert_eq!(valid.base_backoff(), Duration::from_millis(10));
    assert_eq!(valid.max_backoff(), Duration::from_millis(50));
    assert_eq!(valid.shutdown_grace(), Duration::from_secs(2));
}

#[tokio::test]
async fn idempotency_key_deduplicates_duplicate_enqueues() {
    let store = DurableJobStore::new();
    let now = Instant::now();

    let first = store
        .enqueue("order:1001:receipt", "payload-a", ATTEMPTS_3, now)
        .await
        .unwrap();
    let second = store
        .enqueue("order:1001:receipt", "payload-a-dup", ATTEMPTS_3, now)
        .await
        .unwrap();

    assert_eq!(first, EnqueueOutcome::Enqueued(jid(1)));
    assert_eq!(second, EnqueueOutcome::Duplicate(jid(1)));
}

#[tokio::test]
async fn duplicate_enqueue_performs_zero_arc_str_allocations() {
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

    let first = store
        .enqueue(
            Arc::clone(&initial_key),
            Arc::clone(&initial_payload),
            ATTEMPTS_3,
            now,
        )
        .await
        .unwrap();
    assert_eq!(first, EnqueueOutcome::Enqueued(jid(1)));

    let duplicate = store
        .enqueue(
            ForbidArcConversion("order:zero-alloc"),
            ForbidArcConversion("payload-ignored"),
            ATTEMPTS_3,
            now,
        )
        .await
        .unwrap();
    assert_eq!(duplicate, EnqueueOutcome::Duplicate(jid(1)));

    let stored = store.get_job(jid(1)).unwrap();
    assert!(Arc::ptr_eq(&stored.idempotency_key, &initial_key));
    assert!(Arc::ptr_eq(&stored.payload, &initial_payload));
}

#[tokio::test]
async fn expired_lease_is_reclaimed_and_stale_worker_ack_is_fenced() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = Duration::from_secs(10);

    store
        .enqueue("invoice:42", "send-email", ATTEMPTS_3, t0)
        .await
        .unwrap();

    // 1) العامل الأول يسحب المهمة ثم "يتعطل" دون ACK
    let lease1 = store
        .claim_next("worker-a", lease, t0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease1.attempt, 1);

    // قبل انتهاء الإيجار لا يمكن لعامل آخر سحبها
    assert!(
        store
            .claim_next("worker-b", lease, t0 + Duration::from_secs(5))
            .await
            .unwrap()
            .is_none()
    );

    // 2) بعد انتهاء locked_until يستردها العامل الثاني برمز تسييج جديد
    let t_reclaim = t0 + Duration::from_secs(11);
    let lease2 = store
        .claim_next("worker-b", lease, t_reclaim)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease2.id, lease1.id);
    assert_eq!(lease2.attempt, 2);
    assert_ne!(lease2.lease_token, lease1.lease_token);

    // 3) لو عاد العامل الأول المتأخر (Zombie) وحاول تجديد الإيجار أو التأكيد يُرفض برمز التسييج
    assert!(
        !store
            .renew_lease(lease1.id, lease1.lease_token, lease, t_reclaim)
            .await
            .unwrap()
    );
    assert!(
        !store
            .ack_completed(lease1.id, lease1.lease_token)
            .await
            .unwrap()
    );

    // 4) العامل الثاني يؤكد الاكتمال بنجاح
    assert!(
        store
            .ack_completed(lease2.id, lease2.lease_token)
            .await
            .unwrap()
    );
    assert_eq!(
        store.get_job(lease2.id).unwrap().status,
        JobStatus::Completed
    );
}

#[tokio::test]
async fn heartbeat_renewal_prevents_premature_reclaim_of_slow_job() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = Duration::from_secs(10);

    store
        .enqueue("video:transcode:9", "4k.mp4", ATTEMPTS_3, t0)
        .await
        .unwrap();
    let claimed = store
        .claim_next("worker-slow", lease, t0)
        .await
        .unwrap()
        .unwrap();

    // عند الثانية 7 يمدّد العامل الحي إيجاره 10 ثوانٍ إضافية (حتى الثانية 17)
    let t_hb = t0 + Duration::from_secs(7);
    assert!(
        store
            .renew_lease(claimed.id, claimed.lease_token, lease, t_hb)
            .await
            .unwrap()
    );

    // عند الثانية 12 (بعد الإيجار الأصلي 10s لكن قبل 17s) لا تُسترد المهمة
    assert!(
        store
            .claim_next("worker-other", lease, t0 + Duration::from_secs(12))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn transient_failures_retry_with_backoff_then_move_to_dlq_after_max_attempts() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = Duration::from_secs(5);

    store
        .enqueue("poison:7", "malformed-json", ATTEMPTS_2, t0)
        .await
        .unwrap();

    // المحاولة 1: تفشل فتُعاد جدولتها مع تراجع أُسّي
    let j1 = store
        .claim_next("worker-1", lease, t0)
        .await
        .unwrap()
        .unwrap();
    let backoff = full_jitter_backoff(
        Duration::from_millis(100),
        Duration::from_secs(5),
        j1.attempt,
        42,
    );
    assert!(backoff <= Duration::from_millis(100));
    assert_eq!(
        store
            .fail_or_dlq(j1.id, j1.lease_token, "transient 503", backoff, t0)
            .await
            .unwrap(),
        FailOutcome::Rescheduled
    );

    // المحاولة 2 (الأخيرة): تفشل فتنتقل إلى DLQ
    let t_retry = t0 + backoff + Duration::from_millis(1);
    let j2 = store
        .claim_next("worker-1", lease, t_retry)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(j2.attempt, 2);
    assert_eq!(
        store
            .fail_or_dlq(
                j2.id,
                j2.lease_token,
                "invalid schema",
                Duration::ZERO,
                t_retry
            )
            .await
            .unwrap(),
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
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn paused_clock_heartbeat_renewal_keeps_slow_job_alive_past_initial_lease() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    store
        .enqueue("job:slow-hb", "transcode", ATTEMPTS_3, now)
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let finish = Arc::new(Notify::new());
    let started_h = Arc::clone(&started);
    let finish_h = Arc::clone(&finish);

    let config = WorkerPoolConfig::try_new(
        "node-hb",
        CONCURRENCY_1,
        Duration::from_millis(100),
        Duration::from_millis(30),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(1),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let started = Arc::clone(&started_h);
        let finish = Arc::clone(&finish_h);
        async move {
            started.notify_one();
            finish.notified().await;
            Ok(())
        }
    });

    started.notified().await;

    // نتقدّم عبر عدة دورات نبض قلب تتجاوز مدة الإيجار الأصلية (100ms) دون استرداد المهمة
    for _ in 0..5 {
        tokio::time::advance(Duration::from_millis(35)).await;
        assert!(
            store
                .claim_next("node-other", Duration::from_secs(5), Instant::now())
                .await
                .unwrap()
                .is_none(),
            "active heartbeat must keep lease renewed past initial lease_duration"
        );
    }

    finish.notify_one();
    store
        .wait_for_completed(jid(1), Duration::from_secs(1))
        .await;
    cancel.cancel();

    let report = worker_task.await.unwrap();
    assert_eq!(
        report,
        WorkerRunReport {
            completed: 1,
            ..WorkerRunReport::default()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn graceful_shutdown_drains_inflight_and_releases_cancelled_leases() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    store
        .enqueue("job:ok", "fast", ATTEMPTS_3, now)
        .await
        .unwrap();
    store
        .enqueue("job:slow-cancel", "wait-for-shutdown", ATTEMPTS_3, now)
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let started_slow = Arc::new(Notify::new());
    let completed_fast = Arc::new(Notify::new());
    let seen = Arc::new(AtomicUsize::new(0));

    let started_slow_h = Arc::clone(&started_slow);
    let completed_fast_h = Arc::clone(&completed_fast);
    let seen_h = Arc::clone(&seen);

    let config = WorkerPoolConfig::try_new(
        "node-1",
        CONCURRENCY_2,
        Duration::from_secs(5),
        Duration::from_millis(20),
        Duration::from_millis(10),
        Duration::from_millis(100),
        Duration::from_secs(2),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |job, stop| {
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
    assert_eq!(store.get_job(jid(1)).unwrap().status, JobStatus::Completed);
    assert_eq!(store.get_job(jid(2)).unwrap().status, JobStatus::Queued);
    assert_eq!(store.get_job(jid(2)).unwrap().attempts, 0);
}

#[tokio::test(start_paused = true)]
async fn aborted_worker_after_shutdown_grace_stops_heartbeat_and_allows_reclaim() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    store
        .enqueue("job:hung-abort", "hang", ATTEMPTS_3, now)
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let started_h = Arc::clone(&started);

    let lease_duration = Duration::from_millis(120);
    let config = WorkerPoolConfig::try_new(
        "node-hung",
        CONCURRENCY_1,
        lease_duration,
        Duration::from_millis(20),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_millis(40),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let started = Arc::clone(&started_h);
        async move {
            started.notify_one();
            // تجاهل إشارة الإيقاف لمحاكاة مهمة معلّقة تتجاوز shutdown_grace وتُوقف عبر abort_all()
            std::future::pending::<Result<(), JobError>>().await
        }
    });

    started.notified().await;
    cancel.cancel();
    let report = worker_task.await.unwrap();
    assert_eq!(
        report,
        WorkerRunReport {
            aborted: 1,
            ..WorkerRunReport::default()
        }
    );

    // بعد إيقاف العامل يُسقط مؤقّت نبض القلب المضمّن تلقائيًا فينتهي العقد وتُسترد المهمة
    tokio::time::advance(lease_duration + Duration::from_millis(60)).await;
    let reclaimed = store
        .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
        .await
        .unwrap()
        .expect("aborted job lease should expire once heartbeat stops");
    assert_eq!(reclaimed.id, jid(1));
    assert_eq!(reclaimed.attempt, 2);
}

#[tokio::test(start_paused = true)]
async fn panicking_handler_stops_heartbeat_and_allows_reclaim() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    store
        .enqueue("job:panic-handler", "boom", ATTEMPTS_3, now)
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let started_h = Arc::clone(&started);

    let lease_duration = Duration::from_millis(120);
    let config = WorkerPoolConfig::try_new(
        "node-panic",
        CONCURRENCY_1,
        lease_duration,
        Duration::from_millis(20),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_millis(200),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let started = Arc::clone(&started_h);
        async move {
            started.notify_one();
            panic!("simulated worker handler panic");
        }
    });

    started.notified().await;
    cancel.cancel();
    let report = worker_task.await.unwrap();
    assert_eq!(
        report,
        WorkerRunReport {
            panicked: 1,
            ..WorkerRunReport::default()
        }
    );

    // تفكيك المكدس عند panic يُسقط مؤقّت نبض القلب المضمّن فورًا فينتهي عقد الإيجار للاسترداد الآمن
    tokio::time::advance(lease_duration + Duration::from_millis(60)).await;
    let reclaimed = store
        .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
        .await
        .unwrap()
        .expect("panicked job lease should expire once heartbeat stops");
    assert_eq!(reclaimed.id, jid(1));
    assert_eq!(reclaimed.attempt, 2);
}

#[tokio::test]
async fn expired_lease_moves_to_dlq_at_max_attempts_instead_of_reclaiming_forever() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = Duration::from_secs(5);

    store
        .enqueue("poison:expired", "crash-loop", ATTEMPTS_2, t0)
        .await
        .unwrap();
    store
        .enqueue(
            "healthy:next",
            "ok",
            ATTEMPTS_2,
            t0 + Duration::from_secs(12),
        )
        .await
        .unwrap();

    // المحاولة 1: يُسحب العقد ثم ينهار العامل دون fail_or_dlq
    let j1 = store
        .claim_next("worker-1", lease, t0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(j1.id, jid(1));
    assert_eq!(j1.attempt, 1);

    // المحاولة 2 (الأخيرة): ينتهي العقد فتُسترد المهمة ثم ينهار العامل مجددًا
    let t1 = t0 + Duration::from_secs(6);
    let j2 = store
        .claim_next("worker-2", lease, t1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(j2.id, jid(1));
    assert_eq!(j2.attempt, 2);

    // المحاولة 3: انتهى العقد وقد بلغت attempts == max_attempts (2)، فتنتقل إلى DLQ ويستمر المسح للمهمة التالية
    let t2 = t1 + Duration::from_secs(6);
    let next = store
        .claim_next("worker-3", lease, t2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(next.id, jid(2));
    assert_eq!(next.attempt, 1);

    let poison = store.get_job(jid(1)).unwrap();
    assert_eq!(poison.attempts, 2);
    assert!(matches!(
        poison.status,
        JobStatus::DeadLetter { ref last_error } if !last_error.is_empty()
    ));

    assert!(
        store
            .ack_completed(next.id, next.lease_token)
            .await
            .unwrap()
    );
    assert!(
        store
            .claim_next("worker-3", lease, t2 + Duration::from_secs(60))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn lease_loss_cancels_only_affected_job_child_token_not_siblings() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    store
        .enqueue("job:victim", "victim", ATTEMPTS_3, now)
        .await
        .unwrap();
    store
        .enqueue("job:sibling", "sibling", ATTEMPTS_3, now)
        .await
        .unwrap();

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

    let config = WorkerPoolConfig::try_new(
        "node-1",
        CONCURRENCY_2,
        Duration::from_secs(5),
        Duration::from_millis(20),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(2),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |job, stop| {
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
    });

    // ننتظر دخول المهمتين معًا قيد التنفيذ
    victim_started.notified().await;
    sibling_started.notified().await;

    // يسترد عامل آخر عقد المهمة الأولى (id=1) فقط برمز تسييج جديد بينما تبقى المهمة الشقيقة (id=2) سليمة
    let reclaimed = reclaim_for_test(&store, "victim job should be reclaimed").await;
    assert_eq!(reclaimed.id, jid(1));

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
            fenced_stale_lease: 1,
            ..WorkerRunReport::default()
        }
    );
    assert_eq!(store.get_job(jid(2)).unwrap().status, JobStatus::Completed);
    assert!(matches!(
        store.get_job(jid(1)).unwrap().status,
        JobStatus::Leased { ref owner, lease_token, .. }
            if owner.as_ref() == "node-reclaimer" && lease_token == reclaimed.lease_token
    ));
}

#[tokio::test(start_paused = true)]
async fn stale_lease_on_ack_completed_counts_as_fenced_only() {
    let store = DurableJobStore::new();
    store
        .enqueue("job:stale-ack", "ack", ATTEMPTS_3, Instant::now())
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let proceed = Arc::new(Notify::new());
    let done = Arc::new(Notify::new());

    let started_h = Arc::clone(&started);
    let proceed_h = Arc::clone(&proceed);
    let done_h = Arc::clone(&done);

    let config = WorkerPoolConfig::try_new(
        "node-1",
        CONCURRENCY_1,
        Duration::from_secs(120),
        Duration::from_secs(60),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(2),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let started = Arc::clone(&started_h);
        let proceed = Arc::clone(&proceed_h);
        let done = Arc::clone(&done_h);
        async move {
            started.notify_one();
            proceed.notified().await;
            done.notify_one();
            Ok(())
        }
    });

    started.notified().await;
    let reclaimed = store
        .claim_next(
            "node-reclaimer",
            Duration::from_secs(10),
            Instant::now() + Duration::from_secs(200),
        )
        .await
        .unwrap()
        .expect("job should be reclaimed before stale ack");
    assert_eq!(reclaimed.id, jid(1));

    proceed.notify_one();
    done.notified().await;
    cancel.cancel();

    let report = worker_task.await.unwrap();
    assert_fenced_reclaimed(report, &store, jid(1), &reclaimed);
}

#[tokio::test(start_paused = true)]
async fn stale_lease_on_release_lease_counts_as_fenced_not_released_on_shutdown() {
    let store = DurableJobStore::new();
    store
        .enqueue("job:stale-release", "release", ATTEMPTS_3, Instant::now())
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let started_h = Arc::clone(&started);

    let config = WorkerPoolConfig::try_new(
        "node-1",
        CONCURRENCY_1,
        Duration::from_secs(120),
        Duration::from_secs(60),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(2),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, stop| {
        let started = Arc::clone(&started_h);
        async move {
            started.notify_one();
            stop.cancelled().await;
            Err(JobError::CancelledForShutdown)
        }
    });

    started.notified().await;
    let reclaimed = store
        .claim_next(
            "node-reclaimer",
            Duration::from_secs(10),
            Instant::now() + Duration::from_secs(200),
        )
        .await
        .unwrap()
        .expect("job should be reclaimed before shutdown release");
    assert_eq!(reclaimed.id, jid(1));

    cancel.cancel();
    let report = worker_task.await.unwrap();
    assert_fenced_reclaimed(report, &store, jid(1), &reclaimed);
}

#[tokio::test(start_paused = true)]
async fn stale_lease_on_fail_or_dlq_counts_as_fenced_not_retried() {
    let store = DurableJobStore::new();
    store
        .enqueue("job:stale-fail", "fail", ATTEMPTS_3, Instant::now())
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let proceed = Arc::new(Notify::new());
    let done = Arc::new(Notify::new());

    let started_h = Arc::clone(&started);
    let proceed_h = Arc::clone(&proceed);
    let done_h = Arc::clone(&done);

    let config = WorkerPoolConfig::try_new(
        "node-1",
        CONCURRENCY_1,
        Duration::from_secs(120),
        Duration::from_secs(60),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(2),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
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
    });

    started.notified().await;
    let reclaimed = store
        .claim_next(
            "node-reclaimer",
            Duration::from_secs(10),
            Instant::now() + Duration::from_secs(200),
        )
        .await
        .unwrap()
        .expect("job should be reclaimed before stale fail_or_dlq");
    assert_eq!(reclaimed.id, jid(1));

    proceed.notify_one();
    done.notified().await;
    cancel.cancel();

    let report = worker_task.await.unwrap();
    assert_fenced_reclaimed(report, &store, jid(1), &reclaimed);
}

#[test]
fn full_jitter_backoff_handles_u64_max_and_saturating_durations_without_overflow() {
    let u64_max_ms = Duration::from_millis(u64::MAX);
    let u64_max_plus_one_ms = u64_max_ms + Duration::from_millis(1);

    for seed in [0u64, 1, 42, u64::MAX] {
        let at_u64_max = full_jitter_backoff(u64_max_ms, u64_max_ms, 1, seed);
        let at_plus_one = full_jitter_backoff(u64_max_plus_one_ms, u64_max_plus_one_ms, 1, seed);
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

#[tokio::test]
async fn claim_next_stays_constant_work_after_10000_completed_jobs() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = Duration::from_secs(5);

    // 1) إدراج وإكمال 10,000 مهمة لتكديس تاريخ كبير من السجلات المنتهية
    for i in 0..10_000u64 {
        let key = format!("history:{i}");
        let expected_id = jid(i + 1);
        let outcome = store
            .enqueue(key, "completed-payload", ATTEMPTS_2, t0)
            .await
            .unwrap();
        assert_eq!(outcome, EnqueueOutcome::Enqueued(expected_id));
        let claimed = store
            .claim_next("worker-hist", lease, t0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, expected_id);
        assert!(
            store
                .ack_completed(claimed.id, claimed.lease_token)
                .await
                .unwrap()
        );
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
    let Ok(EnqueueOutcome::Enqueued(active_id)) = store
        .enqueue(
            Arc::clone(&active_key),
            Arc::clone(&active_payload),
            ATTEMPTS_2,
            t0,
        )
        .await
    else {
        panic!("expected new active job to be enqueued");
    };

    let claimed = store
        .claim_next("worker-active", lease, t0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, active_id);
    assert!(Arc::ptr_eq(&claimed.idempotency_key, &active_key));
    assert!(Arc::ptr_eq(&claimed.payload, &active_payload));

    {
        let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(inner.queued_index.is_empty());
        assert_eq!(inner.leased_index.len(), 1);
    }

    assert!(
        store
            .ack_completed(claimed.id, claimed.lease_token)
            .await
            .unwrap()
    );
    assert_eq!(store.next_wake_deadline(), None);
}

#[tokio::test(start_paused = true)]
async fn idle_worker_pool_wakes_immediately_on_enqueue_release_and_fail_without_polling() {
    let store = DurableJobStore::new();
    assert_eq!(store.next_wake_deadline(), None);

    let cancel = CancellationToken::new();
    let processed_tx = Arc::new(Notify::new());
    let processed_count = Arc::new(AtomicUsize::new(0));

    let processed_tx_h = Arc::clone(&processed_tx);
    let processed_count_h = Arc::clone(&processed_count);

    let config = WorkerPoolConfig::try_new(
        "node-notify",
        CONCURRENCY_1,
        Duration::from_secs(30),
        Duration::from_secs(15),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(1),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let processed_tx = Arc::clone(&processed_tx_h);
        let processed_count = Arc::clone(&processed_count_h);
        async move {
            processed_count.fetch_add(1, Ordering::AcqRel);
            processed_tx.notify_one();
            Ok(())
        }
    });

    // إتاحة الفرصة للمجمّع ليدخل حالة الانتظار الصامت على Notify (لا يوجد أي مؤقّت polling)
    tokio::task::yield_now().await;

    // 1) الإيقاظ الفوري عند enqueue
    let t_enq = Instant::now();
    store
        .enqueue("wake:enqueue", "p1", ATTEMPTS_3, t_enq)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
        .await
        .expect("idle worker must wake immediately on enqueue");
    assert_eq!(processed_count.load(Ordering::Acquire), 1);
    store
        .wait_for_completed(jid(1), Duration::from_secs(1))
        .await;

    // 2) الإيقاظ الفوري عند release_lease (مهمة مؤجّرة مسبقًا تُحرَّر الآن)
    let t_rel = Instant::now();
    store
        .enqueue(
            "wake:release",
            "p2",
            ATTEMPTS_3,
            t_rel + Duration::from_secs(60),
        )
        .await
        .unwrap();
    let manual_lease = store
        .claim_next(
            "external-worker",
            Duration::from_secs(60),
            t_rel + Duration::from_secs(60),
        )
        .await
        .unwrap()
        .expect("manual lease for release test");
    assert_eq!(manual_lease.id, jid(2));
    assert!(
        store
            .release_lease(manual_lease.id, manual_lease.lease_token, Instant::now())
            .await
            .unwrap()
    );
    tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
        .await
        .expect("idle worker must wake immediately on release_lease");
    assert_eq!(processed_count.load(Ordering::Acquire), 2);
    store
        .wait_for_completed(jid(2), Duration::from_secs(1))
        .await;

    // 3) الإيقاظ الفوري عند fail_or_dlq (إعادة جدولة بتأخير 0)
    let t_fail = Instant::now();
    store
        .enqueue(
            "wake:fail",
            "p3",
            ATTEMPTS_3,
            t_fail + Duration::from_secs(60),
        )
        .await
        .unwrap();
    let manual_lease2 = store
        .claim_next(
            "external-worker",
            Duration::from_secs(60),
            t_fail + Duration::from_secs(60),
        )
        .await
        .unwrap()
        .expect("manual lease for fail_or_dlq test");
    assert_eq!(manual_lease2.id, jid(3));
    assert_eq!(
        store
            .fail_or_dlq(
                manual_lease2.id,
                manual_lease2.lease_token,
                "transient",
                Duration::ZERO,
                Instant::now()
            )
            .await
            .unwrap(),
        FailOutcome::Rescheduled
    );
    tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
        .await
        .expect("idle worker must wake immediately on fail_or_dlq");
    assert_eq!(processed_count.load(Ordering::Acquire), 3);
    store
        .wait_for_completed(jid(3), Duration::from_secs(1))
        .await;

    cancel.cancel();
    let report = worker_task.await.unwrap();
    assert_eq!(report.completed, 3);
}

#[tokio::test(start_paused = true)]
async fn worker_id_arc_str_is_shared_without_allocation_across_claims() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    let worker_id: Arc<str> = Arc::from("worker-zero-alloc");

    store.enqueue("arc:1", "p1", ATTEMPTS_3, now).await.unwrap();
    store.enqueue("arc:2", "p2", ATTEMPTS_3, now).await.unwrap();

    // 1) تحقق مباشر عبر claim_next مع Arc<str>
    let lease1 = store
        .claim_next(Arc::clone(&worker_id), Duration::from_secs(5), now)
        .await
        .unwrap()
        .expect("first job should be claimed");
    let owner1 = match store.get_job(lease1.id).unwrap().status {
        JobStatus::Leased { owner, .. } => owner,
        other => panic!("expected Leased status, got {other:?}"),
    };
    assert!(
        Arc::ptr_eq(&owner1, &worker_id),
        "claim_next must store Arc<str> without reallocating"
    );
    assert!(
        store
            .ack_completed(lease1.id, lease1.lease_token)
            .await
            .unwrap()
    );

    // 2) تحقق عبر run_bounded_worker_pool أن JobStatus::Leased.owner يشارك نفس تخصيص worker_id
    let cancel = CancellationToken::new();
    let checked = Arc::new(Notify::new());
    let checked_h = Arc::clone(&checked);
    let store_check = store.clone();
    let expected_worker_id = Arc::clone(&worker_id);

    let config = test_worker_config(Arc::clone(&worker_id));

    let worker_task = spawn_test_worker(&store, config, &cancel, move |job, _stop| {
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
    });

    tokio::time::timeout(Duration::from_secs(1), checked.notified())
        .await
        .expect("pool should claim and inspect second job");
    store
        .wait_for_completed(jid(2), Duration::from_secs(1))
        .await;
    cancel.cancel();
    let report = worker_task.await.unwrap();
    assert_eq!(report.completed, 1);
}

#[tokio::test(start_paused = true)]
async fn permanent_job_error_moves_directly_to_dlq_and_fences_stale_leases() {
    // 1) اختبار مباشر على المخزن: dead_letter يحترم التسييج وينقل مباشرةً إلى DLQ من المحاولة الأولى
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    store
        .enqueue("perm:direct", "bad-schema", ATTEMPTS_3, t0)
        .await
        .unwrap();
    let lease = store
        .claim_next("worker-1", Duration::from_secs(5), t0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease.attempt, 1);
    assert_eq!(
        store
            .dead_letter(lease.id, ltok(lease.lease_token.get() + 99), "stale")
            .await
            .unwrap(),
        DeadLetterOutcome::StaleLeaseIgnored
    );
    assert_eq!(
        store
            .dead_letter(lease.id, lease.lease_token, "invalid schema")
            .await
            .unwrap(),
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
            .await
            .unwrap()
            .is_none()
    );

    // 2) اختبار عبر مجمّع العمّال: JobError::Permanent ينقل إلى DLQ من المحاولة 1 رغم max_attempts == 3
    let pool_store = DurableJobStore::new();
    pool_store
        .enqueue("perm:pool", "malformed", ATTEMPTS_3, Instant::now())
        .await
        .unwrap();
    let cancel = CancellationToken::new();
    let handled = Arc::new(Notify::new());
    let handled_h = Arc::clone(&handled);

    let worker_task = spawn_test_worker(
        &pool_store,
        test_worker_config("node-perm"),
        &cancel,
        move |_job, _stop| {
            let handled = Arc::clone(&handled_h);
            async move {
                handled.notify_one();
                Err(JobError::Permanent("invalid json payload".to_string()))
            }
        },
    );

    handled.notified().await;
    tokio::task::yield_now().await;
    cancel.cancel();

    let report = worker_task.await.unwrap();
    assert_eq!(
        report,
        WorkerRunReport {
            dead_lettered: 1,
            ..WorkerRunReport::default()
        }
    );
    let pool_job = pool_store.get_job(jid(1)).unwrap();
    assert_eq!(pool_job.attempts, 1);
    assert_eq!(
        pool_job.status,
        JobStatus::DeadLetter {
            last_error: "invalid json payload".to_string()
        }
    );

    // 3) تسييج JobError::Permanent عند استرداد العقد من عامل آخر قبل عودة المعالج
    let fence_store = DurableJobStore::new();
    fence_store
        .enqueue("perm:fenced", "malformed", ATTEMPTS_3, Instant::now())
        .await
        .unwrap();
    let fence_cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let proceed = Arc::new(Notify::new());
    let done = Arc::new(Notify::new());

    let started_h = Arc::clone(&started);
    let proceed_h = Arc::clone(&proceed);
    let done_h = Arc::clone(&done);

    let fence_config = WorkerPoolConfig::try_new(
        "node-perm-stale",
        CONCURRENCY_1,
        Duration::from_secs(120),
        Duration::from_secs(60),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(1),
    )
    .unwrap();

    let fence_task = spawn_test_worker(
        &fence_store,
        fence_config,
        &fence_cancel,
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
    );

    started.notified().await;
    let reclaimed = fence_store
        .claim_next(
            "node-reclaimer",
            Duration::from_secs(10),
            Instant::now() + Duration::from_secs(200),
        )
        .await
        .unwrap()
        .expect("job should be reclaimed before stale permanent error");

    proceed.notify_one();
    done.notified().await;
    fence_cancel.cancel();

    let fence_report = fence_task.await.unwrap();
    assert_fenced_reclaimed(fence_report, &fence_store, jid(1), &reclaimed);
}

#[tokio::test(start_paused = true)]
async fn cancelled_for_shutdown_outside_pool_shutdown_retries_and_exhausts_attempts() {
    let store = DurableJobStore::new();
    store
        .enqueue(
            "buggy:cancel",
            "spurious-cancel",
            ATTEMPTS_2,
            Instant::now(),
        )
        .await
        .unwrap();

    let cancel = CancellationToken::new();
    let attempts_seen = Arc::new(AtomicUsize::new(0));
    let exhausted = Arc::new(Notify::new());

    let attempts_seen_h = Arc::clone(&attempts_seen);
    let exhausted_h = Arc::clone(&exhausted);

    let config = WorkerPoolConfig::try_new(
        "node-spurious",
        CONCURRENCY_1,
        Duration::from_secs(30),
        Duration::from_secs(5),
        Duration::ZERO,
        Duration::ZERO,
        Duration::from_secs(1),
    )
    .unwrap();

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let attempts_seen = Arc::clone(&attempts_seen_h);
        let exhausted = Arc::clone(&exhausted_h);
        async move {
            if attempts_seen.fetch_add(1, Ordering::AcqRel) + 1 >= 2 {
                exhausted.notify_one();
            }
            Err(JobError::CancelledForShutdown)
        }
    });

    tokio::time::timeout(Duration::from_secs(1), exhausted.notified())
        .await
        .expect("spurious CancelledForShutdown must increment attempts and exhaust");
    tokio::task::yield_now().await;
    cancel.cancel();

    let report = worker_task.await.unwrap();
    assert_eq!(report.released_on_shutdown, 0);
    assert_eq!(report.retried, 1);
    assert_eq!(report.dead_lettered, 1);
    assert_eq!(store.get_job(jid(1)).unwrap().attempts, 2);
    assert!(matches!(
        store.get_job(jid(1)).unwrap().status,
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

#[tokio::test]
async fn mint_job_id_and_mint_lease_token_return_overflow_errors_at_u64_max() {
    let mut inner = StoreInner {
        next_id: NonZeroU64::MAX,
        next_lease_token: NonZeroU64::MAX,
        ..Default::default()
    };
    assert_eq!(inner.mint_job_id(), Err(StoreError::JobIdExhausted));
    assert_eq!(inner.next_id, NonZeroU64::MAX);

    assert_eq!(
        inner.mint_lease_token(),
        Err(StoreError::LeaseTokenExhausted)
    );
    assert_eq!(inner.next_lease_token, NonZeroU64::MAX);

    // التحقق من تمرير الأخطاء عبر واجهتَي DurableJobStore::enqueue و claim_next دون فقدان المهمة
    let store = DurableJobStore::new();
    let now = Instant::now();
    store.inner.lock().unwrap().next_id = NonZeroU64::MAX;
    assert_eq!(
        store
            .enqueue("overflow:job", "payload", ATTEMPTS_2, now)
            .await,
        Err(StoreError::JobIdExhausted)
    );

    // إعادة ضبط next_id لإدراج مهمة صالحة ثم استنفاد next_lease_token عند claim_next
    store.inner.lock().unwrap().next_id = NonZeroU64::MIN;
    let outcome = store
        .enqueue("overflow:lease", "payload", ATTEMPTS_2, now)
        .await
        .expect("enqueue must succeed after resetting next_id");
    let EnqueueOutcome::Enqueued(job_id) = outcome else {
        panic!("expected fresh job");
    };
    store.inner.lock().unwrap().next_lease_token = NonZeroU64::MAX;
    assert_eq!(
        store
            .claim_next("worker-overflow", Duration::from_secs(5), now)
            .await,
        Err(StoreError::LeaseTokenExhausted)
    );
    // يجب أن تبقى المهمة في الفهرس النشط قابلة للسحب بعد استعادة الرموز
    store.inner.lock().unwrap().next_lease_token = NonZeroU64::MIN;
    let claimed = store
        .claim_next("worker-recovery", Duration::from_secs(5), now)
        .await
        .expect("claim must succeed")
        .expect("job must remain queued after lease token exhaustion");
    assert_eq!(claimed.id, job_id);
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TMP_FILE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "level_04_tokio_{prefix}_{}_{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn list_dir_entries_blocking(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .expect("read test dir")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn write_bytes_blocking(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write test bytes");
}

#[cfg(unix)]
fn set_dir_readonly_blocking(dir: &Path, readonly: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if readonly { 0o555 } else { 0o755 };
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
        .expect("update test directory permissions");
}

#[derive(Debug, PartialEq, Eq)]
struct StoreStateFingerprint {
    next_id: NonZeroU64,
    next_lease_token: NonZeroU64,
    queued_index: BTreeSet<(Instant, JobId)>,
    leased_index: BTreeSet<(Instant, JobId)>,
    by_idempotency_key: HashMap<Arc<str>, JobId>,
    jobs: HashMap<JobId, (JobStatus, u32, Instant)>,
}

fn snapshot_fingerprint(store: &DurableJobStore) -> StoreStateFingerprint {
    let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
    let jobs = inner
        .jobs
        .iter()
        .map(|(&id, rec)| (id, (rec.status.clone(), rec.attempts, rec.run_at)))
        .collect();
    StoreStateFingerprint {
        next_id: inner.next_id,
        next_lease_token: inner.next_lease_token,
        queued_index: inner.queued_index.clone(),
        leased_index: inner.leased_index.clone(),
        by_idempotency_key: inner.by_idempotency_key.clone(),
        jobs,
    }
}

#[tokio::test]
async fn durable_store_persists_and_reloads_across_simulated_restart() {
    let dir = TempDirGuard::new("durable_restart");
    let db_path = dir.path.join("jobs.snapshot");

    let now = Instant::now();
    let (completed_id, dlq_id, queued_id, leased_id, leased_token) = {
        let store = DurableJobStore::open(&db_path)
            .await
            .expect("open fresh durable store");
        assert_eq!(store.storage_path(), Some(db_path.as_path()));
        assert!(db_path.exists());

        let EnqueueOutcome::Enqueued(completed_id) = store
            .enqueue("order:1:arabic", "إيصال\nمتعدد السطور", ATTEMPTS_3, now)
            .await
            .unwrap()
        else {
            panic!("expected fresh job");
        };
        let EnqueueOutcome::Enqueued(dlq_id) = store
            .enqueue("order:2:poison", "bad-payload", ATTEMPTS_2, now)
            .await
            .unwrap()
        else {
            panic!("expected fresh job");
        };
        let EnqueueOutcome::Enqueued(leased_id) = store
            .enqueue("order:3:inflight", "still-running", ATTEMPTS_3, now)
            .await
            .unwrap()
        else {
            panic!("expected fresh job");
        };
        let EnqueueOutcome::Enqueued(queued_id) = store
            .enqueue("order:4:queued", "waiting-job", ATTEMPTS_2, now)
            .await
            .unwrap()
        else {
            panic!("expected fresh job");
        };

        let c1 = store
            .claim_next("worker-a", Duration::from_secs(30), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(c1.id, completed_id);
        assert!(store.ack_completed(c1.id, c1.lease_token).await.unwrap());

        let c2 = store
            .claim_next("worker-a", Duration::from_secs(30), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(c2.id, dlq_id);
        assert_eq!(
            store
                .dead_letter(c2.id, c2.lease_token, "schema error")
                .await
                .unwrap(),
            DeadLetterOutcome::MovedToDlq
        );

        let c3 = store
            .claim_next("worker-a", Duration::from_secs(30), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(c3.id, leased_id);
        store.sync_to_disk().await.expect("explicit sync_to_disk");

        (completed_id, dlq_id, queued_id, leased_id, c3.lease_token)
    }; // إسقاط المخزن لمحاكاة إغلاق/انهيار العملية بالكامل

    // التحقق من عدم بقاء أي ملفات .tmp يتيمة في المجلد بعد الاستبدال الذرّي
    let dir_path = dir.path.clone();
    let entries = tokio::task::spawn_blocking(move || list_dir_entries_blocking(&dir_path))
        .await
        .unwrap();
    assert_eq!(entries, vec!["jobs.snapshot".to_string()]);

    // إعادة الفتح من القرص والتحقق من استرداد كل الحالات والمفاتيح والعدّادات
    let reopened = DurableJobStore::open(&db_path)
        .await
        .expect("reload persisted durable store");

    let rec_completed = reopened.get_job(completed_id).unwrap();
    assert_eq!(rec_completed.status, JobStatus::Completed);
    assert_eq!(rec_completed.payload.as_ref(), "إيصال\nمتعدد السطور");

    let rec_dlq = reopened.get_job(dlq_id).unwrap();
    assert_eq!(
        rec_dlq.status,
        JobStatus::DeadLetter {
            last_error: "schema error".to_string(),
        }
    );

    let rec_leased = reopened.get_job(leased_id).unwrap();
    assert!(matches!(
        rec_leased.status,
        JobStatus::Leased {
            ref owner,
            lease_token,
            ..
        } if owner.as_ref() == "worker-a" && lease_token == leased_token
    ));

    let rec_queued = reopened.get_job(queued_id).unwrap();
    assert_eq!(rec_queued.status, JobStatus::Queued);

    // مفتاح عدم التكرار ما زال محفوظًا عبر إعادة التشغيل
    let dup = reopened
        .enqueue("order:1:arabic", "ignored", ATTEMPTS_3, Instant::now())
        .await
        .unwrap();
    assert_eq!(dup, EnqueueOutcome::Duplicate(completed_id));

    // إدراج مهمة جديدة يواصل الترقيم التصاعدي دون تصادم مع المعرّفات المستردة
    let EnqueueOutcome::Enqueued(fresh_id) = reopened
        .enqueue(
            "order:5:after-restart",
            "post-restart",
            ATTEMPTS_2,
            Instant::now(),
        )
        .await
        .unwrap()
    else {
        panic!("expected fresh post-restart job");
    };
    assert!(fresh_id > queued_id);

    // سحب المهمة التي كانت في حالة Queued قبل إعادة التشغيل
    let claimed = reopened
        .claim_next("worker-b", Duration::from_secs(10), Instant::now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, queued_id);
    assert!(claimed.lease_token > leased_token);
}

#[tokio::test]
async fn durable_store_open_rejects_corrupted_snapshot() {
    let dir = TempDirGuard::new("durable_corrupt");
    let db_path = dir.path.join("corrupt.snapshot");
    let path_for_write = db_path.clone();
    tokio::task::spawn_blocking(move || {
        write_bytes_blocking(&path_for_write, b"NOT_A_VALID_SNAPSHOT");
    })
    .await
    .unwrap();

    let err = DurableJobStore::open(&db_path)
        .await
        .err()
        .expect("corrupted snapshot must return Persistence error");
    assert!(matches!(err, StoreError::Persistence(_)));
}

#[tokio::test]
async fn snapshot_rejects_bit_rot_old_magic_and_non_monotonic_counters() {
    let now = Instant::now();
    let now_ms = now_epoch_ms();

    let store = DurableJobStore::new();
    store
        .enqueue("snap:1", "payload-1", ATTEMPTS_3, now)
        .await
        .unwrap();
    let claimed = store
        .claim_next("worker-snap", Duration::from_secs(30), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, jid(1));

    let valid_bytes = {
        let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        encode_snapshot(&inner, now, now_ms)
    };
    // اللقطة السليمة تُفكّ بنجاح
    assert!(decode_snapshot(&valid_bytes, now, now_ms).is_ok());

    // 1) رفض تلف بت واحد في البيانات (Bit-Rot CRC32)
    let mut bit_rot = valid_bytes.clone();
    let mid = SNAPSHOT_MAGIC.len() + 2;
    bit_rot[mid] ^= 0x01;
    let err = decode_snapshot(&bit_rot, now, now_ms)
        .err()
        .expect("bit-rot snapshot must fail checksum");
    assert!(matches!(err, StoreError::Persistence(_)));

    // 2) رفض لقطة مقطوعة
    let truncated = &valid_bytes[..SNAPSHOT_MAGIC.len()];
    assert!(matches!(
        decode_snapshot(truncated, now, now_ms),
        Err(StoreError::Persistence(_))
    ));

    // 3) رفض ترويسة DJOB0001 القديمة حتى لو أُعيد حساب CRC32
    let mut old_magic = valid_bytes[..valid_bytes.len() - SNAPSHOT_CHECKSUM_LEN].to_vec();
    old_magic[..8].copy_from_slice(b"DJOB0001");
    let crc = crc32_ieee(&old_magic);
    old_magic.extend_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        decode_snapshot(&old_magic, now, now_ms),
        Err(StoreError::Persistence(_))
    ));

    // 4) رفض next_id <= max(job.id) حتى مع CRC32 صالح
    let mut bad_next_id = valid_bytes[..valid_bytes.len() - SNAPSHOT_CHECKSUM_LEN].to_vec();
    bad_next_id[8..16].copy_from_slice(&1u64.to_le_bytes()); // job.id == 1 == next_id
    let crc = crc32_ieee(&bad_next_id);
    bad_next_id.extend_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        decode_snapshot(&bad_next_id, now, now_ms),
        Err(StoreError::Persistence(_))
    ));

    // 5) رفض next_lease_token <= max(lease_token) حتى مع CRC32 صالح
    let mut bad_next_token = valid_bytes[..valid_bytes.len() - SNAPSHOT_CHECKSUM_LEN].to_vec();
    bad_next_token[16..24].copy_from_slice(&claimed.lease_token.get().to_le_bytes());
    let crc = crc32_ieee(&bad_next_token);
    bad_next_token.extend_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        decode_snapshot(&bad_next_token, now, now_ms),
        Err(StoreError::Persistence(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn disk_write_failure_preserves_last_durable_snapshot_across_all_transitions() {
    let dir = TempDirGuard::new("durable_rollback");
    let db_path = dir.path.join("jobs.snapshot");
    let store = DurableJobStore::open(&db_path).await.unwrap();
    let t0 = Instant::now();
    let lease_dur = Duration::from_secs(5);

    // تجهيز مهمتين: الأولى مؤجّرة (تُختبر عليها انتقالات العقد الخمسة + انتهاء الإيجار)، والثانية في الطابور
    store
        .enqueue("rb:leased", "p1", const { NonZeroU32::new(1).unwrap() }, t0)
        .await
        .unwrap();
    store
        .enqueue("rb:queued", "p2", ATTEMPTS_3, t0)
        .await
        .unwrap();
    let leased = store
        .claim_next("worker-1", lease_dur, t0)
        .await
        .unwrap()
        .expect("claim first job");
    assert_eq!(leased.id, jid(1));

    let durable_before = snapshot_fingerprint(&store);

    // حقن فشل كتابة قرص بتحويل المجلد الأب إلى للقراءة فقط
    let dir_path = dir.path.clone();
    tokio::task::spawn_blocking(move || set_dir_readonly_blocking(&dir_path, true))
        .await
        .unwrap();

    // 1) enqueue يفشل ويحفظ الذاكرة مطابقة لآخر لقطة دائمة
    assert!(matches!(
        store.enqueue("rb:new", "p3", ATTEMPTS_2, t0).await,
        Err(StoreError::Persistence(_))
    ));
    assert_eq!(snapshot_fingerprint(&store), durable_before);

    // 2) claim_next (مع انتهاء إيجار المهمة 1 واستنفاد max_attempts -> DLQ + سحب المهمة 2) يفشل دون أي تعديل جزئي
    let t_expired = t0 + Duration::from_secs(10);
    assert!(matches!(
        store.claim_next("worker-2", lease_dur, t_expired).await,
        Err(StoreError::Persistence(_))
    ));
    assert_eq!(snapshot_fingerprint(&store), durable_before);

    // 3) renew_lease يفشل دون تعديل locked_until أو leased_index
    assert!(matches!(
        store
            .renew_lease(
                leased.id,
                leased.lease_token,
                lease_dur,
                t0 + Duration::from_secs(2)
            )
            .await,
        Err(StoreError::Persistence(_))
    ));
    assert_eq!(snapshot_fingerprint(&store), durable_before);

    // 4) ack_completed يفشل دون نقل المهمة إلى Completed
    assert!(matches!(
        store.ack_completed(leased.id, leased.lease_token).await,
        Err(StoreError::Persistence(_))
    ));
    assert_eq!(snapshot_fingerprint(&store), durable_before);

    // 5) fail_or_dlq يفشل دون تعديل الحالة أو الفهارس
    assert!(matches!(
        store
            .fail_or_dlq(
                leased.id,
                leased.lease_token,
                "err",
                Duration::from_secs(1),
                t0
            )
            .await,
        Err(StoreError::Persistence(_))
    ));
    assert_eq!(snapshot_fingerprint(&store), durable_before);

    // 6) dead_letter يفشل دون نقل المهمة إلى DLQ
    assert!(matches!(
        store
            .dead_letter(leased.id, leased.lease_token, "permanent")
            .await,
        Err(StoreError::Persistence(_))
    ));
    assert_eq!(snapshot_fingerprint(&store), durable_before);

    // 7) release_lease يفشل دون إنقاص attempts أو إعادة المهمة إلى queued_index
    assert!(matches!(
        store.release_lease(leased.id, leased.lease_token, t0).await,
        Err(StoreError::Persistence(_))
    ));
    assert_eq!(snapshot_fingerprint(&store), durable_before);

    // استعادة أذونات المجلد والتحقق أن إعادة فتح اللقطة من القرص تطابق الذاكرة
    let dir_path = dir.path.clone();
    tokio::task::spawn_blocking(move || set_dir_readonly_blocking(&dir_path, false))
        .await
        .unwrap();
    let reopened = DurableJobStore::open(&db_path).await.unwrap();
    assert!(matches!(
        reopened.get_job(jid(1)).unwrap().status,
        JobStatus::Leased { lease_token, .. } if lease_token == leased.lease_token
    ));
    assert_eq!(reopened.get_job(jid(2)).unwrap().status, JobStatus::Queued);
}

#[cfg(unix)]
#[tokio::test]
async fn worker_pool_reports_store_errors_on_claim_and_ack_without_dead_lettering() {
    // 1) فشل القرص أثناء claim_next يوقف المجمّع ويسجّل PoolTermination::StoreError
    let dir1 = TempDirGuard::new("pool_claim_err");
    let db1 = dir1.path.join("jobs.snapshot");
    let store1 = DurableJobStore::open(&db1).await.unwrap();
    store1
        .enqueue("pool:err:1", "p1", ATTEMPTS_3, Instant::now())
        .await
        .unwrap();

    let dir1_path = dir1.path.clone();
    tokio::task::spawn_blocking(move || set_dir_readonly_blocking(&dir1_path, true))
        .await
        .unwrap();

    let cancel1 = CancellationToken::new();
    let report1 = run_bounded_worker_pool(
        store1.clone(),
        test_worker_config("node-claim-err"),
        cancel1,
        |_job, _stop| async { Ok(()) },
    )
    .await;

    assert_eq!(report1.store_errors, 1);
    assert_eq!(report1.completed, 0);
    assert_eq!(report1.dead_lettered, 0);
    assert!(matches!(
        report1.termination,
        PoolTermination::StoreError(StoreError::Persistence(_))
    ));
    assert!(matches!(
        report1.last_store_error,
        Some(StoreError::Persistence(_))
    ));
    assert_eq!(store1.get_job(jid(1)).unwrap().status, JobStatus::Queued);

    let dir1_path = dir1.path.clone();
    tokio::task::spawn_blocking(move || set_dir_readonly_blocking(&dir1_path, false))
        .await
        .unwrap();

    // 2) فشل القرص أثناء ack_completed يسجّل store_errors ولا ينقل المهمة إلى DLQ
    let dir2 = TempDirGuard::new("pool_ack_err");
    let db2 = dir2.path.join("jobs.snapshot");
    let store2 = DurableJobStore::open(&db2).await.unwrap();
    store2
        .enqueue("pool:err:2", "p2", ATTEMPTS_3, Instant::now())
        .await
        .unwrap();

    let cancel2 = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let proceed = Arc::new(Notify::new());
    let started_h = Arc::clone(&started);
    let proceed_h = Arc::clone(&proceed);

    let worker_task = spawn_test_worker(
        &store2,
        test_worker_config("node-ack-err"),
        &cancel2,
        move |_job, _stop| {
            let started = Arc::clone(&started_h);
            let proceed = Arc::clone(&proceed_h);
            async move {
                started.notify_one();
                proceed.notified().await;
                Ok(())
            }
        },
    );

    started.notified().await;
    let dir2_path = dir2.path.clone();
    tokio::task::spawn_blocking(move || set_dir_readonly_blocking(&dir2_path, true))
        .await
        .unwrap();
    proceed.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;
    cancel2.cancel();

    let report2 = worker_task.await.unwrap();
    assert_eq!(report2.store_errors, 1);
    assert_eq!(report2.completed, 0);
    assert_eq!(report2.dead_lettered, 0);
    assert!(matches!(
        report2.last_store_error,
        Some(StoreError::Persistence(_))
    ));
    assert!(matches!(
        store2.get_job(jid(1)).unwrap().status,
        JobStatus::Leased { .. }
    ));

    let dir2_path = dir2.path.clone();
    tokio::task::spawn_blocking(move || set_dir_readonly_blocking(&dir2_path, false))
        .await
        .unwrap();
}

#[tokio::test]
async fn disk_backed_worker_pool_keeps_single_tokio_worker_responsive() {
    let dir = TempDirGuard::new("durable_nonblocking");
    let db_path = dir.path.join("jobs.snapshot");
    let store = DurableJobStore::open(&db_path).await.unwrap();

    let now = Instant::now();
    for i in 0..8u32 {
        store
            .enqueue(format!("nb:{i}"), "work", ATTEMPTS_2, now)
            .await
            .unwrap();
    }

    let cancel = CancellationToken::new();
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_h = Arc::clone(&ticks);
    let ticker_cancel = cancel.clone();
    let ticker = tokio::spawn(async move {
        while !ticker_cancel.is_cancelled() {
            ticks_h.fetch_add(1, Ordering::AcqRel);
            tokio::task::yield_now().await;
        }
    });

    let done = Arc::new(AtomicUsize::new(0));
    let all_done = Arc::new(Notify::new());
    let done_h = Arc::clone(&done);
    let all_done_h = Arc::clone(&all_done);

    let config = WorkerPoolConfig::try_new(
        "node-nb",
        CONCURRENCY_2,
        Duration::from_secs(5),
        Duration::from_millis(100),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(2),
    )
    .unwrap();

    let worker = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let done = Arc::clone(&done_h);
        let all_done = Arc::clone(&all_done_h);
        async move {
            if done.fetch_add(1, Ordering::AcqRel) + 1 >= 8 {
                all_done.notify_one();
            }
            Ok(())
        }
    });

    tokio::time::timeout(Duration::from_secs(5), all_done.notified())
        .await
        .expect("disk-backed worker pool must complete all jobs");
    store
        .wait_for_completed(jid(8), Duration::from_secs(5))
        .await;
    cancel.cancel();

    let report = worker.await.unwrap();
    ticker.await.unwrap();

    assert_eq!(report.completed, 8);
    assert_eq!(report.store_errors, 0);
    assert_eq!(report.termination, PoolTermination::GracefulShutdown);
    assert!(
        ticks.load(Ordering::Acquire) > 0,
        "concurrent async task must keep making progress on single-threaded runtime during disk persistence"
    );
}
