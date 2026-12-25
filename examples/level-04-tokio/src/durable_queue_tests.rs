use super::*;
use std::collections::BTreeMap;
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

fn worker_config(
    worker_id: impl Into<Arc<str>>,
    concurrency: NonZeroUsize,
    lease: Duration,
    hb: Duration,
    base_backoff: Duration,
    max_backoff: Duration,
    grace: Duration,
) -> WorkerPoolConfig {
    WorkerPoolConfig::try_new(
        worker_id,
        concurrency,
        lease,
        hb,
        base_backoff,
        max_backoff,
        grace,
    )
    .expect("test WorkerPoolConfig must be valid")
}

fn test_worker_config(worker_id: impl Into<Arc<str>>) -> WorkerPoolConfig {
    worker_config(
        worker_id,
        CONCURRENCY_1,
        Duration::from_secs(30),
        Duration::from_secs(5),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(1),
    )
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
        cancel.child_token(),
        handler,
    ))
}

async fn enqueue_fresh(
    store: &DurableJobStore,
    key: &str,
    payload: &str,
    attempts: NonZeroU32,
    now: Instant,
) -> JobId {
    match store.enqueue(key, payload, attempts, now).await.unwrap() {
        EnqueueOutcome::Enqueued(id) => id,
        EnqueueOutcome::Duplicate(id) => panic!("expected fresh job for {key}, got dup {id}"),
    }
}

async fn claim_some(
    store: &DurableJobStore,
    worker: &str,
    lease: Duration,
    now: Instant,
) -> LeasedJob {
    store
        .claim_next(worker, lease, now)
        .await
        .unwrap()
        .expect("expected claimable job")
}

async fn reclaim_for_test(
    store: &DurableJobStore,
    advance: Duration,
    expect_msg: &str,
) -> LeasedJob {
    store
        .claim_next(
            "node-reclaimer",
            Duration::from_secs(10),
            Instant::now() + advance,
        )
        .await
        .unwrap()
        .expect(expect_msg)
}

async fn assert_none_claimable(
    store: &DurableJobStore,
    worker: &str,
    lease: Duration,
    now: Instant,
) {
    assert!(
        store
            .claim_next(worker, lease, now)
            .await
            .unwrap()
            .is_none()
    );
}

async fn ack_ok(store: &DurableJobStore, lease: &LeasedJob) {
    assert!(
        store
            .ack_completed(lease.id, lease.lease_token)
            .await
            .unwrap()
    );
}

fn assert_leased_by(
    store: &DurableJobStore,
    job_id: JobId,
    expected_owner: &str,
    expected_token: LeaseToken,
) {
    assert!(matches!(
        store.get_job(job_id).unwrap().status,
        JobStatus::Leased { ref owner, lease_token, .. }
            if owner.as_ref() == expected_owner && lease_token == expected_token
    ));
}

fn assert_dead_letter(store: &DurableJobStore, job_id: JobId, expected_error: &str) {
    assert_eq!(
        store.get_job(job_id).unwrap().status,
        JobStatus::DeadLetter {
            last_error: expected_error.to_string()
        }
    );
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
    assert_leased_by(store, job_id, "node-reclaimer", reclaimed.lease_token);
}

async fn run_stale_lease_fence_case(
    key: &str,
    payload: &str,
    worker_id: &str,
    reclaim_msg: &str,
    wait_for_cancel: bool,
    outcome_fn: impl Fn() -> Result<(), JobError> + Send + Sync + 'static,
) {
    let store = DurableJobStore::new();
    enqueue_fresh(&store, key, payload, ATTEMPTS_3, Instant::now()).await;

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let proceed = Arc::new(Notify::new());
    let done = Arc::new(Notify::new());
    let outcome_fn = Arc::new(outcome_fn);

    let (started_h, proceed_h, done_h) = (
        Arc::clone(&started),
        Arc::clone(&proceed),
        Arc::clone(&done),
    );
    let config = worker_config(
        worker_id,
        CONCURRENCY_1,
        Duration::from_secs(120),
        Duration::from_secs(60),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(2),
    );

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, stop| {
        let started = Arc::clone(&started_h);
        let proceed = Arc::clone(&proceed_h);
        let done = Arc::clone(&done_h);
        let outcome_fn = Arc::clone(&outcome_fn);
        async move {
            started.notify_one();
            if wait_for_cancel {
                stop.cancelled().await;
            } else {
                proceed.notified().await;
                done.notify_one();
            }
            outcome_fn()
        }
    });

    started.notified().await;
    let reclaimed = reclaim_for_test(&store, Duration::from_secs(200), reclaim_msg).await;
    assert_eq!(reclaimed.id, jid(1));

    if !wait_for_cancel {
        proceed.notify_one();
        done.notified().await;
    }
    cancel.cancel();

    let report = worker_task.await.unwrap();
    assert_fenced_reclaimed(report, &store, jid(1), &reclaimed);
}

async fn run_stopped_heartbeat_reclaim_case<H, Fut>(
    key: &str,
    payload: &str,
    worker_id: &str,
    grace: Duration,
    expected_report: WorkerRunReport,
    reclaim_msg: &str,
    handler: H,
) where
    H: Fn(Arc<Notify>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    let store = DurableJobStore::new();
    enqueue_fresh(&store, key, payload, ATTEMPTS_3, Instant::now()).await;

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let started_h = Arc::clone(&started);
    let handler = Arc::new(handler);
    let lease_duration = Duration::from_millis(120);
    let config = worker_config(
        worker_id,
        CONCURRENCY_1,
        lease_duration,
        Duration::from_millis(20),
        Duration::from_millis(10),
        Duration::from_millis(50),
        grace,
    );

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let started = Arc::clone(&started_h);
        let handler = Arc::clone(&handler);
        async move { handler(started).await }
    });

    started.notified().await;
    cancel.cancel();
    assert_eq!(worker_task.await.unwrap(), expected_report);

    tokio::time::advance(lease_duration + Duration::from_millis(60)).await;
    let reclaimed = store
        .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
        .await
        .unwrap()
        .expect(reclaim_msg);
    assert_eq!(reclaimed.id, jid(1));
    assert_eq!(reclaimed.attempt, 2);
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
    let (s, ms) = (Duration::from_secs, Duration::from_millis);
    let invalid_cases = [
        (
            Duration::ZERO,
            ms(50),
            ms(10),
            ms(50),
            WorkerPoolConfigError::ZeroLeaseDuration,
        ),
        (
            s(5),
            Duration::ZERO,
            ms(10),
            ms(50),
            WorkerPoolConfigError::ZeroHeartbeatInterval,
        ),
        (
            s(5),
            s(5),
            ms(10),
            ms(50),
            WorkerPoolConfigError::HeartbeatNotShorterThanLease {
                heartbeat_interval: s(5),
                lease_duration: s(5),
            },
        ),
        (
            s(5),
            s(10),
            ms(10),
            ms(50),
            WorkerPoolConfigError::HeartbeatNotShorterThanLease {
                heartbeat_interval: s(10),
                lease_duration: s(5),
            },
        ),
        (
            s(5),
            s(1),
            ms(100),
            ms(50),
            WorkerPoolConfigError::BaseBackoffExceedsMax {
                base_backoff: ms(100),
                max_backoff: ms(50),
            },
        ),
    ];
    for (lease, hb, base, max, expected) in invalid_cases {
        assert_eq!(
            WorkerPoolConfig::try_new("w", CONCURRENCY_1, lease, hb, base, max, s(1)).unwrap_err(),
            expected
        );
    }

    let valid = worker_config("w-valid", CONCURRENCY_2, s(5), s(1), ms(10), ms(50), s(2));
    assert_eq!(valid.worker_id().as_ref(), "w-valid");
    assert_eq!(valid.max_concurrency(), CONCURRENCY_2);
    assert_eq!(valid.lease_duration().get(), s(5));
    assert_eq!(valid.heartbeat_interval().get(), s(1));
    assert_eq!(valid.base_backoff(), ms(10));
    assert_eq!(valid.max_backoff(), ms(50));
    assert_eq!(valid.shutdown_grace(), s(2));
}

#[tokio::test]
async fn idempotency_key_deduplicates_duplicate_enqueues() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    assert_eq!(
        store
            .enqueue("order:1001:receipt", "payload-a", ATTEMPTS_3, now)
            .await
            .unwrap(),
        EnqueueOutcome::Enqueued(jid(1))
    );
    assert_eq!(
        store
            .enqueue("order:1001:receipt", "payload-a-dup", ATTEMPTS_3, now)
            .await
            .unwrap(),
        EnqueueOutcome::Duplicate(jid(1))
    );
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

    assert_eq!(
        store
            .enqueue(
                Arc::clone(&initial_key),
                Arc::clone(&initial_payload),
                ATTEMPTS_3,
                now
            )
            .await
            .unwrap(),
        EnqueueOutcome::Enqueued(jid(1))
    );
    assert_eq!(
        store
            .enqueue(
                ForbidArcConversion("order:zero-alloc"),
                ForbidArcConversion("payload-ignored"),
                ATTEMPTS_3,
                now,
            )
            .await
            .unwrap(),
        EnqueueOutcome::Duplicate(jid(1))
    );

    let stored = store.get_job(jid(1)).unwrap();
    assert!(Arc::ptr_eq(&stored.idempotency_key, &initial_key));
    assert!(Arc::ptr_eq(&stored.payload, &initial_payload));
}

#[tokio::test]
async fn expired_lease_is_reclaimed_and_stale_worker_ack_is_fenced() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = Duration::from_secs(10);
    enqueue_fresh(&store, "invoice:42", "send-email", ATTEMPTS_3, t0).await;

    let lease1 = claim_some(&store, "worker-a", lease, t0).await;
    assert_eq!(lease1.attempt, 1);
    assert_none_claimable(&store, "worker-b", lease, t0 + Duration::from_secs(5)).await;

    let t_reclaim = t0 + Duration::from_secs(11);
    let lease2 = claim_some(&store, "worker-b", lease, t_reclaim).await;
    assert_eq!(lease2.id, lease1.id);
    assert_eq!(lease2.attempt, 2);
    assert_ne!(lease2.lease_token, lease1.lease_token);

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
    ack_ok(&store, &lease2).await;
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
    enqueue_fresh(&store, "video:transcode:9", "4k.mp4", ATTEMPTS_3, t0).await;
    let claimed = claim_some(&store, "worker-slow", lease, t0).await;

    assert!(
        store
            .renew_lease(
                claimed.id,
                claimed.lease_token,
                lease,
                t0 + Duration::from_secs(7)
            )
            .await
            .unwrap()
    );
    assert_none_claimable(&store, "worker-other", lease, t0 + Duration::from_secs(12)).await;
}

#[tokio::test]
async fn transient_failures_retry_with_backoff_then_move_to_dlq_after_max_attempts() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = Duration::from_secs(5);
    enqueue_fresh(&store, "poison:7", "malformed-json", ATTEMPTS_2, t0).await;

    let j1 = claim_some(&store, "worker-1", lease, t0).await;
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

    let t_retry = t0 + backoff + Duration::from_millis(1);
    let j2 = claim_some(&store, "worker-1", lease, t_retry).await;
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
    assert_dead_letter(&store, j2.id, "invalid schema");
    assert_none_claimable(&store, "worker-1", lease, t_retry + Duration::from_secs(60)).await;
}

#[tokio::test(start_paused = true)]
async fn paused_clock_heartbeat_renewal_keeps_slow_job_alive_past_initial_lease() {
    let store = DurableJobStore::new();
    enqueue_fresh(
        &store,
        "job:slow-hb",
        "transcode",
        ATTEMPTS_3,
        Instant::now(),
    )
    .await;

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let finish = Arc::new(Notify::new());
    let (started_h, finish_h) = (Arc::clone(&started), Arc::clone(&finish));
    let config = worker_config(
        "node-hb",
        CONCURRENCY_1,
        Duration::from_millis(100),
        Duration::from_millis(30),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(1),
    );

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
    for _ in 0..5 {
        tokio::time::advance(Duration::from_millis(35)).await;
        assert_none_claimable(&store, "node-other", Duration::from_secs(5), Instant::now()).await;
    }

    finish.notify_one();
    store
        .wait_for_completed(jid(1), Duration::from_secs(1))
        .await;
    cancel.cancel();
    assert_eq!(
        worker_task.await.unwrap(),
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
    enqueue_fresh(&store, "job:ok", "fast", ATTEMPTS_3, now).await;
    enqueue_fresh(
        &store,
        "job:slow-cancel",
        "wait-for-shutdown",
        ATTEMPTS_3,
        now,
    )
    .await;

    let cancel = CancellationToken::new();
    let started_slow = Arc::new(Notify::new());
    let completed_fast = Arc::new(Notify::new());
    let seen = Arc::new(AtomicUsize::new(0));
    let (started_slow_h, completed_fast_h, seen_h) = (
        Arc::clone(&started_slow),
        Arc::clone(&completed_fast),
        Arc::clone(&seen),
    );
    let config = worker_config(
        "node-1",
        CONCURRENCY_2,
        Duration::from_secs(5),
        Duration::from_millis(20),
        Duration::from_millis(10),
        Duration::from_millis(100),
        Duration::from_secs(2),
    );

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

    completed_fast.notified().await;
    started_slow.notified().await;
    cancel.cancel();

    let report = worker_task.await.unwrap();
    assert_eq!(report.completed, 1);
    assert_eq!(report.released_on_shutdown, 1);
    assert_eq!(seen.load(Ordering::Acquire), 2);
    assert_eq!(store.get_job(jid(1)).unwrap().status, JobStatus::Completed);
    assert_eq!(store.get_job(jid(2)).unwrap().status, JobStatus::Queued);
    assert_eq!(store.get_job(jid(2)).unwrap().attempts, 0);
}

#[tokio::test(start_paused = true)]
async fn aborted_worker_after_shutdown_grace_stops_heartbeat_and_allows_reclaim() {
    run_stopped_heartbeat_reclaim_case(
        "job:hung-abort",
        "hang",
        "node-hung",
        Duration::from_millis(40),
        WorkerRunReport {
            aborted: 1,
            ..WorkerRunReport::default()
        },
        "aborted job lease should expire once heartbeat stops",
        |started| async move {
            started.notify_one();
            std::future::pending::<Result<(), JobError>>().await
        },
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn panicking_handler_stops_heartbeat_and_allows_reclaim() {
    run_stopped_heartbeat_reclaim_case(
        "job:panic-handler",
        "boom",
        "node-panic",
        Duration::from_millis(200),
        WorkerRunReport {
            panicked: 1,
            ..WorkerRunReport::default()
        },
        "panicked job lease should expire once heartbeat stops",
        |started| async move {
            started.notify_one();
            panic!("simulated worker handler panic");
        },
    )
    .await;
}

#[tokio::test]
async fn expired_lease_moves_to_dlq_at_max_attempts_instead_of_reclaiming_forever() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = Duration::from_secs(5);
    enqueue_fresh(&store, "poison:expired", "crash-loop", ATTEMPTS_2, t0).await;
    enqueue_fresh(
        &store,
        "healthy:next",
        "ok",
        ATTEMPTS_2,
        t0 + Duration::from_secs(12),
    )
    .await;

    let j1 = claim_some(&store, "worker-1", lease, t0).await;
    assert_eq!((j1.id, j1.attempt), (jid(1), 1));

    let t1 = t0 + Duration::from_secs(6);
    let j2 = claim_some(&store, "worker-2", lease, t1).await;
    assert_eq!((j2.id, j2.attempt), (jid(1), 2));

    let t2 = t1 + Duration::from_secs(6);
    let next = claim_some(&store, "worker-3", lease, t2).await;
    assert_eq!((next.id, next.attempt), (jid(2), 1));

    let poison = store.get_job(jid(1)).unwrap();
    assert_eq!(poison.attempts, 2);
    assert!(matches!(
        poison.status,
        JobStatus::DeadLetter { ref last_error } if !last_error.is_empty()
    ));
    ack_ok(&store, &next).await;
    assert_none_claimable(&store, "worker-3", lease, t2 + Duration::from_secs(60)).await;
}

#[tokio::test(start_paused = true)]
async fn lease_loss_cancels_only_affected_job_child_token_not_siblings() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    enqueue_fresh(&store, "job:victim", "victim", ATTEMPTS_3, now).await;
    enqueue_fresh(&store, "job:sibling", "sibling", ATTEMPTS_3, now).await;

    let cancel = CancellationToken::new();
    let victim_started = Arc::new(Notify::new());
    let sibling_started = Arc::new(Notify::new());
    let victim_cancelled = Arc::new(Notify::new());
    let sibling_done = Arc::new(Notify::new());
    let sibling_saw_cancel = Arc::new(AtomicBool::new(false));
    let (vs_h, ss_h, vc_h, sd_h, ssc_h) = (
        Arc::clone(&victim_started),
        Arc::clone(&sibling_started),
        Arc::clone(&victim_cancelled),
        Arc::clone(&sibling_done),
        Arc::clone(&sibling_saw_cancel),
    );
    let config = worker_config(
        "node-1",
        CONCURRENCY_2,
        Duration::from_secs(5),
        Duration::from_millis(20),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(2),
    );

    let worker_task = spawn_test_worker(&store, config, &cancel, move |job, stop| {
        let (vs, ss, vc, sd, ssc) = (
            Arc::clone(&vs_h),
            Arc::clone(&ss_h),
            Arc::clone(&vc_h),
            Arc::clone(&sd_h),
            Arc::clone(&ssc_h),
        );
        async move {
            if job.payload.as_ref() == "victim" {
                vs.notify_one();
                stop.cancelled().await;
                vc.notify_one();
                Err(JobError::Transient("lease_lost".to_string()))
            } else {
                ss.notify_one();
                vc.notified().await;
                ssc.store(stop.is_cancelled(), Ordering::Release);
                sd.notify_one();
                Ok(())
            }
        }
    });

    victim_started.notified().await;
    sibling_started.notified().await;
    let reclaimed = reclaim_for_test(
        &store,
        Duration::from_secs(60),
        "victim job should be reclaimed",
    )
    .await;
    assert_eq!(reclaimed.id, jid(1));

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
    assert_eq!(
        worker_task.await.unwrap(),
        WorkerRunReport {
            completed: 1,
            fenced_stale_lease: 1,
            ..WorkerRunReport::default()
        }
    );
    assert_eq!(store.get_job(jid(2)).unwrap().status, JobStatus::Completed);
    assert_leased_by(&store, jid(1), "node-reclaimer", reclaimed.lease_token);
}

#[tokio::test(start_paused = true)]
async fn stale_lease_on_ack_completed_counts_as_fenced_only() {
    run_stale_lease_fence_case(
        "job:stale-ack",
        "ack",
        "node-1",
        "job should be reclaimed before stale ack",
        false,
        || Ok(()),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn stale_lease_on_release_lease_counts_as_fenced_not_released_on_shutdown() {
    run_stale_lease_fence_case(
        "job:stale-release",
        "release",
        "node-1",
        "job should be reclaimed before shutdown release",
        true,
        || Err(JobError::CancelledForShutdown),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn stale_lease_on_fail_or_dlq_counts_as_fenced_not_retried() {
    run_stale_lease_fence_case(
        "job:stale-fail",
        "fail",
        "node-1",
        "job should be reclaimed before stale fail_or_dlq",
        false,
        || {
            Err(JobError::Transient(
                "transient downstream error".to_string(),
            ))
        },
    )
    .await;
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
    assert!(full_jitter_backoff(u64_max_plus_one_ms, u64_max_plus_one_ms, 1, 42) > Duration::ZERO);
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

    for i in 0..10_000u64 {
        let expected_id = jid(i + 1);
        assert_eq!(
            store
                .enqueue(format!("history:{i}"), "completed-payload", ATTEMPTS_2, t0)
                .await
                .unwrap(),
            EnqueueOutcome::Enqueued(expected_id)
        );
        let claimed = claim_some(&store, "worker-hist", lease, t0).await;
        assert_eq!(claimed.id, expected_id);
        ack_ok(&store, &claimed).await;
    }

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

    let claimed = claim_some(&store, "worker-active", lease, t0).await;
    assert_eq!(claimed.id, active_id);
    assert!(Arc::ptr_eq(&claimed.idempotency_key, &active_key));
    assert!(Arc::ptr_eq(&claimed.payload, &active_payload));
    {
        let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(inner.queued_index.is_empty());
        assert_eq!(inner.leased_index.len(), 1);
    }
    ack_ok(&store, &claimed).await;
    assert_eq!(store.next_wake_deadline(), None);
}

async fn assert_wakes_and_completes(
    store: &DurableJobStore,
    processed_tx: &Notify,
    processed_count: &AtomicUsize,
    expected_count: usize,
    job_id: JobId,
    expect_msg: &str,
) {
    tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
        .await
        .expect(expect_msg);
    assert_eq!(processed_count.load(Ordering::Acquire), expected_count);
    store
        .wait_for_completed(job_id, Duration::from_secs(1))
        .await;
}

#[tokio::test(start_paused = true)]
async fn idle_worker_pool_wakes_immediately_on_enqueue_release_and_fail_without_polling() {
    let store = DurableJobStore::new();
    assert_eq!(store.next_wake_deadline(), None);

    let cancel = CancellationToken::new();
    let processed_tx = Arc::new(Notify::new());
    let processed_count = Arc::new(AtomicUsize::new(0));
    let (ptx_h, pcnt_h) = (Arc::clone(&processed_tx), Arc::clone(&processed_count));
    let config = worker_config(
        "node-notify",
        CONCURRENCY_1,
        Duration::from_secs(30),
        Duration::from_secs(15),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(1),
    );

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let ptx = Arc::clone(&ptx_h);
        let pcnt = Arc::clone(&pcnt_h);
        async move {
            pcnt.fetch_add(1, Ordering::AcqRel);
            ptx.notify_one();
            Ok(())
        }
    });
    tokio::task::yield_now().await;

    // 1) الإيقاظ الفوري عند enqueue
    enqueue_fresh(&store, "wake:enqueue", "p1", ATTEMPTS_3, Instant::now()).await;
    assert_wakes_and_completes(
        &store,
        &processed_tx,
        &processed_count,
        1,
        jid(1),
        "idle worker must wake immediately on enqueue",
    )
    .await;

    // 2) الإيقاظ الفوري عند release_lease
    let future = Instant::now() + Duration::from_secs(60);
    enqueue_fresh(&store, "wake:release", "p2", ATTEMPTS_3, future).await;
    let lease2 = claim_some(&store, "external-worker", Duration::from_secs(60), future).await;
    assert_eq!(lease2.id, jid(2));
    assert!(
        store
            .release_lease(lease2.id, lease2.lease_token, Instant::now())
            .await
            .unwrap()
    );
    assert_wakes_and_completes(
        &store,
        &processed_tx,
        &processed_count,
        2,
        jid(2),
        "idle worker must wake immediately on release_lease",
    )
    .await;

    // 3) الإيقاظ الفوري عند fail_or_dlq
    let future2 = Instant::now() + Duration::from_secs(60);
    enqueue_fresh(&store, "wake:fail", "p3", ATTEMPTS_3, future2).await;
    let lease3 = claim_some(&store, "external-worker", Duration::from_secs(60), future2).await;
    assert_eq!(lease3.id, jid(3));
    assert_eq!(
        store
            .fail_or_dlq(
                lease3.id,
                lease3.lease_token,
                "transient",
                Duration::ZERO,
                Instant::now()
            )
            .await
            .unwrap(),
        FailOutcome::Rescheduled
    );
    assert_wakes_and_completes(
        &store,
        &processed_tx,
        &processed_count,
        3,
        jid(3),
        "idle worker must wake immediately on fail_or_dlq",
    )
    .await;

    cancel.cancel();
    assert_eq!(worker_task.await.unwrap().completed, 3);
}

#[tokio::test(start_paused = true)]
async fn worker_id_arc_str_is_shared_without_allocation_across_claims() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    let worker_id: Arc<str> = Arc::from("worker-zero-alloc");
    enqueue_fresh(&store, "arc:1", "p1", ATTEMPTS_3, now).await;
    enqueue_fresh(&store, "arc:2", "p2", ATTEMPTS_3, now).await;

    let lease1 = store
        .claim_next(Arc::clone(&worker_id), Duration::from_secs(5), now)
        .await
        .unwrap()
        .expect("first job should be claimed");
    let JobStatus::Leased { owner: owner1, .. } = store.get_job(lease1.id).unwrap().status else {
        panic!("expected Leased status");
    };
    assert!(
        Arc::ptr_eq(&owner1, &worker_id),
        "claim_next must store Arc<str> without reallocating"
    );
    ack_ok(&store, &lease1).await;

    let cancel = CancellationToken::new();
    let checked = Arc::new(Notify::new());
    let checked_h = Arc::clone(&checked);
    let store_check = Arc::new(store.clone());
    let expected_worker_id = Arc::clone(&worker_id);
    let config = test_worker_config(Arc::clone(&worker_id));

    let worker_task = spawn_test_worker(&store, config, &cancel, move |job, _stop| {
        let checked = Arc::clone(&checked_h);
        let store_check = Arc::clone(&store_check);
        let expected_worker_id = Arc::clone(&expected_worker_id);
        async move {
            let JobStatus::Leased { owner, .. } = store_check.get_job(job.id).unwrap().status
            else {
                panic!("expected Leased status inside handler");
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
    assert_eq!(worker_task.await.unwrap().completed, 1);
}

#[tokio::test(start_paused = true)]
async fn permanent_job_error_moves_directly_to_dlq_and_fences_stale_leases() {
    // 1) اختبار مباشر على المخزن
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    enqueue_fresh(&store, "perm:direct", "bad-schema", ATTEMPTS_3, t0).await;
    let lease = claim_some(&store, "worker-1", Duration::from_secs(5), t0).await;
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
    assert_eq!(store.get_job(lease.id).unwrap().attempts, 1);
    assert_dead_letter(&store, lease.id, "invalid schema");
    assert_none_claimable(
        &store,
        "worker-2",
        Duration::from_secs(5),
        t0 + Duration::from_secs(60),
    )
    .await;

    // 2) اختبار عبر مجمّع العمّال
    let pool_store = DurableJobStore::new();
    enqueue_fresh(
        &pool_store,
        "perm:pool",
        "malformed",
        ATTEMPTS_3,
        Instant::now(),
    )
    .await;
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
    assert_eq!(
        worker_task.await.unwrap(),
        WorkerRunReport {
            dead_lettered: 1,
            ..WorkerRunReport::default()
        }
    );
    assert_eq!(pool_store.get_job(jid(1)).unwrap().attempts, 1);
    assert_dead_letter(&pool_store, jid(1), "invalid json payload");

    // 3) تسييج JobError::Permanent عند استرداد العقد من عامل آخر قبل عودة المعالج
    run_stale_lease_fence_case(
        "perm:fenced",
        "malformed",
        "node-perm-stale",
        "job should be reclaimed before stale permanent error",
        false,
        || Err(JobError::Permanent("stale permanent error".to_string())),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn cancelled_for_shutdown_outside_pool_shutdown_retries_and_exhausts_attempts() {
    let store = DurableJobStore::new();
    enqueue_fresh(
        &store,
        "buggy:cancel",
        "spurious-cancel",
        ATTEMPTS_2,
        Instant::now(),
    )
    .await;

    let cancel = CancellationToken::new();
    let attempts_seen = Arc::new(AtomicUsize::new(0));
    let exhausted = Arc::new(Notify::new());
    let (attempts_seen_h, exhausted_h) = (Arc::clone(&attempts_seen), Arc::clone(&exhausted));
    let config = worker_config(
        "node-spurious",
        CONCURRENCY_1,
        Duration::from_secs(30),
        Duration::from_secs(5),
        Duration::ZERO,
        Duration::ZERO,
        Duration::from_secs(1),
    );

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
    assert_eq!(
        (
            report.released_on_shutdown,
            report.retried,
            report.dead_lettered
        ),
        (0, 1, 1)
    );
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
    let ms = NonZeroDuration::from_millis(25).expect("25ms is non-zero");
    let secs = NonZeroDuration::from_secs(3).expect("3s is non-zero");
    assert_eq!(one_ns.get(), Duration::from_nanos(1));
    assert_eq!(ms.get(), Duration::from_millis(25));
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

    let store = DurableJobStore::new();
    let now = Instant::now();
    store.inner.lock().unwrap().next_id = NonZeroU64::MAX;
    assert_eq!(
        store
            .enqueue("overflow:job", "payload", ATTEMPTS_2, now)
            .await,
        Err(StoreError::JobIdExhausted)
    );

    store.inner.lock().unwrap().next_id = NonZeroU64::MIN;
    let job_id = enqueue_fresh(&store, "overflow:lease", "payload", ATTEMPTS_2, now).await;
    store.inner.lock().unwrap().next_lease_token = NonZeroU64::MAX;
    assert_eq!(
        store
            .claim_next("worker-overflow", Duration::from_secs(5), now)
            .await,
        Err(StoreError::LeaseTokenExhausted)
    );

    store.inner.lock().unwrap().next_lease_token = NonZeroU64::MIN;
    let claimed = claim_some(&store, "worker-recovery", Duration::from_secs(5), now).await;
    assert_eq!(claimed.id, job_id);
}

struct TempDirGuard {
    path: Arc<Path>,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TMP_FILE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "level_04_tokio_{prefix}_{}_{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create test temp dir");
        Self {
            path: Arc::from(path),
        }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    async fn list_entries(&self) -> Vec<String> {
        let dir = Arc::clone(&self.path);
        tokio::task::spawn_blocking(move || {
            std::fs::read_dir(&dir)
                .expect("read test dir")
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .await
        .unwrap()
    }

    async fn write_file(&self, name: &str, bytes: &'static [u8]) -> PathBuf {
        let path = self.join(name);
        let dir = Arc::clone(&self.path);
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            std::fs::write(dir.join(name), bytes).expect("write test bytes");
        })
        .await
        .unwrap();
        path
    }

    #[cfg(unix)]
    async fn set_readonly(&self, readonly: bool) {
        let dir = Arc::clone(&self.path);
        tokio::task::spawn_blocking(move || {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = if readonly { 0o555 } else { 0o755 };
            let file_mode = if readonly { 0o444 } else { 0o644 };
            if !readonly {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(dir_mode))
                    .expect("update test directory permissions");
            }
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    if let Ok(ft) = entry.file_type()
                        && ft.is_file()
                    {
                        std::fs::set_permissions(
                            entry.path(),
                            std::fs::Permissions::from_mode(file_mode),
                        )
                        .expect("update test file permissions");
                    }
                }
            }
            if readonly {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(dir_mode))
                    .expect("update test directory permissions");
            }
        })
        .await
        .unwrap();
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o755));
            if let Ok(entries) = std::fs::read_dir(&self.path) {
                for entry in entries.flatten() {
                    if let Ok(ft) = entry.file_type()
                        && ft.is_file()
                    {
                        let _ = std::fs::set_permissions(
                            entry.path(),
                            std::fs::Permissions::from_mode(0o644),
                        );
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn snapshot_fingerprint(store: &DurableJobStore) -> String {
    let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
    let by_key: BTreeMap<&str, JobId> = inner
        .by_idempotency_key
        .iter()
        .map(|(k, &v)| (k.as_ref(), v))
        .collect();
    let jobs: BTreeMap<JobId, (&JobStatus, u32, Instant)> = inner
        .jobs
        .iter()
        .map(|(&id, rec)| (id, (&rec.status, rec.attempts, rec.run_at)))
        .collect();
    format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        inner.next_id, inner.next_lease_token, inner.queued_index, inner.leased_index, by_key, jobs
    )
}

#[tokio::test]
async fn durable_store_persists_and_reloads_across_simulated_restart() {
    let dir = TempDirGuard::new("durable_restart");
    let db_path = dir.join("jobs.snapshot");
    let now = Instant::now();

    let (completed_id, dlq_id, queued_id, leased_id, leased_token) = {
        let store = DurableJobStore::open(&db_path)
            .await
            .expect("open fresh durable store");
        assert_eq!(store.storage_path(), Some(db_path.as_path()));
        assert!(db_path.exists());

        let completed_id = enqueue_fresh(
            &store,
            "order:1:arabic",
            "إيصال\nمتعدد السطور",
            ATTEMPTS_3,
            now,
        )
        .await;
        let dlq_id = enqueue_fresh(&store, "order:2:poison", "bad-payload", ATTEMPTS_2, now).await;
        let leased_id =
            enqueue_fresh(&store, "order:3:inflight", "still-running", ATTEMPTS_3, now).await;
        let queued_id =
            enqueue_fresh(&store, "order:4:queued", "waiting-job", ATTEMPTS_2, now).await;

        let c1 = claim_some(&store, "worker-a", Duration::from_secs(30), now).await;
        assert_eq!(c1.id, completed_id);
        assert!(store.ack_completed(c1.id, c1.lease_token).await.unwrap());

        let c2 = claim_some(&store, "worker-a", Duration::from_secs(30), now).await;
        assert_eq!(c2.id, dlq_id);
        assert_eq!(
            store
                .dead_letter(c2.id, c2.lease_token, "schema error")
                .await
                .unwrap(),
            DeadLetterOutcome::MovedToDlq
        );

        let c3 = claim_some(&store, "worker-a", Duration::from_secs(30), now).await;
        assert_eq!(c3.id, leased_id);
        store.sync_to_disk().await.expect("explicit sync_to_disk");
        (completed_id, dlq_id, queued_id, leased_id, c3.lease_token)
    };

    assert_eq!(dir.list_entries().await, vec!["jobs.snapshot".to_string()]);

    let reopened = DurableJobStore::open(&db_path)
        .await
        .expect("reload persisted durable store");
    let rec_completed = reopened.get_job(completed_id).unwrap();
    assert_eq!(rec_completed.status, JobStatus::Completed);
    assert_eq!(rec_completed.payload.as_ref(), "إيصال\nمتعدد السطور");
    assert_dead_letter(&reopened, dlq_id, "schema error");
    assert_leased_by(&reopened, leased_id, "worker-a", leased_token);
    assert_eq!(
        reopened.get_job(queued_id).unwrap().status,
        JobStatus::Queued
    );

    assert_eq!(
        reopened
            .enqueue("order:1:arabic", "ignored", ATTEMPTS_3, Instant::now())
            .await
            .unwrap(),
        EnqueueOutcome::Duplicate(completed_id)
    );
    let fresh_id = enqueue_fresh(
        &reopened,
        "order:5:after-restart",
        "post-restart",
        ATTEMPTS_2,
        Instant::now(),
    )
    .await;
    assert!(fresh_id > queued_id);

    let claimed = claim_some(
        &reopened,
        "worker-b",
        Duration::from_secs(10),
        Instant::now(),
    )
    .await;
    assert_eq!(claimed.id, queued_id);
    assert!(claimed.lease_token > leased_token);
}

#[tokio::test]
async fn durable_store_open_rejects_corrupted_snapshot() {
    let dir = TempDirGuard::new("durable_corrupt");
    let db_path = dir
        .write_file("corrupt.snapshot", b"NOT_A_VALID_SNAPSHOT")
        .await;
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
    enqueue_fresh(&store, "snap:1", "payload-1", ATTEMPTS_3, now).await;
    let claimed = claim_some(&store, "worker-snap", Duration::from_secs(30), now).await;
    assert_eq!(claimed.id, jid(1));

    let valid_bytes = {
        let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        encode_snapshot(&inner, now, now_ms)
    };
    assert!(decode_snapshot(&valid_bytes, now, now_ms).is_ok());

    let tamper_and_resign = |mutate: &dyn Fn(&mut [u8])| {
        let mut buf = valid_bytes[..valid_bytes.len() - SNAPSHOT_CHECKSUM_LEN].to_vec();
        mutate(&mut buf);
        let crc = crc32_ieee(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            decode_snapshot(&buf, now, now_ms),
            Err(StoreError::Persistence(_))
        ));
    };

    // 1) رفض تلف بت واحد في البيانات (Bit-Rot CRC32)
    let mut bit_rot = Vec::from(valid_bytes.as_slice());
    bit_rot[SNAPSHOT_MAGIC.len() + 2] ^= 0x01;
    assert!(matches!(
        decode_snapshot(&bit_rot, now, now_ms),
        Err(StoreError::Persistence(_))
    ));

    // 2) رفض لقطة مقطوعة
    assert!(matches!(
        decode_snapshot(&valid_bytes[..SNAPSHOT_MAGIC.len()], now, now_ms),
        Err(StoreError::Persistence(_))
    ));

    // 3) رفض ترويسة DJOB0001 القديمة حتى لو أُعيد حساب CRC32
    tamper_and_resign(&|buf| buf[..8].copy_from_slice(b"DJOB0001"));
    // 4) رفض next_id <= max(job.id) حتى مع CRC32 صالح
    tamper_and_resign(&|buf| buf[8..16].copy_from_slice(&1u64.to_le_bytes()));
    // 5) رفض next_lease_token <= max(lease_token) حتى مع CRC32 صالح
    tamper_and_resign(&|buf| buf[16..24].copy_from_slice(&claimed.lease_token.get().to_le_bytes()));
}

async fn open_temp_store(prefix: &str) -> (TempDirGuard, PathBuf, DurableJobStore) {
    let dir = TempDirGuard::new(prefix);
    let db_path = dir.join("jobs.snapshot");
    let store = DurableJobStore::open(&db_path).await.unwrap();
    (dir, db_path, store)
}

#[cfg(unix)]
fn assert_persistence_err_unchanged<T>(
    store: &DurableJobStore,
    durable_before: &str,
    result: Result<T, StoreError>,
) {
    assert!(matches!(result, Err(StoreError::Persistence(_))));
    assert_eq!(snapshot_fingerprint(store), durable_before);
}

#[cfg(unix)]
#[tokio::test]
async fn disk_write_failure_preserves_last_durable_snapshot_across_all_transitions() {
    let (dir, db_path, store) = open_temp_store("durable_rollback").await;
    let t0 = Instant::now();
    let lease_dur = Duration::from_secs(5);

    enqueue_fresh(
        &store,
        "rb:leased",
        "p1",
        const { NonZeroU32::new(1).unwrap() },
        t0,
    )
    .await;
    enqueue_fresh(&store, "rb:queued", "p2", ATTEMPTS_3, t0).await;
    let leased = claim_some(&store, "worker-1", lease_dur, t0).await;
    assert_eq!(leased.id, jid(1));

    let durable_before = snapshot_fingerprint(&store);
    dir.set_readonly(true).await;

    let (id, tok) = (leased.id, leased.lease_token);
    assert_persistence_err_unchanged(
        &store,
        &durable_before,
        store.enqueue("rb:new", "p3", ATTEMPTS_2, t0).await,
    );
    assert_persistence_err_unchanged(
        &store,
        &durable_before,
        store
            .claim_next("worker-2", lease_dur, t0 + Duration::from_secs(10))
            .await,
    );
    assert_persistence_err_unchanged(
        &store,
        &durable_before,
        store
            .renew_lease(id, tok, lease_dur, t0 + Duration::from_secs(2))
            .await,
    );
    assert_persistence_err_unchanged(&store, &durable_before, store.ack_completed(id, tok).await);
    assert_persistence_err_unchanged(
        &store,
        &durable_before,
        store
            .fail_or_dlq(id, tok, "err", Duration::from_secs(1), t0)
            .await,
    );
    assert_persistence_err_unchanged(
        &store,
        &durable_before,
        store.dead_letter(id, tok, "permanent").await,
    );
    assert_persistence_err_unchanged(
        &store,
        &durable_before,
        store.release_lease(id, tok, t0).await,
    );

    dir.set_readonly(false).await;
    let reopened = DurableJobStore::open(&db_path).await.unwrap();
    assert!(matches!(
        reopened.get_job(jid(1)).unwrap().status,
        JobStatus::Leased { lease_token, .. } if lease_token == tok
    ));
    assert_eq!(reopened.get_job(jid(2)).unwrap().status, JobStatus::Queued);
}

#[cfg(unix)]
fn assert_single_persistence_error(report: &WorkerRunReport) {
    assert_eq!(
        (report.store_errors, report.completed, report.dead_lettered),
        (1, 0, 0)
    );
    assert!(matches!(
        report.last_store_error,
        Some(StoreError::Persistence(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn worker_pool_reports_store_errors_on_claim_and_ack_without_dead_lettering() {
    // 1) فشل القرص أثناء claim_next
    let (dir1, _, store1) = open_temp_store("pool_claim_err").await;
    enqueue_fresh(&store1, "pool:err:1", "p1", ATTEMPTS_3, Instant::now()).await;
    dir1.set_readonly(true).await;

    let cancel1 = CancellationToken::new();
    let report1 = spawn_test_worker(
        &store1,
        test_worker_config("node-claim-err"),
        &cancel1,
        |_job, _stop| async { Ok(()) },
    )
    .await
    .unwrap();
    assert_single_persistence_error(&report1);
    assert!(matches!(
        report1.termination,
        PoolTermination::StoreError(StoreError::Persistence(_))
    ));
    assert_eq!(store1.get_job(jid(1)).unwrap().status, JobStatus::Queued);
    dir1.set_readonly(false).await;

    // 2) فشل القرص أثناء ack_completed
    let (dir2, _, store2) = open_temp_store("pool_ack_err").await;
    enqueue_fresh(&store2, "pool:err:2", "p2", ATTEMPTS_3, Instant::now()).await;

    let cancel2 = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let proceed = Arc::new(Notify::new());
    let (started_h, proceed_h) = (Arc::clone(&started), Arc::clone(&proceed));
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
    dir2.set_readonly(true).await;
    proceed.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;
    cancel2.cancel();

    let report2 = worker_task.await.unwrap();
    assert_single_persistence_error(&report2);
    assert!(matches!(
        store2.get_job(jid(1)).unwrap().status,
        JobStatus::Leased { .. }
    ));
    dir2.set_readonly(false).await;
}

#[tokio::test]
async fn disk_backed_worker_pool_keeps_single_tokio_worker_responsive() {
    let (_dir, _, store) = open_temp_store("durable_nonblocking").await;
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
    let ticker_cancel = cancel.child_token();
    let ticker = tokio::spawn(async move {
        while !ticker_cancel.is_cancelled() {
            ticks_h.fetch_add(1, Ordering::AcqRel);
            tokio::task::yield_now().await;
        }
    });

    let done = Arc::new(AtomicUsize::new(0));
    let all_done = Arc::new(Notify::new());
    let (done_h, all_done_h) = (Arc::clone(&done), Arc::clone(&all_done));
    let config = worker_config(
        "node-nb",
        CONCURRENCY_2,
        Duration::from_secs(5),
        Duration::from_millis(100),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(2),
    );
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

#[tokio::test]
async fn crash_recovery_replays_all_wal_transitions_without_checkpoint_sync() {
    let dir = TempDirGuard::new("wal_crash_replay");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal::wal_path_for(&db_path);
    let now = Instant::now();
    let policy = CompactionPolicy {
        max_wal_entries: 1_000,
        max_wal_bytes: 10 * 1024 * 1024,
        max_retained_terminal_jobs: 100,
    };

    let (id_ack, id_dlq, id_requeue, id_release, id_renew, renew_token) = {
        let store = DurableJobStore::open_with_policy(&db_path, policy)
            .await
            .unwrap();

        let id_ack = enqueue_fresh(&store, "wal:ack", "p-ack", ATTEMPTS_3, now).await;
        let id_dlq = enqueue_fresh(&store, "wal:dlq", "p-dlq", ATTEMPTS_2, now).await;
        let id_requeue = enqueue_fresh(&store, "wal:requeue", "p-requeue", ATTEMPTS_3, now).await;
        let id_release = enqueue_fresh(&store, "wal:release", "p-release", ATTEMPTS_3, now).await;
        let id_renew = enqueue_fresh(&store, "wal:renew", "p-renew", ATTEMPTS_3, now).await;

        let c_ack = claim_some(&store, "worker-1", Duration::from_secs(30), now).await;
        assert_eq!(c_ack.id, id_ack);
        ack_ok(&store, &c_ack).await;

        let c_dlq = claim_some(&store, "worker-1", Duration::from_secs(30), now).await;
        assert_eq!(c_dlq.id, id_dlq);
        assert_eq!(
            store
                .dead_letter(c_dlq.id, c_dlq.lease_token, "permanent crash test")
                .await
                .unwrap(),
            DeadLetterOutcome::MovedToDlq
        );

        let c_req = claim_some(&store, "worker-1", Duration::from_secs(30), now).await;
        assert_eq!(c_req.id, id_requeue);
        assert_eq!(
            store
                .fail_or_dlq(
                    c_req.id,
                    c_req.lease_token,
                    "transient 503",
                    Duration::from_secs(120),
                    now,
                )
                .await
                .unwrap(),
            FailOutcome::Rescheduled
        );

        let c_rel = claim_some(&store, "worker-1", Duration::from_secs(30), now).await;
        assert_eq!(c_rel.id, id_release);
        assert!(
            store
                .release_lease(c_rel.id, c_rel.lease_token, now + Duration::from_secs(60))
                .await
                .unwrap()
        );

        let c_ren = claim_some(&store, "worker-1", Duration::from_secs(30), now).await;
        assert_eq!(c_ren.id, id_renew);
        assert!(
            store
                .renew_lease(
                    c_ren.id,
                    c_ren.lease_token,
                    Duration::from_secs(90),
                    now + Duration::from_secs(5),
                )
                .await
                .unwrap()
        );

        // محاكاة انهيار فوري (SIGKILL) دون استدعاء sync_to_disk(): كل الانتقالات في WAL فقط
        assert!(wal_file_len(&wal_path).await > wal::WAL_MAGIC.len() as u64);
        (
            id_ack,
            id_dlq,
            id_requeue,
            id_release,
            id_renew,
            c_ren.lease_token,
        )
    };

    let recovered = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    assert_eq!(
        recovered.get_job(id_ack).unwrap().status,
        JobStatus::Completed
    );
    assert_dead_letter(&recovered, id_dlq, "permanent crash test");
    let rec_requeue = recovered.get_job(id_requeue).unwrap();
    assert_eq!(rec_requeue.status, JobStatus::Queued);
    assert_eq!(rec_requeue.attempts, 1);
    let rec_release = recovered.get_job(id_release).unwrap();
    assert_eq!(rec_release.status, JobStatus::Queued);
    assert_eq!(rec_release.attempts, 0);
    assert_leased_by(&recovered, id_renew, "worker-1", renew_token);

    // التحقق من ثوابت next_id و next_lease_token بعد إعادة التشغيل من WAL
    let post_crash_id = enqueue_fresh(
        &recovered,
        "wal:post-crash",
        "fresh",
        ATTEMPTS_2,
        Instant::now(),
    )
    .await;
    assert!(post_crash_id > id_renew);
    let reclaimed_release = claim_some(
        &recovered,
        "worker-2",
        Duration::from_secs(10),
        Instant::now(),
    )
    .await;
    assert_eq!(reclaimed_release.id, id_release);
    assert!(reclaimed_release.lease_token > renew_token);

    let post_crash_claim = claim_some(
        &recovered,
        "worker-2",
        Duration::from_secs(10),
        Instant::now(),
    )
    .await;
    assert_eq!(post_crash_claim.id, post_crash_id);
    assert!(post_crash_claim.lease_token > reclaimed_release.lease_token);
}

async fn wal_file_len(path: &Path) -> u64 {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::metadata(&path).unwrap().len())
        .await
        .unwrap()
}

async fn append_wal_raw(path: &Path, bytes: Vec<u8>) {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(&bytes).unwrap();
        f.sync_data().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn torn_wal_tail_is_deterministically_truncated_on_recovery() {
    let dir = TempDirGuard::new("wal_torn_tail");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal::wal_path_for(&db_path);
    let now = Instant::now();
    let policy = CompactionPolicy {
        max_wal_entries: 1_000,
        max_wal_bytes: 10 * 1024 * 1024,
        max_retained_terminal_jobs: 100,
    };

    let (id1, id2, lease1_token) = {
        let store = DurableJobStore::open_with_policy(&db_path, policy)
            .await
            .unwrap();
        let id1 = enqueue_fresh(&store, "torn:1", "p1", ATTEMPTS_3, now).await;
        let id2 = enqueue_fresh(&store, "torn:2", "p2", ATTEMPTS_3, now).await;
        let c1 = claim_some(&store, "worker-1", Duration::from_secs(30), now).await;
        ack_ok(&store, &c1).await;
        (id1, id2, c1.lease_token)
    };

    let valid_wal_len = wal_file_len(&wal_path).await;
    assert!(valid_wal_len > wal::WAL_MAGIC.len() as u64);

    // الحالة 1: ذيل ممزَّق بطول ناقص (frame_len = 64 لكن كُتب 7 بايتات فقط قبل انقطاع الكهرباء)
    let mut partial = Vec::new();
    partial.extend_from_slice(&64u32.to_le_bytes());
    partial.extend_from_slice(b"partial");
    append_wal_raw(&wal_path, partial).await;
    assert!(wal_file_len(&wal_path).await > valid_wal_len);

    {
        let recovered = DurableJobStore::open_with_policy(&db_path, policy)
            .await
            .unwrap();
        assert_eq!(recovered.get_job(id1).unwrap().status, JobStatus::Completed);
        assert_eq!(recovered.get_job(id2).unwrap().status, JobStatus::Queued);
        assert_eq!(
            wal_file_len(&wal_path).await,
            valid_wal_len,
            "torn partial tail must be truncated to exact valid prefix"
        );
    }

    // الحالة 2: إطار ذيل مكتمل الطول لكن بـ CRC32 تالف
    let mut bad_crc = Vec::new();
    bad_crc.extend_from_slice(&8u32.to_le_bytes());
    bad_crc.extend_from_slice(&[0xAB; 8]);
    bad_crc.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    append_wal_raw(&wal_path, bad_crc).await;

    let recovered = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    assert_eq!(wal_file_len(&wal_path).await, valid_wal_len);
    assert_eq!(recovered.get_job(id1).unwrap().status, JobStatus::Completed);
    assert_eq!(recovered.get_job(id2).unwrap().status, JobStatus::Queued);

    // يجب أن تستمر الكتابات الجديدة بنجاح مع الحفاظ على رتابة next_id و next_lease_token
    let id3 = enqueue_fresh(&recovered, "torn:3", "p3", ATTEMPTS_2, Instant::now()).await;
    assert!(id3 > id2);
    let c2 = claim_some(
        &recovered,
        "worker-2",
        Duration::from_secs(10),
        Instant::now(),
    )
    .await;
    assert_eq!(c2.id, id2);
    assert!(c2.lease_token > lease1_token);
}

#[tokio::test]
async fn periodic_checkpoint_compaction_prunes_oldest_terminal_records_and_preserves_invariants() {
    let dir = TempDirGuard::new("wal_compaction");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal::wal_path_for(&db_path);
    let now = Instant::now();
    let policy = CompactionPolicy {
        max_wal_entries: 6,
        max_wal_bytes: 64 * 1024,
        max_retained_terminal_jobs: 2,
    };

    let (j1, j2, j3, j4, j5_dlq, j6_leased, j7_queued, j6_token) = {
        let store = DurableJobStore::open_with_policy(&db_path, policy)
            .await
            .unwrap();

        let j1 = enqueue_fresh(&store, "cmp:1", "p1", ATTEMPTS_2, now).await;
        let c1 = claim_some(&store, "w", Duration::from_secs(30), now).await;
        ack_ok(&store, &c1).await;

        let j2 = enqueue_fresh(&store, "cmp:2", "p2", ATTEMPTS_2, now).await;
        let c2 = claim_some(&store, "w", Duration::from_secs(30), now).await;
        ack_ok(&store, &c2).await; // 6 WAL entries -> يطلق ضغطًا تلقائيًا

        let j3 = enqueue_fresh(&store, "cmp:3", "p3", ATTEMPTS_2, now).await;
        let c3 = claim_some(&store, "w", Duration::from_secs(30), now).await;
        ack_ok(&store, &c3).await;

        let j4 = enqueue_fresh(&store, "cmp:4", "p4", ATTEMPTS_2, now).await;
        let c4 = claim_some(&store, "w", Duration::from_secs(30), now).await;
        ack_ok(&store, &c4).await; // ضغط تلقائي ثانٍ

        let j5_dlq = enqueue_fresh(&store, "cmp:5", "p5", ATTEMPTS_2, now).await;
        let c5 = claim_some(&store, "w", Duration::from_secs(30), now).await;
        assert_eq!(
            store
                .dead_letter(c5.id, c5.lease_token, "poison")
                .await
                .unwrap(),
            DeadLetterOutcome::MovedToDlq
        );

        let j6_leased = enqueue_fresh(&store, "cmp:6", "p6", ATTEMPTS_2, now).await;
        let c6 = claim_some(&store, "w-active", Duration::from_secs(60), now).await;
        let j7_queued = enqueue_fresh(&store, "cmp:7", "p7", ATTEMPTS_2, now).await;

        // ضغط نهائي للتأكد من تقليم السجلات النهائية الزائدة وتدوير WAL
        store.sync_to_disk().await.unwrap();

        assert!(store.get_job(j1).is_none());
        assert!(store.get_job(j2).is_none());
        assert!(store.get_job(j3).is_none());
        assert_eq!(store.get_job(j4).unwrap().status, JobStatus::Completed);
        assert_dead_letter(&store, j5_dlq, "poison");
        assert_leased_by(&store, j6_leased, "w-active", c6.lease_token);
        assert_eq!(store.get_job(j7_queued).unwrap().status, JobStatus::Queued);
        assert!(!wal_path.exists());

        (j1, j2, j3, j4, j5_dlq, j6_leased, j7_queued, c6.lease_token)
    };

    let reopened = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    assert!(reopened.get_job(j1).is_none());
    assert!(reopened.get_job(j2).is_none());
    assert!(reopened.get_job(j3).is_none());
    assert_eq!(reopened.get_job(j4).unwrap().status, JobStatus::Completed);
    assert_dead_letter(&reopened, j5_dlq, "poison");
    assert_leased_by(&reopened, j6_leased, "w-active", j6_token);
    assert_eq!(
        reopened.get_job(j7_queued).unwrap().status,
        JobStatus::Queued
    );

    let next_id = enqueue_fresh(&reopened, "cmp:8", "p8", ATTEMPTS_2, Instant::now()).await;
    assert!(next_id > j7_queued);
    let next_claim = claim_some(&reopened, "w2", Duration::from_secs(10), Instant::now()).await;
    assert_eq!(next_claim.id, j7_queued);
    assert!(next_claim.lease_token > j6_token);
}

#[tokio::test]
async fn post_rename_dir_sync_failure_keeps_memory_consistent_with_renamed_checkpoint() {
    let dir = TempDirGuard::new("post_rename_sync_err");
    let db_path = dir.join("jobs.snapshot");
    let now = Instant::now();
    let policy = CompactionPolicy {
        max_wal_entries: 100,
        max_wal_bytes: 1024 * 1024,
        max_retained_terminal_jobs: 1,
    };

    let store = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();

    let j1 = enqueue_fresh(&store, "pr:1", "p1", ATTEMPTS_2, now).await;
    let c1 = claim_some(&store, "w", Duration::from_secs(30), now).await;
    ack_ok(&store, &c1).await;

    let j2 = enqueue_fresh(&store, "pr:2", "p2", ATTEMPTS_2, now).await;
    let c2 = claim_some(&store, "w", Duration::from_secs(30), now).await;
    ack_ok(&store, &c2).await;

    let j3_active = enqueue_fresh(&store, "pr:3", "p3", ATTEMPTS_2, now).await;

    store.inject_post_rename_dir_sync_failure(true);
    let err = store
        .sync_to_disk()
        .await
        .expect_err("simulated post-rename dir.sync_all failure must return typed error");
    assert!(matches!(err, StoreError::PostRenameDirSync(_)));

    // الذاكرة يجب أن تطابق نقطة التحقّق المستبدَلة على القرص (تم تقليم j1 والإبقاء على j2 و j3_active)
    assert!(store.get_job(j1).is_none());
    assert_eq!(store.get_job(j2).unwrap().status, JobStatus::Completed);
    assert_eq!(store.get_job(j3_active).unwrap().status, JobStatus::Queued);

    // إعادة الفتح من القرص يجب أن تُنتج نفس الحالة بالضبط بلا انقسام (Zero Split-Brain)
    let reopened = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    assert!(reopened.get_job(j1).is_none());
    assert_eq!(reopened.get_job(j2).unwrap().status, JobStatus::Completed);
    assert_eq!(
        reopened.get_job(j3_active).unwrap().status,
        JobStatus::Queued
    );
}
