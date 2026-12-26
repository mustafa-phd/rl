#[allow(unused_imports)]
use super::*;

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
    let lease = s(10);
    enqueue_fresh(&store, "invoice:42", "send-email", ATTEMPTS_3, t0).await;

    let lease1 = claim_some(&store, "worker-a", lease, t0).await;
    assert_eq!(lease1.attempt, 1);
    assert_none_claimable(&store, "worker-b", lease, t0 + s(5)).await;

    let t_reclaim = t0 + s(11);
    let lease2 = claim_some(&store, "worker-b", lease, t_reclaim).await;
    assert_eq!((lease2.id, lease2.attempt), (lease1.id, 2));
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
    assert_status(&store, lease2.id, JobStatus::Completed);
}

#[tokio::test]
async fn heartbeat_renewal_prevents_premature_reclaim_of_slow_job() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = s(10);
    enqueue_fresh(&store, "video:transcode:9", "4k.mp4", ATTEMPTS_3, t0).await;
    let claimed = claim_some(&store, "worker-slow", lease, t0).await;

    assert!(
        store
            .renew_lease(claimed.id, claimed.lease_token, lease, t0 + s(7))
            .await
            .unwrap()
    );
    assert_none_claimable(&store, "worker-other", lease, t0 + s(12)).await;
}

#[tokio::test]
async fn transient_failures_retry_with_backoff_then_move_to_dlq_after_max_attempts() {
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    let lease = s(5);
    enqueue_fresh(&store, "poison:7", "malformed-json", ATTEMPTS_2, t0).await;

    let j1 = claim_some(&store, "worker-1", lease, t0).await;
    let backoff = full_jitter_backoff(ms(100), s(5), j1.attempt, 42);
    assert!(backoff <= ms(100));
    assert_eq!(
        store
            .fail_or_dlq(j1.id, j1.lease_token, "transient 503", backoff, t0)
            .await
            .unwrap(),
        FailOutcome::Rescheduled
    );

    let t_retry = t0 + backoff + ms(1);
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
    assert_none_claimable(&store, "worker-1", lease, t_retry + s(60)).await;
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
        ms(100),
        ms(30),
        ms(10),
        ms(50),
        s(1),
    );

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let (started, finish) = (Arc::clone(&started_h), Arc::clone(&finish_h));
        async move {
            started.notify_one();
            finish.notified().await;
            Ok(())
        }
    });

    started.notified().await;
    for _ in 0..5 {
        tokio::time::advance(ms(35)).await;
        assert_none_claimable(&store, "node-other", s(5), Instant::now()).await;
    }

    finish.notify_one();
    wait_for_completed(&store, jid(1), s(1)).await;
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
    let config = worker_config("node-1", CONCURRENCY_2, s(5), ms(20), ms(10), ms(100), s(2));

    let worker_task = spawn_test_worker(&store, config, &cancel, move |job, stop| {
        let (started_slow, completed_fast, seen) = (
            Arc::clone(&started_slow_h),
            Arc::clone(&completed_fast_h),
            Arc::clone(&seen_h),
        );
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
    assert_eq!((report.completed, report.released_on_shutdown), (1, 1));
    assert_eq!(seen.load(Ordering::Acquire), 2);
    assert_status(&store, jid(1), JobStatus::Completed);
    assert_status(&store, jid(2), JobStatus::Queued);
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
