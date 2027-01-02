#[allow(unused_imports)]
use super::*;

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
    assert_eq!((j1.id(), j1.attempt()), (jid(1), 1));

    let t1 = t0 + Duration::from_secs(6);
    let j2 = claim_some(&store, "worker-2", lease, t1).await;
    assert_eq!((j2.id(), j2.attempt()), (jid(1), 2));

    let t2 = t1 + Duration::from_secs(6);
    let next = claim_some(&store, "worker-3", lease, t2).await;
    assert_eq!((next.id(), next.attempt()), (jid(2), 1));

    let poison = store.get_job(jid(1)).unwrap().unwrap();
    assert_eq!(poison.attempts, 2);
    assert!(matches!(
        poison.status,
        JobStatus::DeadLetter { ref last_error } if !last_error.is_empty()
    ));
    ack_ok(&store, next).await;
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
    assert_eq!(reclaimed.id(), jid(1));
    let reclaimed_token = active_lease_token(&store, reclaimed.id());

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
    assert_eq!(
        store.get_job(jid(2)).unwrap().unwrap().status,
        JobStatus::Completed
    );
    assert_leased_by(&store, jid(1), "node-reclaimer", reclaimed_token);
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
    wait_for_completed(store, job_id, Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn idle_worker_pool_wakes_immediately_on_enqueue_release_and_fail_without_polling() {
    let store = DurableJobStore::new();
    assert_eq!(store.next_wake_deadline().unwrap(), None);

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
    assert_eq!(lease2.id(), jid(2));
    assert!(store.release_lease(lease2, Instant::now()).await.unwrap());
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
    assert_eq!(lease3.id(), jid(3));
    assert_eq!(
        store
            .fail_or_dlq(lease3, "transient", Duration::ZERO, Instant::now())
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
    let store = Arc::new(DurableJobStore::new());
    let now = Instant::now();
    let worker_id: Arc<str> = Arc::from("worker-zero-alloc");
    enqueue_fresh(&store, "arc:1", "p1", ATTEMPTS_3, now).await;
    enqueue_fresh(&store, "arc:2", "p2", ATTEMPTS_3, now).await;

    let lease1 = store
        .claim_next(Arc::clone(&worker_id), s(5), now)
        .await
        .unwrap()
        .expect("first job should be claimed");
    let JobStatus::Leased { owner: owner1, .. } =
        store.get_job(lease1.id()).unwrap().unwrap().status
    else {
        panic!("expected Leased status");
    };
    assert!(
        Arc::ptr_eq(&owner1, &worker_id),
        "claim_next must store Arc<str> without reallocating"
    );
    ack_ok(&store, lease1).await;

    let cancel = CancellationToken::new();
    let checked = Arc::new(Notify::new());
    let checked_h = Arc::clone(&checked);
    let store_check = Arc::clone(&store);
    let expected_worker_id = Arc::clone(&worker_id);
    let config = test_worker_config(Arc::clone(&worker_id));

    let worker_task = spawn_test_worker(&store, config, &cancel, move |job, _stop| {
        let (checked, store_check, expected_worker_id) = (
            Arc::clone(&checked_h),
            Arc::clone(&store_check),
            Arc::clone(&expected_worker_id),
        );
        async move {
            let JobStatus::Leased { owner, .. } =
                store_check.get_job(job.id).unwrap().unwrap().status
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

    tokio::time::timeout(s(1), checked.notified())
        .await
        .expect("pool should claim and inspect second job");
    wait_for_completed(&store, jid(2), s(1)).await;
    cancel.cancel();
    assert_eq!(worker_task.await.unwrap().completed, 1);
}

#[tokio::test(start_paused = true)]
async fn permanent_job_error_moves_directly_to_dlq_and_fences_stale_leases() {
    // 1) اختبار مباشر على المخزن
    let store = DurableJobStore::new();
    let t0 = Instant::now();
    enqueue_fresh(&store, "perm:direct", "bad-schema", ATTEMPTS_3, t0).await;
    let stale_lease = claim_some(&store, "worker-1", Duration::from_secs(5), t0).await;
    let job_id = stale_lease.id();
    assert_eq!(stale_lease.attempt(), 1);
    let active_lease = claim_some(
        &store,
        "worker-2",
        Duration::from_secs(5),
        t0 + Duration::from_secs(6),
    )
    .await;
    assert_eq!(active_lease.attempt(), 2);
    assert_eq!(
        store.dead_letter(stale_lease, "stale").await.unwrap(),
        DeadLetterOutcome::StaleLeaseIgnored
    );
    assert_eq!(
        store
            .dead_letter(active_lease, "invalid schema")
            .await
            .unwrap(),
        DeadLetterOutcome::MovedToDlq
    );
    assert_eq!(store.get_job(job_id).unwrap().unwrap().attempts, 2);
    assert_dead_letter(&store, job_id, "invalid schema");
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
    assert_eq!(pool_store.get_job(jid(1)).unwrap().unwrap().attempts, 1);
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
    assert_eq!(store.get_job(jid(1)).unwrap().unwrap().attempts, 2);
    assert!(matches!(
        store.get_job(jid(1)).unwrap().unwrap().status,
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
