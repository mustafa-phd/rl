#[allow(unused_imports)]
use super::*;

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
        assert_eq!(c1.id(), completed_id);
        assert!(store.ack_completed(c1).await.unwrap());

        let c2 = claim_some(&store, "worker-a", Duration::from_secs(30), now).await;
        assert_eq!(c2.id(), dlq_id);
        assert_eq!(
            store.dead_letter(c2, "schema error").await.unwrap(),
            DeadLetterOutcome::MovedToDlq
        );

        let c3 = claim_some(&store, "worker-a", Duration::from_secs(30), now).await;
        assert_eq!(c3.id(), leased_id);
        let c3_token = active_lease_token(&store, leased_id);
        store.sync_to_disk().await.expect("explicit sync_to_disk");
        (completed_id, dlq_id, queued_id, leased_id, c3_token)
    };

    assert_eq!(dir.list_entries().await, vec!["jobs.snapshot".to_string()]);

    let reopened = DurableJobStore::open(&db_path)
        .await
        .expect("reload persisted durable store");
    let rec_completed = reopened.get_job(completed_id).unwrap().unwrap();
    assert_eq!(rec_completed.status, JobStatus::Completed);
    assert_eq!(rec_completed.payload.as_ref(), "إيصال\nمتعدد السطور");
    assert_dead_letter(&reopened, dlq_id, "schema error");
    assert_leased_by(&reopened, leased_id, "worker-a", leased_token);
    assert_eq!(
        reopened.get_job(queued_id).unwrap().unwrap().status,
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
    assert_eq!(claimed.id(), queued_id);
    assert!(active_lease_token(&reopened, queued_id) > leased_token);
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
    assert_eq!(
        store1.get_job(jid(1)).unwrap().unwrap().status,
        JobStatus::Queued
    );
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
        store2.get_job(jid(1)).unwrap().unwrap().status,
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
    wait_for_completed(&store, jid(8), Duration::from_secs(5)).await;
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
