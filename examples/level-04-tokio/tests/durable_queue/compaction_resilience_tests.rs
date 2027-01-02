#[allow(unused_imports)]
use super::*;

#[cfg(unix)]
#[tokio::test]
async fn claim_next_preserves_lease_when_post_commit_compaction_fails_on_readonly_dir() {
    let dir = TempDirGuard::new("claim_compaction_fail");
    let db_path = dir.join("jobs.snapshot");
    let now = Instant::now();
    // عتبة الضغط = 2: الإدراج الأول ينشئ `.wal`، والسحب الثاني يبلغ عتبة الضغط التلقائي
    let policy = CompactionPolicy::new(2, 64 * 1024, 16).unwrap();

    let store = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    assert_eq!(store.compaction_health().await, CompactionHealth::default());
    assert!(store.compaction_health().await.is_healthy());

    let job_id = enqueue_fresh(&store, "ro:claim:1", "payload-1", ATTEMPTS_3, now).await;
    // جعل المجلد فقط للقراءة (0o555) مع إبقاء `.wal` القائم قابلًا للكتابة: ينجح WAL ويفشل ملف نقطة التحقّق المؤقت
    dir.set_dir_only_readonly(true).await;

    let leased = store
        .claim_next("worker-compaction-fail", s(30), now)
        .await
        .expect("committed WAL claim must succeed even if post-commit compaction fails")
        .expect("claimed LeasedJob handle must be returned to caller");
    assert_eq!(leased.id(), job_id);
    assert_eq!(leased.attempt(), 1);

    let active_token = active_lease_token(&store, job_id);
    assert_leased_by(&store, job_id, "worker-compaction-fail", active_token);

    let health = store.compaction_health().await;
    assert!(!health.is_healthy());
    assert_eq!(health.consecutive_failures, 1);
    assert!(matches!(
        health.last_error,
        Some(StoreError::Persistence(_))
    ));

    // التحقق من تطابق القرص مع الذاكرة عند إعادة الفتح قبل أي ضغط لاحق
    let reopened = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    assert_leased_by(&reopened, job_id, "worker-compaction-fail", active_token);
    assert_eq!(reopened.get_job(job_id).unwrap().unwrap().attempts, 1);

    dir.set_dir_only_readonly(false).await;
    store.sync_to_disk().await.unwrap();
    assert!(store.compaction_health().await.is_healthy());
}

#[cfg(unix)]
#[tokio::test]
async fn worker_pool_keeps_processing_jobs_when_auto_compaction_fails() {
    let dir = TempDirGuard::new("pool_compaction_fail");
    let db_path = dir.join("jobs.snapshot");
    let now = Instant::now();
    let policy = CompactionPolicy::new(2, 64 * 1024, 16).unwrap();

    let store = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    // الإدراج الأول ينشئ `.wal` قبل تقييد أذونات المجلد
    let first_id = enqueue_fresh(&store, "pool:cmp:0", "p0", ATTEMPTS_2, now).await;
    assert_eq!(first_id, jid(1));

    dir.set_dir_only_readonly(true).await;
    for i in 1..4u32 {
        enqueue_fresh(&store, &format!("pool:cmp:{i}"), "p", ATTEMPTS_2, now).await;
    }

    let cancel = CancellationToken::new();
    let completed = Arc::new(AtomicUsize::new(0));
    let all_done = Arc::new(Notify::new());
    let (completed_h, all_done_h) = (Arc::clone(&completed), Arc::clone(&all_done));
    let worker = spawn_test_worker(
        &store,
        test_worker_config("node-compaction-resilient"),
        &cancel,
        move |_job, _stop| {
            let completed = Arc::clone(&completed_h);
            let all_done = Arc::clone(&all_done_h);
            async move {
                if completed.fetch_add(1, Ordering::AcqRel) + 1 >= 4 {
                    all_done.notify_one();
                }
                Ok(())
            }
        },
    );

    tokio::time::timeout(s(5), all_done.notified())
        .await
        .expect("worker pool must complete all jobs despite compaction failures");
    wait_for_completed(&store, jid(4), s(5)).await;
    cancel.cancel();

    let report = worker.await.unwrap();
    assert_eq!(report.completed, 4);
    assert_eq!(report.store_errors, 0);
    assert_eq!(report.termination, PoolTermination::GracefulShutdown);

    let health = store.compaction_health().await;
    assert!(!health.is_healthy());
    assert!(health.consecutive_failures >= 1);
    assert!(matches!(
        health.last_error,
        Some(StoreError::Persistence(_))
    ));

    dir.set_dir_only_readonly(false).await;
    store.sync_to_disk().await.unwrap();
    assert!(store.compaction_health().await.is_healthy());
}

#[cfg(unix)]
async fn assert_target_mutation_wakes_notify_on_compaction_failure<S, SFut, T, TFut, Ctx>(
    name: &str,
    setup: S,
    trigger: T,
) where
    S: FnOnce(DurableJobStore, Instant) -> SFut,
    SFut: Future<Output = Ctx>,
    T: FnOnce(DurableJobStore, Instant, Ctx) -> TFut,
    TFut: Future<Output = ()>,
{
    let dir = TempDirGuard::new(name);
    let db_path = dir.join("jobs.snapshot");
    let now = Instant::now();
    // عتبة = 2 حتى يضرب كل سيناريو فشل الضغط عند العملية المستهدفة بالضبط
    let policy = CompactionPolicy::new(2, 64 * 1024, 16).unwrap();
    let store = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();

    // تهيئة ملف `.wal` بإدراج أولي قبل قفل المجلد
    enqueue_fresh(&store, "seed:wal", "seed", ATTEMPTS_3, now).await;
    dir.set_dir_only_readonly(true).await;

    let ctx = setup(store.clone(), now).await;
    let failures_before = store.compaction_health().await.consecutive_failures;

    // تسجيل الاهتمام بالإشعار مباشرةً قبل العملية المستهدفة فقط لمنع أي إيقاظ سابق من خطوات الإعداد
    let notified = store.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();

    trigger(store.clone(), now, ctx).await;

    tokio::time::timeout(ms(500), notified)
        .await
        .unwrap_or_else(|_| {
            panic!("{name}: waiting worker must be woken via Notify despite compaction failure")
        });

    let health = store.compaction_health().await;
    assert_eq!(
        health.consecutive_failures,
        failures_before + 1,
        "{name}: target mutation itself must have hit and recorded a compaction failure"
    );
    assert!(matches!(
        health.last_error,
        Some(StoreError::Persistence(_))
    ));
    dir.set_dir_only_readonly(false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn mutations_still_wake_notify_waiters_when_post_commit_compaction_fails() {
    // 1) enqueue عند عتبة الضغط الفاشلة (wal_entries: 1 -> 2)
    assert_target_mutation_wakes_notify_on_compaction_failure(
        "notify_enqueue_cmp_fail",
        |_store, _now| async {},
        |store, now, ()| async move {
            let res = store.enqueue("wake:enqueue", "p", ATTEMPTS_2, now).await;
            assert!(matches!(res, Ok(EnqueueOutcome::Enqueued(_))));
        },
    )
    .await;

    // 2) fail_or_dlq عند عتبة التهدئة الفاشلة (seed=1 -> claim=2 (فشل #1، تهدئة=4) -> pad=3 -> fail_or_dlq=4 (فشل #2))
    assert_target_mutation_wakes_notify_on_compaction_failure(
        "notify_fail_cmp_fail",
        |store, now| async move {
            let leased = claim_some(&store, "w1", s(30), now).await;
            enqueue_fresh(&store, "pad:fail", "p", ATTEMPTS_2, now).await;
            leased
        },
        |store, now, leased| async move {
            let out = store
                .fail_or_dlq(leased, "transient", ms(50), now)
                .await
                .unwrap();
            assert_eq!(out, FailOutcome::Rescheduled);
        },
    )
    .await;

    // 3) dead_letter عند عتبة التهدئة الفاشلة
    assert_target_mutation_wakes_notify_on_compaction_failure(
        "notify_dlq_cmp_fail",
        |store, now| async move {
            let leased = claim_some(&store, "w1", s(30), now).await;
            enqueue_fresh(&store, "pad:dlq", "p", ATTEMPTS_2, now).await;
            leased
        },
        |store, _now, leased| async move {
            let out = store.dead_letter(leased, "permanent").await.unwrap();
            assert_eq!(out, DeadLetterOutcome::MovedToDlq);
        },
    )
    .await;

    // 4) release_lease عند عتبة التهدئة الفاشلة
    assert_target_mutation_wakes_notify_on_compaction_failure(
        "notify_release_cmp_fail",
        |store, now| async move {
            let leased = claim_some(&store, "w1", s(30), now).await;
            enqueue_fresh(&store, "pad:rel", "p", ATTEMPTS_2, now).await;
            leased
        },
        |store, now, leased| async move {
            assert!(store.release_lease(leased, now).await.unwrap());
        },
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn compaction_health_throttles_retries_and_clears_after_auto_compaction_or_sync() {
    let dir = TempDirGuard::new("health_throttle_clear");
    let db_path = dir.join("jobs.snapshot");
    let now = Instant::now();
    let policy = CompactionPolicy::new(2, 64 * 1024, 16).unwrap();

    let store = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();

    // الكتابة 1: تنشئ `.wal` (wal_entries = 1 < 2)
    enqueue_fresh(&store, "th:1", "p1", ATTEMPTS_2, now).await;
    assert!(store.compaction_health().await.is_healthy());

    dir.set_dir_only_readonly(true).await;

    // الكتابة 2: تبلغ العتبة (wal_entries = 2 >= 2) -> محاولة ضغط فاشلة #1، التهدئة إلى 4
    enqueue_fresh(&store, "th:2", "p2", ATTEMPTS_2, now).await;
    let h1 = store.compaction_health().await;
    assert_eq!(h1.consecutive_failures, 1);
    assert_eq!(h1.next_retry_wal_entries, 4);
    assert!(matches!(h1.last_error, Some(StoreError::Persistence(_))));

    // الكتابة 3: تحت عتبة التهدئة (wal_entries = 3 < 4) -> لا إعادة محاولة فورية
    enqueue_fresh(&store, "th:3", "p3", ATTEMPTS_2, now).await;
    let h_throttled = store.compaction_health().await;
    assert_eq!(
        h_throttled.consecutive_failures, 1,
        "immediate write during cooldown must not retry compaction"
    );
    assert_eq!(h_throttled.next_retry_wal_entries, 4);

    // الكتابة 4: تبلغ عتبة التهدئة (wal_entries = 4 >= 4) -> محاولة ضغط فاشلة #2، التهدئة إلى 6
    enqueue_fresh(&store, "th:4", "p4", ATTEMPTS_2, now).await;
    let h2 = store.compaction_health().await;
    assert_eq!(h2.consecutive_failures, 2);
    assert_eq!(h2.next_retry_wal_entries, 6);

    // sync_to_disk الصريح يبقى صارمًا ويعيد Err أثناء العطل
    let sync_err = store
        .sync_to_disk()
        .await
        .expect_err("explicit sync_to_disk must remain strict and return Err on failure");
    assert!(matches!(sync_err, StoreError::Persistence(_)));
    let h3 = store.compaction_health().await;
    assert_eq!(h3.consecutive_failures, 3);
    assert_eq!(h3.next_retry_wal_entries, 6);

    // استعادة الأذونات: الكتابة 5 تحت التهدئة (5 < 6)، ثم الكتابة 6 تُنجح الضغط التلقائي وتُصفّر الصحة
    dir.set_dir_only_readonly(false).await;
    enqueue_fresh(&store, "th:5", "p5", ATTEMPTS_2, now).await;
    assert_eq!(store.compaction_health().await.consecutive_failures, 3);

    enqueue_fresh(&store, "th:6", "p6", ATTEMPTS_2, now).await;
    assert_eq!(store.compaction_health().await, CompactionHealth::default());
    assert!(store.compaction_health().await.is_healthy());
}
