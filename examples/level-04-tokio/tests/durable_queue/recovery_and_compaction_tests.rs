#[allow(unused_imports)]
use super::*;

const NO_COMPACTION_POLICY: CompactionPolicy =
    match CompactionPolicy::new(1_000, 10 * 1024 * 1024, 100) {
        Ok(p) => p,
        Err(_) => panic!("valid constant compaction policy"),
    };

#[tokio::test]
async fn crash_recovery_replays_all_wal_transitions_without_checkpoint_sync() {
    let dir = TempDirGuard::new("wal_crash_replay");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal_path_for(&db_path);
    let now = Instant::now();
    let policy = NO_COMPACTION_POLICY;

    let (id_ack, id_dlq, id_requeue, id_release, id_renew, renew_token) = {
        let store = DurableJobStore::open_with_policy(&db_path, policy)
            .await
            .unwrap();

        let id_ack = enqueue_fresh(&store, "wal:ack", "p-ack", ATTEMPTS_3, now).await;
        let id_dlq = enqueue_fresh(&store, "wal:dlq", "p-dlq", ATTEMPTS_2, now).await;
        let id_requeue = enqueue_fresh(&store, "wal:requeue", "p-requeue", ATTEMPTS_3, now).await;
        let id_release = enqueue_fresh(&store, "wal:release", "p-release", ATTEMPTS_3, now).await;
        let id_renew = enqueue_fresh(&store, "wal:renew", "p-renew", ATTEMPTS_3, now).await;

        let c_ack = claim_some(&store, "worker-1", s(30), now).await;
        assert_eq!(c_ack.id, id_ack);
        ack_ok(&store, &c_ack).await;

        let c_dlq = claim_some(&store, "worker-1", s(30), now).await;
        assert_eq!(c_dlq.id, id_dlq);
        assert_eq!(
            store
                .dead_letter(c_dlq.id, c_dlq.lease_token, "permanent crash test")
                .await
                .unwrap(),
            DeadLetterOutcome::MovedToDlq
        );

        let c_req = claim_some(&store, "worker-1", s(30), now).await;
        assert_eq!(c_req.id, id_requeue);
        assert_eq!(
            store
                .fail_or_dlq(c_req.id, c_req.lease_token, "transient 503", s(120), now)
                .await
                .unwrap(),
            FailOutcome::Rescheduled
        );

        let c_rel = claim_some(&store, "worker-1", s(30), now).await;
        assert_eq!(c_rel.id, id_release);
        assert!(
            store
                .release_lease(c_rel.id, c_rel.lease_token, now + s(60))
                .await
                .unwrap()
        );

        let c_ren = claim_some(&store, "worker-1", s(30), now).await;
        assert_eq!(c_ren.id, id_renew);
        assert!(
            store
                .renew_lease(c_ren.id, c_ren.lease_token, s(90), now + s(5))
                .await
                .unwrap()
        );

        // محاكاة انهيار فوري (SIGKILL) دون استدعاء sync_to_disk(): كل الانتقالات في WAL فقط
        assert!(wal_file_len(&wal_path).await > WAL_MAGIC_LEN);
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
    assert_status(&recovered, id_ack, JobStatus::Completed);
    assert_dead_letter(&recovered, id_dlq, "permanent crash test");
    let rec_requeue = recovered.get_job(id_requeue).unwrap();
    assert_eq!(
        (rec_requeue.status, rec_requeue.attempts),
        (JobStatus::Queued, 1)
    );
    let rec_release = recovered.get_job(id_release).unwrap();
    assert_eq!(
        (rec_release.status, rec_release.attempts),
        (JobStatus::Queued, 0)
    );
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
    let reclaimed_release = claim_some(&recovered, "worker-2", s(10), Instant::now()).await;
    assert_eq!(reclaimed_release.id, id_release);
    assert!(reclaimed_release.lease_token > renew_token);

    let post_crash_claim = claim_some(&recovered, "worker-2", s(10), Instant::now()).await;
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
    let wal_path = wal_path_for(&db_path);
    let now = Instant::now();
    let policy = NO_COMPACTION_POLICY;

    let (id1, id2, lease1_token) = {
        let store = DurableJobStore::open_with_policy(&db_path, policy)
            .await
            .unwrap();
        let (id1, c1) = enqueue_claim_ack(&store, "torn:1", "p1", ATTEMPTS_3, now).await;
        let id2 = enqueue_fresh(&store, "torn:2", "p2", ATTEMPTS_3, now).await;
        (id1, id2, c1.lease_token)
    };

    let valid_wal_len = wal_file_len(&wal_path).await;
    assert!(valid_wal_len > WAL_MAGIC_LEN);

    // الحالة 1: ذيل ممزَّق بطول ناقص (frame_len = 64 لكن كُتب 7 بايتات فقط قبل انقطاع الكهرباء)
    let mut partial = 64u32.to_le_bytes().to_vec();
    partial.extend_from_slice(b"partial");
    append_wal_raw(&wal_path, partial).await;
    assert!(wal_file_len(&wal_path).await > valid_wal_len);

    {
        let recovered = DurableJobStore::open_with_policy(&db_path, policy)
            .await
            .unwrap();
        assert_status(&recovered, id1, JobStatus::Completed);
        assert_status(&recovered, id2, JobStatus::Queued);
        assert_eq!(
            wal_file_len(&wal_path).await,
            valid_wal_len,
            "torn partial tail must be truncated to exact valid prefix"
        );
    }

    // الحالة 2: إطار ذيل مكتمل الطول لكن بـ CRC32 تالف
    let mut bad_crc = 8u32.to_le_bytes().to_vec();
    bad_crc.extend_from_slice(&[0xAB; 8]);
    bad_crc.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    append_wal_raw(&wal_path, bad_crc).await;

    let recovered = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    assert_eq!(wal_file_len(&wal_path).await, valid_wal_len);
    assert_status(&recovered, id1, JobStatus::Completed);
    assert_status(&recovered, id2, JobStatus::Queued);

    // يجب أن تستمر الكتابات الجديدة بنجاح مع الحفاظ على رتابة next_id و next_lease_token
    let id3 = enqueue_fresh(&recovered, "torn:3", "p3", ATTEMPTS_2, Instant::now()).await;
    assert!(id3 > id2);
    let c2 = claim_some(&recovered, "worker-2", s(10), Instant::now()).await;
    assert_eq!(c2.id, id2);
    assert!(c2.lease_token > lease1_token);
}

#[tokio::test]
async fn periodic_checkpoint_compaction_prunes_oldest_terminal_records_and_preserves_invariants() {
    use level_04_tokio::durable_queue::{
        CompactionPolicyError, MAX_COMPACTION_WAL_BYTES, MAX_COMPACTION_WAL_ENTRIES,
        MAX_RETAINED_TERMINAL_JOBS_LIMIT,
    };

    assert_eq!(
        CompactionPolicy::new(0, 1024, 16),
        Err(CompactionPolicyError::ZeroMaxWalEntries)
    );
    assert_eq!(
        CompactionPolicy::new(16, 0, 16),
        Err(CompactionPolicyError::ZeroMaxWalBytes)
    );
    assert_eq!(
        CompactionPolicy::new(usize::MAX, 1024, 16),
        Err(CompactionPolicyError::MaxWalEntriesTooLarge {
            value: usize::MAX,
            max: MAX_COMPACTION_WAL_ENTRIES,
        })
    );
    assert_eq!(
        CompactionPolicy::new(16, u64::MAX, 16),
        Err(CompactionPolicyError::MaxWalBytesTooLarge {
            value: u64::MAX,
            max: MAX_COMPACTION_WAL_BYTES,
        })
    );
    assert_eq!(
        CompactionPolicy::new(16, 1024, usize::MAX),
        Err(CompactionPolicyError::MaxRetainedTerminalJobsTooLarge {
            value: usize::MAX,
            max: MAX_RETAINED_TERMINAL_JOBS_LIMIT,
        })
    );

    let dir = TempDirGuard::new("wal_compaction");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal_path_for(&db_path);
    let now = Instant::now();
    let policy = CompactionPolicy::new(6, 64 * 1024, 2).unwrap();
    assert_eq!(policy.max_wal_entries(), 6);
    assert_eq!(policy.max_wal_bytes(), 64 * 1024);
    assert_eq!(policy.max_retained_terminal_jobs(), 2);

    let (j1, j2, j3, j4, j5_dlq, j6_leased, j7_queued, j6_token) = {
        let store = DurableJobStore::open_with_policy(&db_path, policy)
            .await
            .unwrap();

        let (j1, _) = enqueue_claim_ack(&store, "cmp:1", "p1", ATTEMPTS_2, now).await;
        let (j2, _) = enqueue_claim_ack(&store, "cmp:2", "p2", ATTEMPTS_2, now).await; // 6 WAL entries -> ضغط تلقائي
        let (j3, _) = enqueue_claim_ack(&store, "cmp:3", "p3", ATTEMPTS_2, now).await;
        let (j4, _) = enqueue_claim_ack(&store, "cmp:4", "p4", ATTEMPTS_2, now).await; // ضغط تلقائي ثانٍ

        let j5_dlq = enqueue_fresh(&store, "cmp:5", "p5", ATTEMPTS_2, now).await;
        let c5 = claim_some(&store, "w", s(30), now).await;
        assert_eq!(
            store
                .dead_letter(c5.id, c5.lease_token, "poison")
                .await
                .unwrap(),
            DeadLetterOutcome::MovedToDlq
        );

        let j6_leased = enqueue_fresh(&store, "cmp:6", "p6", ATTEMPTS_2, now).await;
        let c6 = claim_some(&store, "w-active", s(60), now).await;
        let j7_queued = enqueue_fresh(&store, "cmp:7", "p7", ATTEMPTS_2, now).await;

        // ضغط نهائي للتأكد من تقليم السجلات النهائية الزائدة وتدوير WAL
        store.sync_to_disk().await.unwrap();

        for pruned in [j1, j2, j3] {
            assert!(store.get_job(pruned).is_none());
        }
        assert_status(&store, j4, JobStatus::Completed);
        assert_dead_letter(&store, j5_dlq, "poison");
        assert_leased_by(&store, j6_leased, "w-active", c6.lease_token);
        assert_status(&store, j7_queued, JobStatus::Queued);
        assert!(!wal_path.exists());

        (j1, j2, j3, j4, j5_dlq, j6_leased, j7_queued, c6.lease_token)
    };

    let reopened = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    for pruned in [j1, j2, j3] {
        assert!(reopened.get_job(pruned).is_none());
    }
    assert_status(&reopened, j4, JobStatus::Completed);
    assert_dead_letter(&reopened, j5_dlq, "poison");
    assert_leased_by(&reopened, j6_leased, "w-active", j6_token);
    assert_status(&reopened, j7_queued, JobStatus::Queued);

    let next_id = enqueue_fresh(&reopened, "cmp:8", "p8", ATTEMPTS_2, Instant::now()).await;
    assert!(next_id > j7_queued);
    let next_claim = claim_some(&reopened, "w2", s(10), Instant::now()).await;
    assert_eq!(next_claim.id, j7_queued);
    assert!(next_claim.lease_token > j6_token);
}

#[tokio::test]
async fn durable_store_open_rejects_oversized_snapshot_file() {
    let dir = TempDirGuard::new("oversized_snapshot");
    let db_path = dir.join("huge.snapshot");
    let path_clone = db_path.clone();
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::create(&path_clone).unwrap();
        // ملف متناثر بحجم 64 MiB + 1 بايت يتجاوز MAX_SNAPSHOT_BYTES دون استهلاك مساحة قرص فعلية
        file.set_len(64 * 1024 * 1024 + 1).unwrap();
    })
    .await
    .unwrap();

    let err = DurableJobStore::open(&db_path)
        .await
        .err()
        .expect("oversized snapshot must fail closed with StoreError::Persistence");
    assert!(matches!(err, StoreError::Persistence(_)));
}

#[tokio::test]
async fn durable_store_open_rejects_oversized_wal_file() {
    let dir = TempDirGuard::new("oversized_wal");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal_path_for(&db_path);
    {
        let store = DurableJobStore::open_with_policy(&db_path, NO_COMPACTION_POLICY)
            .await
            .unwrap();
        enqueue_fresh(&store, "huge-wal:1", "p1", ATTEMPTS_2, Instant::now()).await;
    }

    let wal_clone = wal_path.clone();
    tokio::task::spawn_blocking(move || {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&wal_clone)
            .unwrap();
        // تمديد متناثر إلى 128 MiB + 1 بايت يتجاوز MAX_WAL_BYTES
        file.set_len(128 * 1024 * 1024 + 1).unwrap();
    })
    .await
    .unwrap();

    let err = DurableJobStore::open_with_policy(&db_path, NO_COMPACTION_POLICY)
        .await
        .err()
        .expect("oversized WAL must fail closed with StoreError::Persistence");
    assert!(matches!(err, StoreError::Persistence(_)));
}

#[tokio::test]
async fn streaming_wal_recovery_truncates_oversized_frame_len_claim_and_preserves_valid_prefix() {
    let dir = TempDirGuard::new("wal_streaming_torn_claim");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal_path_for(&db_path);
    let now = Instant::now();

    let (id1, id2) = {
        let store = DurableJobStore::open_with_policy(&db_path, NO_COMPACTION_POLICY)
            .await
            .unwrap();
        let id1 = enqueue_fresh(&store, "stream:1", "p1", ATTEMPTS_2, now).await;
        let id2 = enqueue_fresh(&store, "stream:2", "p2", ATTEMPTS_2, now).await;
        (id1, id2)
    };

    let valid_wal_len = wal_file_len(&wal_path).await;
    // إلحاق ذيل ممزّق يدّعي طول إطار ضخمًا (u32::MAX) مع 5 بايتات فقط
    let mut bad_claim = u32::MAX.to_le_bytes().to_vec();
    bad_claim.extend_from_slice(b"short");
    append_wal_raw(&wal_path, bad_claim).await;

    let recovered = DurableJobStore::open_with_policy(&db_path, NO_COMPACTION_POLICY)
        .await
        .unwrap();
    assert_eq!(wal_file_len(&wal_path).await, valid_wal_len);
    assert_status(&recovered, id1, JobStatus::Queued);
    assert_status(&recovered, id2, JobStatus::Queued);
}
