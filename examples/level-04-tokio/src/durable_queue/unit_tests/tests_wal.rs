#[allow(unused_imports)]
use super::*;
use crate::durable_queue::wal::WAL_MAGIC;

#[tokio::test]
async fn claim_next_stays_constant_work_after_10000_completed_jobs() {
    let (store, t0, lease) = (
        DurableJobStore::new(),
        Instant::now(),
        Duration::from_secs(5),
    );
    for i in 0..10_000u64 {
        let id = jid(i + 1);
        let key = format!("history:{i}");
        let res = store
            .enqueue(key, "completed-payload", ATTEMPTS_2, t0)
            .await;
        assert_eq!(res.unwrap(), EnqueueOutcome::Enqueued(id));
        let claimed = claim_some(&store, "worker-hist", lease, t0).await;
        assert_eq!(claimed.id(), id);
        assert!(store.ack_completed(claimed).await.unwrap());
    }
    {
        let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(inner.jobs.len() == 10_000 && inner.queued_index.is_empty());
        assert!(inner.leased_index.is_empty());
    }
    assert_eq!(store.next_wake_deadline().unwrap(), None);

    let active_key: Arc<str> = Arc::from("active:after-10k");
    let active_payload: Arc<str> = Arc::from("zero-copy-payload");
    let (k, p) = (Arc::clone(&active_key), Arc::clone(&active_payload));
    let EnqueueOutcome::Enqueued(active_id) = store.enqueue(k, p, ATTEMPTS_2, t0).await.unwrap()
    else {
        panic!("expected new active job");
    };
    let claimed = claim_some(&store, "worker-active", lease, t0).await;
    assert_eq!(claimed.id(), active_id);
    assert_eq!(claimed.idempotency_key().as_ptr(), active_key.as_ptr());
    assert_eq!(claimed.payload().as_ptr(), active_payload.as_ptr());
    {
        let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(inner.queued_index.is_empty() && inner.leased_index.len() == 1);
    }
    assert!(store.ack_completed(claimed).await.unwrap());
    assert_eq!(store.next_wake_deadline().unwrap(), None);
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

    let (store, now) = (DurableJobStore::new(), Instant::now());
    store.inner.lock().unwrap().next_id = NonZeroU64::MAX;
    let r = store
        .enqueue("overflow:job", "payload", ATTEMPTS_2, now)
        .await;
    assert_eq!(r, Err(StoreError::JobIdExhausted));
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
    assert_eq!(
        claim_some(&store, "worker-recovery", Duration::from_secs(5), now)
            .await
            .id(),
        job_id
    );
}

#[tokio::test]
async fn snapshot_rejects_bit_rot_old_magic_and_non_monotonic_counters() {
    let now = Instant::now();
    let now_ms = try_now_epoch_ms().unwrap();
    let store = DurableJobStore::new();
    enqueue_fresh(&store, "snap:1", "payload-1", ATTEMPTS_3, now).await;
    let claimed = claim_some(&store, "worker-snap", Duration::from_secs(30), now).await;
    assert_eq!(claimed.id(), jid(1));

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

    let mut bit_rot = Vec::from(valid_bytes.as_slice());
    bit_rot[SNAPSHOT_MAGIC.len() + 2] ^= 0x01;
    assert!(matches!(
        decode_snapshot(&bit_rot, now, now_ms),
        Err(StoreError::Persistence(_))
    ));
    assert!(matches!(
        decode_snapshot(&valid_bytes[..SNAPSHOT_MAGIC.len()], now, now_ms),
        Err(StoreError::Persistence(_))
    ));
    tamper_and_resign(&|buf| buf[..8].copy_from_slice(b"DJOB0001"));
    tamper_and_resign(&|buf| buf[8..16].copy_from_slice(&1u64.to_le_bytes()));
    tamper_and_resign(&|buf| {
        buf[16..24].copy_from_slice(&claimed.lease_token().get().to_le_bytes())
    });

    assert_try_now_epoch_ms_fails_closed_before_unix_epoch();
    assert_try_epoch_ms_to_instant_and_wal_replay_reject_u64_max_timestamps().await;
    assert_mid_wal_corruption_fails_closed_and_eof_torn_tail_recovers().await;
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
    let dir = TempDirGuard::new("durable_rollback");
    let (db_path, t0, lease_dur) = (
        dir.join("jobs.snapshot"),
        Instant::now(),
        Duration::from_secs(5),
    );
    let store = DurableJobStore::open(&db_path).await.unwrap();
    enqueue_fresh(
        &store,
        "rb:leased-1",
        "p1",
        const { NonZeroU32::new(1).unwrap() },
        t0,
    )
    .await;
    for (k, p) in [
        ("rb:leased-2", "p2"),
        ("rb:leased-3", "p3"),
        ("rb:leased-4", "p4"),
    ] {
        enqueue_fresh(&store, k, p, ATTEMPTS_3, t0).await;
    }
    let leased_ack = claim_some(&store, "worker-1", lease_dur, t0).await;
    let leased_fail = claim_some(&store, "worker-1", lease_dur, t0).await;
    let leased_dlq = claim_some(&store, "worker-1", lease_dur, t0).await;
    let leased_rel = claim_some(&store, "worker-1", lease_dur, t0).await;
    let queued_id = enqueue_fresh(&store, "rb:queued", "p5", ATTEMPTS_3, t0).await;
    assert_eq!(leased_ack.id(), jid(1));

    let durable_before = snapshot_fingerprint(&store);
    dir.set_readonly(true).await;
    let tok = leased_ack.lease_token();
    macro_rules! check_err {
        ($res:expr) => {
            assert_persistence_err_unchanged(&store, &durable_before, $res)
        };
    }
    check_err!(store.enqueue("rb:new", "p6", ATTEMPTS_2, t0).await);
    check_err!(
        store
            .claim_next("worker-2", lease_dur, t0 + Duration::from_secs(10))
            .await
    );
    check_err!(
        store
            .renew_lease(&leased_ack, lease_dur, t0 + Duration::from_secs(2))
            .await
    );
    check_err!(store.ack_completed(leased_ack).await);
    check_err!(
        store
            .fail_or_dlq(leased_fail, "err", Duration::from_secs(1), t0)
            .await
    );
    check_err!(store.dead_letter(leased_dlq, "permanent").await);
    check_err!(store.release_lease(leased_rel, t0).await);

    dir.set_readonly(false).await;
    let reopened = DurableJobStore::open(&db_path).await.unwrap();
    assert!(
        matches!(reopened.get_job(jid(1)).unwrap().unwrap().status, JobStatus::Leased { lease_token, .. } if lease_token == tok)
    );
    assert_eq!(
        reopened.get_job(queued_id).unwrap().unwrap().status,
        JobStatus::Queued
    );
}

#[test]
fn encode_wal_frames_single_buffer_wire_format_and_roundtrip() {
    let entries: Vec<SequencedWalEntry> = [
        WalEntry::Enqueue {
            id: jid(1),
            idempotency_key: Arc::from("k:1"),
            payload: Arc::from("p:1"),
            max_attempts: ATTEMPTS_3,
            run_at_ms: 1_700_000_000_000,
        },
        WalEntry::Claim {
            id: jid(1),
            owner: Arc::from("w-1"),
            lease_token: ltok(1),
            locked_until_ms: 1_700_000_030_000,
            attempts: 1,
        },
        WalEntry::RenewLease {
            id: jid(1),
            lease_token: ltok(1),
            locked_until_ms: 1_700_000_060_000,
        },
        WalEntry::AckCompleted {
            id: jid(1),
            lease_token: ltok(1),
        },
        WalEntry::Requeue {
            id: jid(2),
            lease_token: ltok(2),
            run_at_ms: 1_700_000_090_000,
        },
        WalEntry::DeadLetter {
            id: jid(2),
            lease_token: Some(ltok(2)),
            last_error: Arc::from("poison"),
        },
        WalEntry::ReleaseLease {
            id: jid(3),
            lease_token: ltok(3),
            run_at_ms: 1_700_000_100_000,
        },
    ]
    .into_iter()
    .enumerate()
    .map(|(idx, entry)| SequencedWalEntry {
        wal_seq: (idx + 1) as u64,
        entry,
    })
    .collect();

    let encoded = encode_wal_frames(entries.iter()).expect("encode all WAL variants");
    let (mut offset, mut decoded) = (0usize, Vec::new());
    while offset < encoded.len() {
        let len = u32::from_le_bytes(
            encoded[offset..offset + WAL_FRAME_LEN_BYTES]
                .try_into()
                .unwrap(),
        ) as usize;
        let (body_start, body_end) = (
            offset + WAL_FRAME_LEN_BYTES,
            offset + WAL_FRAME_LEN_BYTES + len,
        );
        let frame_end = body_end + WAL_FRAME_CRC_BYTES;
        let stored_crc = u32::from_le_bytes(encoded[body_end..frame_end].try_into().unwrap());
        assert_eq!(stored_crc, crc32_ieee(&encoded[offset..body_end]));
        decoded.push(decode_wal_body(&encoded[body_start..body_end]).unwrap());
        offset = frame_end;
    }
    assert_eq!(decoded, entries);
}

#[test]
fn append_wal_bytes_fsyncs_parent_dir_only_when_creating_new_wal() {
    let dir = TempDirGuard::new("wal_dir_sync");
    let wal_path = dir.join("jobs.snapshot.wal");
    let entry = SequencedWalEntry {
        wal_seq: 1,
        entry: WalEntry::AckCompleted {
            id: jid(1),
            lease_token: ltok(1),
        },
    };
    let frame = encode_wal_frames([&entry]).unwrap();
    let before = wal_parent_dir_sync_count();
    let l1 = append_wal_bytes_blocking(&wal_path, &frame).unwrap();
    let after = wal_parent_dir_sync_count();
    assert_eq!(after, before + 1);
    assert!(append_wal_bytes_blocking(&wal_path, &frame).unwrap() > l1);
    assert_eq!(wal_parent_dir_sync_count(), after);
}

#[tokio::test]
async fn post_rename_dir_sync_failure_keeps_memory_consistent_and_preserves_wal_bytes() {
    let dir = TempDirGuard::new("post_rename_sync_err");
    let (db_path, now) = (dir.join("jobs.snapshot"), Instant::now());
    let wal_path = wal_path_for(&db_path);
    let policy = CompactionPolicy::new(100, 1024 * 1024, 1).unwrap();
    let store = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    let j1 = enqueue_claim_ack(&store, "pr:1", "p1", ATTEMPTS_2, now).await;
    let j2 = enqueue_claim_ack(&store, "pr:2", "p2", ATTEMPTS_2, now).await;
    let j3 = enqueue_fresh(&store, "pr:3", "p3", ATTEMPTS_2, now).await;
    let (_, wal_before) = store.disk_commit_stats().await.unwrap();
    assert!(wal_before > 0 && wal_path.exists());
    store.inject_post_rename_dir_sync_failure(true);
    assert!(matches!(
        store.sync_to_disk().await,
        Err(StoreError::PostRenameDirSync(_))
    ));
    assert!(wal_path.exists());
    assert_eq!(store.disk_commit_stats().await.unwrap(), (0, wal_before));
    let reopened = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    for s in [&store, &reopened] {
        assert!(s.get_job(j1).unwrap().is_none());
        assert_eq!(s.get_job(j2).unwrap().unwrap().status, JobStatus::Completed);
        assert_eq!(s.get_job(j3).unwrap().unwrap().status, JobStatus::Queued);
    }
    super::tests_checkpoint::assert_post_rename_scratch_parity(
        &store, &db_path, &wal_path, policy, j1, j2, j3,
    )
    .await;
}

#[tokio::test]
async fn auto_compaction_post_rename_dir_sync_error_returns_ok_and_clears_on_sync() {
    let dir = TempDirGuard::new("auto_post_rename_sync_err");
    let (db_path, now) = (dir.join("jobs.snapshot"), Instant::now());
    let wal_path = wal_path_for(&db_path);
    let policy = CompactionPolicy::new(4, 1024 * 1024, 0).unwrap();
    let store = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    let j1 = enqueue_claim_ack(&store, "auto-pr:1", "p1", ATTEMPTS_2, now).await;
    store.inject_post_rename_dir_sync_failure(true);
    let j2 = enqueue_fresh(&store, "auto-pr:2", "p2", ATTEMPTS_2, now).await;
    let health = store.compaction_health().await;
    assert!(!health.is_healthy() && health.consecutive_failures == 1);
    assert!(matches!(
        health.last_error,
        Some(StoreError::PostRenameDirSync(_))
    ));
    assert!(wal_path.exists());
    let (wal_entries, wal_bytes) = store.disk_commit_stats().await.unwrap();
    assert_eq!(wal_entries, 0);
    assert!(wal_bytes > 0 && store.get_job(j1).unwrap().is_none());
    let j2_status = store.get_job(j2).unwrap().unwrap().status;
    assert_eq!(j2_status, JobStatus::Queued);
    store.sync_to_disk().await.unwrap();
    assert!(!wal_path.exists() && store.compaction_health().await.is_healthy());
    assert_eq!(store.disk_commit_stats().await, Some((0, 0)));
}

fn assert_try_now_epoch_ms_fails_closed_before_unix_epoch() {
    assert!(try_now_epoch_ms().unwrap() > 0);
    assert_eq!(system_time_to_epoch_ms(std::time::UNIX_EPOCH), Ok(0));
    let pre = std::time::UNIX_EPOCH
        .checked_sub(Duration::from_secs(1))
        .unwrap();
    assert_eq!(
        system_time_to_epoch_ms(pre),
        Err(StoreError::ClockUnavailable)
    );
}

fn enqueue_wal_entry(wal_seq: u64, id: u64, key: &str, run_at_ms: u64) -> SequencedWalEntry {
    SequencedWalEntry {
        wal_seq,
        entry: WalEntry::Enqueue {
            id: jid(id),
            idempotency_key: Arc::from(key),
            payload: Arc::from("payload"),
            max_attempts: ATTEMPTS_2,
            run_at_ms,
        },
    }
}

async fn assert_try_epoch_ms_to_instant_and_wal_replay_reject_u64_max_timestamps() {
    let now = Instant::now();
    let now_ms = try_now_epoch_ms().unwrap();

    // 1) التحويل المباشر يرفض u64::MAX بخطأ Persistence بدل panic!
    let overflow_err = try_epoch_ms_to_instant(u64::MAX, now, now_ms)
        .expect_err("u64::MAX target_ms must fail closed with StoreError::Persistence");
    assert!(matches!(overflow_err, StoreError::Persistence(_)));

    // 2) القيم الماضية والحالية والمستقبلية المعقولة تنجح بحتمية تامة
    assert_eq!(try_epoch_ms_to_instant(now_ms, now, now_ms).unwrap(), now);
    assert_eq!(
        try_epoch_ms_to_instant(now_ms.saturating_sub(500), now, now_ms).unwrap(),
        now
    );
    assert_eq!(
        try_epoch_ms_to_instant(now_ms + 250, now, now_ms).unwrap(),
        now + Duration::from_millis(250)
    );

    // 3) إعادة تشغيل WAL بطوابع تالفة (u64::MAX) يفشل مغلقًا عبر open_with_policy
    let dir = TempDirGuard::new("corrupt_wal_ts");
    let bad_enq = enqueue_wal_entry(1, 1, "wal:corrupt-run-at", u64::MAX);
    let good_enq = enqueue_wal_entry(1, 1, "wal:corrupt-claim", now_ms);
    let bad_claim = SequencedWalEntry {
        wal_seq: 2,
        entry: WalEntry::Claim {
            id: jid(1),
            owner: Arc::from("worker-corrupt"),
            lease_token: ltok(1),
            locked_until_ms: u64::MAX,
            attempts: 1,
        },
    };
    for (name, frames) in [
        (
            "bad_enqueue.snapshot",
            encode_wal_frames([&bad_enq]).unwrap(),
        ),
        (
            "bad_claim.snapshot",
            encode_wal_frames([&good_enq, &bad_claim]).unwrap(),
        ),
    ] {
        let db = dir.join(name);
        append_wal_bytes_blocking(&wal_path_for(&db), &frames).unwrap();
        assert!(matches!(
            DurableJobStore::open_with_policy(&db, CompactionPolicy::default()).await,
            Err(StoreError::Persistence(_))
        ));
    }
}

async fn write_wal_raw(dir: &TempDirGuard, name: &str, parts: &[&[u8]]) -> (PathBuf, PathBuf, u64) {
    let db = dir.join(name);
    let wal = wal_path_for(&db);
    let mut raw = WAL_MAGIC.to_vec();
    for part in parts {
        raw.extend_from_slice(part);
    }
    let len = raw.len() as u64;
    let wal_clone = wal.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::write(&wal_clone, &raw).unwrap())
        .await
        .unwrap();
    (db, wal, len)
}

async fn wal_file_len(wal: &Path) -> u64 {
    let p = wal.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::metadata(&p).unwrap().len())
        .await
        .unwrap()
}

async fn assert_mid_wal_corruption_fails_closed_and_eof_torn_tail_recovers() {
    let now_ms = try_now_epoch_ms().unwrap();
    let dir = TempDirGuard::new("wal_eof_corruption");
    let e1 = enqueue_wal_entry(1, 1, "wal:frame-1", now_ms);
    let e2 = enqueue_wal_entry(2, 2, "wal:frame-2", now_ms);
    let f1 = encode_wal_frames([&e1]).unwrap();
    let f2 = encode_wal_frames([&e2]).unwrap();

    // 1) تلف بايت في الإطار الأول أو طول باطل (0) وسط سجل WAL يفشل مغلقًا دون بتر الملف
    let mut corrupt_f1 = f1.to_vec();
    corrupt_f1[WAL_FRAME_LEN_BYTES + 2] ^= 0xFF;
    for (name, parts) in [
        ("mid_crc.snapshot", [&corrupt_f1[..], &f2[..]]),
        ("mid_len.snapshot", [&0u32.to_le_bytes()[..], &f2[..]]),
    ] {
        let (db, wal, expected_len) = write_wal_raw(&dir, name, &parts).await;
        assert!(matches!(
            DurableJobStore::open(&db).await,
            Err(StoreError::Persistence(_))
        ));
        assert_eq!(wal_file_len(&wal).await, expected_len);
    }

    // 2) ذيل ممزّق حقيقي عند نهاية الملف (EOF) يبتر الذيل فقط ويستعيد الإطار الأول الصالح
    let (torn_db, torn_wal, _) =
        write_wal_raw(&dir, "eof_torn.snapshot", &[&f1, &f2[..f2.len() / 2]]).await;
    let recovered = DurableJobStore::open(&torn_db).await.unwrap();
    assert_eq!(
        recovered.get_job(jid(1)).unwrap().unwrap().status,
        JobStatus::Queued
    );
    assert!(recovered.get_job(jid(2)).unwrap().is_none());
    assert_eq!(
        wal_file_len(&torn_wal).await,
        (WAL_MAGIC.len() + f1.len()) as u64
    );
}

#[tokio::test]
async fn wal_seq_exhaustion_fails_closed_at_u64_max_without_writing_unreplayable_frames() {
    let dir = TempDirGuard::new("wal_seq_exhaustion");
    let (db, t0) = (dir.join("queue.snapshot"), Instant::now());
    let wal = wal_path_for(&db);
    let pol = CompactionPolicy::default();
    let store = DurableJobStore::open_with_policy(&db, pol).await.unwrap();
    store
        .inner
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .wal_seq = ttl_store::CheckedMonotonicCounter::new(u64::MAX - 3);
    let job_id = enqueue_fresh(&store, "wal-max-ok-1", "payload-1", ATTEMPTS_2, t0).await;
    enqueue_fresh(&store, "wal-max-ok-2", "payload-2", ATTEMPTS_2, t0).await;
    let leased = claim_some(&store, "worker-1", Duration::from_secs(5), t0).await;
    assert_eq!(leased.id(), job_id);
    let len_at_max = wal_file_len(&wal).await;
    let e = StoreError::WalSequenceExhausted;
    assert_eq!(
        store
            .enqueue("wal-max-ovf", "bad", ATTEMPTS_2, t0)
            .await
            .unwrap_err(),
        e
    );
    assert_eq!(
        store
            .claim_next("w1", Duration::from_secs(5), t0)
            .await
            .unwrap_err(),
        e
    );
    assert_eq!(store.ack_completed(leased).await.unwrap_err(), e);
    assert_eq!(wal_file_len(&wal).await, len_at_max);
    let reopened = DurableJobStore::open_with_policy(&db, pol).await.unwrap();
    assert!(matches!(
        reopened.get_job(job_id).unwrap().unwrap().status,
        JobStatus::Leased { .. }
    ));
    assert_disk_admission_wal_cap_and_full_capacity_recovery().await;
}

async fn assert_disk_admission_wal_cap_and_full_capacity_recovery() {
    use crate::durable_queue::types::AdmissionLimits as AL;
    let dir = TempDirGuard::new("disk_admission_and_wal_cap");
    let (db, now) = (dir.join("queue.snapshot"), Instant::now());
    let wal = wal_path_for(&db);
    let pol = CompactionPolicy::new(100, 1024 * 1024, 16).unwrap();
    let lim = AL::new(3, 10, 10, AL::serialized_enqueue_bytes(10, 10) * 3).unwrap();
    let cap = (WAL_MAGIC.len() as u64) + AL::wal_enqueue_frame_bytes(10, 10) * 2;
    let s = DurableJobStore::open_with_policies(&db, pol, lim, cap)
        .await
        .unwrap();
    let j1 = enqueue_fresh(&s, "disk:00001", "payload001", ATTEMPTS_2, now).await;
    let l1 = wal_file_len(&wal).await;
    let r = s.enqueue("disk:too-long", "ok", ATTEMPTS_2, now).await;
    assert!(matches!(r, Err(StoreError::KeyTooLarge { .. })));
    let r = s
        .enqueue("disk:2", "payload-too-long", ATTEMPTS_2, now)
        .await;
    assert!(matches!(r, Err(StoreError::PayloadTooLarge { .. })));
    assert_eq!(wal_file_len(&wal).await, l1);
    let j2 = enqueue_fresh(&s, "disk:00002", "payload002", ATTEMPTS_2, now).await;
    let j3 = enqueue_fresh(&s, "disk:00003", "payload003", ATTEMPTS_2, now).await;
    let l_full = wal_file_len(&wal).await;
    assert!(l_full <= cap);
    let dup = s.enqueue("disk:00001", "payload001", ATTEMPTS_2, now).await;
    assert_eq!(dup, Ok(EnqueueOutcome::Duplicate(j1)));
    let full = s.enqueue("disk:00004", "payload004", ATTEMPTS_2, now).await;
    assert!(matches!(
        full,
        Err(StoreError::QueueFull {
            active_jobs: 3,
            max_active_jobs: 3
        })
    ));
    assert_eq!(wal_file_len(&wal).await, l_full);
    drop(s);
    let reopened = DurableJobStore::open(&db).await.unwrap();
    for id in [j1, j2, j3] {
        let st = reopened.get_job(id).unwrap().unwrap().status;
        assert_eq!(st, JobStatus::Queued);
    }
    let tiny_db = dir.join("tiny_wal_cap.snapshot");
    let t = DurableJobStore::open_with_policies(&tiny_db, pol, lim, 16)
        .await
        .unwrap();
    let r = t.enqueue("disk:00001", "payload001", ATTEMPTS_2, now).await;
    assert!(matches!(r, Err(StoreError::Persistence(_))));
    assert!(!wal_path_for(&tiny_db).exists());
}
