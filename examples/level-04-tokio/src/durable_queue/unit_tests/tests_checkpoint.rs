#[allow(unused_imports)]
use super::*;

#[test]
fn checkpoint_encode_capacity_is_overflow_safe() {
    assert_eq!(checkpoint_encode_capacity(0), 64);
    assert_eq!(checkpoint_encode_capacity(10), 704);
    assert_eq!(checkpoint_encode_capacity(usize::MAX), usize::MAX);
    assert_eq!(checkpoint_encode_capacity(usize::MAX / 64 + 1), usize::MAX);
}

#[test]
fn decode_snapshot_rejects_oversized_bytes_and_excessive_job_count() {
    let now = Instant::now();
    let now_ms = try_now_epoch_ms().unwrap();
    let inner = StoreInner::default();
    let valid = encode_snapshot(&inner, now, now_ms);

    // 1) رفض لقطة يتجاوز طولها بالبايت الحد الأقصى المصرّح به
    let err_bytes =
        decode_snapshot_with_limits(&valid, now, now_ms, valid.len() - 1, MAX_SNAPSHOT_JOBS)
            .err()
            .expect("snapshot exceeding max_snapshot_bytes must fail closed");
    assert!(matches!(err_bytes, StoreError::Persistence(_)));

    // 2) رفض لقطة صالحة التوقيع (CRC32 سليم) لكنها تدّعي job_count يتجاوز MAX_SNAPSHOT_JOBS
    let mut forged = Vec::new();
    forged.extend_from_slice(SNAPSHOT_MAGIC);
    forged.extend_from_slice(&1u64.to_le_bytes()); // next_id
    forged.extend_from_slice(&1u64.to_le_bytes()); // next_lease_token
    forged.extend_from_slice(&0u64.to_le_bytes()); // checkpoint_wal_seq
    forged.extend_from_slice(&((MAX_SNAPSHOT_JOBS as u64) + 1).to_le_bytes()); // job_count
    let crc = crc32_ieee(&forged);
    forged.extend_from_slice(&crc.to_le_bytes());

    let err_jobs = decode_snapshot(&forged, now, now_ms)
        .err()
        .expect("snapshot claiming job_count > MAX_SNAPSHOT_JOBS must fail closed");
    assert!(matches!(err_jobs, StoreError::Persistence(_)));
    assert_decode_snapshot_enforces_attempt_bounds(now, now_ms);
}

#[test]
fn open_store_blocking_enforces_snapshot_and_wal_byte_caps() {
    let dir = TempDirGuard::new("bounded_recovery_caps");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal_path_for(&db_path);
    let now = Instant::now();
    let now_ms = try_now_epoch_ms().unwrap();

    let empty = StoreInner::default();
    let snapshot_bytes = encode_snapshot(&empty, now, now_ms);
    std::fs::write(&db_path, &snapshot_bytes).unwrap();

    // 1) رفض نقطة التحقّق عند تجاوز سقف البايتات أثناء القراءة المقيّدة
    let err_snap = open_store_blocking_with_limits(
        &db_path,
        now,
        now_ms,
        snapshot_bytes.len() - 1,
        MAX_SNAPSHOT_JOBS,
        1024,
    )
    .err()
    .expect("oversized snapshot file must fail closed");
    assert!(matches!(err_snap, StoreError::Persistence(_)));

    // 2) كتابة إطار WAL صالح ثم التحقّق من رفضه عند تجاوز سقف WAL
    let entry = SequencedWalEntry {
        wal_seq: 1,
        entry: WalEntry::Enqueue {
            id: jid(1),
            idempotency_key: Arc::from("bounded:1"),
            payload: Arc::from("payload-1"),
            max_attempts: ATTEMPTS_2,
            run_at_ms: now_ms,
        },
    };
    let frames = encode_wal_frames([&entry]).unwrap();
    let wal_len = append_wal_bytes_blocking(&wal_path, &frames).unwrap();

    let err_wal = open_store_blocking_with_limits(
        &db_path,
        now,
        now_ms,
        MAX_SNAPSHOT_BYTES,
        MAX_SNAPSHOT_JOBS,
        wal_len - 1,
    )
    .err()
    .expect("oversized WAL file must fail closed");
    assert!(matches!(err_wal, StoreError::Persistence(_)));

    // 3) عند السقف المطابق بالضبط يُعاد تشغيل الإطار بنجاح
    let recovered = open_store_blocking_with_limits(
        &db_path,
        now,
        now_ms,
        MAX_SNAPSHOT_BYTES,
        MAX_SNAPSHOT_JOBS,
        wal_len,
    )
    .unwrap();
    assert_eq!(recovered.wal_entries, 1);
    assert_eq!(recovered.wal_bytes, wal_len);
    assert!(recovered.inner.jobs.contains_key(&jid(1)));
}

#[test]
fn parent_dir_or_current_resolves_bare_path_and_remove_wal_syncs_parent() {
    assert_eq!(
        parent_dir_or_current(Path::new("jobs.snapshot.wal")),
        Path::new(".")
    );
    assert_eq!(
        parent_dir_or_current(Path::new("sub/jobs.snapshot.wal")),
        Path::new("sub")
    );
    assert_eq!(
        parent_dir_or_current(Path::new("/tmp/jobs.snapshot.wal")),
        Path::new("/tmp")
    );

    let dir = TempDirGuard::new("remove_wal_sync");
    let wal_path = dir.join("jobs.snapshot.wal");
    std::fs::write(&wal_path, b"dummy").unwrap();

    let before = wal_remove_parent_dir_sync_count();
    remove_wal_after_checkpoint(&wal_path);
    let after = wal_remove_parent_dir_sync_count();
    assert!(!wal_path.exists());
    assert_eq!(
        after,
        before + 1,
        "remove_wal_after_checkpoint must fsync parent directory once after removing WAL"
    );
}

#[tokio::test]
async fn extract_checkpoint_data_shares_dead_letter_last_error_arc() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    let max_attempts = const { NonZeroU32::new(1).unwrap() };
    let EnqueueOutcome::Enqueued(job_id) = store
        .enqueue("dlq:arc-share", "payload", max_attempts, now)
        .await
        .unwrap()
    else {
        panic!("expected fresh enqueue");
    };
    let leased = store
        .claim_next("worker-1", Duration::from_secs(30), now)
        .await
        .unwrap()
        .unwrap();
    let err_arc: Arc<str> = Arc::from("permanent schema violation");
    let outcome = store
        .dead_letter(leased, Arc::clone(&err_arc))
        .await
        .unwrap();
    assert_eq!(outcome, DeadLetterOutcome::MovedToDlq);

    {
        let inner = store.inner.lock().unwrap();
        let mut scratch = CheckpointScratch::default();
        let _header = extract_checkpoint_data_into(&inner, 16, &mut scratch);
        let stored_rec = inner.jobs.get(&job_id).expect("stored dead-letter job");
        let cloned_rec = scratch
            .jobs
            .iter()
            .find(|rec| rec.id == job_id)
            .expect("checkpoint dead-letter job");

        let JobStatus::DeadLetter {
            last_error: stored_err,
        } = &stored_rec.status
        else {
            panic!("expected DeadLetter status in store");
        };
        let JobStatus::DeadLetter {
            last_error: cloned_err,
        } = &cloned_rec.status
        else {
            panic!("expected DeadLetter status in checkpoint");
        };
        assert!(
            Arc::ptr_eq(&err_arc, stored_err),
            "store must retain original Arc<str> without reallocating"
        );
        assert!(
            Arc::ptr_eq(stored_err, cloned_err),
            "extract_checkpoint_data_into must share DeadLetter last_error via Arc::clone"
        );
    }

    assert_extract_excess_zero_cold_single_alloc_and_warm_zero_allocs().await;
    assert_extract_excess_nonzero_prunes_and_warm_zero_allocs().await;
    assert_encode_reuses_encoded_buffer_with_zero_warm_allocs().await;
    assert_scratch_shrinks_oversized_buffers_after_spike_subsides().await;
    assert_decode_snapshot_and_open_reject_u64_max_persisted_timestamps().await;
}

async fn build_store_with_jobs(completed: usize, active_queued: usize) -> DurableJobStore {
    let store = DurableJobStore::new();
    let now = Instant::now();
    for i in 0..completed {
        enqueue_claim_ack(
            &store,
            &format!("done:{i}"),
            "payload-done",
            ATTEMPTS_2,
            now,
        )
        .await;
    }
    for i in 0..active_queued {
        enqueue_fresh(
            &store,
            &format!("active:{i}"),
            "payload-active",
            ATTEMPTS_2,
            now,
        )
        .await;
    }
    store
}

async fn assert_extract_excess_zero_cold_single_alloc_and_warm_zero_allocs() {
    const RETAINED_JOBS: usize = 1_024;
    let store = build_store_with_jobs(RETAINED_JOBS, 0).await;
    let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
    let mut scratch = CheckpointScratch::default();

    // البداية الباردة: تخصيص واحد فقط لمخزن `jobs` وصفر تخصيصات لـ `pruned_set` أو `pruned_terminal_ids`
    let (cold_header, cold_delta) =
        ALLOC.measure_allocs(|| extract_checkpoint_data_into(&inner, RETAINED_JOBS, &mut scratch));
    assert_eq!(cold_header.next_id, inner.next_id);
    assert_eq!(cold_header.next_lease_token, inner.next_lease_token);
    assert_eq!(cold_header.checkpoint_wal_seq, inner.wal_seq.current());
    assert_eq!(scratch.jobs.len(), RETAINED_JOBS);
    assert!(scratch.pruned_terminal_ids.is_empty());
    assert_eq!(
        scratch.pruned_set.capacity(),
        0,
        "excess == 0 must not allocate pruned_set"
    );
    assert_eq!(
        cold_delta,
        AllocDelta::new(1, 0),
        "cold start for 1,024 retained jobs must perform at most 1 allocation and 0 reallocs"
    );

    // الحالة المستقرة الدافئة: صفر تخصيصات كومة تحت القفل
    let (warm_header, warm_delta) =
        ALLOC.measure_allocs(|| extract_checkpoint_data_into(&inner, RETAINED_JOBS, &mut scratch));
    assert_eq!(warm_header, cold_header);
    assert_eq!(scratch.jobs.len(), RETAINED_JOBS);
    assert!(scratch.pruned_terminal_ids.is_empty());
    assert_eq!(scratch.pruned_set.capacity(), 0);
    assert_eq!(
        warm_delta,
        AllocDelta::ZERO,
        "warm extract_checkpoint_data_into with excess == 0 must perform zero heap allocations"
    );
}

async fn assert_extract_excess_nonzero_prunes_and_warm_zero_allocs() {
    let store = build_store_with_jobs(128, 16).await;
    let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
    let mut scratch = CheckpointScratch::default();

    let header = extract_checkpoint_data_into(&inner, 64, &mut scratch);
    assert_eq!(header.next_id, inner.next_id);
    assert_eq!(scratch.pruned_terminal_ids.len(), 64);
    assert_eq!(scratch.jobs.len(), 80);
    for pruned_id in &scratch.pruned_terminal_ids {
        assert!(
            scratch.jobs.iter().all(|rec| rec.id != *pruned_id),
            "pruned job {pruned_id} must be excluded from retained checkpoint jobs"
        );
    }

    // تسخين الحالة المستقرة مع `excess > 0`: يجب أن يُنجز بصفر تخصيصات كومة
    let (warm_header, warm_delta) =
        ALLOC.measure_allocs(|| extract_checkpoint_data_into(&inner, 64, &mut scratch));
    assert_eq!(warm_header, header);
    assert_eq!(scratch.pruned_terminal_ids.len(), 64);
    assert_eq!(scratch.jobs.len(), 80);
    assert_eq!(
        warm_delta,
        AllocDelta::ZERO,
        "warm extract_checkpoint_data_into with excess > 0 must perform zero heap allocations"
    );
}

async fn assert_encode_reuses_encoded_buffer_with_zero_warm_allocs() {
    let store = build_store_with_jobs(32, 16).await;
    let now = Instant::now();
    let now_ms = try_now_epoch_ms().unwrap();
    let mut scratch = CheckpointScratch::default();

    let header = {
        let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        extract_checkpoint_data_into(&inner, 64, &mut scratch)
    };
    encode_checkpoint_data_into(header, &mut scratch, now, now_ms);
    let first_len = scratch.encoded.len();
    assert!(first_len > SNAPSHOT_MAGIC.len() + SNAPSHOT_CHECKSUM_LEN);

    let ((), warm_delta) =
        ALLOC.measure_allocs(|| encode_checkpoint_data_into(header, &mut scratch, now, now_ms));
    assert_eq!(
        warm_delta,
        AllocDelta::ZERO,
        "warm encode_checkpoint_data_into must reuse scratch.encoded with zero heap allocations"
    );
    assert_eq!(scratch.encoded.len(), first_len);

    let decoded = decode_snapshot(&scratch.encoded, now, now_ms).expect("valid DJOB0003 snapshot");
    assert_eq!(decoded.jobs.len(), 48);
}

async fn assert_scratch_shrinks_oversized_buffers_after_spike_subsides() {
    let spike_store = build_store_with_jobs(2_048, 0).await;
    let small_store = build_store_with_jobs(8, 0).await;
    let now = Instant::now();
    let now_ms = try_now_epoch_ms().unwrap();
    let mut scratch = CheckpointScratch::default();

    // 1) ذروة حمل مع تقليم 1,024 مهمة نهائية لتوسيع جميع المخازن الأربعة
    {
        let inner = spike_store
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let header = extract_checkpoint_data_into(&inner, 1_024, &mut scratch);
        encode_checkpoint_data_into(header, &mut scratch, now, now_ms);
    }
    assert!(scratch.jobs.capacity() >= 1_024);
    assert!(scratch.pruned_terminal_ids.capacity() >= 1_024);
    assert!(scratch.pruned_set.capacity() >= 1_024);
    assert!(scratch.encoded.capacity() >= 64 * 1024);

    // بعد الذروة مباشرةً تبقى السعات دافئة لأنها تطابق حجم العمل الحالي
    scratch.finish_compaction();
    assert!(scratch.jobs.is_empty());
    assert!(scratch.pruned_terminal_ids.is_empty());
    assert!(scratch.pruned_set.is_empty());
    assert!(scratch.encoded.is_empty());
    assert!(scratch.jobs.capacity() >= 1_024);

    // 2) بعد انحسار الذروة إلى 8 مهام و excess == 0 تتقلص السعات المتضخّمة إلى سقف محدود
    {
        let inner = small_store
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let header = extract_checkpoint_data_into(&inner, 1_024, &mut scratch);
        encode_checkpoint_data_into(header, &mut scratch, now, now_ms);
    }
    scratch.finish_compaction();

    assert!(scratch.jobs.is_empty());
    assert!(scratch.pruned_terminal_ids.is_empty());
    assert!(scratch.pruned_set.is_empty());
    assert!(scratch.encoded.is_empty());
    assert!(
        scratch.jobs.capacity() <= 128,
        "oversized jobs scratch buffer must shrink after spike subsides (got {})",
        scratch.jobs.capacity()
    );
    assert!(
        scratch.pruned_terminal_ids.capacity() <= 128,
        "oversized pruned_terminal_ids scratch buffer must shrink after spike subsides (got {})",
        scratch.pruned_terminal_ids.capacity()
    );
    assert!(
        scratch.pruned_set.capacity() < 1_024,
        "oversized pruned_set scratch buffer must shrink after spike subsides (got {})",
        scratch.pruned_set.capacity()
    );
    assert!(
        scratch.encoded.capacity() <= 8 * 1024,
        "oversized encoded scratch buffer must shrink after spike subsides (got {})",
        scratch.encoded.capacity()
    );
}

pub(super) async fn assert_post_rename_scratch_parity(
    store: &DurableJobStore,
    db_path: &Path,
    wal_path: &Path,
    policy: CompactionPolicy,
    pruned_job: JobId,
    retained_done: JobId,
    active_job: JobId,
) {
    // بعد فشل `PostRenameDirSync` يجب أن تكون مخازن scratch مفرَّغة من المراجع مع بقاء السعة دافئة
    let stats_after_err = store.disk_scratch_stats().await.unwrap();
    assert_eq!(stats_after_err.jobs_len, 0);
    assert_eq!(stats_after_err.pruned_ids_len, 0);
    assert_eq!(stats_after_err.pruned_set_len, 0);
    assert_eq!(stats_after_err.encoded_len, 0);
    assert!(stats_after_err.jobs_cap >= 2);
    assert!(stats_after_err.pruned_ids_cap >= 1);
    assert!(stats_after_err.pruned_set_cap >= 1);
    assert!(stats_after_err.encoded_cap > 0);

    // الضغط اللاحق ينجح ويعيد استخدام المخازن ويزيل ملف WAL المتبقي
    store.sync_to_disk().await.unwrap();
    assert!(!wal_path.exists());
    assert_eq!(store.disk_commit_stats().await, Some((0, 0)));

    let reopened = DurableJobStore::open_with_policy(db_path, policy)
        .await
        .unwrap();
    assert!(reopened.get_job(pruned_job).is_none());
    assert_eq!(
        reopened.get_job(retained_done).unwrap().status,
        JobStatus::Completed
    );
    assert_eq!(
        reopened.get_job(active_job).unwrap().status,
        JobStatus::Queued
    );
}

#[test]
fn prune_terminal_ids_preserves_fifo_order_and_skips_active_jobs_and_tombstones() {
    let now = Instant::now();
    let now_ms = try_now_epoch_ms().unwrap();
    let mut inner = StoreInner::default();

    let mut apply = |entry: WalEntry, live: Option<Instant>| {
        inner.apply_wal_entry(entry, live, now, now_ms).unwrap();
    };
    let lease_until = Some(now + Duration::from_secs(1));
    // تسجيل 5 مهام: 1 (Completed)، 2 (DeadLetter)، 3 (Completed)، 4 (Queued)، 5 (Leased)
    for raw in 1..=5 {
        apply(
            WalEntry::Enqueue {
                id: jid(raw),
                idempotency_key: Arc::from(format!("prune:{raw}")),
                payload: Arc::from(format!("p:{raw}")),
                max_attempts: ATTEMPTS_2,
                run_at_ms: now_ms,
            },
            Some(now),
        );
    }
    for (raw, tok) in [(1, 1), (3, 2), (5, 3)] {
        apply(
            WalEntry::Claim {
                id: jid(raw),
                owner: Arc::from("w1"),
                lease_token: ltok(tok),
                locked_until_ms: now_ms + 1_000,
                attempts: 1,
            },
            lease_until,
        );
    }
    apply(
        WalEntry::AckCompleted {
            id: jid(1),
            lease_token: ltok(1),
        },
        None,
    );
    apply(
        WalEntry::DeadLetter {
            id: jid(2),
            lease_token: None,
            last_error: Arc::from("boom"),
        },
        None,
    );
    apply(
        WalEntry::AckCompleted {
            id: jid(3),
            lease_token: ltok(2),
        },
        None,
    );
    assert_eq!(
        inner.terminal_order.iter().copied().collect::<Vec<_>>(),
        vec![jid(1), jid(2), jid(3)]
    );

    // تمرير مهام نشطة (Queued/Leased) ومهمة غير موجودة لا يزيلها
    inner.prune_terminal_ids(&[jid(4), jid(5), jid(99)]);
    assert!(inner.jobs.contains_key(&jid(4)) && inner.jobs.contains_key(&jid(5)));
    assert!(inner.by_idempotency_key.contains_key("prune:4"));
    assert!(inner.by_idempotency_key.contains_key("prune:5"));
    assert_eq!(inner.terminal_order.len(), 3);

    // تقليم خارج الترتيب للمهمة 2 يزيلها فورًا ويتركها كشاهد كسول حتى تُزال 1
    inner.prune_terminal_ids(&[jid(2)]);
    assert!(!inner.jobs.contains_key(&jid(2)) && !inner.by_idempotency_key.contains_key("prune:2"));
    assert_eq!(inner.terminal_order.front(), Some(&jid(1)));

    // تقليم المهمة 1 يسحب 1 ويتخطى الشاهد الكسول 2 تلقائيًا بـ O(1) لتبقى 3 فقط
    inner.prune_terminal_ids(&[jid(1)]);
    assert!(!inner.jobs.contains_key(&jid(1)) && !inner.by_idempotency_key.contains_key("prune:1"));
    assert_eq!(
        inner.terminal_order.iter().copied().collect::<Vec<_>>(),
        vec![jid(3)]
    );

    // دمج extract_checkpoint_data_into + prune_terminal_ids بسقف 0
    let mut scratch = CheckpointScratch::default();
    let _ = extract_checkpoint_data_into(&inner, 0, &mut scratch);
    assert_eq!(scratch.pruned_terminal_ids, vec![jid(3)]);
    inner.prune_terminal_ids(&scratch.pruned_terminal_ids);
    assert!(inner.terminal_order.is_empty() && !inner.jobs.contains_key(&jid(3)));
    assert!(inner.jobs.contains_key(&jid(4)) && inner.jobs.contains_key(&jid(5)));
    assert_plan_claim_locked_routes_exhausted_queued_jobs_to_dlq_without_overflow();
}

fn build_corrupted_timestamp_snapshot(
    run_at_ms: u64,
    leased_locked_until_ms: Option<u64>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.extend_from_slice(&2u64.to_le_bytes()); // next_id
    out.extend_from_slice(&2u64.to_le_bytes()); // next_lease_token
    out.extend_from_slice(&1u64.to_le_bytes()); // checkpoint_wal_seq
    out.extend_from_slice(&1u64.to_le_bytes()); // job_count = 1

    out.extend_from_slice(&1u64.to_le_bytes()); // id = 1
    push_len_prefixed_str(&mut out, "corrupt:ts");
    push_len_prefixed_str(&mut out, "payload");
    out.extend_from_slice(&1u32.to_le_bytes()); // attempts
    out.extend_from_slice(&3u32.to_le_bytes()); // max_attempts
    out.extend_from_slice(&run_at_ms.to_le_bytes());
    match leased_locked_until_ms {
        None => out.push(0), // JobStatus::Queued
        Some(locked_until_ms) => {
            out.push(1); // JobStatus::Leased
            push_len_prefixed_str(&mut out, "worker-corrupt");
            out.extend_from_slice(&1u64.to_le_bytes()); // lease_token
            out.extend_from_slice(&locked_until_ms.to_le_bytes());
        }
    }
    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

async fn assert_decode_snapshot_and_open_reject_u64_max_persisted_timestamps() {
    let now = Instant::now();
    let now_ms = try_now_epoch_ms().unwrap();

    // 1) طابع run_at_ms تالف يساوي u64::MAX في مهمة Queued يرفض بفشل مغلق دون panic!
    let bad_run_at = build_corrupted_timestamp_snapshot(u64::MAX, None);
    let err_run_at = decode_snapshot(&bad_run_at, now, now_ms)
        .err()
        .expect("u64::MAX run_at_ms in snapshot must return StoreError::Persistence");
    assert!(matches!(err_run_at, StoreError::Persistence(_)));

    // 2) طابع locked_until_ms تالف يساوي u64::MAX في مهمة Leased يرفض بفشل مغلق دون panic!
    let bad_locked_until = build_corrupted_timestamp_snapshot(now_ms, Some(u64::MAX));
    let err_locked = decode_snapshot(&bad_locked_until, now, now_ms)
        .err()
        .expect("u64::MAX locked_until_ms in snapshot must return StoreError::Persistence");
    assert!(matches!(err_locked, StoreError::Persistence(_)));

    // 3) التحقّق عبر المسار الكامل DurableJobStore::open_with_policy
    let dir = TempDirGuard::new("corrupt_snapshot_ts");
    let run_at_path = dir.join("bad_run_at.snapshot");
    let run_at_write_path = run_at_path.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::write(run_at_write_path, bad_run_at))
        .await
        .unwrap()
        .unwrap();
    let open_run_at_err =
        DurableJobStore::open_with_policy(&run_at_path, CompactionPolicy::default())
            .await
            .err()
            .expect("open_with_policy must fail closed on u64::MAX snapshot run_at");
    assert!(matches!(open_run_at_err, StoreError::Persistence(_)));

    let locked_path = dir.join("bad_locked_until.snapshot");
    let locked_write_path = locked_path.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::write(locked_write_path, bad_locked_until))
        .await
        .unwrap()
        .unwrap();
    let open_locked_err =
        DurableJobStore::open_with_policy(&locked_path, CompactionPolicy::default())
            .await
            .err()
            .expect("open_with_policy must fail closed on u64::MAX snapshot locked_until");
    assert!(matches!(open_locked_err, StoreError::Persistence(_)));
}
