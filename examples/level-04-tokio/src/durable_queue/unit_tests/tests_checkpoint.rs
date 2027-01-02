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

    let mut forged = Vec::new();
    forged.extend_from_slice(SNAPSHOT_MAGIC);
    for v in [1u64, 1, 0, (MAX_SNAPSHOT_JOBS as u64) + 1] {
        forged.extend_from_slice(&v.to_le_bytes());
    }
    let crc = crc32_ieee(&forged);
    forged.extend_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        decode_snapshot(&forged, now, now_ms),
        Err(StoreError::Persistence(_))
    ));
    assert_decode_snapshot_enforces_attempt_bounds(now, now_ms);
    assert_admission_limits_constructor_validation();
}

#[test]
fn open_store_blocking_enforces_snapshot_and_wal_byte_caps() {
    let dir = TempDirGuard::new("bounded_recovery_caps");
    let (db_path, now, now_ms) = (
        dir.join("jobs.snapshot"),
        Instant::now(),
        try_now_epoch_ms().unwrap(),
    );
    let wal_path = wal_path_for(&db_path);
    let snap = encode_snapshot(&StoreInner::default(), now, now_ms);
    std::fs::write(&db_path, &snap).unwrap();
    let e_snap = open_store_blocking_with_limits(
        &db_path,
        now,
        now_ms,
        snap.len() - 1,
        MAX_SNAPSHOT_JOBS,
        1024,
    );
    assert!(matches!(e_snap, Err(StoreError::Persistence(_))));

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
    let wal_len =
        append_wal_bytes_blocking(&wal_path, &encode_wal_frames([&entry]).unwrap()).unwrap();
    let e_wal = open_store_blocking_with_limits(
        &db_path,
        now,
        now_ms,
        MAX_SNAPSHOT_BYTES,
        MAX_SNAPSHOT_JOBS,
        wal_len - 1,
    );
    assert!(matches!(e_wal, Err(StoreError::Persistence(_))));

    let rec = open_store_blocking_with_limits(
        &db_path,
        now,
        now_ms,
        MAX_SNAPSHOT_BYTES,
        MAX_SNAPSHOT_JOBS,
        wal_len,
    )
    .unwrap();
    assert_eq!((rec.wal_entries, rec.wal_bytes), (1, wal_len));
    assert!(rec.inner.jobs.contains_key(&jid(1)));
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
    assert!(!wal_path.exists());
    assert_eq!(wal_remove_parent_dir_sync_count(), before + 1);
}

#[tokio::test]
async fn extract_checkpoint_data_shares_dead_letter_last_error_arc() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    let max_attempts = const { NonZeroU32::new(1).unwrap() };
    let job_id = enqueue_fresh(&store, "dlq:arc-share", "payload", max_attempts, now).await;
    let leased = claim_some(&store, "worker-1", Duration::from_secs(30), now).await;
    let err_arc: Arc<str> = Arc::from("permanent schema violation");
    assert_eq!(
        store
            .dead_letter(leased, Arc::clone(&err_arc))
            .await
            .unwrap(),
        DeadLetterOutcome::MovedToDlq
    );

    {
        let inner = store.inner.lock().unwrap();
        let mut scratch = CheckpointScratch::default();
        let _header = extract_checkpoint_data_into(&inner, 16, &mut scratch);
        let JobStatus::DeadLetter {
            last_error: stored_err,
        } = &inner.jobs.get(&job_id).unwrap().status
        else {
            panic!("expected DeadLetter status in store");
        };
        let JobStatus::DeadLetter {
            last_error: cloned_err,
        } = &scratch.jobs.iter().find(|r| r.id == job_id).unwrap().status
        else {
            panic!("expected DeadLetter status in checkpoint");
        };
        assert!(Arc::ptr_eq(&err_arc, stored_err) && Arc::ptr_eq(stored_err, cloned_err));
    }

    assert_extract_excess_zero_cold_single_alloc_and_warm_zero_allocs().await;
    assert_extract_excess_nonzero_prunes_and_warm_zero_allocs().await;
    assert_encode_reuses_encoded_buffer_with_zero_warm_allocs().await;
    assert_scratch_shrinks_oversized_buffers_after_spike_subsides().await;
    assert_decode_snapshot_and_open_reject_u64_max_persisted_timestamps().await;
    assert_admission_limits_enforced_in_memory_and_zero_alloc().await;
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
    let (cold_header, cold_delta) =
        ALLOC.measure_allocs(|| extract_checkpoint_data_into(&inner, RETAINED_JOBS, &mut scratch));
    assert_eq!(
        (
            cold_header.next_id,
            cold_header.next_lease_token,
            cold_header.checkpoint_wal_seq
        ),
        (
            inner.next_id,
            inner.next_lease_token,
            inner.wal_seq.current()
        )
    );
    assert_eq!(scratch.jobs.len(), RETAINED_JOBS);
    assert!(scratch.pruned_terminal_ids.is_empty() && scratch.pruned_set.capacity() == 0);
    assert_eq!(cold_delta, AllocDelta::new(1, 0));

    let (warm_header, warm_delta) =
        ALLOC.measure_allocs(|| extract_checkpoint_data_into(&inner, RETAINED_JOBS, &mut scratch));
    assert_eq!(warm_header, cold_header);
    assert_eq!(scratch.jobs.len(), RETAINED_JOBS);
    assert!(scratch.pruned_terminal_ids.is_empty() && scratch.pruned_set.capacity() == 0);
    assert_eq!(warm_delta, AllocDelta::ZERO);
}

async fn assert_extract_excess_nonzero_prunes_and_warm_zero_allocs() {
    let store = build_store_with_jobs(128, 16).await;
    let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
    let mut scratch = CheckpointScratch::default();
    let header = extract_checkpoint_data_into(&inner, 64, &mut scratch);
    assert_eq!(
        (
            header.next_id,
            scratch.pruned_terminal_ids.len(),
            scratch.jobs.len()
        ),
        (inner.next_id, 64, 80)
    );
    for pruned_id in &scratch.pruned_terminal_ids {
        assert!(scratch.jobs.iter().all(|rec| rec.id != *pruned_id));
    }
    let (warm_header, warm_delta) =
        ALLOC.measure_allocs(|| extract_checkpoint_data_into(&inner, 64, &mut scratch));
    assert_eq!(
        (
            warm_header,
            scratch.pruned_terminal_ids.len(),
            scratch.jobs.len()
        ),
        (header, 64, 80)
    );
    assert_eq!(warm_delta, AllocDelta::ZERO);
}

async fn assert_encode_reuses_encoded_buffer_with_zero_warm_allocs() {
    let store = build_store_with_jobs(32, 16).await;
    let (now, now_ms) = (Instant::now(), try_now_epoch_ms().unwrap());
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
    assert_eq!(warm_delta, AllocDelta::ZERO);
    assert_eq!(scratch.encoded.len(), first_len);
    assert_eq!(
        decode_snapshot(&scratch.encoded, now, now_ms)
            .unwrap()
            .jobs
            .len(),
        48
    );
}

async fn assert_scratch_shrinks_oversized_buffers_after_spike_subsides() {
    let spike_store = build_store_with_jobs(2_048, 0).await;
    let small_store = build_store_with_jobs(8, 0).await;
    let (now, now_ms) = (Instant::now(), try_now_epoch_ms().unwrap());
    let mut scratch = CheckpointScratch::default();
    {
        let inner = spike_store
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let header = extract_checkpoint_data_into(&inner, 1_024, &mut scratch);
        encode_checkpoint_data_into(header, &mut scratch, now, now_ms);
    }
    assert!(scratch.jobs.capacity() >= 1_024 && scratch.pruned_terminal_ids.capacity() >= 1_024);
    assert!(scratch.pruned_set.capacity() >= 1_024 && scratch.encoded.capacity() >= 64 * 1024);
    scratch.finish_compaction();
    assert!(scratch.jobs.is_empty() && scratch.pruned_terminal_ids.is_empty());
    assert!(
        scratch.pruned_set.is_empty()
            && scratch.encoded.is_empty()
            && scratch.jobs.capacity() >= 1_024
    );
    {
        let inner = small_store
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let header = extract_checkpoint_data_into(&inner, 1_024, &mut scratch);
        encode_checkpoint_data_into(header, &mut scratch, now, now_ms);
    }
    scratch.finish_compaction();
    assert!(scratch.jobs.is_empty() && scratch.pruned_terminal_ids.is_empty());
    assert!(scratch.pruned_set.is_empty() && scratch.encoded.is_empty());
    assert!(scratch.jobs.capacity() <= 128 && scratch.pruned_terminal_ids.capacity() <= 128);
    assert!(scratch.pruned_set.capacity() < 1_024 && scratch.encoded.capacity() <= 8 * 1024);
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
    let st = store.disk_scratch_stats().await.unwrap();
    assert_eq!(
        (
            st.jobs_len,
            st.pruned_ids_len,
            st.pruned_set_len,
            st.encoded_len
        ),
        (0, 0, 0, 0)
    );
    assert!(
        st.jobs_cap >= 2 && st.pruned_ids_cap >= 1 && st.pruned_set_cap >= 1 && st.encoded_cap > 0
    );
    store.sync_to_disk().await.unwrap();
    assert!(!wal_path.exists() && store.disk_commit_stats().await == Some((0, 0)));
    let reopened = DurableJobStore::open_with_policy(db_path, policy)
        .await
        .unwrap();
    assert!(reopened.get_job(pruned_job).unwrap().is_none());
    assert_eq!(
        reopened.get_job(retained_done).unwrap().unwrap().status,
        JobStatus::Completed
    );
    assert_eq!(
        reopened.get_job(active_job).unwrap().unwrap().status,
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

fn build_corrupted_timestamp_snapshot(run_at_ms: u64, leased_ms: Option<u64>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(SNAPSHOT_MAGIC);
    for v in [2u64, 2, 1, 1, 1] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    push_len_prefixed_str(&mut out, "corrupt:ts");
    push_len_prefixed_str(&mut out, "payload");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&run_at_ms.to_le_bytes());
    match leased_ms {
        None => out.push(0),
        Some(locked_until_ms) => {
            out.push(1);
            push_len_prefixed_str(&mut out, "worker-corrupt");
            out.extend_from_slice(&1u64.to_le_bytes());
            out.extend_from_slice(&locked_until_ms.to_le_bytes());
        }
    }
    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

async fn assert_decode_snapshot_and_open_reject_u64_max_persisted_timestamps() {
    let (now, now_ms) = (Instant::now(), try_now_epoch_ms().unwrap());
    let dir = TempDirGuard::new("corrupt_snapshot_ts");
    for (name, bytes) in [
        (
            "bad_run_at.snapshot",
            build_corrupted_timestamp_snapshot(u64::MAX, None),
        ),
        (
            "bad_locked.snapshot",
            build_corrupted_timestamp_snapshot(now_ms, Some(u64::MAX)),
        ),
    ] {
        assert!(matches!(
            decode_snapshot(&bytes, now, now_ms),
            Err(StoreError::Persistence(_))
        ));
        let p = dir.join(name);
        let wp = p.to_path_buf();
        tokio::task::spawn_blocking(move || std::fs::write(wp, bytes))
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            DurableJobStore::open_with_policy(&p, CompactionPolicy::default()).await,
            Err(StoreError::Persistence(_))
        ));
    }
}

fn assert_admission_limits_constructor_validation() {
    use crate::durable_queue::checkpoint::SNAPSHOT_HEADER_OVERHEAD_BYTES as HDR;
    use crate::durable_queue::types::{AdmissionLimits as AL, AdmissionLimitsError as E};
    use crate::durable_queue::wal::MAX_WAL_FRAME_LEN;
    assert_eq!(AL::new(0, 8, 8, 1024), Err(E::ZeroMaxActiveJobs));
    assert_eq!(AL::new(8, 0, 8, 1024), Err(E::ZeroMaxKeyBytes));
    assert_eq!(AL::new(8, 8, 0, 1024), Err(E::ZeroMaxPayloadBytes));
    assert_eq!(AL::new(8, 8, 8, 0), Err(E::ZeroMaxTotalLiveBytes));
    assert!(matches!(
        AL::new(MAX_SNAPSHOT_JOBS, 8, 8, 1024),
        Err(E::ExceedsMaxSnapshotJobs { .. })
    ));
    assert!(matches!(
        AL::new(8, 8, 8, MAX_SNAPSHOT_BYTES - HDR),
        Err(E::ExceedsMaxSnapshotBytes { .. })
    ));
    assert!(matches!(
        AL::new(8, 8, MAX_WAL_FRAME_LEN, 1024),
        Err(E::ExceedsMaxWalFrame { .. })
    ));
    let ok = AL::new(4, 16, 32, 4096).unwrap();
    assert_eq!(
        (
            ok.max_active_jobs(),
            ok.max_key_bytes(),
            ok.max_payload_bytes(),
            ok.max_total_live_bytes()
        ),
        (4, 16, 32, 4096)
    );
}

fn poll_zero<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let (res, delta) = ALLOC.measure_allocs(|| {
        let mut fut = std::pin::pin!(fut);
        fut.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    });
    assert_eq!(delta, AllocDelta::ZERO);
    let Poll::Ready(val) = res else {
        panic!("expected Ready")
    };
    val
}

async fn assert_admission_limits_enforced_in_memory_and_zero_alloc() {
    use crate::durable_queue::types::AdmissionLimits as AL;
    let now = Instant::now();
    let unit = AL::serialized_enqueue_bytes(8, 8);
    let store = DurableJobStore::new_with_admission_limits(AL::new(2, 8, 8, unit * 2).unwrap());

    let j1 = enqueue_fresh(&store, "exact:01", "12345678", ATTEMPTS_2, now).await;
    assert_eq!(
        poll_zero(store.enqueue("exact:009", "ok", ATTEMPTS_2, now)),
        Err(StoreError::KeyTooLarge { len: 9, max: 8 })
    );
    assert_eq!(
        poll_zero(store.enqueue("exact:02", "123456789", ATTEMPTS_2, now)),
        Err(StoreError::PayloadTooLarge { len: 9, max: 8 })
    );
    let _j2 = enqueue_fresh(&store, "exact:02", "abcdefgh", ATTEMPTS_2, now).await;
    assert_eq!(
        poll_zero(store.enqueue("exact:01", "12345678", ATTEMPTS_2, now)),
        Ok(EnqueueOutcome::Duplicate(j1))
    );
    assert_eq!(
        poll_zero(store.enqueue("exact:03", "ok", ATTEMPTS_2, now)),
        Err(StoreError::QueueFull {
            active_jobs: 2,
            max_active_jobs: 2
        })
    );

    let c1 = claim_some(&store, "w1", Duration::from_secs(5), now).await;
    assert!(store.ack_completed(c1).await.unwrap());
    let c2 = claim_some(&store, "w1", Duration::from_secs(5), now).await;
    assert_eq!(
        store.dead_letter(c2, "perm").await.unwrap(),
        DeadLetterOutcome::MovedToDlq
    );
    let _j3 = enqueue_fresh(
        &store,
        "exact:03",
        "12345678",
        const { NonZeroU32::new(1).unwrap() },
        now,
    )
    .await;
    let _c3 = claim_some(&store, "w1", Duration::from_secs(1), now).await;
    assert!(
        store
            .claim_next("w2", Duration::from_secs(1), now + Duration::from_secs(2))
            .await
            .unwrap()
            .is_none()
    );
    let _j4 = enqueue_fresh(&store, "exact:04", "12345678", ATTEMPTS_2, now).await;

    let bs = DurableJobStore::new_with_admission_limits(AL::new(10, 8, 8, unit).unwrap());
    enqueue_fresh(&bs, "b:1", "12345678", ATTEMPTS_2, now).await;
    assert!(matches!(
        poll_zero(bs.enqueue("b:2", "12345678", ATTEMPTS_2, now)),
        Err(StoreError::LiveByteBudgetExceeded { .. })
    ));
}
