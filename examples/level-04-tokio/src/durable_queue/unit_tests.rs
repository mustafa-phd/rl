//! اختبارات الوحدة البيضاء (White-Box Unit Tests) لداخليات `durable_queue`:
//! ثوابت الفهارس، فيضان العدّادات، ترميز `WAL` بمخزن واحد، مزامنة المجلد الأب عند إنشاء `.wal` جديد،
//! وحفظ `commit_state.wal_bytes` عند `CheckpointWriteError::PostRenameDirSync`.

use super::DurableJobStore;
use super::checkpoint::{
    CheckpointScratch, MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_JOBS, SNAPSHOT_CHECKSUM_LEN,
    SNAPSHOT_MAGIC, TMP_FILE_COUNTER, checkpoint_encode_capacity, decode_snapshot,
    decode_snapshot_with_limits, encode_checkpoint_data_into, encode_snapshot,
    extract_checkpoint_data_into, open_store_blocking_with_limits,
};
use super::state::StoreInner;
use super::types::{
    CompactionPolicy, DeadLetterOutcome, EnqueueOutcome, JobId, JobStatus, LeaseToken, LeasedJob,
    StoreError,
};
use super::wal::{
    SequencedWalEntry, WAL_FRAME_CRC_BYTES, WAL_FRAME_LEN_BYTES, WalEntry,
    append_wal_bytes_blocking, crc32_ieee, decode_wal_body, encode_wal_frames, now_epoch_ms,
    parent_dir_or_current, remove_wal_after_checkpoint, wal_parent_dir_sync_count, wal_path_for,
    wal_remove_parent_dir_sync_count,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

const ATTEMPTS_2: NonZeroU32 = NonZeroU32::new(2).unwrap();
const ATTEMPTS_3: NonZeroU32 = NonZeroU32::new(3).unwrap();

const fn jid(raw: u64) -> JobId {
    JobId::new(raw).unwrap()
}

const fn ltok(raw: u64) -> LeaseToken {
    LeaseToken::new(raw).unwrap()
}

#[cfg(unix)]
fn apply_dir_readonly(dir: &Path, readonly: bool, ignore_errors: bool) {
    use std::os::unix::fs::PermissionsExt;
    let dir_mode = if readonly { 0o555 } else { 0o755 };
    let file_mode = if readonly { 0o444 } else { 0o644 };
    let apply = |p: &Path, mode: u32| {
        let perms = std::fs::Permissions::from_mode(mode);
        if ignore_errors {
            let _ = std::fs::set_permissions(p, perms);
        } else {
            std::fs::set_permissions(p, perms).expect("update test permissions");
        }
    };
    if !readonly {
        apply(dir, dir_mode);
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_file()) {
                apply(&entry.path(), file_mode);
            }
        }
    }
    if readonly {
        apply(dir, dir_mode);
    }
}

struct TempDirGuard {
    path: Arc<Path>,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TMP_FILE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "level_04_tokio_unit_{prefix}_{}_{seq}",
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

    #[cfg(unix)]
    async fn set_readonly(&self, readonly: bool) {
        let dir = Arc::clone(&self.path);
        tokio::task::spawn_blocking(move || apply_dir_readonly(&dir, readonly, false))
            .await
            .unwrap();
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        apply_dir_readonly(&self.path, false, true);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn enqueue_fresh(
    store: &DurableJobStore,
    key: &str,
    payload: &str,
    max_attempts: NonZeroU32,
    now: Instant,
) -> JobId {
    let EnqueueOutcome::Enqueued(id) = store
        .enqueue(key, payload, max_attempts, now)
        .await
        .unwrap()
    else {
        panic!("expected fresh enqueue for key {key}");
    };
    id
}

async fn claim_some(
    store: &DurableJobStore,
    worker_id: &str,
    lease_duration: Duration,
    now: Instant,
) -> LeasedJob {
    store
        .claim_next(worker_id, lease_duration, now)
        .await
        .unwrap()
        .expect("expected claimable job")
}

async fn enqueue_claim_ack(
    store: &DurableJobStore,
    key: &str,
    payload: &str,
    max_attempts: NonZeroU32,
    now: Instant,
) -> (JobId, LeasedJob) {
    let id = enqueue_fresh(store, key, payload, max_attempts, now).await;
    let lease = claim_some(store, "w", Duration::from_secs(30), now).await;
    assert_eq!(lease.id, id);
    assert!(
        store
            .ack_completed(lease.id, lease.lease_token)
            .await
            .unwrap()
    );
    (id, lease)
}

#[cfg(unix)]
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
        assert!(
            store
                .ack_completed(claimed.id, claimed.lease_token)
                .await
                .unwrap()
        );
    }

    {
        let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(inner.jobs.len(), 10_000);
        assert!(inner.queued_index.is_empty());
        assert!(inner.leased_index.is_empty());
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
    assert!(
        store
            .ack_completed(claimed.id, claimed.lease_token)
            .await
            .unwrap()
    );
    assert_eq!(store.next_wake_deadline(), None);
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
    tamper_and_resign(&|buf| buf[16..24].copy_from_slice(&claimed.lease_token.get().to_le_bytes()));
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
    let db_path = dir.join("jobs.snapshot");
    let store = DurableJobStore::open(&db_path).await.unwrap();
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

#[test]
fn encode_wal_frames_single_buffer_wire_format_and_roundtrip() {
    let entries = vec![
        SequencedWalEntry {
            wal_seq: 1,
            entry: WalEntry::Enqueue {
                id: jid(1),
                idempotency_key: Arc::from("k:1"),
                payload: Arc::from("p:1"),
                max_attempts: ATTEMPTS_3,
                run_at_ms: 1_700_000_000_000,
            },
        },
        SequencedWalEntry {
            wal_seq: 2,
            entry: WalEntry::Claim {
                id: jid(1),
                owner: Arc::from("w-1"),
                lease_token: ltok(1),
                locked_until_ms: 1_700_000_030_000,
                attempts: 1,
            },
        },
        SequencedWalEntry {
            wal_seq: 3,
            entry: WalEntry::RenewLease {
                id: jid(1),
                lease_token: ltok(1),
                locked_until_ms: 1_700_000_060_000,
            },
        },
        SequencedWalEntry {
            wal_seq: 4,
            entry: WalEntry::AckCompleted {
                id: jid(1),
                lease_token: ltok(1),
            },
        },
        SequencedWalEntry {
            wal_seq: 5,
            entry: WalEntry::Requeue {
                id: jid(2),
                lease_token: ltok(2),
                run_at_ms: 1_700_000_090_000,
            },
        },
        SequencedWalEntry {
            wal_seq: 6,
            entry: WalEntry::DeadLetter {
                id: jid(2),
                lease_token: Some(ltok(2)),
                last_error: Arc::from("poison"),
            },
        },
        SequencedWalEntry {
            wal_seq: 7,
            entry: WalEntry::ReleaseLease {
                id: jid(3),
                lease_token: ltok(3),
                run_at_ms: 1_700_000_100_000,
            },
        },
    ];

    let encoded = encode_wal_frames(entries.iter()).expect("encode all WAL variants");
    let mut offset = 0usize;
    let mut decoded = Vec::new();
    while offset < encoded.len() {
        let len = u32::from_le_bytes(
            encoded[offset..offset + WAL_FRAME_LEN_BYTES]
                .try_into()
                .unwrap(),
        ) as usize;
        let body_start = offset + WAL_FRAME_LEN_BYTES;
        let body_end = body_start + len;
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

    let before_create = wal_parent_dir_sync_count();
    let len_after_first = append_wal_bytes_blocking(&wal_path, &frame).unwrap();
    let after_create = wal_parent_dir_sync_count();
    assert_eq!(
        after_create,
        before_create + 1,
        "creating a new WAL file (current_len == 0) must fsync parent directory once"
    );

    let len_after_second = append_wal_bytes_blocking(&wal_path, &frame).unwrap();
    let after_append = wal_parent_dir_sync_count();
    assert!(len_after_second > len_after_first);
    assert_eq!(
        after_append, after_create,
        "appending to an existing non-empty WAL must not redundantly fsync parent directory"
    );
}

#[tokio::test]
async fn post_rename_dir_sync_failure_keeps_memory_consistent_and_preserves_wal_bytes() {
    let dir = TempDirGuard::new("post_rename_sync_err");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal_path_for(&db_path);
    let now = Instant::now();
    let policy = CompactionPolicy {
        max_wal_entries: 100,
        max_wal_bytes: 1024 * 1024,
        max_retained_terminal_jobs: 1,
    };

    let store = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    let (j1, _) = enqueue_claim_ack(&store, "pr:1", "p1", ATTEMPTS_2, now).await;
    let (j2, _) = enqueue_claim_ack(&store, "pr:2", "p2", ATTEMPTS_2, now).await;
    let j3_active = enqueue_fresh(&store, "pr:3", "p3", ATTEMPTS_2, now).await;

    let (_, wal_bytes_before) = store.disk_commit_stats().await.unwrap();
    assert!(wal_bytes_before > 0);
    assert!(wal_path.exists());

    store.inject_post_rename_dir_sync_failure(true);
    let err = store
        .sync_to_disk()
        .await
        .expect_err("simulated post-rename dir.sync_all failure must return typed error");
    assert!(matches!(err, StoreError::PostRenameDirSync(_)));

    // ملف WAL القديم لا يزال على القرص، لذا يجب الحفاظ على `commit_state.wal_bytes` دون تصفيره
    assert!(wal_path.exists());
    let (wal_entries_after, wal_bytes_after) = store.disk_commit_stats().await.unwrap();
    assert_eq!(wal_entries_after, 0);
    assert_eq!(wal_bytes_after, wal_bytes_before);

    // الذاكرة يجب أن تطابق نقطة التحقّق المستبدَلة على القرص (تم تقليم j1 والإبقاء على j2 و j3_active)
    let reopened = DurableJobStore::open_with_policy(&db_path, policy)
        .await
        .unwrap();
    for s in [&store, &reopened] {
        assert!(s.get_job(j1).is_none());
        assert_eq!(s.get_job(j2).unwrap().status, JobStatus::Completed);
        assert_eq!(s.get_job(j3_active).unwrap().status, JobStatus::Queued);
    }

    assert_post_rename_scratch_parity(&store, &db_path, &wal_path, policy, j1, j2, j3_active).await;
}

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
    let now_ms = now_epoch_ms();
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
}

#[test]
fn open_store_blocking_enforces_snapshot_and_wal_byte_caps() {
    let dir = TempDirGuard::new("bounded_recovery_caps");
    let db_path = dir.join("jobs.snapshot");
    let wal_path = wal_path_for(&db_path);
    let now = Instant::now();
    let now_ms = now_epoch_ms();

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
        .dead_letter(leased.id, leased.lease_token, Arc::clone(&err_arc))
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

        let (
            JobStatus::DeadLetter {
                last_error: stored_err,
            },
            JobStatus::DeadLetter {
                last_error: cloned_err,
            },
        ) = (&stored_rec.status, &cloned_rec.status)
        else {
            panic!("expected DeadLetter status in both store and checkpoint");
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
    assert_eq!(cold_header.checkpoint_wal_seq, inner.wal_seq);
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
    let now_ms = now_epoch_ms();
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
    let now_ms = now_epoch_ms();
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

async fn assert_post_rename_scratch_parity(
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
