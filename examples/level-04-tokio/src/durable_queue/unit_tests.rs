#![allow(unused_imports)]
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
use super::state::{StoreInner, plan_claim_locked};
use super::types::{
    CompactionPolicy, DeadLetterOutcome, EnqueueOutcome, JobId, JobRecord, JobStatus, LeaseToken,
    LeasedJob, StoreError,
};
use super::wal::{
    SequencedWalEntry, WAL_FRAME_CRC_BYTES, WAL_FRAME_LEN_BYTES, WalEntry,
    append_wal_bytes_blocking, crc32_ieee, decode_wal_body, encode_wal_frames,
    parent_dir_or_current, push_len_prefixed_str, remove_wal_after_checkpoint,
    system_time_to_epoch_ms, try_epoch_ms_to_instant, try_now_epoch_ms, wal_parent_dir_sync_count,
    wal_path_for, wal_remove_parent_dir_sync_count,
};
use rl_alloc_counter::AllocDelta;
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

rl_alloc_counter::declare_counting_allocator!();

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
) -> JobId {
    let id = enqueue_fresh(store, key, payload, max_attempts, now).await;
    let lease = claim_some(store, "w", Duration::from_secs(30), now).await;
    assert_eq!(lease.id(), id);
    assert!(store.ack_completed(lease).await.unwrap());
    id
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

fn build_snapshot_with_attempts(
    attempts: u32,
    max_attempts: u32,
    leased: bool,
    now_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.extend_from_slice(&2u64.to_le_bytes()); // next_id
    out.extend_from_slice(&2u64.to_le_bytes()); // next_lease_token
    out.extend_from_slice(&1u64.to_le_bytes()); // checkpoint_wal_seq
    out.extend_from_slice(&1u64.to_le_bytes()); // job_count = 1

    out.extend_from_slice(&1u64.to_le_bytes()); // id = 1
    push_len_prefixed_str(&mut out, "attempts:bounds");
    push_len_prefixed_str(&mut out, "payload");
    out.extend_from_slice(&attempts.to_le_bytes());
    out.extend_from_slice(&max_attempts.to_le_bytes());
    out.extend_from_slice(&now_ms.to_le_bytes());
    if leased {
        out.push(1); // JobStatus::Leased
        push_len_prefixed_str(&mut out, "worker-1");
        out.extend_from_slice(&1u64.to_le_bytes()); // lease_token
        out.extend_from_slice(&(now_ms + 1_000).to_le_bytes());
    } else {
        out.push(0); // JobStatus::Queued
    }
    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn assert_decode_snapshot_enforces_attempt_bounds(now: Instant, now_ms: u64) {
    // 1) Queued: attempts == 0 مع max_attempts == 1 صالح، بينما attempts >= max_attempts يُرفض
    let valid_queued = build_snapshot_with_attempts(0, 1, false, now_ms);
    let decoded_queued = decode_snapshot(&valid_queued, now, now_ms)
        .expect("queued job with attempts == 0 is valid");
    assert_eq!(decoded_queued.jobs.get(&jid(1)).unwrap().attempts, 0);

    for bad_attempts in [1, 3, u32::MAX] {
        let bad_queued = build_snapshot_with_attempts(bad_attempts, 1, false, now_ms);
        let err = decode_snapshot(&bad_queued, now, now_ms)
            .err()
            .expect("queued job with attempts >= max_attempts must fail closed");
        assert!(matches!(err, StoreError::Persistence(_)));
    }

    // 2) Leased: 1..=max_attempts صالح (بما في ذلك الحد الأعلى attempts == max_attempts)،
    //    بينما attempts == 0 أو attempts > max_attempts يُرفض
    let valid_leased = build_snapshot_with_attempts(3, 3, true, now_ms);
    let decoded_leased = decode_snapshot(&valid_leased, now, now_ms)
        .expect("leased job with attempts == max_attempts is valid");
    assert_eq!(decoded_leased.jobs.get(&jid(1)).unwrap().attempts, 3);

    for bad_attempts in [0, 4, u32::MAX] {
        let bad_leased = build_snapshot_with_attempts(bad_attempts, 3, true, now_ms);
        let err = decode_snapshot(&bad_leased, now, now_ms)
            .err()
            .expect("leased job with attempts == 0 or > max_attempts must fail closed");
        assert!(matches!(err, StoreError::Persistence(_)));
    }
}

fn assert_plan_claim_locked_routes_exhausted_queued_jobs_to_dlq_without_overflow() {
    let now = Instant::now();
    let mut inner = StoreInner {
        next_id: NonZeroU64::new(4).unwrap(),
        ..Default::default()
    };

    let jobs = [
        (jid(1), "exhausted:u32max", u32::MAX, NonZeroU32::MAX),
        (jid(2), "exhausted:bound", 2, ATTEMPTS_2),
        (jid(3), "claimable:fresh", 0, ATTEMPTS_2),
    ];
    for (id, key, attempts, max_attempts) in jobs {
        let key_arc: Arc<str> = Arc::from(key);
        inner.by_idempotency_key.insert(Arc::clone(&key_arc), id);
        inner.queued_index.insert((now, id));
        inner.jobs.insert(
            id,
            JobRecord {
                id,
                idempotency_key: key_arc,
                payload: Arc::from("payload"),
                status: JobStatus::Queued,
                attempts,
                max_attempts,
                run_at: now,
            },
        );
    }

    let plan = plan_claim_locked(&inner, now)
        .expect("exhausted Queued jobs including attempts == u32::MAX must not overflow");
    assert_eq!(
        plan.expired_dlq,
        vec![(jid(1), NonZeroU32::MAX), (jid(2), ATTEMPTS_2)]
    );
    let cand = plan
        .candidate
        .expect("valid due Queued job after exhausted entries must still be selected");
    assert_eq!(cand.id, jid(3));
    assert_eq!(cand.next_attempt, 1);

    let leased = inner
        .apply_in_memory_claim("worker-1", Duration::from_secs(30), now)
        .expect("in-memory claim must succeed")
        .expect("valid due Queued job must be leased");
    assert_eq!(leased.id(), jid(3));
    assert_eq!(leased.attempt(), 1);
    assert!(matches!(
        inner.jobs.get(&jid(1)).unwrap().status,
        JobStatus::DeadLetter { .. }
    ));
    assert!(matches!(
        inner.jobs.get(&jid(2)).unwrap().status,
        JobStatus::DeadLetter { .. }
    ));
    assert!(inner.queued_index.is_empty());
}

#[tokio::test]
async fn poisoned_durable_store_fails_closed_across_operations() {
    let store = DurableJobStore::new();
    let now = Instant::now();
    let EnqueueOutcome::Enqueued(job_id) = store
        .enqueue("poison-k1", "payload", ATTEMPTS_2, now)
        .await
        .unwrap()
    else {
        panic!("expected enqueued job");
    };
    let leased = store
        .claim_next("worker-1", Duration::from_secs(30), now)
        .await
        .unwrap()
        .expect("claimed job");

    let inner = Arc::clone(&store.inner);
    let _ = std::thread::spawn(move || {
        let _guard = inner.lock().unwrap();
        panic!("inject durable store lock poison");
    })
    .join();

    assert_eq!(
        store.enqueue("poison-k2", "payload", ATTEMPTS_2, now).await,
        Err(StoreError::StatePoisoned)
    );
    assert_eq!(
        store
            .claim_next("worker-1", Duration::from_secs(30), now)
            .await,
        Err(StoreError::StatePoisoned)
    );
    assert_eq!(
        store
            .renew_lease(&leased, Duration::from_secs(30), now)
            .await,
        Err(StoreError::StatePoisoned)
    );
    assert_eq!(
        store.ack_completed(leased).await,
        Err(StoreError::StatePoisoned)
    );
    assert_eq!(store.next_wake_deadline(), Err(StoreError::StatePoisoned));
    assert!(matches!(
        store.get_job(job_id),
        Err(StoreError::StatePoisoned)
    ));
}

#[path = "unit_tests/tests_checkpoint.rs"]
mod tests_checkpoint;
#[path = "unit_tests/tests_wal.rs"]
mod tests_wal;
