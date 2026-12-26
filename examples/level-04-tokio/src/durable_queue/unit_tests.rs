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

#[path = "unit_tests/tests_checkpoint.rs"]
mod tests_checkpoint;
#[path = "unit_tests/tests_wal.rs"]
mod tests_wal;
