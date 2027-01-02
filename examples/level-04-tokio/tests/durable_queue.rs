#![cfg(test)]
#![allow(unused_imports)]
//! اختبارات التكامل العامة لطابور المهام الدائم (`DurableJobStore`) ومجمّع العمّال المحدود.

use level_04_tokio::durable_queue::{
    CompactionHealth, CompactionPolicy, DeadLetterOutcome, DurableJobStore, EnqueueOutcome,
    FailOutcome, JobDelivery, JobError, JobId, JobStatus, LeaseToken, LeasedJob, NonZeroDuration,
    PoolTermination, StoreError, WorkerPoolConfig, WorkerPoolConfigError, WorkerRunReport,
    full_jitter_backoff, run_bounded_worker_pool,
};
use std::ffi::OsString;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const WAL_MAGIC_LEN: u64 = 8;
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn wal_path_for(checkpoint_path: &Path) -> PathBuf {
    let mut os: OsString = checkpoint_path.as_os_str().to_os_string();
    os.push(".wal");
    PathBuf::from(os)
}

async fn wait_for_completed(store: &DurableJobStore, job_id: JobId, timeout: Duration) {
    tokio::time::timeout(timeout, async {
        loop {
            if matches!(
                store.get_job(job_id).unwrap().map(|job| job.status),
                Some(JobStatus::Completed)
            ) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("job {job_id} was not acknowledged as Completed within {timeout:?}")
    });
}

const ATTEMPTS_2: NonZeroU32 = NonZeroU32::new(2).unwrap();
const ATTEMPTS_3: NonZeroU32 = NonZeroU32::new(3).unwrap();
const CONCURRENCY_1: NonZeroUsize = NonZeroUsize::MIN;
const CONCURRENCY_2: NonZeroUsize = NonZeroUsize::new(2).unwrap();

const fn s(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

const fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

const fn jid(raw: u64) -> JobId {
    JobId::new(raw).expect("test JobId must be non-zero")
}

const fn ltok(raw: u64) -> LeaseToken {
    LeaseToken::new(raw).expect("test LeaseToken must be non-zero")
}

fn worker_config(
    worker_id: impl Into<Arc<str>>,
    concurrency: NonZeroUsize,
    lease: Duration,
    hb: Duration,
    base_backoff: Duration,
    max_backoff: Duration,
    grace: Duration,
) -> WorkerPoolConfig {
    WorkerPoolConfig::try_new(
        worker_id,
        concurrency,
        lease,
        hb,
        base_backoff,
        max_backoff,
        grace,
    )
    .expect("test WorkerPoolConfig must be valid")
}

fn test_worker_config(worker_id: impl Into<Arc<str>>) -> WorkerPoolConfig {
    worker_config(worker_id, CONCURRENCY_1, s(30), s(5), ms(10), ms(50), s(1))
}

fn spawn_test_worker<H, Fut>(
    store: &DurableJobStore,
    config: WorkerPoolConfig,
    cancel: &CancellationToken,
    handler: H,
) -> tokio::task::JoinHandle<WorkerRunReport>
where
    H: Fn(JobDelivery, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    tokio::spawn(run_bounded_worker_pool(
        store.clone(),
        config,
        cancel.child_token(),
        handler,
    ))
}

async fn enqueue_fresh(
    store: &DurableJobStore,
    key: &str,
    payload: &str,
    attempts: NonZeroU32,
    now: Instant,
) -> JobId {
    match store.enqueue(key, payload, attempts, now).await.unwrap() {
        EnqueueOutcome::Enqueued(id) => id,
        EnqueueOutcome::Duplicate(id) => panic!("expected fresh job for {key}, got dup {id}"),
    }
}

async fn claim_some(
    store: &DurableJobStore,
    worker: &str,
    lease: Duration,
    now: Instant,
) -> LeasedJob {
    store
        .claim_next(worker, lease, now)
        .await
        .unwrap()
        .expect("expected claimable job")
}

async fn reclaim_for_test(
    store: &DurableJobStore,
    advance: Duration,
    expect_msg: &str,
) -> LeasedJob {
    store
        .claim_next("node-reclaimer", s(10), Instant::now() + advance)
        .await
        .unwrap()
        .expect(expect_msg)
}

async fn assert_none_claimable(
    store: &DurableJobStore,
    worker: &str,
    lease: Duration,
    now: Instant,
) {
    assert!(
        store
            .claim_next(worker, lease, now)
            .await
            .unwrap()
            .is_none()
    );
}

fn active_lease_token(store: &DurableJobStore, job_id: JobId) -> LeaseToken {
    match store
        .get_job(job_id)
        .expect("unpoisoned store")
        .expect("job must exist")
        .status
    {
        JobStatus::Leased { lease_token, .. } => lease_token,
        other => panic!("expected Leased status for {job_id}, got {other:?}"),
    }
}

async fn ack_ok(store: &DurableJobStore, lease: LeasedJob) {
    assert!(store.ack_completed(lease).await.unwrap());
}

async fn enqueue_claim_ack(
    store: &DurableJobStore,
    key: &str,
    payload: &str,
    attempts: NonZeroU32,
    now: Instant,
) -> (JobId, LeaseToken) {
    let id = enqueue_fresh(store, key, payload, attempts, now).await;
    let lease = claim_some(store, "w", s(30), now).await;
    assert_eq!(lease.id(), id);
    let token = active_lease_token(store, id);
    ack_ok(store, lease).await;
    (id, token)
}

fn assert_status(store: &DurableJobStore, job_id: JobId, expected: JobStatus) {
    assert_eq!(store.get_job(job_id).unwrap().unwrap().status, expected);
}

fn assert_leased_by(
    store: &DurableJobStore,
    job_id: JobId,
    expected_owner: &str,
    expected_token: LeaseToken,
) {
    assert!(matches!(
        store.get_job(job_id).unwrap().unwrap().status,
        JobStatus::Leased { ref owner, lease_token, .. }
            if owner.as_ref() == expected_owner && lease_token == expected_token
    ));
}

fn assert_dead_letter(store: &DurableJobStore, job_id: JobId, expected_error: &str) {
    assert_status(
        store,
        job_id,
        JobStatus::DeadLetter {
            last_error: std::sync::Arc::from(expected_error),
        },
    );
}

fn assert_fenced_reclaimed(
    report: WorkerRunReport,
    store: &DurableJobStore,
    job_id: JobId,
    reclaimed: &LeasedJob,
) {
    assert_eq!(
        report,
        WorkerRunReport {
            fenced_stale_lease: 1,
            ..WorkerRunReport::default()
        }
    );
    assert_eq!(reclaimed.id(), job_id);
    assert_leased_by(
        store,
        job_id,
        "node-reclaimer",
        active_lease_token(store, job_id),
    );
}

async fn run_stale_lease_fence_case(
    key: &str,
    payload: &str,
    worker_id: &str,
    reclaim_msg: &str,
    wait_for_cancel: bool,
    outcome_fn: impl Fn() -> Result<(), JobError> + Send + Sync + 'static,
) {
    let store = DurableJobStore::new();
    enqueue_fresh(&store, key, payload, ATTEMPTS_3, Instant::now()).await;

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let proceed = Arc::new(Notify::new());
    let done = Arc::new(Notify::new());
    let outcome_fn = Arc::new(outcome_fn);

    let (started_h, proceed_h, done_h) = (
        Arc::clone(&started),
        Arc::clone(&proceed),
        Arc::clone(&done),
    );
    let config = worker_config(
        worker_id,
        CONCURRENCY_1,
        s(120),
        s(60),
        ms(10),
        ms(50),
        s(2),
    );

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, stop| {
        let started = Arc::clone(&started_h);
        let proceed = Arc::clone(&proceed_h);
        let done = Arc::clone(&done_h);
        let outcome_fn = Arc::clone(&outcome_fn);
        async move {
            started.notify_one();
            if wait_for_cancel {
                stop.cancelled().await;
            } else {
                proceed.notified().await;
                done.notify_one();
            }
            outcome_fn()
        }
    });

    started.notified().await;
    let reclaimed = reclaim_for_test(&store, Duration::from_secs(200), reclaim_msg).await;
    assert_eq!(reclaimed.id(), jid(1));

    if !wait_for_cancel {
        proceed.notify_one();
        done.notified().await;
    }
    cancel.cancel();

    let report = worker_task.await.unwrap();
    assert_fenced_reclaimed(report, &store, jid(1), &reclaimed);
}

async fn run_stopped_heartbeat_reclaim_case<H, Fut>(
    key: &str,
    payload: &str,
    worker_id: &str,
    grace: Duration,
    expected_report: WorkerRunReport,
    reclaim_msg: &str,
    handler: H,
) where
    H: Fn(Arc<Notify>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    let store = DurableJobStore::new();
    enqueue_fresh(&store, key, payload, ATTEMPTS_3, Instant::now()).await;

    let cancel = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let started_h = Arc::clone(&started);
    let handler = Arc::new(handler);
    let lease_duration = ms(120);
    let config = worker_config(
        worker_id,
        CONCURRENCY_1,
        lease_duration,
        ms(20),
        ms(10),
        ms(50),
        grace,
    );

    let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
        let started = Arc::clone(&started_h);
        let handler = Arc::clone(&handler);
        async move { handler(started).await }
    });

    started.notified().await;
    cancel.cancel();
    assert_eq!(worker_task.await.unwrap(), expected_report);

    tokio::time::advance(lease_duration + Duration::from_millis(60)).await;
    let reclaimed = store
        .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
        .await
        .unwrap()
        .expect(reclaim_msg);
    assert_eq!(reclaimed.id(), jid(1));
    assert_eq!(reclaimed.attempt(), 2);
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
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "level_04_tokio_{prefix}_{}_{seq}",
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

    async fn list_entries(&self) -> Vec<String> {
        let dir = Arc::clone(&self.path);
        tokio::task::spawn_blocking(move || {
            std::fs::read_dir(&dir)
                .expect("read test dir")
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .await
        .unwrap()
    }

    async fn write_file(&self, name: &str, bytes: &'static [u8]) -> PathBuf {
        let path = self.join(name);
        let dir = Arc::clone(&self.path);
        let name = name.to_owned();
        tokio::task::spawn_blocking(move || {
            std::fs::write(dir.join(name), bytes).expect("write test bytes");
        })
        .await
        .unwrap();
        path
    }

    #[cfg(unix)]
    async fn set_readonly(&self, readonly: bool) {
        let dir = Arc::clone(&self.path);
        tokio::task::spawn_blocking(move || apply_dir_readonly(&dir, readonly, false))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    async fn set_dir_only_readonly(&self, readonly: bool) {
        use std::os::unix::fs::PermissionsExt;
        let dir = Arc::clone(&self.path);
        tokio::task::spawn_blocking(move || {
            let mode = if readonly { 0o555 } else { 0o755 };
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))
                .expect("update test directory permissions");
        })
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

async fn open_temp_store(prefix: &str) -> (TempDirGuard, PathBuf, DurableJobStore) {
    let dir = TempDirGuard::new(prefix);
    let db_path = dir.join("jobs.snapshot");
    let store = DurableJobStore::open(&db_path).await.unwrap();
    (dir, db_path, store)
}

#[cfg(unix)]
fn assert_single_persistence_error(report: &WorkerRunReport) {
    assert_eq!(
        (report.store_errors, report.completed, report.dead_lettered),
        (1, 0, 0)
    );
    assert!(matches!(
        report.last_store_error(),
        Some(StoreError::Persistence(_))
    ));
}

#[path = "durable_queue/compaction_resilience_tests.rs"]
mod compaction_resilience_tests;
#[path = "durable_queue/fencing_and_wakeup_tests.rs"]
mod fencing_and_wakeup_tests;
#[path = "durable_queue/lifecycle_tests.rs"]
mod lifecycle_tests;
#[path = "durable_queue/persistence_tests.rs"]
mod persistence_tests;
#[path = "durable_queue/recovery_and_compaction_tests.rs"]
mod recovery_and_compaction_tests;
