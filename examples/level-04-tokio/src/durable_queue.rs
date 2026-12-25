//! آلة حالة لطابور مهام دائم (`Durable Job Queue`) + مجمّع عمّال محدود (`BoundedQueueWorker`).
//!
//! يمثّل هذا الوحدة المعمارية الإنتاجية لطوابير المهام المدعومة بقاعدة بيانات (مثل PostgreSQL
//! `FOR UPDATE SKIP LOCKED` أو SQLite/`libsql` مع `BEGIN IMMEDIATE`):
//! - **عدم التكرار (`Idempotency Keys`)**: فهرس فريد يمنع إدراج نفس المهمة مرتين.
//! - **التسليم مرة واحدة على الأقل + عقود الإيجار (`Leases` / `locked_until`)**: استرداد المهام
//!   إذا انهار العامل (`SIGKILL`/`OOMKill`)، مع **رمز تسييج (`lease_token`)** يرفض أي `ACK` متأخر
//!   من عامل قديم (Zombie Worker).
//! - **تمديد الإيجار الدوري (`Heartbeat Renewal`)**: يحمي المهام البطيئة المشروعة من الاسترداد المبكر.
//! - **تراجع أُسّي مع تشتيت كامل (`Exponential Backoff + Full Jitter`)** و**طابور الرسائل الميتة (`DLQ`)**
//!   بعد استنفاد `max_attempts`.
//! - **مجمّع عمّال محدود وإيقاف آمن (`Semaphore` + `JoinSet` + `CancellationToken`)**: إيقاف سحب
//!   عقود جديدة عند `SIGTERM` وتصريف المهام الجارية أو تحرير عقودها صراحةً دون فقدان صامت.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

#[path = "durable_queue_wal.rs"]
mod wal;

pub use wal::CompactionPolicy;

#[cfg(test)]
use std::sync::atomic::Ordering as AtomicOrdering;
use wal::{
    CheckpointWriteError, SequencedWalEntry, WalEntry, append_wal_bytes_blocking,
    encode_checkpoint_data, encode_wal_frames, epoch_ms_to_instant, extract_checkpoint_data,
    instant_to_epoch_ms, now_epoch_ms, open_store_blocking, persist_checkpoint_atomic,
    remove_wal_after_checkpoint,
};
#[cfg(test)]
use wal::{
    FaultInjector, SNAPSHOT_CHECKSUM_LEN, SNAPSHOT_MAGIC, TMP_FILE_COUNTER, crc32_ieee,
    decode_snapshot, encode_snapshot,
};

macro_rules! define_non_zero_u64_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(NonZeroU64);

        impl $name {
            /// بناء قيمة غير صفرية من رقم خام، أو إرجاع `None` عند `0`.
            pub const fn new(raw: u64) -> Option<Self> {
                match NonZeroU64::new(raw) {
                    Some(nz) => Some(Self(nz)),
                    None => None,
                }
            }

            /// بناء القيمة مباشرةً من [`NonZeroU64`].
            pub const fn from_non_zero(raw: NonZeroU64) -> Self {
                Self(raw)
            }

            /// استخراج القيمة الرقمية الخام.
            pub const fn get(self) -> u64 {
                self.0.get()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

define_non_zero_u64_id!(
    /// معرّف مهمّة فريد وغير صفري ومكتوب النوع يمنع الخلط الصامت مع [`LeaseToken`] عند وقت الترجمة
    /// ويفعّل تحسين الفجوة (`Niche Optimization`) ليبقى `Option<JobId>` بحجم `u64` واحد (8 بايت).
    JobId
);

define_non_zero_u64_id!(
    /// رمز تسييج (`Fencing Token`) غير صفري لعقد إيجار مهمّة يمنع الخلط الصامت مع [`JobId`]
    /// عند وقت الترجمة ويفعّل تحسين الفجوة (`Option<LeaseToken>` بحجم 8 بايت).
    LeaseToken
);

const _: () = {
    assert!(std::mem::size_of::<Option<JobId>>() == std::mem::size_of::<u64>());
    assert!(std::mem::size_of::<Option<LeaseToken>>() == std::mem::size_of::<u64>());
};

/// مدة زمنية غير صفرية مضمونة عند البناء تمنع تمرير [`Duration::ZERO`] إلى مؤقّتات Tokio
/// مثل `tokio::time::interval_at` (التي تطلق `panic!` على الفترة الصفرية).
///
/// ```
/// use level_04_tokio::durable_queue::NonZeroDuration;
/// use std::time::Duration;
///
/// assert_eq!(NonZeroDuration::new(Duration::ZERO), None);
/// let interval = NonZeroDuration::from_millis(50).expect("50ms is non-zero");
/// assert_eq!(interval.get(), Duration::from_millis(50));
/// ```
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroDuration(Duration);

impl NonZeroDuration {
    /// بناء مدة غير صفرية من [`Duration`]، أو إرجاع `None` عند [`Duration::ZERO`].
    pub const fn new(duration: Duration) -> Option<Self> {
        if duration.is_zero() {
            None
        } else {
            Some(Self(duration))
        }
    }

    /// بناء مدة غير صفرية من عدد الملي-ثواني، أو إرجاع `None` عند `0`.
    pub const fn from_millis(millis: u64) -> Option<Self> {
        Self::new(Duration::from_millis(millis))
    }

    /// بناء مدة غير صفرية من عدد الثواني، أو إرجاع `None` عند `0`.
    pub const fn from_secs(secs: u64) -> Option<Self> {
        Self::new(Duration::from_secs(secs))
    }

    /// استخراج القيمة الداخلية [`Duration`] المضمونة أنها أكبر من الصفر.
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// حالة المهمة داخل المخزن الدائم.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobStatus {
    /// جاهزة للسحب عند حلول `run_at`.
    Queued,
    /// محجوزة مؤقتًا لعامل محدد حتى `locked_until` مع رمز تسييج `lease_token`.
    Leased {
        owner: Arc<str>,
        lease_token: LeaseToken,
        locked_until: Instant,
    },
    /// اكتمل تنفيذها وتأكيدها بنجاح.
    Completed,
    /// نُقلت إلى طابور الرسائل الميتة (DLQ) بعد استنفاد المحاولات أو خطأ دائم.
    DeadLetter { last_error: String },
}

/// سجل مهمة واحدة في المخزن الدائم.
#[derive(Debug, Clone)]
pub struct JobRecord {
    pub id: JobId,
    pub idempotency_key: Arc<str>,
    pub payload: Arc<str>,
    pub status: JobStatus,
    pub attempts: u32,
    pub max_attempts: NonZeroU32,
    pub run_at: Instant,
}

/// عقد إيجار مهمة مُسلَّمة لعامل واحد.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeasedJob {
    pub id: JobId,
    pub idempotency_key: Arc<str>,
    pub payload: Arc<str>,
    pub lease_token: LeaseToken,
    pub attempt: u32,
    pub max_attempts: NonZeroU32,
}

/// نتيجة محاولة إدراج مهمة بمفتاح عدم تكرار.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Enqueued(JobId),
    Duplicate(JobId),
}

/// نتيجة تسجيل فشل محاولة تنفيذ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOutcome {
    Rescheduled,
    MovedToDlq,
    StaleLeaseIgnored,
}

/// نتيجة نقل مهمة مباشرةً إلى طابور الرسائل الميتة (`DLQ`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadLetterOutcome {
    MovedToDlq,
    StaleLeaseIgnored,
}

/// خطأ تنفيذ مهمة مُصنّف دلاليًا يحدّد مسار المعالجة في مجمّع العمّال دون عقود نصية سحرية.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JobError {
    /// خطأ مؤقت قابل لإعادة المحاولة مع تراجع أُسّي (`Exponential Backoff`).
    #[error("transient job error: {0}")]
    Transient(String),
    /// خطأ دائم غير قابل للتعافي ينقل المهمة مباشرةً إلى طابور الرسائل الميتة (`DLQ`).
    #[error("permanent job error: {0}")]
    Permanent(String),
    /// إلغاء تعاوني استجابةً لإيقاف المجمّع الآمن (`Graceful Shutdown`) لتحرير عقد الإيجار مبكرًا.
    #[error("job cancelled for graceful shutdown")]
    CancelledForShutdown,
}

/// أخطاء البنية التحتية لمخزن الطابور الدائم (معزولة صراحةً عن أخطاء منطق المعالج [`JobError`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// استنفاد حيّز معرّفات المهام (`JobId` بلغ `u64::MAX`).
    #[error("job id space exhausted (u64::MAX)")]
    JobIdExhausted,
    /// استنفاد حيّز رموز التسييج (`LeaseToken` بلغ `u64::MAX`).
    #[error("lease token space exhausted (u64::MAX)")]
    LeaseTokenExhausted,
    /// فشل في الحفظ الدائم على القرص (WAL أو نقطة التحقّق قبل `rename`) أو التحقق من سلامة البيانات المستردّة.
    #[error("durable store persistence error: {0}")]
    Persistence(String),
    /// نجح استبدال ملف نقطة التحقّق ذرّيًا (`rename`) وتطابقت الذاكرة معه، لكن فشل `dir.sync_all()`.
    #[error("checkpoint renamed and committed in memory, but parent directory sync failed: {0}")]
    PostRenameDirSync(String),
}

struct StoreInner {
    next_id: NonZeroU64,
    next_lease_token: NonZeroU64,
    wal_seq: u64,
    queued_index: BTreeSet<(Instant, JobId)>,
    leased_index: BTreeSet<(Instant, JobId)>,
    jobs: HashMap<JobId, JobRecord>,
    by_idempotency_key: HashMap<Arc<str>, JobId>,
    terminal_order: VecDeque<JobId>,
}

impl Default for StoreInner {
    fn default() -> Self {
        Self {
            next_id: NonZeroU64::MIN,
            next_lease_token: NonZeroU64::MIN,
            wal_seq: 0,
            queued_index: BTreeSet::new(),
            leased_index: BTreeSet::new(),
            jobs: HashMap::new(),
            by_idempotency_key: HashMap::new(),
            terminal_order: VecDeque::new(),
        }
    }
}

impl StoreInner {
    fn peek_next_job_id(&self) -> Result<JobId, StoreError> {
        self.next_id
            .checked_add(1)
            .ok_or(StoreError::JobIdExhausted)?;
        Ok(JobId::from_non_zero(self.next_id))
    }

    fn peek_next_lease_token(&self) -> Result<LeaseToken, StoreError> {
        self.next_lease_token
            .checked_add(1)
            .ok_or(StoreError::LeaseTokenExhausted)?;
        Ok(LeaseToken::from_non_zero(self.next_lease_token))
    }

    #[cfg(test)]
    fn mint_job_id(&mut self) -> Result<JobId, StoreError> {
        let next = self
            .next_id
            .checked_add(1)
            .ok_or(StoreError::JobIdExhausted)?;
        let id = JobId::from_non_zero(self.next_id);
        self.next_id = next;
        Ok(id)
    }

    #[cfg(test)]
    fn mint_lease_token(&mut self) -> Result<LeaseToken, StoreError> {
        let next = self
            .next_lease_token
            .checked_add(1)
            .ok_or(StoreError::LeaseTokenExhausted)?;
        let token = LeaseToken::from_non_zero(self.next_lease_token);
        self.next_lease_token = next;
        Ok(token)
    }

    fn advance_next_id_past(&mut self, id: JobId) -> Result<(), StoreError> {
        let min_next = id
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(StoreError::JobIdExhausted)?;
        if self.next_id < min_next {
            self.next_id = min_next;
        }
        Ok(())
    }

    fn advance_next_lease_token_past(&mut self, token: LeaseToken) -> Result<(), StoreError> {
        let min_next = token
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(StoreError::LeaseTokenExhausted)?;
        if self.next_lease_token < min_next {
            self.next_lease_token = min_next;
        }
        Ok(())
    }

    fn remove_active_index(&mut self, id: JobId, run_at: Instant, status: &JobStatus) {
        match status {
            JobStatus::Queued => {
                self.queued_index.remove(&(run_at, id));
            }
            JobStatus::Leased { locked_until, .. } => {
                self.leased_index.remove(&(*locked_until, id));
            }
            JobStatus::Completed | JobStatus::DeadLetter { .. } => {}
        }
    }

    /// تطبيق سجل WAL واحد على الحالة في الذاكرة (يُستخدم موحَّدًا في التشغيل الحي وعند الاسترداد من القرص).
    pub(super) fn apply_wal_entry(
        &mut self,
        entry: &WalEntry,
        live_instant: Option<Instant>,
        now_instant: Instant,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        match entry {
            WalEntry::Enqueue {
                id,
                idempotency_key,
                payload,
                max_attempts,
                run_at_ms,
            } => {
                self.advance_next_id_past(*id)?;
                let run_at = live_instant
                    .unwrap_or_else(|| epoch_ms_to_instant(*run_at_ms, now_instant, now_ms));
                let record = JobRecord {
                    id: *id,
                    idempotency_key: Arc::clone(idempotency_key),
                    payload: Arc::clone(payload),
                    status: JobStatus::Queued,
                    attempts: 0,
                    max_attempts: *max_attempts,
                    run_at,
                };
                self.by_idempotency_key
                    .insert(Arc::clone(idempotency_key), *id);
                self.jobs.insert(*id, record);
                self.queued_index.insert((run_at, *id));
            }
            WalEntry::Claim {
                id,
                owner,
                lease_token,
                locked_until_ms,
                attempts,
            } => {
                self.advance_next_lease_token_past(*lease_token)?;
                let locked_until = live_instant
                    .unwrap_or_else(|| epoch_ms_to_instant(*locked_until_ms, now_instant, now_ms));
                if let Some(prev) = self.jobs.get(id).map(|j| (j.run_at, j.status.clone())) {
                    self.remove_active_index(*id, prev.0, &prev.1);
                }
                if let Some(job) = self.jobs.get_mut(id) {
                    job.attempts = *attempts;
                    job.status = JobStatus::Leased {
                        owner: Arc::clone(owner),
                        lease_token: *lease_token,
                        locked_until,
                    };
                    self.leased_index.insert((locked_until, *id));
                }
            }
            WalEntry::RenewLease {
                id,
                lease_token,
                locked_until_ms,
            } => {
                let new_locked_until = live_instant
                    .unwrap_or_else(|| epoch_ms_to_instant(*locked_until_ms, now_instant, now_ms));
                let old_locked_until = self.jobs.get_mut(id).and_then(|job| {
                    if let JobStatus::Leased {
                        lease_token: active,
                        locked_until,
                        ..
                    } = &mut job.status
                        && *active == *lease_token
                    {
                        let old = *locked_until;
                        *locked_until = new_locked_until;
                        Some(old)
                    } else {
                        None
                    }
                });
                if let Some(old_ts) = old_locked_until {
                    self.leased_index.remove(&(old_ts, *id));
                    self.leased_index.insert((new_locked_until, *id));
                }
            }
            WalEntry::AckCompleted { id, lease_token } => {
                let old_locked_until = self.jobs.get_mut(id).and_then(|job| {
                    if let JobStatus::Leased {
                        lease_token: active,
                        locked_until,
                        ..
                    } = &job.status
                        && *active == *lease_token
                    {
                        let old = *locked_until;
                        job.status = JobStatus::Completed;
                        Some(old)
                    } else {
                        None
                    }
                });
                if let Some(old_ts) = old_locked_until {
                    self.leased_index.remove(&(old_ts, *id));
                    self.terminal_order.push_back(*id);
                }
            }
            WalEntry::Requeue {
                id,
                lease_token,
                run_at_ms,
            } => {
                let run_at = live_instant
                    .unwrap_or_else(|| epoch_ms_to_instant(*run_at_ms, now_instant, now_ms));
                let old_locked_until = self.jobs.get_mut(id).and_then(|job| {
                    if let JobStatus::Leased {
                        lease_token: active,
                        locked_until,
                        ..
                    } = &job.status
                        && *active == *lease_token
                    {
                        let old = *locked_until;
                        job.status = JobStatus::Queued;
                        job.run_at = run_at;
                        Some(old)
                    } else {
                        None
                    }
                });
                if let Some(old_ts) = old_locked_until {
                    self.leased_index.remove(&(old_ts, *id));
                    self.queued_index.insert((run_at, *id));
                }
            }
            WalEntry::DeadLetter {
                id,
                lease_token,
                last_error,
            } => {
                let removed = self.jobs.get_mut(id).and_then(|job| {
                    let allowed = match (&job.status, lease_token) {
                        (
                            JobStatus::Leased {
                                lease_token: active,
                                locked_until,
                                ..
                            },
                            Some(expected),
                        ) if *active == *expected => Some(Some(*locked_until)),
                        (JobStatus::Leased { locked_until, .. }, None) => Some(Some(*locked_until)),
                        (JobStatus::Queued, None) => Some(None),
                        _ => None,
                    };
                    if let Some(old_locked) = allowed {
                        let old_run_at = job.run_at;
                        job.status = JobStatus::DeadLetter {
                            last_error: last_error.clone(),
                        };
                        Some((old_locked, old_run_at))
                    } else {
                        None
                    }
                });
                if let Some((old_locked, old_run_at)) = removed {
                    if let Some(ts) = old_locked {
                        self.leased_index.remove(&(ts, *id));
                    } else {
                        self.queued_index.remove(&(old_run_at, *id));
                    }
                    self.terminal_order.push_back(*id);
                }
            }
            WalEntry::ReleaseLease {
                id,
                lease_token,
                run_at_ms,
            } => {
                let run_at = live_instant
                    .unwrap_or_else(|| epoch_ms_to_instant(*run_at_ms, now_instant, now_ms));
                let old_locked_until = self.jobs.get_mut(id).and_then(|job| {
                    if let JobStatus::Leased {
                        lease_token: active,
                        locked_until,
                        ..
                    } = &job.status
                        && *active == *lease_token
                    {
                        let old = *locked_until;
                        job.attempts = job.attempts.saturating_sub(1);
                        job.status = JobStatus::Queued;
                        job.run_at = run_at;
                        Some(old)
                    } else {
                        None
                    }
                });
                if let Some(old_ts) = old_locked_until {
                    self.leased_index.remove(&(old_ts, *id));
                    self.queued_index.insert((run_at, *id));
                }
            }
        }
        Ok(())
    }

    /// تقليم السجلات النهائية (`Completed`/`DeadLetter`) الأقدم التي استُبعدت في نقطة التحقّق المضغوطة.
    fn prune_terminal_ids(&mut self, pruned_ids: &[JobId]) {
        if pruned_ids.is_empty() {
            return;
        }
        for &id in pruned_ids {
            if let Some(rec) = self.jobs.get(&id)
                && matches!(
                    rec.status,
                    JobStatus::Completed | JobStatus::DeadLetter { .. }
                )
                && let Some(removed) = self.jobs.remove(&id)
            {
                self.by_idempotency_key.remove(&removed.idempotency_key);
            }
        }
        self.terminal_order.retain(|id| self.jobs.contains_key(id));
    }
}

struct DiskCommitState {
    wal_entries: usize,
    wal_bytes: u64,
}

#[derive(Clone, Default)]
enum PersistenceBackend {
    #[default]
    InMemory,
    Disk {
        checkpoint_path: Arc<PathBuf>,
        wal_path: Arc<PathBuf>,
        policy: CompactionPolicy,
        /// قفل معاملة غير متزامن يحمي عدّادات WAL ويسلسل الكتابات بترتيب رتيب صارم دون حمل `std::sync::Mutex` عبر `.await`.
        commit_lock: Arc<tokio::sync::Mutex<DiskCommitState>>,
        #[cfg(test)]
        faults: Arc<FaultInjector>,
    },
}

/// ضغط نقطة تحقّق ذرّية داخل `spawn_blocking`:
/// - لا يُستدعى `encode_checkpoint_data` أبدًا تحت قفل `self.inner.lock()`.
/// - يُفصل فشل ما قبل `rename` عن فشل `dir.sync_all` بعدها لمنع انقسام الذاكرة عن القرص (`Split-Brain`).
fn compact_checkpoint_blocking(
    inner_arc: &Arc<Mutex<StoreInner>>,
    checkpoint_path: &Path,
    wal_path: &Path,
    policy: CompactionPolicy,
    commit_state: &mut DiskCommitState,
    #[cfg(test)] faults: Option<&FaultInjector>,
) -> Result<(), StoreError> {
    let mut checkpoint_data = {
        let inner = inner_arc.lock().unwrap_or_else(PoisonError::into_inner);
        extract_checkpoint_data(&inner, policy.max_retained_terminal_jobs)
    };
    let bytes = encode_checkpoint_data(&mut checkpoint_data, Instant::now(), now_epoch_ms());

    match persist_checkpoint_atomic(
        checkpoint_path,
        &bytes,
        #[cfg(test)]
        faults,
    ) {
        Ok(()) => {
            {
                let mut inner = inner_arc.lock().unwrap_or_else(PoisonError::into_inner);
                inner.prune_terminal_ids(&checkpoint_data.pruned_terminal_ids);
            }
            remove_wal_after_checkpoint(wal_path);
            commit_state.wal_entries = 0;
            commit_state.wal_bytes = 0;
            Ok(())
        }
        Err(CheckpointWriteError::PreRename(err)) => Err(err),
        Err(CheckpointWriteError::PostRenameDirSync(err)) => {
            // نجح `rename` بالفعل وأصبح الملف المضغوط هو المرجع الحي على القرص؛
            // نُطبّق التقليم نفسه على الذاكرة حتى لا تنقسم عن القرص، ثم نُعيد الخطأ المُصنَّف.
            {
                let mut inner = inner_arc.lock().unwrap_or_else(PoisonError::into_inner);
                inner.prune_terminal_ids(&checkpoint_data.pruned_terminal_ids);
            }
            commit_state.wal_entries = 0;
            commit_state.wal_bytes = 0;
            Err(err)
        }
    }
}

/// مخزن طابور مهام دائم يدعم الحفظ الفعلي المقاوم للانهيار على القرص عبر [`DurableJobStore::open`]
/// بسجل كتابة مسبقة (`Append-Only WAL`) مؤطَّر بـ `CRC32` معزول في `spawn_blocking` وضغط دوري
/// لنقاط التحقّق الذرّية (`DJOB0003`)، أو وضع الذاكرة الخالصة عبر [`DurableJobStore::new`].
#[derive(Clone, Default)]
pub struct DurableJobStore {
    inner: Arc<Mutex<StoreInner>>,
    backend: PersistenceBackend,
    notify: Arc<Notify>,
    #[cfg(test)]
    completion_notify: Arc<Notify>,
}

impl DurableJobStore {
    /// إنشاء مخزن في الذاكرة فقط (دون مسار قرص) مناسب لاختبارات الوحدة السريعة.
    /// للحفظ الفعلي المقاوم للانهيار على القرص استخدم [`DurableJobStore::open`].
    pub fn new() -> Self {
        Self::default()
    }

    /// فتح أو إنشاء مخزن دائم مدعوم بملف نقطة تحقّق وسجل WAL على القرص بسياسة الضغط الافتراضية.
    ///
    /// تُنقل جميع عمليات القرص إلى `tokio::task::spawn_blocking` حتى لا تُحجب خيوط منفّذ Tokio.
    /// عند الاسترداد تُحمَّل آخر نقطة تحقّق محمية بـ `CRC32` ثم تُعاد إطارات WAL الصالحة (`wal_seq` الأحدث)
    /// مع بتر أي ذيل ممزَّق (`Torn Tail`) حتميًا.
    pub async fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        Self::open_with_policy(path, CompactionPolicy::default()).await
    }

    /// فتح أو إنشاء مخزن دائم بسياسة ضغط واحتفاظ مخصّصة ([`CompactionPolicy`]).
    pub async fn open_with_policy(
        path: impl Into<PathBuf>,
        policy: CompactionPolicy,
    ) -> Result<Self, StoreError> {
        let checkpoint_path = Arc::new(path.into());
        let wal_path = Arc::new(wal::wal_path_for(checkpoint_path.as_path()));
        let now_instant = Instant::now();
        let now_ms = now_epoch_ms();
        let path_for_open = Arc::clone(&checkpoint_path);

        let recovered = tokio::task::spawn_blocking(move || {
            open_store_blocking(&path_for_open, now_instant, now_ms)
        })
        .await
        .map_err(|err| StoreError::Persistence(format!("open persistence task failed: {err}")))??;

        Ok(Self {
            inner: Arc::new(Mutex::new(recovered.inner)),
            backend: PersistenceBackend::Disk {
                checkpoint_path,
                wal_path,
                policy,
                commit_lock: Arc::new(tokio::sync::Mutex::new(DiskCommitState {
                    wal_entries: recovered.wal_entries,
                    wal_bytes: recovered.wal_bytes,
                })),
                #[cfg(test)]
                faults: Arc::new(FaultInjector::default()),
            },
            notify: Arc::new(Notify::new()),
            #[cfg(test)]
            completion_notify: Arc::new(Notify::new()),
        })
    }

    /// مسار ملف نقطة التحقّق على القرص إن فُتح المخزن عبر [`DurableJobStore::open`].
    pub fn storage_path(&self) -> Option<&Path> {
        match &self.backend {
            PersistenceBackend::InMemory => None,
            PersistenceBackend::Disk {
                checkpoint_path, ..
            } => Some(checkpoint_path.as_path()),
        }
    }

    /// مزامنة وضغط فوري لنقطة التحقّق الحالية على القرص عبر `spawn_blocking` (لا أثر في وضع الذاكرة فقط).
    pub async fn sync_to_disk(&self) -> Result<(), StoreError> {
        let PersistenceBackend::Disk {
            checkpoint_path,
            wal_path,
            policy,
            commit_lock,
            #[cfg(test)]
            faults,
        } = &self.backend
        else {
            return Ok(());
        };
        let mut tx_guard = Arc::clone(commit_lock).lock_owned().await;
        let inner_arc = Arc::clone(&self.inner);
        let checkpoint_path = Arc::clone(checkpoint_path);
        let wal_path = Arc::clone(wal_path);
        let policy = *policy;
        #[cfg(test)]
        let faults = Arc::clone(faults);

        tokio::task::spawn_blocking(move || {
            compact_checkpoint_blocking(
                &inner_arc,
                &checkpoint_path,
                &wal_path,
                policy,
                &mut tx_guard,
                #[cfg(test)]
                Some(&faults),
            )
        })
        .await
        .map_err(|err| StoreError::Persistence(format!("sync persistence task failed: {err}")))?
    }

    /// تفعيل حقن فشل `dir.sync_all()` بعد `rename` في الاختبارات فقط.
    #[cfg(test)]
    fn inject_post_rename_dir_sync_failure(&self, enabled: bool) {
        if let PersistenceBackend::Disk { faults, .. } = &self.backend {
            faults.set_fail_post_rename_dir_sync(enabled);
        }
    }

    /// حفظ سجل WAL واحد أو دفعة صغيرة خارج `std::sync::Mutex` داخل `spawn_blocking`
    /// تحت `OwnedMutexGuard`، ثم تطبيقها على الذاكرة فقط بعد نجاح `sync_data()`،
    /// مع تشغيل ضغط نقطة التحقّق تلقائيًا عند تجاوز حدود [`CompactionPolicy`].
    async fn persist_and_apply_disk(
        &self,
        mut tx_guard: tokio::sync::OwnedMutexGuard<DiskCommitState>,
        entries: Vec<(SequencedWalEntry, Option<Instant>)>,
        now: Instant,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let PersistenceBackend::Disk {
            checkpoint_path,
            wal_path,
            policy,
            #[cfg(test)]
            faults,
            ..
        } = &self.backend
        else {
            return Ok(());
        };
        let checkpoint_path = Arc::clone(checkpoint_path);
        let wal_path = Arc::clone(wal_path);
        let policy = *policy;
        #[cfg(test)]
        let faults = Arc::clone(faults);

        let sequenced_only: Vec<SequencedWalEntry> =
            entries.iter().map(|(seq, _)| seq.clone()).collect();
        let encoded_frames = encode_wal_frames(&sequenced_only)?;
        let inner_arc = Arc::clone(&self.inner);

        tokio::task::spawn_blocking(move || {
            let new_wal_bytes = append_wal_bytes_blocking(&wal_path, &encoded_frames)?;
            let added_entries = entries.len();
            {
                let mut inner = inner_arc.lock().unwrap_or_else(PoisonError::into_inner);
                for (sequenced, live_instant) in &entries {
                    inner.apply_wal_entry(&sequenced.entry, *live_instant, now, now_ms)?;
                    inner.wal_seq = sequenced.wal_seq;
                }
            }
            tx_guard.wal_entries = tx_guard.wal_entries.saturating_add(added_entries);
            tx_guard.wal_bytes = new_wal_bytes;

            if tx_guard.wal_entries >= policy.max_wal_entries
                || tx_guard.wal_bytes >= policy.max_wal_bytes
            {
                compact_checkpoint_blocking(
                    &inner_arc,
                    &checkpoint_path,
                    &wal_path,
                    policy,
                    &mut tx_guard,
                    #[cfg(test)]
                    Some(&faults),
                )?;
            }
            Ok(())
        })
        .await
        .map_err(|err| StoreError::Persistence(format!("persistence task join error: {err}")))?
    }

    /// إدراج مهمة جديدة مع فرض فهرس فريد على `idempotency_key` (كالكتابة داخل نفس معاملة Outbox).
    ///
    /// يتحقّق من التكرار تحت قفل قصير عبر `idempotency_key.as_ref()` قبل أي تخصيص أو كتابة قرص
    /// لتفادي أي تخصيص كومة (`AllocDelta::ZERO`) على الإدراجات المكررة.
    pub async fn enqueue(
        &self,
        idempotency_key: impl AsRef<str> + Into<Arc<str>>,
        payload: impl Into<Arc<str>>,
        max_attempts: NonZeroU32,
        now: Instant,
    ) -> Result<EnqueueOutcome, StoreError> {
        match &self.backend {
            PersistenceBackend::InMemory => {
                let id = {
                    let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(&existing_id) =
                        inner.by_idempotency_key.get(idempotency_key.as_ref())
                    {
                        return Ok(EnqueueOutcome::Duplicate(existing_id));
                    }
                    let id = inner.peek_next_job_id()?;
                    let entry = WalEntry::Enqueue {
                        id,
                        idempotency_key: idempotency_key.into(),
                        payload: payload.into(),
                        max_attempts,
                        run_at_ms: 0,
                    };
                    inner.apply_wal_entry(&entry, Some(now), now, 0)?;
                    id
                };
                self.notify.notify_one();
                Ok(EnqueueOutcome::Enqueued(id))
            }
            PersistenceBackend::Disk { commit_lock, .. } => {
                let tx_guard = Arc::clone(commit_lock).lock_owned().await;
                let now_ms = now_epoch_ms();
                let (id, sequenced) = {
                    let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(&existing_id) =
                        inner.by_idempotency_key.get(idempotency_key.as_ref())
                    {
                        return Ok(EnqueueOutcome::Duplicate(existing_id));
                    }
                    let id = inner.peek_next_job_id()?;
                    let wal_seq = inner.wal_seq.saturating_add(1);
                    let entry = WalEntry::Enqueue {
                        id,
                        idempotency_key: idempotency_key.into(),
                        payload: payload.into(),
                        max_attempts,
                        run_at_ms: now_ms,
                    };
                    (id, SequencedWalEntry { wal_seq, entry })
                };

                self.persist_and_apply_disk(tx_guard, vec![(sequenced, Some(now))], now, now_ms)
                    .await?;
                self.notify.notify_one();
                Ok(EnqueueOutcome::Enqueued(id))
            }
        }
    }

    /// سحب ذرّي للمهمة التالية الجاهزة (`Queued` مع `run_at <= now` أو `Leased` منتهي الإيجار `locked_until <= now`
    /// بشرط `attempts < max_attempts`؛ أمّا العقود المنتهية التي استنفدت محاولاتها فتنتقل مباشرةً إلى `DeadLetter`).
    ///
    /// عند عدم وجود مهام جاهزة يعود فورًا بـ `Ok(None)` بصفر تخصيصات كومة (`AllocDelta::ZERO`) وصفر كتابات قرص.
    pub async fn claim_next(
        &self,
        worker_id: impl Into<Arc<str>>,
        lease_duration: Duration,
        now: Instant,
    ) -> Result<Option<LeasedJob>, StoreError> {
        match &self.backend {
            PersistenceBackend::InMemory => {
                let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let plan = plan_claim_locked(&inner, now)?;
                if !plan.has_work() {
                    return Ok(None);
                }
                for entry in plan.orphaned_leased {
                    inner.leased_index.remove(&entry);
                }
                for (id, max_attempts) in plan.expired_dlq {
                    let dlq_entry = WalEntry::DeadLetter {
                        id,
                        lease_token: None,
                        last_error: format!(
                            "lease expired after exhausting max_attempts ({max_attempts})"
                        ),
                    };
                    inner.apply_wal_entry(&dlq_entry, None, now, 0)?;
                }
                let Some(cand) = plan.candidate else {
                    return Ok(None);
                };
                let lease_token = inner.peek_next_lease_token()?;
                let locked_until = now + lease_duration;
                let owner: Arc<str> = worker_id.into();
                let claim_entry = WalEntry::Claim {
                    id: cand.id,
                    owner,
                    lease_token,
                    locked_until_ms: 0,
                    attempts: cand.next_attempt,
                };
                inner.apply_wal_entry(&claim_entry, Some(locked_until), now, 0)?;
                Ok(Some(LeasedJob {
                    id: cand.id,
                    idempotency_key: cand.idempotency_key,
                    payload: cand.payload,
                    lease_token,
                    attempt: cand.next_attempt,
                    max_attempts: cand.max_attempts,
                }))
            }
            PersistenceBackend::Disk { commit_lock, .. } => {
                let tx_guard = Arc::clone(commit_lock).lock_owned().await;
                let (entries, leased_job, now_ms) = {
                    let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    let plan = plan_claim_locked(&inner, now)?;
                    if !plan.has_work() {
                        return Ok(None);
                    }
                    for entry in plan.orphaned_leased {
                        inner.leased_index.remove(&entry);
                    }
                    if plan.expired_dlq.is_empty() && plan.candidate.is_none() {
                        return Ok(None);
                    }

                    let now_ms = now_epoch_ms();
                    let mut next_seq = inner.wal_seq;
                    let mut entries = Vec::with_capacity(
                        plan.expired_dlq.len() + usize::from(plan.candidate.is_some()),
                    );

                    for (id, max_attempts) in plan.expired_dlq {
                        next_seq = next_seq.saturating_add(1);
                        entries.push((
                            SequencedWalEntry {
                                wal_seq: next_seq,
                                entry: WalEntry::DeadLetter {
                                    id,
                                    lease_token: None,
                                    last_error: format!(
                                        "lease expired after exhausting max_attempts ({max_attempts})"
                                    ),
                                },
                            },
                            None,
                        ));
                    }

                    let leased_job = if let Some(cand) = plan.candidate {
                        let lease_token = inner.peek_next_lease_token()?;
                        let locked_until = now + lease_duration;
                        let locked_until_ms = instant_to_epoch_ms(locked_until, now, now_ms);
                        let owner: Arc<str> = worker_id.into();
                        next_seq = next_seq.saturating_add(1);
                        entries.push((
                            SequencedWalEntry {
                                wal_seq: next_seq,
                                entry: WalEntry::Claim {
                                    id: cand.id,
                                    owner,
                                    lease_token,
                                    locked_until_ms,
                                    attempts: cand.next_attempt,
                                },
                            },
                            Some(locked_until),
                        ));
                        Some(LeasedJob {
                            id: cand.id,
                            idempotency_key: cand.idempotency_key,
                            payload: cand.payload,
                            lease_token,
                            attempt: cand.next_attempt,
                            max_attempts: cand.max_attempts,
                        })
                    } else {
                        None
                    };

                    (entries, leased_job, now_ms)
                };

                self.persist_and_apply_disk(tx_guard, entries, now, now_ms)
                    .await?;
                Ok(leased_job)
            }
        }
    }

    /// دالة انتقال موحّدة تفحص ملكية العقد عبر `lease_token` تحت قفل قصير؛
    /// عند عدم التطابق تعود فورًا بـ `Ok(None)` بصفر تخصيصات وصفر كتابات قرص،
    /// وإلّا فتُلحق سجل `WalEntry` واحدًا عبر `spawn_blocking` قبل التثبيت في الذاكرة.
    async fn transition_leased<R>(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        now: Instant,
        plan_entry: impl FnOnce(&JobRecord, u64) -> (R, WalEntry, Option<Instant>),
    ) -> Result<Option<R>, StoreError> {
        match &self.backend {
            PersistenceBackend::InMemory => {
                let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(job) = inner.jobs.get(&job_id) else {
                    return Ok(None);
                };
                if !matches!(
                    job.status,
                    JobStatus::Leased {
                        lease_token: active,
                        ..
                    } if active == lease_token
                ) {
                    return Ok(None);
                }
                let (outcome, entry, live_instant) = plan_entry(job, 0);
                inner.apply_wal_entry(&entry, live_instant, now, 0)?;
                Ok(Some(outcome))
            }
            PersistenceBackend::Disk { commit_lock, .. } => {
                let tx_guard = Arc::clone(commit_lock).lock_owned().await;
                let (outcome, sequenced, live_instant, now_ms) = {
                    let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    let Some(job) = inner.jobs.get(&job_id) else {
                        return Ok(None);
                    };
                    if !matches!(
                        job.status,
                        JobStatus::Leased {
                            lease_token: active,
                            ..
                        } if active == lease_token
                    ) {
                        return Ok(None);
                    }
                    let now_ms = now_epoch_ms();
                    let (outcome, entry, live_instant) = plan_entry(job, now_ms);
                    let wal_seq = inner.wal_seq.saturating_add(1);
                    (
                        outcome,
                        SequencedWalEntry { wal_seq, entry },
                        live_instant,
                        now_ms,
                    )
                };

                self.persist_and_apply_disk(tx_guard, vec![(sequenced, live_instant)], now, now_ms)
                    .await?;
                Ok(Some(outcome))
            }
        }
    }

    /// تمديد إيجار مهمة جارية (`Heartbeat`) بشرط تطابق رمز التسييج `lease_token` بزمن `O(1)` في WAL.
    pub async fn renew_lease(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        lease_duration: Duration,
        now: Instant,
    ) -> Result<bool, StoreError> {
        let new_locked_until = now + lease_duration;
        Ok(self
            .transition_leased(job_id, lease_token, now, |_job, now_ms| {
                let locked_until_ms = instant_to_epoch_ms(new_locked_until, now, now_ms);
                (
                    (),
                    WalEntry::RenewLease {
                        id: job_id,
                        lease_token,
                        locked_until_ms,
                    },
                    Some(new_locked_until),
                )
            })
            .await?
            .is_some())
    }

    /// تأكيد اكتمال المهمة بعد حفظ الأثر الجانبي (`ACK after commit`) مع تسييج `lease_token`.
    ///
    /// يرفض المترجم تبديل المعاملَين `(lease_token, job_id)` عند وقت الترجمة بفضل نوعَي
    /// [`JobId`] و[`LeaseToken`]:
    ///
    /// ```compile_fail,E0308
    /// # async fn demo() {
    /// use level_04_tokio::durable_queue::DurableJobStore;
    /// use std::num::NonZeroU32;
    /// use std::time::Duration;
    /// use tokio::time::Instant;
    ///
    /// let store = DurableJobStore::new();
    /// let now = Instant::now();
    /// store.enqueue("k", "p", const { NonZeroU32::new(1).unwrap() }, now).await.unwrap();
    /// let leased = store.claim_next("w", Duration::from_secs(5), now).await.unwrap().unwrap();
    /// let _ = store.ack_completed(leased.lease_token, leased.id).await;
    /// # }
    /// ```
    pub async fn ack_completed(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
    ) -> Result<bool, StoreError> {
        let completed = self
            .transition_leased(job_id, lease_token, Instant::now(), |_job, _now_ms| {
                (
                    (),
                    WalEntry::AckCompleted {
                        id: job_id,
                        lease_token,
                    },
                    None,
                )
            })
            .await?
            .is_some();
        #[cfg(test)]
        if completed {
            self.completion_notify.notify_waiters();
        }
        Ok(completed)
    }

    /// تسجيل فشل محاولة: إعادة الجدولة بتراجع أُسّي أو النقل إلى DLQ عند بلوغ `max_attempts`.
    pub async fn fail_or_dlq(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        error_msg: impl Into<String>,
        backoff_delay: Duration,
        now: Instant,
    ) -> Result<FailOutcome, StoreError> {
        let outcome = self
            .transition_leased(job_id, lease_token, now, |job, now_ms| {
                if job.attempts >= job.max_attempts.get() {
                    (
                        FailOutcome::MovedToDlq,
                        WalEntry::DeadLetter {
                            id: job_id,
                            lease_token: Some(lease_token),
                            last_error: error_msg.into(),
                        },
                        None,
                    )
                } else {
                    let run_at = now + backoff_delay;
                    let run_at_ms = instant_to_epoch_ms(run_at, now, now_ms);
                    (
                        FailOutcome::Rescheduled,
                        WalEntry::Requeue {
                            id: job_id,
                            lease_token,
                            run_at_ms,
                        },
                        Some(run_at),
                    )
                }
            })
            .await?;
        match outcome {
            Some(res) => {
                self.notify.notify_one();
                Ok(res)
            }
            None => Ok(FailOutcome::StaleLeaseIgnored),
        }
    }

    /// نقل فوري لمهمة إلى طابور الرسائل الميتة (`DLQ`) عند خطأ دائم دون استهلاك المحاولات المتبقية،
    /// مع فرض تسييج `lease_token`.
    pub async fn dead_letter(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        error_msg: impl Into<String>,
    ) -> Result<DeadLetterOutcome, StoreError> {
        let moved = self
            .transition_leased(job_id, lease_token, Instant::now(), |_job, _now_ms| {
                (
                    (),
                    WalEntry::DeadLetter {
                        id: job_id,
                        lease_token: Some(lease_token),
                        last_error: error_msg.into(),
                    },
                    None,
                )
            })
            .await?
            .is_some();
        if moved {
            self.notify.notify_one();
            Ok(DeadLetterOutcome::MovedToDlq)
        } else {
            Ok(DeadLetterOutcome::StaleLeaseIgnored)
        }
    }

    /// تحرير مبكر لعقد الإيجار عند الإيقاف الآمن (`Graceful Shutdown`) دون احتساب محاولة فاشلة جديدة.
    pub async fn release_lease(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        now: Instant,
    ) -> Result<bool, StoreError> {
        let released = self
            .transition_leased(job_id, lease_token, now, |_job, now_ms| {
                let run_at_ms = instant_to_epoch_ms(now, now, now_ms);
                (
                    (),
                    WalEntry::ReleaseLease {
                        id: job_id,
                        lease_token,
                        run_at_ms,
                    },
                    Some(now),
                )
            })
            .await?
            .is_some();
        if released {
            self.notify.notify_one();
        }
        Ok(released)
    }

    /// أقرب موعد استحقاق في الفهارس النشطة (`run_at` لمهمة مجدولة أو `locked_until` لعقد نشط).
    /// يعيد `None` عند فراغ الطابور النشط لتمكين العامل الخامل من الانتظار الصامت عبر `Notify`.
    pub fn next_wake_deadline(&self) -> Option<Instant> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let next_queued = inner.queued_index.first().map(|&(t, _)| t);
        let next_leased = inner.leased_index.first().map(|&(t, _)| t);
        match (next_queued, next_leased) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// مستقبل إشعار يُوقِظ العامل فورًا عند إدراج أو تحرير أو إعادة جدولة مهمة.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    /// قراءة لقطة من سجل مهمة لأغراض الفحص والاختبار.
    pub fn get_job(&self, job_id: JobId) -> Option<JobRecord> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.jobs.get(&job_id).cloned()
    }

    #[cfg(test)]
    async fn wait_for_completed(&self, job_id: JobId, timeout: Duration) {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.completion_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if matches!(
                    self.get_job(job_id).map(|job| job.status),
                    Some(JobStatus::Completed)
                ) {
                    return;
                }
                notified.await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!("job {job_id} was not acknowledged as Completed within {timeout:?}")
        });
    }
}

struct ClaimCandidate {
    id: JobId,
    idempotency_key: Arc<str>,
    payload: Arc<str>,
    next_attempt: u32,
    max_attempts: NonZeroU32,
}

struct ClaimPlan {
    orphaned_leased: Vec<(Instant, JobId)>,
    expired_dlq: Vec<(JobId, NonZeroU32)>,
    candidate: Option<ClaimCandidate>,
}

impl ClaimPlan {
    fn has_work(&self) -> bool {
        !self.orphaned_leased.is_empty() || !self.expired_dlq.is_empty() || self.candidate.is_some()
    }
}

/// فحص قراءة فقط تحت قفل قصير لتحديد المهمة المرشّحة للسحب أو العقود المنتهية
/// دون أي تخصيص على المسار الخامل (`Vec::new()` لا يخصّص على الكومة).
fn plan_claim_locked(inner: &StoreInner, now: Instant) -> Result<ClaimPlan, StoreError> {
    let mut orphaned_leased: Vec<(Instant, JobId)> = Vec::new();
    let mut expired_dlq: Vec<(JobId, NonZeroU32)> = Vec::new();
    let mut candidate_id: Option<JobId> = None;

    for &(locked_until, id) in &inner.leased_index {
        if locked_until > now {
            break;
        }
        let Some(job) = inner.jobs.get(&id) else {
            orphaned_leased.push((locked_until, id));
            continue;
        };
        if job.attempts >= job.max_attempts.get() {
            expired_dlq.push((id, job.max_attempts));
        } else {
            candidate_id = Some(id);
            break;
        }
    }

    if candidate_id.is_none()
        && let Some(&(run_at, id)) = inner.queued_index.first()
        && run_at <= now
    {
        candidate_id = Some(id);
    }

    if candidate_id.is_some() && inner.next_lease_token.checked_add(1).is_none() {
        return Err(StoreError::LeaseTokenExhausted);
    }

    let candidate = candidate_id.and_then(|id| {
        inner.jobs.get(&id).map(|job| ClaimCandidate {
            id: job.id,
            idempotency_key: Arc::clone(&job.idempotency_key),
            payload: Arc::clone(&job.payload),
            next_attempt: job.attempts + 1,
            max_attempts: job.max_attempts,
        })
    });

    Ok(ClaimPlan {
        orphaned_leased,
        expired_dlq,
        candidate,
    })
}

/// حساب التراجع الأُسّي مع التشتيت الكامل (`Exponential Backoff + Full Jitter`):
/// `delay = jitter_fraction * min(cap, base * 2^(attempt - 1))`.
pub fn full_jitter_backoff(
    base: Duration,
    cap: Duration,
    attempt: u32,
    jitter_seed: u64,
) -> Duration {
    let shift = attempt.saturating_sub(1).min(20);
    let factor = 1u32 << shift;
    let max_delay = base.saturating_mul(factor).min(cap);
    let max_millis = u64::try_from(max_delay.as_millis()).unwrap_or(u64::MAX);
    if max_millis == 0 {
        return Duration::ZERO;
    }
    // خلط حتمي عبر SplitMix64 المشترك لتوزيع التشتيت في النطاق [0, max_millis]
    let mixed = crate::dst_primitives::SplitMix64::new(jitter_seed).next_u64();
    let jitter_ms =
        u64::try_from(u128::from(mixed) % (u128::from(max_millis) + 1)).unwrap_or(max_millis);
    Duration::from_millis(jitter_ms)
}

/// أخطاء التحقق عند بناء [`WorkerPoolConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WorkerPoolConfigError {
    #[error("lease_duration must be greater than zero")]
    ZeroLeaseDuration,
    #[error("heartbeat_interval must be greater than zero")]
    ZeroHeartbeatInterval,
    #[error(
        "heartbeat_interval ({heartbeat_interval:?}) must be strictly less than lease_duration ({lease_duration:?})"
    )]
    HeartbeatNotShorterThanLease {
        heartbeat_interval: Duration,
        lease_duration: Duration,
    },
    #[error("base_backoff ({base_backoff:?}) must be <= max_backoff ({max_backoff:?})")]
    BaseBackoffExceedsMax {
        base_backoff: Duration,
        max_backoff: Duration,
    },
}

/// إعدادات مجمّع العمّال المحدود للطابور الدائم بحقول مغلّفة وثوابت مُحقَّقة عند البناء.
#[derive(Debug, Clone)]
pub struct WorkerPoolConfig {
    worker_id: Arc<str>,
    max_concurrency: NonZeroUsize,
    lease_duration: NonZeroDuration,
    heartbeat_interval: NonZeroDuration,
    base_backoff: Duration,
    max_backoff: Duration,
    shutdown_grace: Duration,
}

impl WorkerPoolConfig {
    /// بناء إعدادات صالحة لمجمّع العمّال مع فرض:
    /// - `lease_duration > 0` و`heartbeat_interval > 0`،
    /// - `heartbeat_interval < lease_duration` لمنع انتهاء الإيجار قبل أول نبضة قلب،
    /// - `base_backoff <= max_backoff`.
    pub fn try_new(
        worker_id: impl Into<Arc<str>>,
        max_concurrency: NonZeroUsize,
        lease_duration: Duration,
        heartbeat_interval: Duration,
        base_backoff: Duration,
        max_backoff: Duration,
        shutdown_grace: Duration,
    ) -> Result<Self, WorkerPoolConfigError> {
        let lease_duration =
            NonZeroDuration::new(lease_duration).ok_or(WorkerPoolConfigError::ZeroLeaseDuration)?;
        let heartbeat_interval = NonZeroDuration::new(heartbeat_interval)
            .ok_or(WorkerPoolConfigError::ZeroHeartbeatInterval)?;
        if heartbeat_interval >= lease_duration {
            return Err(WorkerPoolConfigError::HeartbeatNotShorterThanLease {
                heartbeat_interval: heartbeat_interval.get(),
                lease_duration: lease_duration.get(),
            });
        }
        if base_backoff > max_backoff {
            return Err(WorkerPoolConfigError::BaseBackoffExceedsMax {
                base_backoff,
                max_backoff,
            });
        }
        Ok(Self {
            worker_id: worker_id.into(),
            max_concurrency,
            lease_duration,
            heartbeat_interval,
            base_backoff,
            max_backoff,
            shutdown_grace,
        })
    }

    pub fn worker_id(&self) -> &Arc<str> {
        &self.worker_id
    }

    pub fn max_concurrency(&self) -> NonZeroUsize {
        self.max_concurrency
    }

    pub fn lease_duration(&self) -> NonZeroDuration {
        self.lease_duration
    }

    pub fn heartbeat_interval(&self) -> NonZeroDuration {
        self.heartbeat_interval
    }

    pub fn base_backoff(&self) -> Duration {
        self.base_backoff
    }

    pub fn max_backoff(&self) -> Duration {
        self.max_backoff
    }

    pub fn shutdown_grace(&self) -> Duration {
        self.shutdown_grace
    }
}

/// سبب إنهاء حلقة السحب في [`run_bounded_worker_pool`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum PoolTermination {
    /// إيقاف آمن استجابةً لإلغاء `CancellationToken` أو إغلاق `Semaphore`.
    #[default]
    GracefulShutdown,
    /// توقّف سحب المهام الجديدة بسبب خطأ في المخزن الدائم أثناء `claim_next`.
    StoreError(StoreError),
}

/// نتيجة تشغيل مجمّع العمّال حتى الإيقاف الآمن أو توقّف المخزن.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WorkerRunReport {
    pub completed: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub released_on_shutdown: usize,
    pub fenced_stale_lease: usize,
    pub store_errors: usize,
    pub panicked: usize,
    pub aborted: usize,
    pub termination: PoolTermination,
    pub last_store_error: Option<StoreError>,
}

#[derive(Debug, Clone)]
enum TaskOutcome {
    Completed,
    Retried,
    DeadLettered,
    ReleasedOnShutdown,
    FencedStaleLease,
    StoreError(StoreError),
}

struct PoolContext<H> {
    store: DurableJobStore,
    handler: H,
    cancel: CancellationToken,
    config: WorkerPoolConfig,
}

/// تشغيل مجمّع عمّال محدود (`Arc<Semaphore>` + `JoinSet` + `CancellationToken`) فوق `DurableJobStore`.
///
/// يضمن:
/// 1. عدم سحب أي عقد إيجار قبل حيازة تصريح `OwnedSemaphorePermit` (لا تراكم عقود بلا عمّال).
/// 2. تمديد إيجار المهمة دوريًا (`heartbeat_interval`) داخل نفس مهمة `JoinSet` عبر `tokio::select!`
///    المهيكل دون مهام خلفية منفصلة، فيتوقف تلقائيًا عند الاكتمال أو الإلغاء أو `panic`.
/// 3. فصلًا صارمًا بين أخطاء المعالج ([`JobError`]) وأخطاء المخزن ([`StoreError`]): تُسجَّل أخطاء
///    المخزن وسبب إنهاء المجمّع صراحةً في [`WorkerRunReport`] بدل إسقاطها أو نقل المهام السليمة إلى `DLQ`.
pub async fn run_bounded_worker_pool<H, Fut>(
    store: DurableJobStore,
    config: WorkerPoolConfig,
    cancel: CancellationToken,
    handler: H,
) -> WorkerRunReport
where
    H: Fn(LeasedJob, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(config.max_concurrency.get()));
    let ctx = Arc::new(PoolContext {
        store,
        handler,
        cancel,
        config,
    });
    let mut join_set: JoinSet<TaskOutcome> = JoinSet::new();
    let mut report = WorkerRunReport::default();

    // المرحلة 1: حلقة السحب المقيّدة بتصاريح Semaphore وإشارة الإيقاف
    loop {
        // حصد أي مهام مكتملة أو متعثرة حتى لا ينمو JoinSet بلا حدود
        while let Some(joined) = join_set.try_join_next() {
            record_join_result(&mut report, joined);
        }

        let permit = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => break,
            acquired = Arc::clone(&semaphore).acquire_owned() => match acquired {
                Ok(p) => p,
                Err(_) => break,
            },
        };

        // تسجيل الاهتمام بالإشعار قبل فحص المخزن لمنع أي فقدان للإيقاظ (Lost Wakeup)
        let notified = ctx.store.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let job = match ctx
            .store
            .claim_next(
                Arc::clone(&ctx.config.worker_id),
                ctx.config.lease_duration.get(),
                Instant::now(),
            )
            .await
        {
            Ok(Some(job)) => job,
            Ok(None) => {
                // لا توجد مهام جاهزة الآن: نحرّر التصريح فورًا وننتظر Notify أو أقرب موعد استحقاق دون polling ثابت
                drop(permit);
                match ctx.store.next_wake_deadline() {
                    Some(deadline) => {
                        tokio::select! {
                            biased;
                            _ = ctx.cancel.cancelled() => break,
                            _ = &mut notified => continue,
                            _ = tokio::time::sleep_until(deadline) => continue,
                        }
                    }
                    None => {
                        tokio::select! {
                            biased;
                            _ = ctx.cancel.cancelled() => break,
                            _ = &mut notified => continue,
                        }
                    }
                }
            }
            Err(err) => {
                // فشل الحفظ أو استنفاد حيّز رموز التسييج: نوقف سحب عقود جديدة ونسجّل السبب صراحةً في التقرير
                drop(permit);
                report.store_errors += 1;
                report.last_store_error = Some(err.clone());
                report.termination = PoolTermination::StoreError(err);
                break;
            }
        };

        let ctx = Arc::clone(&ctx);

        join_set.spawn(async move {
            let _permit = permit; // يتحرر تلقائيًا عند اكتمال المهمة أو إلغائها
            let job_id = job.id;
            let lease_token = job.lease_token;
            let attempt = job.attempt;
            let job_cancel = ctx.cancel.child_token();

            // تمديد الإيجار المضمّن (Structured Inline Heartbeat) داخل نفس مهمة JoinSet دون مهام منفصلة
            let handler_fut = (ctx.handler)(job, job_cancel.child_token());
            tokio::pin!(handler_fut);

            let hb_interval = ctx.config.heartbeat_interval.get();
            let mut heartbeat = tokio::time::interval_at(Instant::now() + hb_interval, hb_interval);
            heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

            let mut lease_lost = false;
            let mut heartbeat_store_error: Option<StoreError> = None;
            let result = loop {
                tokio::select! {
                    biased;
                    res = &mut handler_fut => break res,
                    _ = heartbeat.tick(), if !lease_lost && heartbeat_store_error.is_none() => {
                        match ctx
                            .store
                            .renew_lease(
                                job_id,
                                lease_token,
                                ctx.config.lease_duration.get(),
                                Instant::now(),
                            )
                            .await
                        {
                            Ok(true) => {}
                            Ok(false) => {
                                // فقدان الإيجار يُلغي الرمز الفرعي لهذه المهمة فقط دون التأثير في المهام الشقيقة
                                lease_lost = true;
                                job_cancel.cancel();
                            }
                            Err(err) => {
                                heartbeat_store_error = Some(err);
                                job_cancel.cancel();
                            }
                        }
                    }
                }
            };

            match result {
                Ok(()) => match ctx.store.ack_completed(job_id, lease_token).await {
                    Ok(true) => TaskOutcome::Completed,
                    Ok(false) => TaskOutcome::FencedStaleLease,
                    Err(err) => TaskOutcome::StoreError(err),
                },
                Err(job_err) => {
                    if let Some(store_err) = heartbeat_store_error {
                        TaskOutcome::StoreError(store_err)
                    } else if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else {
                        match job_err {
                            JobError::CancelledForShutdown if ctx.cancel.is_cancelled() => {
                                match ctx
                                    .store
                                    .release_lease(job_id, lease_token, Instant::now())
                                    .await
                                {
                                    Ok(true) => TaskOutcome::ReleasedOnShutdown,
                                    Ok(false) => TaskOutcome::FencedStaleLease,
                                    Err(err) => TaskOutcome::StoreError(err),
                                }
                            }
                            JobError::CancelledForShutdown => {
                                // إعادة CancelledForShutdown خارج إيقاف المجمّع تُعامَل كفشل مؤقت لمنع التكرار بلا محاولات
                                handle_transient_failure(
                                    &ctx.store,
                                    &ctx.config,
                                    job_id,
                                    lease_token,
                                    attempt,
                                    JobError::CancelledForShutdown.to_string(),
                                )
                                .await
                            }
                            JobError::Permanent(err) => {
                                match ctx.store.dead_letter(job_id, lease_token, err).await {
                                    Ok(DeadLetterOutcome::MovedToDlq) => TaskOutcome::DeadLettered,
                                    Ok(DeadLetterOutcome::StaleLeaseIgnored) => {
                                        TaskOutcome::FencedStaleLease
                                    }
                                    Err(store_err) => TaskOutcome::StoreError(store_err),
                                }
                            }
                            JobError::Transient(err) => {
                                handle_transient_failure(
                                    &ctx.store,
                                    &ctx.config,
                                    job_id,
                                    lease_token,
                                    attempt,
                                    err,
                                )
                                .await
                            }
                        }
                    }
                }
            }
        });
    }

    // المرحلة 2: تصريف المهام الجارية ضمن مهلة الإيقاف الآمن (Shutdown Grace Window)
    let _ = tokio::time::timeout(ctx.config.shutdown_grace, async {
        while let Some(joined) = join_set.join_next().await {
            record_join_result(&mut report, joined);
        }
    })
    .await;

    // إذا تجاوزت مهمة مهلة الإيقاف نوقفها ونحصي كل النتائج (وعقد إيجارها سينتهي تلقائيًا بعد locked_until)
    join_set.abort_all();
    while let Some(joined) = join_set.join_next().await {
        record_join_result(&mut report, joined);
    }

    report
}

async fn handle_transient_failure(
    store: &DurableJobStore,
    config: &WorkerPoolConfig,
    job_id: JobId,
    lease_token: LeaseToken,
    attempt: u32,
    err: String,
) -> TaskOutcome {
    let delay = full_jitter_backoff(
        config.base_backoff,
        config.max_backoff,
        attempt,
        job_id.get().wrapping_mul(31) ^ u64::from(attempt),
    );
    match store
        .fail_or_dlq(job_id, lease_token, err, delay, Instant::now())
        .await
    {
        Ok(FailOutcome::MovedToDlq) => TaskOutcome::DeadLettered,
        Ok(FailOutcome::Rescheduled) => TaskOutcome::Retried,
        Ok(FailOutcome::StaleLeaseIgnored) => TaskOutcome::FencedStaleLease,
        Err(store_err) => TaskOutcome::StoreError(store_err),
    }
}

fn record_join_result(report: &mut WorkerRunReport, joined: Result<TaskOutcome, JoinError>) {
    match joined {
        Ok(TaskOutcome::Completed) => report.completed += 1,
        Ok(TaskOutcome::Retried) => report.retried += 1,
        Ok(TaskOutcome::DeadLettered) => report.dead_lettered += 1,
        Ok(TaskOutcome::ReleasedOnShutdown) => report.released_on_shutdown += 1,
        Ok(TaskOutcome::FencedStaleLease) => report.fenced_stale_lease += 1,
        Ok(TaskOutcome::StoreError(err)) => {
            report.store_errors += 1;
            report.last_store_error = Some(err);
        }
        Err(err) if err.is_panic() => report.panicked += 1,
        Err(err) if err.is_cancelled() => report.aborted += 1,
        Err(_) => report.aborted += 1,
    }
}

#[cfg(test)]
#[path = "durable_queue_tests.rs"]
mod tests;
