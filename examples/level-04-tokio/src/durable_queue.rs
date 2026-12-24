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

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{ErrorKind, Write};
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, Semaphore};
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

/// معرّف مهمّة فريد وغير صفري ومكتوب النوع يمنع الخلط الصامت مع [`LeaseToken`] عند وقت الترجمة
/// ويفعّل تحسين الفجوة (`Niche Optimization`) ليبقى `Option<JobId>` بحجم `u64` واحد (8 بايت).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobId(NonZeroU64);

impl JobId {
    /// بناء معرّف مهمّة غير صفري من قيمة رقمية خام، أو إرجاع `None` عند `0`.
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// بناء معرّف مهمّة مباشرةً من [`NonZeroU64`].
    pub const fn from_non_zero(raw: NonZeroU64) -> Self {
        Self(raw)
    }

    /// استخراج القيمة الرقمية الخام لمعرّف المهمّة.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// رمز تسييج (`Fencing Token`) غير صفري لعقد إيجار مهمّة يمنع الخلط الصامت مع [`JobId`]
/// عند وقت الترجمة ويفعّل تحسين الفجوة (`Option<LeaseToken>` بحجم 8 بايت).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseToken(NonZeroU64);

impl LeaseToken {
    /// بناء رمز تسييج غير صفري من قيمة رقمية خام، أو إرجاع `None` عند `0`.
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// بناء رمز تسييج مباشرةً من [`NonZeroU64`].
    pub const fn from_non_zero(raw: NonZeroU64) -> Self {
        Self(raw)
    }

    /// استخراج القيمة الرقمية الخام لرمز التسييج.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for LeaseToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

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
    /// استنفاد حيّز معرّفات المهام (`JobId` بلغ `u64::MAX`).
    #[error("job id space exhausted (u64::MAX)")]
    JobIdExhausted,
    /// استنفاد حيّز رموز التسييج (`LeaseToken` بلغ `u64::MAX`).
    #[error("lease token space exhausted (u64::MAX)")]
    LeaseTokenExhausted,
    /// فشل في الحفظ الدائم على القرص أو استرداد اللقطة المحفوظة.
    #[error("durable store persistence error: {0}")]
    Persistence(String),
}

struct StoreInner {
    next_id: NonZeroU64,
    next_lease_token: NonZeroU64,
    queued_index: BTreeSet<(Instant, JobId)>,
    leased_index: BTreeSet<(Instant, JobId)>,
    jobs: HashMap<JobId, JobRecord>,
    by_idempotency_key: HashMap<Arc<str>, JobId>,
}

impl Default for StoreInner {
    fn default() -> Self {
        Self {
            next_id: NonZeroU64::MIN,
            next_lease_token: NonZeroU64::MIN,
            queued_index: BTreeSet::new(),
            leased_index: BTreeSet::new(),
            jobs: HashMap::new(),
            by_idempotency_key: HashMap::new(),
        }
    }
}

impl StoreInner {
    fn mint_job_id(&mut self) -> Result<JobId, JobError> {
        let next = self
            .next_id
            .checked_add(1)
            .ok_or(JobError::JobIdExhausted)?;
        let id = JobId::from_non_zero(self.next_id);
        self.next_id = next;
        Ok(id)
    }

    fn mint_lease_token(&mut self) -> Result<LeaseToken, JobError> {
        let next = self
            .next_lease_token
            .checked_add(1)
            .ok_or(JobError::LeaseTokenExhausted)?;
        let token = LeaseToken::from_non_zero(self.next_lease_token);
        self.next_lease_token = next;
        Ok(token)
    }
}

enum IndexUpdate {
    None,
    Requeue(Instant),
    RenewLease(Instant),
}

const SNAPSHOT_MAGIC: &[u8; 8] = b"DJOB0001";
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn now_epoch_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn instant_to_epoch_ms(target: Instant, now_instant: Instant, now_ms: u64) -> u64 {
    if target >= now_instant {
        let delta = u64::try_from(target.saturating_duration_since(now_instant).as_millis())
            .unwrap_or(u64::MAX);
        now_ms.saturating_add(delta)
    } else {
        let elapsed = u64::try_from(now_instant.saturating_duration_since(target).as_millis())
            .unwrap_or(u64::MAX);
        now_ms.saturating_sub(elapsed)
    }
}

fn epoch_ms_to_instant(target_ms: u64, now_instant: Instant, now_ms: u64) -> Instant {
    if target_ms > now_ms {
        now_instant + Duration::from_millis(target_ms - now_ms)
    } else {
        now_instant
    }
}

fn push_len_prefixed_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_snapshot(inner: &StoreInner, now_instant: Instant, now_ms: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + inner.jobs.len() * 64);
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.extend_from_slice(&inner.next_id.get().to_le_bytes());
    out.extend_from_slice(&inner.next_lease_token.get().to_le_bytes());

    let mut records: Vec<&JobRecord> = inner.jobs.values().collect();
    records.sort_unstable_by_key(|r| r.id);
    out.extend_from_slice(&(records.len() as u64).to_le_bytes());

    for rec in records {
        out.extend_from_slice(&rec.id.get().to_le_bytes());
        push_len_prefixed_str(&mut out, rec.idempotency_key.as_ref());
        push_len_prefixed_str(&mut out, rec.payload.as_ref());
        out.extend_from_slice(&rec.attempts.to_le_bytes());
        out.extend_from_slice(&rec.max_attempts.get().to_le_bytes());
        let run_at_ms = instant_to_epoch_ms(rec.run_at, now_instant, now_ms);
        out.extend_from_slice(&run_at_ms.to_le_bytes());
        match &rec.status {
            JobStatus::Queued => out.push(0),
            JobStatus::Leased {
                owner,
                lease_token,
                locked_until,
            } => {
                out.push(1);
                push_len_prefixed_str(&mut out, owner.as_ref());
                out.extend_from_slice(&lease_token.get().to_le_bytes());
                let locked_until_ms = instant_to_epoch_ms(*locked_until, now_instant, now_ms);
                out.extend_from_slice(&locked_until_ms.to_le_bytes());
            }
            JobStatus::Completed => out.push(2),
            JobStatus::DeadLetter { last_error } => {
                out.push(3);
                push_len_prefixed_str(&mut out, last_error);
            }
        }
    }
    out
}

struct SnapshotReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SnapshotReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], JobError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| JobError::Persistence("snapshot length overflow".to_string()))?;
        if end > self.bytes.len() {
            return Err(JobError::Persistence(
                "unexpected EOF while decoding snapshot".to_string(),
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, JobError> {
        let slice = self.take(1)?;
        Ok(slice[0])
    }

    fn read_u32(&mut self) -> Result<u32, JobError> {
        let slice = self.take(4)?;
        let arr: [u8; 4] = slice
            .try_into()
            .map_err(|_| JobError::Persistence("failed decoding u32".to_string()))?;
        Ok(u32::from_le_bytes(arr))
    }

    fn read_u64(&mut self) -> Result<u64, JobError> {
        let slice = self.take(8)?;
        let arr: [u8; 8] = slice
            .try_into()
            .map_err(|_| JobError::Persistence("failed decoding u64".to_string()))?;
        Ok(u64::from_le_bytes(arr))
    }

    fn read_str(&mut self) -> Result<String, JobError> {
        let len_u64 = self.read_u64()?;
        let len = usize::try_from(len_u64)
            .map_err(|_| JobError::Persistence("string length exceeds usize".to_string()))?;
        let slice = self.take(len)?;
        let text = std::str::from_utf8(slice)
            .map_err(|err| JobError::Persistence(format!("invalid UTF-8 in snapshot: {err}")))?;
        Ok(text.to_string())
    }
}

fn decode_snapshot(
    bytes: &[u8],
    now_instant: Instant,
    now_ms: u64,
) -> Result<StoreInner, JobError> {
    let mut reader = SnapshotReader::new(bytes);
    let magic = reader.take(SNAPSHOT_MAGIC.len())?;
    if magic != SNAPSHOT_MAGIC {
        return Err(JobError::Persistence(
            "invalid durable job store snapshot magic header".to_string(),
        ));
    }

    let next_id = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| JobError::Persistence("snapshot next_id must be non-zero".to_string()))?;
    let next_lease_token = NonZeroU64::new(reader.read_u64()?).ok_or_else(|| {
        JobError::Persistence("snapshot next_lease_token must be non-zero".to_string())
    })?;
    let job_count_u64 = reader.read_u64()?;
    let job_count = usize::try_from(job_count_u64)
        .map_err(|_| JobError::Persistence("job_count exceeds usize".to_string()))?;

    let mut inner = StoreInner {
        next_id,
        next_lease_token,
        ..Default::default()
    };

    for _ in 0..job_count {
        let id = JobId::new(reader.read_u64()?)
            .ok_or_else(|| JobError::Persistence("snapshot job id must be non-zero".to_string()))?;
        let idempotency_key: Arc<str> = reader.read_str()?.into();
        let payload: Arc<str> = reader.read_str()?.into();
        let attempts = reader.read_u32()?;
        let max_attempts = NonZeroU32::new(reader.read_u32()?).ok_or_else(|| {
            JobError::Persistence("snapshot max_attempts must be non-zero".to_string())
        })?;
        let run_at_ms = reader.read_u64()?;
        let run_at = epoch_ms_to_instant(run_at_ms, now_instant, now_ms);

        let status = match reader.read_u8()? {
            0 => {
                inner.queued_index.insert((run_at, id));
                JobStatus::Queued
            }
            1 => {
                let owner: Arc<str> = reader.read_str()?.into();
                let lease_token = LeaseToken::new(reader.read_u64()?).ok_or_else(|| {
                    JobError::Persistence("snapshot lease_token must be non-zero".to_string())
                })?;
                let locked_until_ms = reader.read_u64()?;
                let locked_until = epoch_ms_to_instant(locked_until_ms, now_instant, now_ms);
                inner.leased_index.insert((locked_until, id));
                JobStatus::Leased {
                    owner,
                    lease_token,
                    locked_until,
                }
            }
            2 => JobStatus::Completed,
            3 => {
                let last_error = reader.read_str()?;
                JobStatus::DeadLetter { last_error }
            }
            tag => {
                return Err(JobError::Persistence(format!(
                    "unknown job status tag {tag} in snapshot"
                )));
            }
        };

        if inner
            .by_idempotency_key
            .insert(Arc::clone(&idempotency_key), id)
            .is_some()
        {
            return Err(JobError::Persistence(format!(
                "duplicate idempotency_key in snapshot: {idempotency_key}"
            )));
        }
        let record = JobRecord {
            id,
            idempotency_key,
            payload,
            status,
            attempts,
            max_attempts,
            run_at,
        };
        if inner.jobs.insert(id, record).is_some() {
            return Err(JobError::Persistence(format!(
                "duplicate job id in snapshot: {id}"
            )));
        }
    }

    if reader.pos != bytes.len() {
        return Err(JobError::Persistence(
            "unexpected trailing bytes in snapshot".to_string(),
        ));
    }

    Ok(inner)
}

/// حفظ ذرّي مقاوم للانهيار: كتابة ملف مؤقت شقيق في نفس المجلد → `sync_all()` → `rename` ذرّي → `fsync` للمجلد الأب.
fn persist_snapshot_atomic(target: &Path, payload: &[u8]) -> Result<(), JobError> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("durable_jobs.bin");
    let seq = TMP_FILE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let write_res: std::io::Result<()> = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(payload)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(JobError::Persistence(format!(
            "failed writing temp snapshot {}: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(JobError::Persistence(format!(
            "failed atomic rename {} -> {}: {err}",
            tmp_path.display(),
            target.display()
        )));
    }

    let dir = File::open(parent).map_err(|err| {
        JobError::Persistence(format!(
            "failed opening parent directory {} for fsync: {err}",
            parent.display()
        ))
    })?;
    dir.sync_all().map_err(|err| {
        JobError::Persistence(format!(
            "failed fsyncing parent directory {}: {err}",
            parent.display()
        ))
    })?;

    Ok(())
}

/// مخزن طابور مهام دائم يدعم الحفظ الفعلي المقاوم للانهيار على القرص عبر [`DurableJobStore::open`]
/// (ملف مؤقت شقيق + `sync_all()` + `rename` ذرّي + `fsync` للمجلد الأب)،
/// أو وضع الذاكرة الخالصة عبر [`DurableJobStore::new`] لاختبارات الوحدة السريعة.
#[derive(Clone, Default)]
pub struct DurableJobStore {
    inner: Arc<Mutex<StoreInner>>,
    storage_path: Option<Arc<PathBuf>>,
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

    /// فتح أو إنشاء مخزن دائم مدعوم بملف حقيقي على القرص مع استرداد الحالة السابقة عند إعادة التشغيل.
    ///
    /// إذا كان الملف موجودًا يُحمَّل ويُعاد بناء الفهارس النشطة؛ وإذا لم يكن موجودًا يُنشأ ملف أولي
    /// عبر البروتوكول الذرّي (`temp file` → `sync_all` → `rename` → `fsync` للمجلد الأب).
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JobError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                JobError::Persistence(format!(
                    "failed creating parent directory {}: {err}",
                    parent.display()
                ))
            })?;
        }

        let now_instant = Instant::now();
        let now_ms = now_epoch_ms();
        let inner = match std::fs::read(&path) {
            Ok(bytes) => decode_snapshot(&bytes, now_instant, now_ms)?,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let empty = StoreInner::default();
                let bytes = encode_snapshot(&empty, now_instant, now_ms);
                persist_snapshot_atomic(&path, &bytes)?;
                empty
            }
            Err(err) => {
                return Err(JobError::Persistence(format!(
                    "failed reading snapshot {}: {err}",
                    path.display()
                )));
            }
        };

        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            storage_path: Some(Arc::new(path)),
            notify: Arc::new(Notify::new()),
            #[cfg(test)]
            completion_notify: Arc::new(Notify::new()),
        })
    }

    /// مسار ملف الحفظ على القرص إن فُتح المخزن عبر [`DurableJobStore::open`].
    pub fn storage_path(&self) -> Option<&Path> {
        self.storage_path.as_deref().map(PathBuf::as_path)
    }

    /// مزامنة فورية للقطة الحالية على القرص عبر البروتوكول الذرّي (لا أثر في وضع الذاكرة فقط).
    pub fn sync_to_disk(&self) -> Result<(), JobError> {
        let Some(path) = self.storage_path.as_deref() else {
            return Ok(());
        };
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let bytes = encode_snapshot(&inner, Instant::now(), now_epoch_ms());
        persist_snapshot_atomic(path, &bytes)
    }

    fn persist_locked(&self, inner: &StoreInner, now_instant: Instant) -> Result<(), JobError> {
        let Some(path) = self.storage_path.as_deref() else {
            return Ok(());
        };
        let bytes = encode_snapshot(inner, now_instant, now_epoch_ms());
        persist_snapshot_atomic(path, &bytes)
    }

    /// إدراج مهمة جديدة مع فرض فهرس فريد على `idempotency_key` (كالكتابة داخل نفس معاملة Outbox).
    ///
    /// يتحقّق من التكرار تحت القفل عبر `idempotency_key.as_ref()` قبل تحويل `idempotency_key`
    /// أو `payload` إلى `Arc<str>` لتفادي أي تخصيص كومة على الإدراجات المكررة.
    pub fn enqueue(
        &self,
        idempotency_key: impl AsRef<str> + Into<Arc<str>>,
        payload: impl Into<Arc<str>>,
        max_attempts: NonZeroU32,
        now: Instant,
    ) -> Result<EnqueueOutcome, JobError> {
        let id = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);

            if let Some(&existing_id) = inner.by_idempotency_key.get(idempotency_key.as_ref()) {
                return Ok(EnqueueOutcome::Duplicate(existing_id));
            }

            let prev_next_id = inner.next_id;
            let id = inner.mint_job_id()?;
            let key: Arc<str> = idempotency_key.into();
            let payload: Arc<str> = payload.into();
            let record = JobRecord {
                id,
                idempotency_key: Arc::clone(&key),
                payload,
                status: JobStatus::Queued,
                attempts: 0,
                max_attempts,
                run_at: now,
            };
            inner.by_idempotency_key.insert(Arc::clone(&key), id);
            inner.jobs.insert(id, record);
            inner.queued_index.insert((now, id));
            if let Err(err) = self.persist_locked(&inner, now) {
                inner.queued_index.remove(&(now, id));
                inner.jobs.remove(&id);
                inner.by_idempotency_key.remove(&key);
                inner.next_id = prev_next_id;
                return Err(err);
            }
            id
        };
        self.notify.notify_one();
        Ok(EnqueueOutcome::Enqueued(id))
    }

    /// سحب ذرّي للمهمة التالية الجاهزة (`Queued` مع `run_at <= now` أو `Leased` منتهي الإيجار `locked_until <= now`
    /// بشرط `attempts < max_attempts`؛ أمّا العقود المنتهية التي استنفدت محاولاتها فتنتقل مباشرةً إلى `DeadLetter`).
    ///
    /// يعمل بزمن `O(log M)` فوق الفهارس النشطة فقط (`queued_index` و`leased_index`) دون مسح السجلات المكتملة أو الميتة.
    pub fn claim_next(
        &self,
        worker_id: impl Into<Arc<str>>,
        lease_duration: Duration,
        now: Instant,
    ) -> Result<Option<LeasedJob>, JobError> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut candidate: Option<(bool, JobId)> = None;
        let mut mutated_dlq = false;

        // 1) فحص العقود النشطة المنتهية أولًا (تُسترد أو تُنقل نهائيًا إلى DLQ وتُزال من الفهرس النشط)
        while let Some(&(locked_until, id)) = inner.leased_index.first() {
            if locked_until > now {
                break;
            }
            let Some(job) = inner.jobs.get_mut(&id) else {
                inner.leased_index.pop_first();
                continue;
            };
            if job.attempts >= job.max_attempts.get() {
                job.status = JobStatus::DeadLetter {
                    last_error: format!(
                        "lease expired after exhausting max_attempts ({})",
                        job.max_attempts
                    ),
                };
                inner.leased_index.pop_first();
                mutated_dlq = true;
            } else {
                candidate = Some((true, id));
                break;
            }
        }

        // 2) إذا لم يوجد عقد منتهٍ قابل للاسترداد، نعاين أقرب مهمة جاهزة من الفهرس النشط للطابور
        if candidate.is_none()
            && let Some(&(run_at, id)) = inner.queued_index.first()
            && run_at <= now
        {
            candidate = Some((false, id));
        }

        let Some((from_leased, candidate_id)) = candidate else {
            if mutated_dlq {
                self.persist_locked(&inner, now)?;
            }
            return Ok(None);
        };
        let lease_token = inner.mint_lease_token()?;
        if from_leased {
            inner.leased_index.pop_first();
        } else {
            inner.queued_index.pop_first();
        }
        let locked_until = now + lease_duration;
        let Some(leased_job) = inner.jobs.get_mut(&candidate_id).map(|job| {
            job.attempts += 1;
            job.status = JobStatus::Leased {
                owner: worker_id.into(),
                lease_token,
                locked_until,
            };
            LeasedJob {
                id: job.id,
                idempotency_key: Arc::clone(&job.idempotency_key),
                payload: Arc::clone(&job.payload),
                lease_token,
                attempt: job.attempts,
                max_attempts: job.max_attempts,
            }
        }) else {
            return Ok(None);
        };
        inner.leased_index.insert((locked_until, candidate_id));
        self.persist_locked(&inner, now)?;

        Ok(Some(leased_job))
    }

    /// دالة انتقال موحّدة تحت القفل تفحص ملكية العقد عبر `lease_token` ببحث واحد في `inner.jobs`
    /// وتحدّث فهارس العقود والطابور ذرّيًا.
    fn transition_leased<R>(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        on_match: impl FnOnce(&mut JobRecord) -> (R, IndexUpdate),
    ) -> Option<R> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (old_locked_until, outcome, index_update) = {
            let job = inner.jobs.get_mut(&job_id)?;
            let old_locked_until = match &job.status {
                JobStatus::Leased {
                    lease_token: active_token,
                    locked_until,
                    ..
                } if *active_token == lease_token => *locked_until,
                _ => return None,
            };
            let (outcome, index_update) = on_match(job);
            (old_locked_until, outcome, index_update)
        };
        inner.leased_index.remove(&(old_locked_until, job_id));
        match index_update {
            IndexUpdate::None => {}
            IndexUpdate::Requeue(run_at) => {
                inner.queued_index.insert((run_at, job_id));
            }
            IndexUpdate::RenewLease(new_locked_until) => {
                inner.leased_index.insert((new_locked_until, job_id));
            }
        }
        let _ = self.persist_locked(&inner, Instant::now());
        Some(outcome)
    }

    /// تمديد إيجار مهمة جارية (`Heartbeat`) بشرط تطابق رمز التسييج `lease_token`.
    pub fn renew_lease(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        lease_duration: Duration,
        now: Instant,
    ) -> bool {
        let new_locked_until = now + lease_duration;
        self.transition_leased(job_id, lease_token, |job| {
            if let JobStatus::Leased { locked_until, .. } = &mut job.status {
                *locked_until = new_locked_until;
            }
            ((), IndexUpdate::RenewLease(new_locked_until))
        })
        .is_some()
    }

    /// تأكيد اكتمال المهمة بعد حفظ الأثر الجانبي (`ACK after commit`) مع تسييج `lease_token`.
    ///
    /// يرفض المترجم تبديل المعاملَين `(lease_token, job_id)` عند وقت الترجمة بفضل نوعَي
    /// [`JobId`] و[`LeaseToken`]:
    ///
    /// ```compile_fail,E0308
    /// use level_04_tokio::durable_queue::DurableJobStore;
    /// use std::num::NonZeroU32;
    /// use std::time::Duration;
    /// use tokio::time::Instant;
    ///
    /// let store = DurableJobStore::new();
    /// let now = Instant::now();
    /// store.enqueue("k", "p", const { NonZeroU32::new(1).unwrap() }, now).unwrap();
    /// let leased = store.claim_next("w", Duration::from_secs(5), now).unwrap().unwrap();
    /// let _ = store.ack_completed(leased.lease_token, leased.id);
    /// ```
    pub fn ack_completed(&self, job_id: JobId, lease_token: LeaseToken) -> bool {
        let completed = self
            .transition_leased(job_id, lease_token, |job| {
                job.status = JobStatus::Completed;
                ((), IndexUpdate::None)
            })
            .is_some();
        #[cfg(test)]
        if completed {
            self.completion_notify.notify_waiters();
        }
        completed
    }

    /// تسجيل فشل محاولة: إعادة الجدولة بتراجع أُسّي أو النقل إلى DLQ عند بلوغ `max_attempts`.
    pub fn fail_or_dlq(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        error_msg: impl Into<String>,
        backoff_delay: Duration,
        now: Instant,
    ) -> FailOutcome {
        let outcome = self.transition_leased(job_id, lease_token, |job| {
            if job.attempts >= job.max_attempts.get() {
                job.status = JobStatus::DeadLetter {
                    last_error: error_msg.into(),
                };
                (FailOutcome::MovedToDlq, IndexUpdate::None)
            } else {
                let run_at = now + backoff_delay;
                job.status = JobStatus::Queued;
                job.run_at = run_at;
                (FailOutcome::Rescheduled, IndexUpdate::Requeue(run_at))
            }
        });
        match outcome {
            Some(res) => {
                self.notify.notify_one();
                res
            }
            None => FailOutcome::StaleLeaseIgnored,
        }
    }

    /// نقل فوري لمهمة إلى طابور الرسائل الميتة (`DLQ`) عند خطأ دائم دون استهلاك المحاولات المتبقية،
    /// مع فرض تسييج `lease_token`.
    pub fn dead_letter(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        error_msg: impl Into<String>,
    ) -> DeadLetterOutcome {
        let moved = self
            .transition_leased(job_id, lease_token, |job| {
                job.status = JobStatus::DeadLetter {
                    last_error: error_msg.into(),
                };
                ((), IndexUpdate::None)
            })
            .is_some();
        if moved {
            self.notify.notify_one();
            DeadLetterOutcome::MovedToDlq
        } else {
            DeadLetterOutcome::StaleLeaseIgnored
        }
    }

    /// تحرير مبكر لعقد الإيجار عند الإيقاف الآمن (`Graceful Shutdown`) دون احتساب محاولة فاشلة جديدة.
    pub fn release_lease(&self, job_id: JobId, lease_token: LeaseToken, now: Instant) -> bool {
        let released = self
            .transition_leased(job_id, lease_token, |job| {
                job.attempts = job.attempts.saturating_sub(1);
                job.status = JobStatus::Queued;
                job.run_at = now;
                ((), IndexUpdate::Requeue(now))
            })
            .is_some();
        if released {
            self.notify.notify_one();
        }
        released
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

/// نتيجة تشغيل مجمّع العمّال حتى الإيقاف الآمن.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WorkerRunReport {
    pub completed: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub released_on_shutdown: usize,
    pub fenced_stale_lease: usize,
    pub panicked: usize,
    pub aborted: usize,
}

#[derive(Debug, Clone, Copy)]
enum TaskOutcome {
    Completed,
    Retried,
    DeadLettered,
    ReleasedOnShutdown,
    FencedStaleLease,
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
/// 3. تصنيف أخطاء المعالج صراحةً عبر [`JobError`]، وعند تفعيل `cancel` (`SIGTERM`): التوقف فورًا
///    عن سحب عقود جديدة وانتظار المهام الجارية ضمن `shutdown_grace` أو تحرير عقودها صراحةً.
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

        let job = match ctx.store.claim_next(
            Arc::clone(&ctx.config.worker_id),
            ctx.config.lease_duration.get(),
            Instant::now(),
        ) {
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
            Err(_) => {
                // استنفاد حيّز رموز التسييج: نوقف سحب عقود جديدة بنظافة دون ذعر
                drop(permit);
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
            let handler_fut = (ctx.handler)(job, job_cancel.clone());
            tokio::pin!(handler_fut);

            let hb_interval = ctx.config.heartbeat_interval.get();
            let mut heartbeat = tokio::time::interval_at(Instant::now() + hb_interval, hb_interval);
            heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

            let mut lease_lost = false;
            let result = loop {
                tokio::select! {
                    biased;
                    res = &mut handler_fut => break res,
                    _ = heartbeat.tick(), if !lease_lost => {
                        if !ctx.store.renew_lease(
                            job_id,
                            lease_token,
                            ctx.config.lease_duration.get(),
                            Instant::now(),
                        ) {
                            // فقدان الإيجار يُلغي الرمز الفرعي لهذه المهمة فقط دون التأثير في المهام الشقيقة
                            lease_lost = true;
                            job_cancel.cancel();
                        }
                    }
                }
            };

            match result {
                Ok(()) => {
                    if ctx.store.ack_completed(job_id, lease_token) {
                        TaskOutcome::Completed
                    } else {
                        TaskOutcome::FencedStaleLease
                    }
                }
                Err(JobError::CancelledForShutdown) => {
                    if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else if ctx.cancel.is_cancelled() {
                        if ctx.store.release_lease(job_id, lease_token, Instant::now()) {
                            TaskOutcome::ReleasedOnShutdown
                        } else {
                            TaskOutcome::FencedStaleLease
                        }
                    } else {
                        // إعادة CancelledForShutdown خارج إيقاف المجمّع تُعامَل كفشل مؤقت لمنع التكرار بلا محاولات
                        let delay = full_jitter_backoff(
                            ctx.config.base_backoff,
                            ctx.config.max_backoff,
                            attempt,
                            job_id.get().wrapping_mul(31) ^ u64::from(attempt),
                        );
                        match ctx.store.fail_or_dlq(
                            job_id,
                            lease_token,
                            JobError::CancelledForShutdown.to_string(),
                            delay,
                            Instant::now(),
                        ) {
                            FailOutcome::MovedToDlq => TaskOutcome::DeadLettered,
                            FailOutcome::Rescheduled => TaskOutcome::Retried,
                            FailOutcome::StaleLeaseIgnored => TaskOutcome::FencedStaleLease,
                        }
                    }
                }
                Err(JobError::Permanent(err)) => {
                    if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else {
                        match ctx.store.dead_letter(job_id, lease_token, err) {
                            DeadLetterOutcome::MovedToDlq => TaskOutcome::DeadLettered,
                            DeadLetterOutcome::StaleLeaseIgnored => TaskOutcome::FencedStaleLease,
                        }
                    }
                }
                Err(
                    err @ (JobError::JobIdExhausted
                    | JobError::LeaseTokenExhausted
                    | JobError::Persistence(_)),
                ) => {
                    if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else {
                        match ctx.store.dead_letter(job_id, lease_token, err.to_string()) {
                            DeadLetterOutcome::MovedToDlq => TaskOutcome::DeadLettered,
                            DeadLetterOutcome::StaleLeaseIgnored => TaskOutcome::FencedStaleLease,
                        }
                    }
                }
                Err(JobError::Transient(err)) => {
                    if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else {
                        let delay = full_jitter_backoff(
                            ctx.config.base_backoff,
                            ctx.config.max_backoff,
                            attempt,
                            job_id.get().wrapping_mul(31) ^ u64::from(attempt),
                        );
                        match ctx
                            .store
                            .fail_or_dlq(job_id, lease_token, err, delay, Instant::now())
                        {
                            FailOutcome::MovedToDlq => TaskOutcome::DeadLettered,
                            FailOutcome::Rescheduled => TaskOutcome::Retried,
                            FailOutcome::StaleLeaseIgnored => TaskOutcome::FencedStaleLease,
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

fn record_join_result(report: &mut WorkerRunReport, joined: Result<TaskOutcome, JoinError>) {
    match joined {
        Ok(TaskOutcome::Completed) => report.completed += 1,
        Ok(TaskOutcome::Retried) => report.retried += 1,
        Ok(TaskOutcome::DeadLettered) => report.dead_lettered += 1,
        Ok(TaskOutcome::ReleasedOnShutdown) => report.released_on_shutdown += 1,
        Ok(TaskOutcome::FencedStaleLease) => report.fenced_stale_lease += 1,
        Err(err) if err.is_panic() => report.panicked += 1,
        Err(err) if err.is_cancelled() => report.aborted += 1,
        Err(_) => report.aborted += 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const ATTEMPTS_2: NonZeroU32 = NonZeroU32::new(2).unwrap();
    const ATTEMPTS_3: NonZeroU32 = NonZeroU32::new(3).unwrap();
    const CONCURRENCY_1: NonZeroUsize = NonZeroUsize::MIN;
    const CONCURRENCY_2: NonZeroUsize = NonZeroUsize::new(2).unwrap();

    const fn jid(raw: u64) -> JobId {
        JobId::new(raw).expect("test JobId must be non-zero")
    }

    const fn ltok(raw: u64) -> LeaseToken {
        LeaseToken::new(raw).expect("test LeaseToken must be non-zero")
    }

    fn test_worker_config(worker_id: impl Into<Arc<str>>) -> WorkerPoolConfig {
        WorkerPoolConfig::try_new(
            worker_id,
            CONCURRENCY_1,
            Duration::from_secs(30),
            Duration::from_secs(5),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .expect("default test WorkerPoolConfig must be valid")
    }

    fn spawn_test_worker<H, Fut>(
        store: &DurableJobStore,
        config: WorkerPoolConfig,
        cancel: &CancellationToken,
        handler: H,
    ) -> tokio::task::JoinHandle<WorkerRunReport>
    where
        H: Fn(LeasedJob, CancellationToken) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), JobError>> + Send + 'static,
    {
        tokio::spawn(run_bounded_worker_pool(
            store.clone(),
            config,
            cancel.clone(),
            handler,
        ))
    }

    fn reclaim_for_test(store: &DurableJobStore, expect_msg: &str) -> LeasedJob {
        store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(60),
            )
            .unwrap()
            .expect(expect_msg)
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
        assert!(matches!(
            store.get_job(job_id).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner.as_ref() == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[test]
    fn job_id_and_lease_token_reject_zero_and_preserve_niche_size() {
        assert_eq!(JobId::new(0), None);
        assert_eq!(LeaseToken::new(0), None);
        assert_eq!(jid(1).get(), 1);
        assert_eq!(ltok(7).get(), 7);
        assert_eq!(
            std::mem::size_of::<Option<JobId>>(),
            std::mem::size_of::<u64>()
        );
        assert_eq!(
            std::mem::size_of::<Option<LeaseToken>>(),
            std::mem::size_of::<u64>()
        );
    }

    #[test]
    fn worker_pool_config_try_new_rejects_invalid_durations() {
        assert_eq!(
            WorkerPoolConfig::try_new(
                "w",
                CONCURRENCY_1,
                Duration::ZERO,
                Duration::from_millis(50),
                Duration::from_millis(10),
                Duration::from_millis(50),
                Duration::from_secs(1),
            )
            .unwrap_err(),
            WorkerPoolConfigError::ZeroLeaseDuration
        );
        assert_eq!(
            WorkerPoolConfig::try_new(
                "w",
                CONCURRENCY_1,
                Duration::from_secs(5),
                Duration::ZERO,
                Duration::from_millis(10),
                Duration::from_millis(50),
                Duration::from_secs(1),
            )
            .unwrap_err(),
            WorkerPoolConfigError::ZeroHeartbeatInterval
        );
        assert_eq!(
            WorkerPoolConfig::try_new(
                "w",
                CONCURRENCY_1,
                Duration::from_secs(5),
                Duration::from_secs(5),
                Duration::from_millis(10),
                Duration::from_millis(50),
                Duration::from_secs(1),
            )
            .unwrap_err(),
            WorkerPoolConfigError::HeartbeatNotShorterThanLease {
                heartbeat_interval: Duration::from_secs(5),
                lease_duration: Duration::from_secs(5),
            }
        );
        assert_eq!(
            WorkerPoolConfig::try_new(
                "w",
                CONCURRENCY_1,
                Duration::from_secs(5),
                Duration::from_secs(10),
                Duration::from_millis(10),
                Duration::from_millis(50),
                Duration::from_secs(1),
            )
            .unwrap_err(),
            WorkerPoolConfigError::HeartbeatNotShorterThanLease {
                heartbeat_interval: Duration::from_secs(10),
                lease_duration: Duration::from_secs(5),
            }
        );
        assert_eq!(
            WorkerPoolConfig::try_new(
                "w",
                CONCURRENCY_1,
                Duration::from_secs(5),
                Duration::from_secs(1),
                Duration::from_millis(100),
                Duration::from_millis(50),
                Duration::from_secs(1),
            )
            .unwrap_err(),
            WorkerPoolConfigError::BaseBackoffExceedsMax {
                base_backoff: Duration::from_millis(100),
                max_backoff: Duration::from_millis(50),
            }
        );

        let valid = WorkerPoolConfig::try_new(
            "w-valid",
            CONCURRENCY_2,
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(2),
        )
        .expect("valid WorkerPoolConfig");
        assert_eq!(valid.worker_id().as_ref(), "w-valid");
        assert_eq!(valid.max_concurrency(), CONCURRENCY_2);
        assert_eq!(valid.lease_duration().get(), Duration::from_secs(5));
        assert_eq!(valid.heartbeat_interval().get(), Duration::from_secs(1));
        assert_eq!(valid.base_backoff(), Duration::from_millis(10));
        assert_eq!(valid.max_backoff(), Duration::from_millis(50));
        assert_eq!(valid.shutdown_grace(), Duration::from_secs(2));
    }

    #[test]
    fn idempotency_key_deduplicates_duplicate_enqueues() {
        let store = DurableJobStore::new();
        let now = Instant::now();

        let first = store
            .enqueue("order:1001:receipt", "payload-a", ATTEMPTS_3, now)
            .unwrap();
        let second = store
            .enqueue("order:1001:receipt", "payload-a-dup", ATTEMPTS_3, now)
            .unwrap();

        assert_eq!(first, EnqueueOutcome::Enqueued(jid(1)));
        assert_eq!(second, EnqueueOutcome::Duplicate(jid(1)));
    }

    #[test]
    fn duplicate_enqueue_performs_zero_arc_str_allocations() {
        struct ForbidArcConversion(&'static str);

        impl AsRef<str> for ForbidArcConversion {
            fn as_ref(&self) -> &str {
                self.0
            }
        }

        impl From<ForbidArcConversion> for Arc<str> {
            fn from(_: ForbidArcConversion) -> Self {
                panic!("duplicate enqueue must not convert key or payload into Arc<str>")
            }
        }

        let store = DurableJobStore::new();
        let now = Instant::now();
        let initial_key: Arc<str> = Arc::from("order:zero-alloc");
        let initial_payload: Arc<str> = Arc::from("payload-original");

        let first = store
            .enqueue(
                Arc::clone(&initial_key),
                Arc::clone(&initial_payload),
                ATTEMPTS_3,
                now,
            )
            .unwrap();
        assert_eq!(first, EnqueueOutcome::Enqueued(jid(1)));

        let duplicate = store
            .enqueue(
                ForbidArcConversion("order:zero-alloc"),
                ForbidArcConversion("payload-ignored"),
                ATTEMPTS_3,
                now,
            )
            .unwrap();
        assert_eq!(duplicate, EnqueueOutcome::Duplicate(jid(1)));

        let stored = store.get_job(jid(1)).unwrap();
        assert!(Arc::ptr_eq(&stored.idempotency_key, &initial_key));
        assert!(Arc::ptr_eq(&stored.payload, &initial_payload));
    }

    #[test]
    fn expired_lease_is_reclaimed_and_stale_worker_ack_is_fenced() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(10);

        store
            .enqueue("invoice:42", "send-email", ATTEMPTS_3, t0)
            .unwrap();

        // 1) العامل الأول يسحب المهمة ثم "يتعطل" دون ACK
        let lease1 = store.claim_next("worker-a", lease, t0).unwrap().unwrap();
        assert_eq!(lease1.attempt, 1);

        // قبل انتهاء الإيجار لا يمكن لعامل آخر سحبها
        assert!(
            store
                .claim_next("worker-b", lease, t0 + Duration::from_secs(5))
                .unwrap()
                .is_none()
        );

        // 2) بعد انتهاء locked_until يستردها العامل الثاني برمز تسييج جديد
        let t_reclaim = t0 + Duration::from_secs(11);
        let lease2 = store
            .claim_next("worker-b", lease, t_reclaim)
            .unwrap()
            .unwrap();
        assert_eq!(lease2.id, lease1.id);
        assert_eq!(lease2.attempt, 2);
        assert_ne!(lease2.lease_token, lease1.lease_token);

        // 3) لو عاد العامل الأول المتأخر (Zombie) وحاول تجديد الإيجار أو التأكيد يُرفض برمز التسييج
        assert!(!store.renew_lease(lease1.id, lease1.lease_token, lease, t_reclaim));
        assert!(!store.ack_completed(lease1.id, lease1.lease_token));

        // 4) العامل الثاني يؤكد الاكتمال بنجاح
        assert!(store.ack_completed(lease2.id, lease2.lease_token));
        assert_eq!(
            store.get_job(lease2.id).unwrap().status,
            JobStatus::Completed
        );
    }

    #[test]
    fn heartbeat_renewal_prevents_premature_reclaim_of_slow_job() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(10);

        store
            .enqueue("video:transcode:9", "4k.mp4", ATTEMPTS_3, t0)
            .unwrap();
        let claimed = store.claim_next("worker-slow", lease, t0).unwrap().unwrap();

        // عند الثانية 7 يمدّد العامل الحي إيجاره 10 ثوانٍ إضافية (حتى الثانية 17)
        let t_hb = t0 + Duration::from_secs(7);
        assert!(store.renew_lease(claimed.id, claimed.lease_token, lease, t_hb));

        // عند الثانية 12 (بعد الإيجار الأصلي 10s لكن قبل 17s) لا تُسترد المهمة
        assert!(
            store
                .claim_next("worker-other", lease, t0 + Duration::from_secs(12))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn transient_failures_retry_with_backoff_then_move_to_dlq_after_max_attempts() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(5);

        store
            .enqueue("poison:7", "malformed-json", ATTEMPTS_2, t0)
            .unwrap();

        // المحاولة 1: تفشل فتُعاد جدولتها مع تراجع أُسّي
        let j1 = store.claim_next("worker-1", lease, t0).unwrap().unwrap();
        let backoff = full_jitter_backoff(
            Duration::from_millis(100),
            Duration::from_secs(5),
            j1.attempt,
            42,
        );
        assert!(backoff <= Duration::from_millis(100));
        assert_eq!(
            store.fail_or_dlq(j1.id, j1.lease_token, "transient 503", backoff, t0),
            FailOutcome::Rescheduled
        );

        // المحاولة 2 (الأخيرة): تفشل فتنتقل إلى DLQ
        let t_retry = t0 + backoff + Duration::from_millis(1);
        let j2 = store
            .claim_next("worker-1", lease, t_retry)
            .unwrap()
            .unwrap();
        assert_eq!(j2.attempt, 2);
        assert_eq!(
            store.fail_or_dlq(
                j2.id,
                j2.lease_token,
                "invalid schema",
                Duration::ZERO,
                t_retry
            ),
            FailOutcome::MovedToDlq
        );

        assert_eq!(
            store.get_job(j2.id).unwrap().status,
            JobStatus::DeadLetter {
                last_error: "invalid schema".to_string()
            }
        );
        // لم تعد تُسحب من الطابور
        assert!(
            store
                .claim_next("worker-1", lease, t_retry + Duration::from_secs(60))
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn paused_clock_heartbeat_renewal_keeps_slow_job_alive_past_initial_lease() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store
            .enqueue("job:slow-hb", "transcode", ATTEMPTS_3, now)
            .unwrap();

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let finish = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);
        let finish_h = Arc::clone(&finish);

        let config = WorkerPoolConfig::try_new(
            "node-hb",
            CONCURRENCY_1,
            Duration::from_millis(100),
            Duration::from_millis(30),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
            let started = Arc::clone(&started_h);
            let finish = Arc::clone(&finish_h);
            async move {
                started.notify_one();
                finish.notified().await;
                Ok(())
            }
        });

        started.notified().await;

        // نتقدّم عبر عدة دورات نبض قلب تتجاوز مدة الإيجار الأصلية (100ms) دون استرداد المهمة
        for _ in 0..5 {
            tokio::time::advance(Duration::from_millis(35)).await;
            assert!(
                store
                    .claim_next("node-other", Duration::from_secs(5), Instant::now())
                    .unwrap()
                    .is_none(),
                "active heartbeat must keep lease renewed past initial lease_duration"
            );
        }

        finish.notify_one();
        store
            .wait_for_completed(jid(1), Duration::from_secs(1))
            .await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                completed: 1,
                ..WorkerRunReport::default()
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn graceful_shutdown_drains_inflight_and_releases_cancelled_leases() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store.enqueue("job:ok", "fast", ATTEMPTS_3, now).unwrap();
        store
            .enqueue("job:slow-cancel", "wait-for-shutdown", ATTEMPTS_3, now)
            .unwrap();

        let cancel = CancellationToken::new();
        let started_slow = Arc::new(Notify::new());
        let completed_fast = Arc::new(Notify::new());
        let seen = Arc::new(AtomicUsize::new(0));

        let started_slow_h = Arc::clone(&started_slow);
        let completed_fast_h = Arc::clone(&completed_fast);
        let seen_h = Arc::clone(&seen);

        let config = WorkerPoolConfig::try_new(
            "node-1",
            CONCURRENCY_2,
            Duration::from_secs(5),
            Duration::from_millis(20),
            Duration::from_millis(10),
            Duration::from_millis(100),
            Duration::from_secs(2),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |job, stop| {
            let started_slow = Arc::clone(&started_slow_h);
            let completed_fast = Arc::clone(&completed_fast_h);
            let seen = Arc::clone(&seen_h);
            async move {
                seen.fetch_add(1, Ordering::AcqRel);
                if job.payload.as_ref() == "fast" {
                    completed_fast.notify_one();
                    Ok(())
                } else {
                    started_slow.notify_one();
                    stop.cancelled().await;
                    Err(JobError::CancelledForShutdown)
                }
            }
        });

        // ننتظر اكتمال المهمة السريعة ودخول المهمة البطيئة قيد التنفيذ ثم نُطلق إشارة الإيقاف
        completed_fast.notified().await;
        started_slow.notified().await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_eq!(report.completed, 1);
        assert_eq!(report.released_on_shutdown, 1);
        assert_eq!(seen.load(Ordering::Acquire), 2);

        // المهمة التي أُلغيت أثناء الإيقاف حُرِّر عقدها وعادت إلى Queued لتسحبها عقدة أخرى فورًا بلا فقدان
        assert_eq!(store.get_job(jid(1)).unwrap().status, JobStatus::Completed);
        assert_eq!(store.get_job(jid(2)).unwrap().status, JobStatus::Queued);
        assert_eq!(store.get_job(jid(2)).unwrap().attempts, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn aborted_worker_after_shutdown_grace_stops_heartbeat_and_allows_reclaim() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store
            .enqueue("job:hung-abort", "hang", ATTEMPTS_3, now)
            .unwrap();

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);

        let lease_duration = Duration::from_millis(120);
        let config = WorkerPoolConfig::try_new(
            "node-hung",
            CONCURRENCY_1,
            lease_duration,
            Duration::from_millis(20),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_millis(40),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
            let started = Arc::clone(&started_h);
            async move {
                started.notify_one();
                // تجاهل إشارة الإيقاف لمحاكاة مهمة معلّقة تتجاوز shutdown_grace وتُوقف عبر abort_all()
                std::future::pending::<Result<(), JobError>>().await
            }
        });

        started.notified().await;
        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                aborted: 1,
                ..WorkerRunReport::default()
            }
        );

        // بعد إيقاف العامل يُسقط مؤقّت نبض القلب المضمّن تلقائيًا فينتهي العقد وتُسترد المهمة
        tokio::time::advance(lease_duration + Duration::from_millis(60)).await;
        let reclaimed = store
            .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
            .unwrap()
            .expect("aborted job lease should expire once heartbeat stops");
        assert_eq!(reclaimed.id, jid(1));
        assert_eq!(reclaimed.attempt, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn panicking_handler_stops_heartbeat_and_allows_reclaim() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store
            .enqueue("job:panic-handler", "boom", ATTEMPTS_3, now)
            .unwrap();

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);

        let lease_duration = Duration::from_millis(120);
        let config = WorkerPoolConfig::try_new(
            "node-panic",
            CONCURRENCY_1,
            lease_duration,
            Duration::from_millis(20),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_millis(200),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
            let started = Arc::clone(&started_h);
            async move {
                started.notify_one();
                panic!("simulated worker handler panic");
            }
        });

        started.notified().await;
        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                panicked: 1,
                ..WorkerRunReport::default()
            }
        );

        // تفكيك المكدس عند panic يُسقط مؤقّت نبض القلب المضمّن فورًا فينتهي عقد الإيجار للاسترداد الآمن
        tokio::time::advance(lease_duration + Duration::from_millis(60)).await;
        let reclaimed = store
            .claim_next("node-recovery", Duration::from_secs(5), Instant::now())
            .unwrap()
            .expect("panicked job lease should expire once heartbeat stops");
        assert_eq!(reclaimed.id, jid(1));
        assert_eq!(reclaimed.attempt, 2);
    }

    #[test]
    fn expired_lease_moves_to_dlq_at_max_attempts_instead_of_reclaiming_forever() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(5);

        store
            .enqueue("poison:expired", "crash-loop", ATTEMPTS_2, t0)
            .unwrap();
        store
            .enqueue(
                "healthy:next",
                "ok",
                ATTEMPTS_2,
                t0 + Duration::from_secs(12),
            )
            .unwrap();

        // المحاولة 1: يُسحب العقد ثم ينهار العامل دون fail_or_dlq
        let j1 = store.claim_next("worker-1", lease, t0).unwrap().unwrap();
        assert_eq!(j1.id, jid(1));
        assert_eq!(j1.attempt, 1);

        // المحاولة 2 (الأخيرة): ينتهي العقد فتُسترد المهمة ثم ينهار العامل مجددًا
        let t1 = t0 + Duration::from_secs(6);
        let j2 = store.claim_next("worker-2", lease, t1).unwrap().unwrap();
        assert_eq!(j2.id, jid(1));
        assert_eq!(j2.attempt, 2);

        // المحاولة 3: انتهى العقد وقد بلغت attempts == max_attempts (2)، فتنتقل إلى DLQ ويستمر المسح للمهمة التالية
        let t2 = t1 + Duration::from_secs(6);
        let next = store.claim_next("worker-3", lease, t2).unwrap().unwrap();
        assert_eq!(next.id, jid(2));
        assert_eq!(next.attempt, 1);

        let poison = store.get_job(jid(1)).unwrap();
        assert_eq!(poison.attempts, 2);
        assert!(matches!(
            poison.status,
            JobStatus::DeadLetter { ref last_error } if !last_error.is_empty()
        ));

        assert!(store.ack_completed(next.id, next.lease_token));
        assert!(
            store
                .claim_next("worker-3", lease, t2 + Duration::from_secs(60))
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lease_loss_cancels_only_affected_job_child_token_not_siblings() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        store
            .enqueue("job:victim", "victim", ATTEMPTS_3, now)
            .unwrap();
        store
            .enqueue("job:sibling", "sibling", ATTEMPTS_3, now)
            .unwrap();

        let cancel = CancellationToken::new();
        let victim_started = Arc::new(Notify::new());
        let sibling_started = Arc::new(Notify::new());
        let victim_cancelled = Arc::new(Notify::new());
        let sibling_done = Arc::new(Notify::new());
        let sibling_saw_cancel = Arc::new(AtomicBool::new(false));

        let victim_started_h = Arc::clone(&victim_started);
        let sibling_started_h = Arc::clone(&sibling_started);
        let victim_cancelled_h = Arc::clone(&victim_cancelled);
        let sibling_done_h = Arc::clone(&sibling_done);
        let sibling_saw_cancel_h = Arc::clone(&sibling_saw_cancel);

        let config = WorkerPoolConfig::try_new(
            "node-1",
            CONCURRENCY_2,
            Duration::from_secs(5),
            Duration::from_millis(20),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(2),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |job, stop| {
            let victim_started = Arc::clone(&victim_started_h);
            let sibling_started = Arc::clone(&sibling_started_h);
            let victim_cancelled = Arc::clone(&victim_cancelled_h);
            let sibling_done = Arc::clone(&sibling_done_h);
            let sibling_saw_cancel = Arc::clone(&sibling_saw_cancel_h);
            async move {
                if job.payload.as_ref() == "victim" {
                    victim_started.notify_one();
                    stop.cancelled().await;
                    victim_cancelled.notify_one();
                    Err(JobError::Transient("lease_lost".to_string()))
                } else {
                    sibling_started.notify_one();
                    victim_cancelled.notified().await;
                    sibling_saw_cancel.store(stop.is_cancelled(), Ordering::Release);
                    sibling_done.notify_one();
                    Ok(())
                }
            }
        });

        // ننتظر دخول المهمتين معًا قيد التنفيذ
        victim_started.notified().await;
        sibling_started.notified().await;

        // يسترد عامل آخر عقد المهمة الأولى (id=1) فقط برمز تسييج جديد بينما تبقى المهمة الشقيقة (id=2) سليمة
        let reclaimed = reclaim_for_test(&store, "victim job should be reclaimed");
        assert_eq!(reclaimed.id, jid(1));

        // نبض القلب يكتشف renew_lease == false ويلغي الرمز الفرعي للضحية فقط، فتكمل الشقيقة بنجاح
        tokio::time::timeout(Duration::from_secs(2), sibling_done.notified())
            .await
            .expect("sibling job should complete after victim child token is cancelled");

        assert!(
            !cancel.is_cancelled(),
            "pool-wide cancellation token must remain active on single-job lease loss"
        );
        assert!(
            !sibling_saw_cancel.load(Ordering::Acquire),
            "sibling job child token must not be cancelled when another job loses its lease"
        );

        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                completed: 1,
                fenced_stale_lease: 1,
                ..WorkerRunReport::default()
            }
        );
        assert_eq!(store.get_job(jid(2)).unwrap().status, JobStatus::Completed);
        assert!(matches!(
            store.get_job(jid(1)).unwrap().status,
            JobStatus::Leased { ref owner, lease_token, .. }
                if owner.as_ref() == "node-reclaimer" && lease_token == reclaimed.lease_token
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn stale_lease_on_ack_completed_counts_as_fenced_only() {
        let store = DurableJobStore::new();
        store
            .enqueue("job:stale-ack", "ack", ATTEMPTS_3, Instant::now())
            .unwrap();

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());

        let started_h = Arc::clone(&started);
        let proceed_h = Arc::clone(&proceed);
        let done_h = Arc::clone(&done);

        let config = WorkerPoolConfig::try_new(
            "node-1",
            CONCURRENCY_1,
            Duration::from_secs(120),
            Duration::from_secs(60),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(2),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
            let started = Arc::clone(&started_h);
            let proceed = Arc::clone(&proceed_h);
            let done = Arc::clone(&done_h);
            async move {
                started.notify_one();
                proceed.notified().await;
                done.notify_one();
                Ok(())
            }
        });

        started.notified().await;
        let reclaimed = store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(200),
            )
            .unwrap()
            .expect("job should be reclaimed before stale ack");
        assert_eq!(reclaimed.id, jid(1));

        proceed.notify_one();
        done.notified().await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_fenced_reclaimed(report, &store, jid(1), &reclaimed);
    }

    #[tokio::test(start_paused = true)]
    async fn stale_lease_on_release_lease_counts_as_fenced_not_released_on_shutdown() {
        let store = DurableJobStore::new();
        store
            .enqueue("job:stale-release", "release", ATTEMPTS_3, Instant::now())
            .unwrap();

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let started_h = Arc::clone(&started);

        let config = WorkerPoolConfig::try_new(
            "node-1",
            CONCURRENCY_1,
            Duration::from_secs(120),
            Duration::from_secs(60),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(2),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, stop| {
            let started = Arc::clone(&started_h);
            async move {
                started.notify_one();
                stop.cancelled().await;
                Err(JobError::CancelledForShutdown)
            }
        });

        started.notified().await;
        let reclaimed = store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(200),
            )
            .unwrap()
            .expect("job should be reclaimed before shutdown release");
        assert_eq!(reclaimed.id, jid(1));

        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_fenced_reclaimed(report, &store, jid(1), &reclaimed);
    }

    #[tokio::test(start_paused = true)]
    async fn stale_lease_on_fail_or_dlq_counts_as_fenced_not_retried() {
        let store = DurableJobStore::new();
        store
            .enqueue("job:stale-fail", "fail", ATTEMPTS_3, Instant::now())
            .unwrap();

        let cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());

        let started_h = Arc::clone(&started);
        let proceed_h = Arc::clone(&proceed);
        let done_h = Arc::clone(&done);

        let config = WorkerPoolConfig::try_new(
            "node-1",
            CONCURRENCY_1,
            Duration::from_secs(120),
            Duration::from_secs(60),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(2),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
            let started = Arc::clone(&started_h);
            let proceed = Arc::clone(&proceed_h);
            let done = Arc::clone(&done_h);
            async move {
                started.notify_one();
                proceed.notified().await;
                done.notify_one();
                Err(JobError::Transient(
                    "transient downstream error".to_string(),
                ))
            }
        });

        started.notified().await;
        let reclaimed = store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(200),
            )
            .unwrap()
            .expect("job should be reclaimed before stale fail_or_dlq");
        assert_eq!(reclaimed.id, jid(1));

        proceed.notify_one();
        done.notified().await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_fenced_reclaimed(report, &store, jid(1), &reclaimed);
    }

    #[test]
    fn full_jitter_backoff_handles_u64_max_and_saturating_durations_without_overflow() {
        let u64_max_ms = Duration::from_millis(u64::MAX);
        let u64_max_plus_one_ms = u64_max_ms + Duration::from_millis(1);

        for seed in [0u64, 1, 42, u64::MAX] {
            let at_u64_max = full_jitter_backoff(u64_max_ms, u64_max_ms, 1, seed);
            let at_plus_one =
                full_jitter_backoff(u64_max_plus_one_ms, u64_max_plus_one_ms, 1, seed);
            let at_duration_max = full_jitter_backoff(Duration::MAX, Duration::MAX, 1, seed);

            assert!(at_u64_max <= u64_max_ms);
            assert_eq!(at_plus_one, at_u64_max);
            assert_eq!(at_duration_max, at_u64_max);
        }

        // Verify that a 2^64 ms cap saturates to u64::MAX ms instead of truncating to 0
        let non_zero = full_jitter_backoff(u64_max_plus_one_ms, u64_max_plus_one_ms, 1, 42);
        assert!(non_zero > Duration::ZERO);

        // Sub-millisecond caps still return Duration::ZERO
        assert_eq!(
            full_jitter_backoff(
                Duration::from_micros(500),
                Duration::from_micros(999),
                1,
                42
            ),
            Duration::ZERO
        );
    }

    #[test]
    fn claim_next_stays_constant_work_after_10000_completed_jobs() {
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        let lease = Duration::from_secs(5);

        // 1) إدراج وإكمال 10,000 مهمة لتكديس تاريخ كبير من السجلات المنتهية
        for i in 0..10_000u64 {
            let key = format!("history:{i}");
            let expected_id = jid(i + 1);
            let outcome = store
                .enqueue(key, "completed-payload", ATTEMPTS_2, t0)
                .unwrap();
            assert_eq!(outcome, EnqueueOutcome::Enqueued(expected_id));
            let claimed = store.claim_next("worker-hist", lease, t0).unwrap().unwrap();
            assert_eq!(claimed.id, expected_id);
            assert!(store.ack_completed(claimed.id, claimed.lease_token));
        }

        // التحقق أن الفهارس النشطة فارغة تمامًا رغم وجود 10,000 سجل مكتمل في المخزن
        {
            let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(inner.jobs.len(), 10_000);
            assert!(
                inner.queued_index.is_empty(),
                "completed jobs must not remain in queued_index"
            );
            assert!(
                inner.leased_index.is_empty(),
                "completed jobs must not remain in leased_index"
            );
        }
        assert_eq!(store.next_wake_deadline(), None);

        // 2) إضافة مهمة نشطة واحدة والتحقق من عمل O(log M) ومشاركة Arc<str> دون نسخ سلسل نصية
        let active_key: Arc<str> = Arc::from("active:after-10k");
        let active_payload: Arc<str> = Arc::from("zero-copy-payload");
        let Ok(EnqueueOutcome::Enqueued(active_id)) = store.enqueue(
            Arc::clone(&active_key),
            Arc::clone(&active_payload),
            ATTEMPTS_2,
            t0,
        ) else {
            panic!("expected new active job to be enqueued");
        };

        let claimed = store
            .claim_next("worker-active", lease, t0)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, active_id);
        assert!(Arc::ptr_eq(&claimed.idempotency_key, &active_key));
        assert!(Arc::ptr_eq(&claimed.payload, &active_payload));

        {
            let inner = store.inner.lock().unwrap_or_else(PoisonError::into_inner);
            assert!(inner.queued_index.is_empty());
            assert_eq!(inner.leased_index.len(), 1);
        }

        assert!(store.ack_completed(claimed.id, claimed.lease_token));
        assert_eq!(store.next_wake_deadline(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_worker_pool_wakes_immediately_on_enqueue_release_and_fail_without_polling() {
        let store = DurableJobStore::new();
        assert_eq!(store.next_wake_deadline(), None);

        let cancel = CancellationToken::new();
        let processed_tx = Arc::new(Notify::new());
        let processed_count = Arc::new(AtomicUsize::new(0));

        let processed_tx_h = Arc::clone(&processed_tx);
        let processed_count_h = Arc::clone(&processed_count);

        let config = WorkerPoolConfig::try_new(
            "node-notify",
            CONCURRENCY_1,
            Duration::from_secs(30),
            Duration::from_secs(15),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
            let processed_tx = Arc::clone(&processed_tx_h);
            let processed_count = Arc::clone(&processed_count_h);
            async move {
                processed_count.fetch_add(1, Ordering::AcqRel);
                processed_tx.notify_one();
                Ok(())
            }
        });

        // إتاحة الفرصة للمجمّع ليدخل حالة الانتظار الصامت على Notify (لا يوجد أي مؤقّت polling)
        tokio::task::yield_now().await;

        // 1) الإيقاظ الفوري عند enqueue
        let t_enq = Instant::now();
        store
            .enqueue("wake:enqueue", "p1", ATTEMPTS_3, t_enq)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
            .await
            .expect("idle worker must wake immediately on enqueue");
        assert_eq!(processed_count.load(Ordering::Acquire), 1);
        store
            .wait_for_completed(jid(1), Duration::from_secs(1))
            .await;

        // 2) الإيقاظ الفوري عند release_lease (مهمة مؤجّرة مسبقًا تُحرَّر الآن)
        let t_rel = Instant::now();
        store
            .enqueue(
                "wake:release",
                "p2",
                ATTEMPTS_3,
                t_rel + Duration::from_secs(60),
            )
            .unwrap();
        let manual_lease = store
            .claim_next(
                "external-worker",
                Duration::from_secs(60),
                t_rel + Duration::from_secs(60),
            )
            .unwrap()
            .expect("manual lease for release test");
        assert_eq!(manual_lease.id, jid(2));
        assert!(store.release_lease(manual_lease.id, manual_lease.lease_token, Instant::now()));
        tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
            .await
            .expect("idle worker must wake immediately on release_lease");
        assert_eq!(processed_count.load(Ordering::Acquire), 2);
        store
            .wait_for_completed(jid(2), Duration::from_secs(1))
            .await;

        // 3) الإيقاظ الفوري عند fail_or_dlq (إعادة جدولة بتأخير 0)
        let t_fail = Instant::now();
        store
            .enqueue(
                "wake:fail",
                "p3",
                ATTEMPTS_3,
                t_fail + Duration::from_secs(60),
            )
            .unwrap();
        let manual_lease2 = store
            .claim_next(
                "external-worker",
                Duration::from_secs(60),
                t_fail + Duration::from_secs(60),
            )
            .unwrap()
            .expect("manual lease for fail_or_dlq test");
        assert_eq!(manual_lease2.id, jid(3));
        assert_eq!(
            store.fail_or_dlq(
                manual_lease2.id,
                manual_lease2.lease_token,
                "transient",
                Duration::ZERO,
                Instant::now()
            ),
            FailOutcome::Rescheduled
        );
        tokio::time::timeout(Duration::from_secs(1), processed_tx.notified())
            .await
            .expect("idle worker must wake immediately on fail_or_dlq");
        assert_eq!(processed_count.load(Ordering::Acquire), 3);
        store
            .wait_for_completed(jid(3), Duration::from_secs(1))
            .await;

        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_eq!(report.completed, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn worker_id_arc_str_is_shared_without_allocation_across_claims() {
        let store = DurableJobStore::new();
        let now = Instant::now();
        let worker_id: Arc<str> = Arc::from("worker-zero-alloc");

        store.enqueue("arc:1", "p1", ATTEMPTS_3, now).unwrap();
        store.enqueue("arc:2", "p2", ATTEMPTS_3, now).unwrap();

        // 1) تحقق مباشر عبر claim_next مع Arc<str>
        let lease1 = store
            .claim_next(Arc::clone(&worker_id), Duration::from_secs(5), now)
            .unwrap()
            .expect("first job should be claimed");
        let owner1 = match store.get_job(lease1.id).unwrap().status {
            JobStatus::Leased { owner, .. } => owner,
            other => panic!("expected Leased status, got {other:?}"),
        };
        assert!(
            Arc::ptr_eq(&owner1, &worker_id),
            "claim_next must store Arc<str> without reallocating"
        );
        assert!(store.ack_completed(lease1.id, lease1.lease_token));

        // 2) تحقق عبر run_bounded_worker_pool أن JobStatus::Leased.owner يشارك نفس تخصيص worker_id
        let cancel = CancellationToken::new();
        let checked = Arc::new(Notify::new());
        let checked_h = Arc::clone(&checked);
        let store_check = store.clone();
        let expected_worker_id = Arc::clone(&worker_id);

        let config = test_worker_config(Arc::clone(&worker_id));

        let worker_task = spawn_test_worker(&store, config, &cancel, move |job, _stop| {
            let checked = Arc::clone(&checked_h);
            let store_check = store_check.clone();
            let expected_worker_id = Arc::clone(&expected_worker_id);
            async move {
                let owner = match store_check.get_job(job.id).unwrap().status {
                    JobStatus::Leased { owner, .. } => owner,
                    other => panic!("expected Leased status inside handler, got {other:?}"),
                };
                assert!(
                    Arc::ptr_eq(&owner, &expected_worker_id),
                    "worker pool must pass configured Arc<str> worker_id without reallocating"
                );
                checked.notify_one();
                Ok(())
            }
        });

        tokio::time::timeout(Duration::from_secs(1), checked.notified())
            .await
            .expect("pool should claim and inspect second job");
        store
            .wait_for_completed(jid(2), Duration::from_secs(1))
            .await;
        cancel.cancel();
        let report = worker_task.await.unwrap();
        assert_eq!(report.completed, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn permanent_job_error_moves_directly_to_dlq_and_fences_stale_leases() {
        // 1) اختبار مباشر على المخزن: dead_letter يحترم التسييج وينقل مباشرةً إلى DLQ من المحاولة الأولى
        let store = DurableJobStore::new();
        let t0 = Instant::now();
        store
            .enqueue("perm:direct", "bad-schema", ATTEMPTS_3, t0)
            .unwrap();
        let lease = store
            .claim_next("worker-1", Duration::from_secs(5), t0)
            .unwrap()
            .unwrap();
        assert_eq!(lease.attempt, 1);
        assert_eq!(
            store.dead_letter(lease.id, ltok(lease.lease_token.get() + 99), "stale"),
            DeadLetterOutcome::StaleLeaseIgnored
        );
        assert_eq!(
            store.dead_letter(lease.id, lease.lease_token, "invalid schema"),
            DeadLetterOutcome::MovedToDlq
        );
        let rec = store.get_job(lease.id).unwrap();
        assert_eq!(rec.attempts, 1);
        assert_eq!(
            rec.status,
            JobStatus::DeadLetter {
                last_error: "invalid schema".to_string()
            }
        );
        assert!(
            store
                .claim_next(
                    "worker-2",
                    Duration::from_secs(5),
                    t0 + Duration::from_secs(60)
                )
                .unwrap()
                .is_none()
        );

        // 2) اختبار عبر مجمّع العمّال: JobError::Permanent ينقل إلى DLQ من المحاولة 1 رغم max_attempts == 3
        let pool_store = DurableJobStore::new();
        pool_store
            .enqueue("perm:pool", "malformed", ATTEMPTS_3, Instant::now())
            .unwrap();
        let cancel = CancellationToken::new();
        let handled = Arc::new(Notify::new());
        let handled_h = Arc::clone(&handled);

        let worker_task = spawn_test_worker(
            &pool_store,
            test_worker_config("node-perm"),
            &cancel,
            move |_job, _stop| {
                let handled = Arc::clone(&handled_h);
                async move {
                    handled.notify_one();
                    Err(JobError::Permanent("invalid json payload".to_string()))
                }
            },
        );

        handled.notified().await;
        tokio::task::yield_now().await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_eq!(
            report,
            WorkerRunReport {
                dead_lettered: 1,
                ..WorkerRunReport::default()
            }
        );
        let pool_job = pool_store.get_job(jid(1)).unwrap();
        assert_eq!(pool_job.attempts, 1);
        assert_eq!(
            pool_job.status,
            JobStatus::DeadLetter {
                last_error: "invalid json payload".to_string()
            }
        );

        // 3) تسييج JobError::Permanent عند استرداد العقد من عامل آخر قبل عودة المعالج
        let fence_store = DurableJobStore::new();
        fence_store
            .enqueue("perm:fenced", "malformed", ATTEMPTS_3, Instant::now())
            .unwrap();
        let fence_cancel = CancellationToken::new();
        let started = Arc::new(Notify::new());
        let proceed = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());

        let started_h = Arc::clone(&started);
        let proceed_h = Arc::clone(&proceed);
        let done_h = Arc::clone(&done);

        let fence_config = WorkerPoolConfig::try_new(
            "node-perm-stale",
            CONCURRENCY_1,
            Duration::from_secs(120),
            Duration::from_secs(60),
            Duration::from_millis(10),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .unwrap();

        let fence_task = spawn_test_worker(
            &fence_store,
            fence_config,
            &fence_cancel,
            move |_job, _stop| {
                let started = Arc::clone(&started_h);
                let proceed = Arc::clone(&proceed_h);
                let done = Arc::clone(&done_h);
                async move {
                    started.notify_one();
                    proceed.notified().await;
                    done.notify_one();
                    Err(JobError::Permanent("stale permanent error".to_string()))
                }
            },
        );

        started.notified().await;
        let reclaimed = fence_store
            .claim_next(
                "node-reclaimer",
                Duration::from_secs(10),
                Instant::now() + Duration::from_secs(200),
            )
            .unwrap()
            .expect("job should be reclaimed before stale permanent error");

        proceed.notify_one();
        done.notified().await;
        fence_cancel.cancel();

        let fence_report = fence_task.await.unwrap();
        assert_fenced_reclaimed(fence_report, &fence_store, jid(1), &reclaimed);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_for_shutdown_outside_pool_shutdown_retries_and_exhausts_attempts() {
        let store = DurableJobStore::new();
        store
            .enqueue(
                "buggy:cancel",
                "spurious-cancel",
                ATTEMPTS_2,
                Instant::now(),
            )
            .unwrap();

        let cancel = CancellationToken::new();
        let attempts_seen = Arc::new(AtomicUsize::new(0));
        let exhausted = Arc::new(Notify::new());

        let attempts_seen_h = Arc::clone(&attempts_seen);
        let exhausted_h = Arc::clone(&exhausted);

        let config = WorkerPoolConfig::try_new(
            "node-spurious",
            CONCURRENCY_1,
            Duration::from_secs(30),
            Duration::from_secs(5),
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_secs(1),
        )
        .unwrap();

        let worker_task = spawn_test_worker(&store, config, &cancel, move |_job, _stop| {
            let attempts_seen = Arc::clone(&attempts_seen_h);
            let exhausted = Arc::clone(&exhausted_h);
            async move {
                if attempts_seen.fetch_add(1, Ordering::AcqRel) + 1 >= 2 {
                    exhausted.notify_one();
                }
                Err(JobError::CancelledForShutdown)
            }
        });

        tokio::time::timeout(Duration::from_secs(1), exhausted.notified())
            .await
            .expect("spurious CancelledForShutdown must increment attempts and exhaust");
        tokio::task::yield_now().await;
        cancel.cancel();

        let report = worker_task.await.unwrap();
        assert_eq!(report.released_on_shutdown, 0);
        assert_eq!(report.retried, 1);
        assert_eq!(report.dead_lettered, 1);
        assert_eq!(store.get_job(jid(1)).unwrap().attempts, 2);
        assert!(matches!(
            store.get_job(jid(1)).unwrap().status,
            JobStatus::DeadLetter { .. }
        ));
    }

    #[test]
    fn non_zero_duration_rejects_zero_and_accepts_positive_durations() {
        assert_eq!(NonZeroDuration::new(Duration::ZERO), None);
        assert_eq!(NonZeroDuration::from_millis(0), None);
        assert_eq!(NonZeroDuration::from_secs(0), None);

        let one_ns = NonZeroDuration::new(Duration::from_nanos(1)).expect("1ns is non-zero");
        assert_eq!(one_ns.get(), Duration::from_nanos(1));

        let ms = NonZeroDuration::from_millis(25).expect("25ms is non-zero");
        assert_eq!(ms.get(), Duration::from_millis(25));

        let secs = NonZeroDuration::from_secs(3).expect("3s is non-zero");
        assert_eq!(secs.get(), Duration::from_secs(3));
        assert!(one_ns < ms && ms < secs);
    }

    #[test]
    fn mint_job_id_and_mint_lease_token_return_overflow_errors_at_u64_max() {
        let mut inner = StoreInner {
            next_id: NonZeroU64::MAX,
            next_lease_token: NonZeroU64::MAX,
            ..Default::default()
        };
        assert_eq!(inner.mint_job_id(), Err(JobError::JobIdExhausted));
        assert_eq!(inner.next_id, NonZeroU64::MAX);

        assert_eq!(inner.mint_lease_token(), Err(JobError::LeaseTokenExhausted));
        assert_eq!(inner.next_lease_token, NonZeroU64::MAX);

        // التحقق من تمرير الأخطاء عبر واجهتَي DurableJobStore::enqueue و claim_next دون فقدان المهمة
        let store = DurableJobStore::new();
        let now = Instant::now();
        store.inner.lock().unwrap().next_id = NonZeroU64::MAX;
        assert_eq!(
            store.enqueue("overflow:job", "payload", ATTEMPTS_2, now),
            Err(JobError::JobIdExhausted)
        );

        // إعادة ضبط next_id لإدراج مهمة صالحة ثم استنفاد next_lease_token عند claim_next
        store.inner.lock().unwrap().next_id = NonZeroU64::MIN;
        let outcome = store
            .enqueue("overflow:lease", "payload", ATTEMPTS_2, now)
            .expect("enqueue must succeed after resetting next_id");
        let EnqueueOutcome::Enqueued(job_id) = outcome else {
            panic!("expected fresh job");
        };
        store.inner.lock().unwrap().next_lease_token = NonZeroU64::MAX;
        assert_eq!(
            store.claim_next("worker-overflow", Duration::from_secs(5), now),
            Err(JobError::LeaseTokenExhausted)
        );
        // يجب أن تبقى المهمة في الفهرس النشط قابلة للسحب بعد استعادة الرموز
        store.inner.lock().unwrap().next_lease_token = NonZeroU64::MIN;
        let claimed = store
            .claim_next("worker-recovery", Duration::from_secs(5), now)
            .expect("claim must succeed")
            .expect("job must remain queued after lease token exhaustion");
        assert_eq!(claimed.id, job_id);
    }

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let seq = TMP_FILE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "level_04_tokio_{prefix}_{}_{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create test temp dir");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[tokio::test]
    async fn durable_store_persists_and_reloads_across_simulated_restart() {
        let dir = TempDirGuard::new("durable_restart");
        let db_path = dir.path.join("jobs.snapshot");

        let now = Instant::now();
        let (completed_id, dlq_id, queued_id, leased_id, leased_token) = {
            let store = DurableJobStore::open(&db_path).expect("open fresh durable store");
            assert_eq!(store.storage_path(), Some(db_path.as_path()));
            assert!(db_path.exists());

            let EnqueueOutcome::Enqueued(completed_id) = store
                .enqueue("order:1:arabic", "إيصال\nمتعدد السطور", ATTEMPTS_3, now)
                .unwrap()
            else {
                panic!("expected fresh job");
            };
            let EnqueueOutcome::Enqueued(dlq_id) = store
                .enqueue("order:2:poison", "bad-payload", ATTEMPTS_2, now)
                .unwrap()
            else {
                panic!("expected fresh job");
            };
            let EnqueueOutcome::Enqueued(leased_id) = store
                .enqueue("order:3:inflight", "still-running", ATTEMPTS_3, now)
                .unwrap()
            else {
                panic!("expected fresh job");
            };
            let EnqueueOutcome::Enqueued(queued_id) = store
                .enqueue("order:4:queued", "waiting-job", ATTEMPTS_2, now)
                .unwrap()
            else {
                panic!("expected fresh job");
            };

            let c1 = store
                .claim_next("worker-a", Duration::from_secs(30), now)
                .unwrap()
                .unwrap();
            assert_eq!(c1.id, completed_id);
            assert!(store.ack_completed(c1.id, c1.lease_token));

            let c2 = store
                .claim_next("worker-a", Duration::from_secs(30), now)
                .unwrap()
                .unwrap();
            assert_eq!(c2.id, dlq_id);
            assert_eq!(
                store.dead_letter(c2.id, c2.lease_token, "schema error"),
                DeadLetterOutcome::MovedToDlq
            );

            let c3 = store
                .claim_next("worker-a", Duration::from_secs(30), now)
                .unwrap()
                .unwrap();
            assert_eq!(c3.id, leased_id);
            store.sync_to_disk().expect("explicit sync_to_disk");

            (completed_id, dlq_id, queued_id, leased_id, c3.lease_token)
        }; // إسقاط المخزن لمحاكاة إغلاق/انهيار العملية بالكامل

        // التحقق من عدم بقاء أي ملفات .tmp يتيمة في المجلد بعد الاستبدال الذرّي
        let entries: Vec<String> = std::fs::read_dir(&dir.path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["jobs.snapshot".to_string()]);

        // إعادة الفتح من القرص والتحقق من استرداد كل الحالات والمفاتيح والعدّادات
        let reopened = DurableJobStore::open(&db_path).expect("reload persisted durable store");

        let rec_completed = reopened.get_job(completed_id).unwrap();
        assert_eq!(rec_completed.status, JobStatus::Completed);
        assert_eq!(rec_completed.payload.as_ref(), "إيصال\nمتعدد السطور");

        let rec_dlq = reopened.get_job(dlq_id).unwrap();
        assert_eq!(
            rec_dlq.status,
            JobStatus::DeadLetter {
                last_error: "schema error".to_string(),
            }
        );

        let rec_leased = reopened.get_job(leased_id).unwrap();
        assert!(matches!(
            rec_leased.status,
            JobStatus::Leased {
                ref owner,
                lease_token,
                ..
            } if owner.as_ref() == "worker-a" && lease_token == leased_token
        ));

        let rec_queued = reopened.get_job(queued_id).unwrap();
        assert_eq!(rec_queued.status, JobStatus::Queued);

        // مفتاح عدم التكرار ما زال محفوظًا عبر إعادة التشغيل
        let dup = reopened
            .enqueue("order:1:arabic", "ignored", ATTEMPTS_3, Instant::now())
            .unwrap();
        assert_eq!(dup, EnqueueOutcome::Duplicate(completed_id));

        // إدراج مهمة جديدة يواصل الترقيم التصاعدي دون تصادم مع المعرّفات المستردة
        let EnqueueOutcome::Enqueued(fresh_id) = reopened
            .enqueue(
                "order:5:after-restart",
                "post-restart",
                ATTEMPTS_2,
                Instant::now(),
            )
            .unwrap()
        else {
            panic!("expected fresh post-restart job");
        };
        assert!(fresh_id > queued_id);

        // سحب المهمة التي كانت في حالة Queued قبل إعادة التشغيل
        let claimed = reopened
            .claim_next("worker-b", Duration::from_secs(10), Instant::now())
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, queued_id);
        assert!(claimed.lease_token > leased_token);
    }

    #[tokio::test]
    async fn durable_store_open_rejects_corrupted_snapshot() {
        let dir = TempDirGuard::new("durable_corrupt");
        let db_path = dir.path.join("corrupt.snapshot");
        std::fs::write(&db_path, b"NOT_A_VALID_SNAPSHOT").unwrap();

        let err = DurableJobStore::open(&db_path)
            .err()
            .expect("corrupted snapshot must return Persistence error");
        assert!(matches!(err, JobError::Persistence(_)));
    }
}
