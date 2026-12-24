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
#[path = "durable_queue_tests.rs"]
mod tests;
