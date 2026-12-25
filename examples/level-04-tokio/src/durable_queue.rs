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
    /// فشل في الحفظ الدائم على القرص أو التحقق من سلامة اللقطة المستردّة.
    #[error("durable store persistence error: {0}")]
    Persistence(String),
}

#[derive(Clone)]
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
    fn mint_job_id(&mut self) -> Result<JobId, StoreError> {
        let next = self
            .next_id
            .checked_add(1)
            .ok_or(StoreError::JobIdExhausted)?;
        let id = JobId::from_non_zero(self.next_id);
        self.next_id = next;
        Ok(id)
    }

    fn mint_lease_token(&mut self) -> Result<LeaseToken, StoreError> {
        let next = self
            .next_lease_token
            .checked_add(1)
            .ok_or(StoreError::LeaseTokenExhausted)?;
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

const SNAPSHOT_MAGIC: &[u8; 8] = b"DJOB0002";
const SNAPSHOT_CHECKSUM_LEN: usize = 4;
const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_IEEE_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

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
    let checksum = crc32_ieee(&out);
    out.extend_from_slice(&checksum.to_le_bytes());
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

    fn take(&mut self, len: usize) -> Result<&'a [u8], StoreError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| StoreError::Persistence("snapshot length overflow".to_string()))?;
        if end > self.bytes.len() {
            return Err(StoreError::Persistence(
                "unexpected EOF while decoding snapshot".to_string(),
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, StoreError> {
        let slice = self.take(1)?;
        Ok(slice[0])
    }

    fn read_u32(&mut self) -> Result<u32, StoreError> {
        let slice = self.take(4)?;
        let arr: [u8; 4] = slice
            .try_into()
            .map_err(|_| StoreError::Persistence("failed decoding u32".to_string()))?;
        Ok(u32::from_le_bytes(arr))
    }

    fn read_u64(&mut self) -> Result<u64, StoreError> {
        let slice = self.take(8)?;
        let arr: [u8; 8] = slice
            .try_into()
            .map_err(|_| StoreError::Persistence("failed decoding u64".to_string()))?;
        Ok(u64::from_le_bytes(arr))
    }

    fn read_str_slice(&mut self) -> Result<&'a str, StoreError> {
        let len_u64 = self.read_u64()?;
        let len = usize::try_from(len_u64)
            .map_err(|_| StoreError::Persistence("string length exceeds usize".to_string()))?;
        let slice = self.take(len)?;
        std::str::from_utf8(slice)
            .map_err(|err| StoreError::Persistence(format!("invalid UTF-8 in snapshot: {err}")))
    }

    fn read_arc_str(&mut self) -> Result<Arc<str>, StoreError> {
        Ok(Arc::from(self.read_str_slice()?))
    }

    fn read_string(&mut self) -> Result<String, StoreError> {
        Ok(self.read_str_slice()?.to_owned())
    }
}

fn decode_snapshot(
    bytes: &[u8],
    now_instant: Instant,
    now_ms: u64,
) -> Result<StoreInner, StoreError> {
    if bytes.len() < SNAPSHOT_MAGIC.len() + SNAPSHOT_CHECKSUM_LEN {
        return Err(StoreError::Persistence(
            "snapshot too short to contain header and checksum".to_string(),
        ));
    }

    let (payload, checksum_tail) = bytes.split_at(bytes.len() - SNAPSHOT_CHECKSUM_LEN);
    let checksum_arr: [u8; 4] = checksum_tail
        .try_into()
        .map_err(|_| StoreError::Persistence("failed reading snapshot checksum".to_string()))?;
    let stored_checksum = u32::from_le_bytes(checksum_arr);
    let computed_checksum = crc32_ieee(payload);
    if stored_checksum != computed_checksum {
        return Err(StoreError::Persistence(format!(
            "snapshot checksum mismatch: expected {stored_checksum:#010x}, computed {computed_checksum:#010x}"
        )));
    }

    let mut reader = SnapshotReader::new(payload);
    let magic = reader.take(SNAPSHOT_MAGIC.len())?;
    if magic != SNAPSHOT_MAGIC {
        return Err(StoreError::Persistence(
            "invalid durable job store snapshot magic header".to_string(),
        ));
    }

    let next_id = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| StoreError::Persistence("snapshot next_id must be non-zero".to_string()))?;
    let next_lease_token = NonZeroU64::new(reader.read_u64()?).ok_or_else(|| {
        StoreError::Persistence("snapshot next_lease_token must be non-zero".to_string())
    })?;
    let job_count_u64 = reader.read_u64()?;
    let job_count = usize::try_from(job_count_u64)
        .map_err(|_| StoreError::Persistence("job_count exceeds usize".to_string()))?;

    let mut inner = StoreInner {
        next_id,
        next_lease_token,
        ..Default::default()
    };

    for _ in 0..job_count {
        let id = JobId::new(reader.read_u64()?).ok_or_else(|| {
            StoreError::Persistence("snapshot job id must be non-zero".to_string())
        })?;
        if id.get() >= next_id.get() {
            return Err(StoreError::Persistence(format!(
                "snapshot next_id ({next_id}) must exceed job id ({id})"
            )));
        }
        let idempotency_key = reader.read_arc_str()?;
        let payload_str = reader.read_arc_str()?;
        let attempts = reader.read_u32()?;
        let max_attempts = NonZeroU32::new(reader.read_u32()?).ok_or_else(|| {
            StoreError::Persistence("snapshot max_attempts must be non-zero".to_string())
        })?;
        let run_at_ms = reader.read_u64()?;
        let run_at = epoch_ms_to_instant(run_at_ms, now_instant, now_ms);

        let status = match reader.read_u8()? {
            0 => {
                inner.queued_index.insert((run_at, id));
                JobStatus::Queued
            }
            1 => {
                let owner = reader.read_arc_str()?;
                let lease_token = LeaseToken::new(reader.read_u64()?).ok_or_else(|| {
                    StoreError::Persistence("snapshot lease_token must be non-zero".to_string())
                })?;
                if lease_token.get() >= next_lease_token.get() {
                    return Err(StoreError::Persistence(format!(
                        "snapshot next_lease_token ({next_lease_token}) must exceed lease_token ({lease_token})"
                    )));
                }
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
                let last_error = reader.read_string()?;
                JobStatus::DeadLetter { last_error }
            }
            tag => {
                return Err(StoreError::Persistence(format!(
                    "unknown job status tag {tag} in snapshot"
                )));
            }
        };

        if inner
            .by_idempotency_key
            .insert(Arc::clone(&idempotency_key), id)
            .is_some()
        {
            return Err(StoreError::Persistence(format!(
                "duplicate idempotency_key in snapshot: {idempotency_key}"
            )));
        }
        let record = JobRecord {
            id,
            idempotency_key,
            payload: payload_str,
            status,
            attempts,
            max_attempts,
            run_at,
        };
        if inner.jobs.insert(id, record).is_some() {
            return Err(StoreError::Persistence(format!(
                "duplicate job id in snapshot: {id}"
            )));
        }
    }

    if reader.pos != payload.len() {
        return Err(StoreError::Persistence(
            "unexpected trailing bytes in snapshot".to_string(),
        ));
    }

    Ok(inner)
}

/// حفظ ذرّي مقاوم للانهيار: كتابة ملف مؤقت شقيق في نفس المجلد → `sync_all()` → `rename` ذرّي → `fsync` للمجلد الأب.
///
/// يُستدعى حصريًا من داخل `tokio::task::spawn_blocking` دون إمساك `std::sync::Mutex`.
fn persist_snapshot_atomic(target: &Path, payload: &[u8]) -> Result<(), StoreError> {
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
        return Err(StoreError::Persistence(format!(
            "failed writing temp snapshot {}: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(StoreError::Persistence(format!(
            "failed atomic rename {} -> {}: {err}",
            tmp_path.display(),
            target.display()
        )));
    }

    let dir = File::open(parent).map_err(|err| {
        StoreError::Persistence(format!(
            "failed opening parent directory {} for fsync: {err}",
            parent.display()
        ))
    })?;
    dir.sync_all().map_err(|err| {
        StoreError::Persistence(format!(
            "failed fsyncing parent directory {}: {err}",
            parent.display()
        ))
    })?;

    Ok(())
}

fn open_snapshot_blocking(
    path: &Path,
    now_instant: Instant,
    now_ms: u64,
) -> Result<StoreInner, StoreError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            StoreError::Persistence(format!(
                "failed creating parent directory {}: {err}",
                parent.display()
            ))
        })?;
    }

    match std::fs::read(path) {
        Ok(bytes) => decode_snapshot(&bytes, now_instant, now_ms),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let empty = StoreInner::default();
            let bytes = encode_snapshot(&empty, now_instant, now_ms);
            persist_snapshot_atomic(path, &bytes)?;
            Ok(empty)
        }
        Err(err) => Err(StoreError::Persistence(format!(
            "failed reading snapshot {}: {err}",
            path.display()
        ))),
    }
}

#[derive(Clone, Default)]
enum PersistenceBackend {
    #[default]
    InMemory,
    Disk {
        path: Arc<PathBuf>,
        /// قفل معاملة غير متزامن يسلسل كتابات القرص بترتيب رتيب صارم دون حمل `std::sync::Mutex` عبر `.await`.
        commit_lock: Arc<tokio::sync::Mutex<()>>,
    },
}

/// مخزن طابور مهام دائم يدعم الحفظ الفعلي المقاوم للانهيار على القرص عبر [`DurableJobStore::open`]
/// (بالتزام مسبق قبل التثبيت في الذاكرة وعزل I/O عبر `spawn_blocking` بلقطة `DJOB0002` محمية بـ CRC32)،
/// أو وضع الذاكرة الخالصة عبر [`DurableJobStore::new`] لاختبارات الوحدة السريعة.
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

    /// فتح أو إنشاء مخزن دائم مدعوم بملف حقيقي على القرص مع استرداد الحالة السابقة عند إعادة التشغيل.
    ///
    /// تُنقل جميع عمليات القرص إلى `tokio::task::spawn_blocking` حتى لا تُحجب خيوط منفّذ Tokio.
    /// إذا كان الملف موجودًا يُتحقّق من checksum الـ CRC32 وحدود العدّادات الرتيبة ثم يُعاد بناء الفهارس؛
    /// وإذا لم يكن موجودًا يُنشأ ملف أولي عبر البروتوكول الذرّي (`temp file` → `sync_all` → `rename` → `fsync`).
    pub async fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = Arc::new(path.into());
        let now_instant = Instant::now();
        let now_ms = now_epoch_ms();
        let path_for_open = Arc::clone(&path);

        let inner = tokio::task::spawn_blocking(move || {
            open_snapshot_blocking(&path_for_open, now_instant, now_ms)
        })
        .await
        .map_err(|err| StoreError::Persistence(format!("open persistence task failed: {err}")))??;

        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            backend: PersistenceBackend::Disk {
                path,
                commit_lock: Arc::new(tokio::sync::Mutex::new(())),
            },
            notify: Arc::new(Notify::new()),
            #[cfg(test)]
            completion_notify: Arc::new(Notify::new()),
        })
    }

    /// مسار ملف الحفظ على القرص إن فُتح المخزن عبر [`DurableJobStore::open`].
    pub fn storage_path(&self) -> Option<&Path> {
        match &self.backend {
            PersistenceBackend::InMemory => None,
            PersistenceBackend::Disk { path, .. } => Some(path.as_path()),
        }
    }

    /// مزامنة فورية للقطة الحالية على القرص عبر `spawn_blocking` (لا أثر في وضع الذاكرة فقط).
    pub async fn sync_to_disk(&self) -> Result<(), StoreError> {
        let PersistenceBackend::Disk { path, commit_lock } = &self.backend else {
            return Ok(());
        };
        let tx_guard = Arc::clone(commit_lock).lock_owned().await;
        let bytes = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            encode_snapshot(&inner, Instant::now(), now_epoch_ms())
        };
        let path = Arc::clone(path);
        tokio::task::spawn_blocking(move || {
            let _hold = tx_guard;
            persist_snapshot_atomic(&path, &bytes)
        })
        .await
        .map_err(|err| StoreError::Persistence(format!("sync persistence task failed: {err}")))?
    }

    /// تنفيذ انتقال ذرّي بسياسة **الحفظ قبل الالتزام (`Persist-Before-Commit`)**:
    /// - في وضع الذاكرة: يُطبَّق الانتقال مباشرةً بزمن `O(log M)` دون نسخ أو حجز خيوط حاجبة.
    /// - في وضع القرص: يُحجز `OwnedMutexGuard` لتسلسل الكتابات بترتيب رتيب صارم، ويُطبَّق الانتقال
    ///   على نسخة مرحلية (`staged`) ثم يُكتب الملف الذرّي داخل `spawn_blocking` دون حمل `std::sync::Mutex`،
    ///   ولا تُستبدل الذاكرة إلّا بعد نجاح `fsync` و`rename`، فيبقى المخزن مطابقًا تمامًا لآخر لقطة دائمة عند أي فشل.
    async fn commit_mutation<R, F>(&self, now: Instant, mutate: F) -> Result<(R, bool), StoreError>
    where
        F: FnOnce(&mut StoreInner) -> Result<(R, bool), StoreError>,
    {
        match &self.backend {
            PersistenceBackend::InMemory => {
                let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                mutate(&mut inner)
            }
            PersistenceBackend::Disk { path, commit_lock } => {
                let tx_guard = Arc::clone(commit_lock).lock_owned().await;
                let (staged, outcome, bytes) = {
                    let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut staged = inner.clone();
                    let (outcome, dirty) = mutate(&mut staged)?;
                    if !dirty {
                        return Ok((outcome, false));
                    }
                    let bytes = encode_snapshot(&staged, now, now_epoch_ms());
                    (staged, outcome, bytes)
                };
                let path = Arc::clone(path);
                let inner_arc = Arc::clone(&self.inner);
                tokio::task::spawn_blocking(move || {
                    let _hold = tx_guard;
                    persist_snapshot_atomic(&path, &bytes)?;
                    let mut inner = inner_arc.lock().unwrap_or_else(PoisonError::into_inner);
                    *inner = staged;
                    Ok(())
                })
                .await
                .map_err(|err| {
                    StoreError::Persistence(format!("persistence task join error: {err}"))
                })??;
                Ok((outcome, true))
            }
        }
    }

    /// إدراج مهمة جديدة مع فرض فهرس فريد على `idempotency_key` (كالكتابة داخل نفس معاملة Outbox).
    ///
    /// يتحقّق من التكرار تحت القفل عبر `idempotency_key.as_ref()` قبل تحويل `idempotency_key`
    /// أو `payload` إلى `Arc<str>` لتفادي أي تخصيص كومة على الإدراجات المكررة.
    pub async fn enqueue(
        &self,
        idempotency_key: impl AsRef<str> + Into<Arc<str>>,
        payload: impl Into<Arc<str>>,
        max_attempts: NonZeroU32,
        now: Instant,
    ) -> Result<EnqueueOutcome, StoreError> {
        let (outcome, dirty) = self
            .commit_mutation(now, |inner| {
                if let Some(&existing_id) = inner.by_idempotency_key.get(idempotency_key.as_ref()) {
                    return Ok((EnqueueOutcome::Duplicate(existing_id), false));
                }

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
                Ok((EnqueueOutcome::Enqueued(id), true))
            })
            .await?;

        if dirty {
            self.notify.notify_one();
        }
        Ok(outcome)
    }

    /// سحب ذرّي للمهمة التالية الجاهزة (`Queued` مع `run_at <= now` أو `Leased` منتهي الإيجار `locked_until <= now`
    /// بشرط `attempts < max_attempts`؛ أمّا العقود المنتهية التي استنفدت محاولاتها فتنتقل مباشرةً إلى `DeadLetter`).
    ///
    /// يضمن عند أي فشل في القرص أو استنفاد رموز التسييج إبقاء جميع السجلات والعدّادات والفهارس
    /// مطابقةً تمامًا لآخر لقطة دائمة دون أي تعديل جزئي.
    pub async fn claim_next(
        &self,
        worker_id: impl Into<Arc<str>>,
        lease_duration: Duration,
        now: Instant,
    ) -> Result<Option<LeasedJob>, StoreError> {
        let (claimed, _) = self
            .commit_mutation(now, |inner| {
                let mut expired_dlq: Vec<(Instant, JobId)> = Vec::new();
                let mut orphaned_leased: Vec<(Instant, JobId)> = Vec::new();
                let mut candidate: Option<(bool, Instant, JobId)> = None;

                // 1) فحص العقود النشطة المنتهية قراءةً أولًا قبل أي تعديل لضمان ذرّية كاملة عند الأخطاء
                for &(locked_until, id) in &inner.leased_index {
                    if locked_until > now {
                        break;
                    }
                    let Some(job) = inner.jobs.get(&id) else {
                        orphaned_leased.push((locked_until, id));
                        continue;
                    };
                    if job.attempts >= job.max_attempts.get() {
                        expired_dlq.push((locked_until, id));
                    } else {
                        candidate = Some((true, locked_until, id));
                        break;
                    }
                }

                // 2) إذا لم يوجد عقد منتهٍ قابل للاسترداد، نعاين أقرب مهمة جاهزة من الفهرس النشط للطابور
                if candidate.is_none()
                    && let Some(&(run_at, id)) = inner.queued_index.first()
                    && run_at <= now
                {
                    candidate = Some((false, run_at, id));
                }

                // 3) التحقق المسبق من توفّر رمز تسييج قبل تعديل أي سجل أو فهرس
                if candidate.is_some() && inner.next_lease_token.checked_add(1).is_none() {
                    return Err(StoreError::LeaseTokenExhausted);
                }

                let mut mutated = false;
                for entry in orphaned_leased {
                    inner.leased_index.remove(&entry);
                }
                for (locked_until, id) in expired_dlq {
                    if let Some(job) = inner.jobs.get_mut(&id) {
                        job.status = JobStatus::DeadLetter {
                            last_error: format!(
                                "lease expired after exhausting max_attempts ({})",
                                job.max_attempts
                            ),
                        };
                    }
                    inner.leased_index.remove(&(locked_until, id));
                    mutated = true;
                }

                let Some((from_leased, index_ts, candidate_id)) = candidate else {
                    return Ok((None, mutated));
                };

                let lease_token = inner.mint_lease_token()?;
                if from_leased {
                    inner.leased_index.remove(&(index_ts, candidate_id));
                } else {
                    inner.queued_index.remove(&(index_ts, candidate_id));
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
                    return Ok((None, mutated));
                };
                inner.leased_index.insert((locked_until, candidate_id));
                Ok((Some(leased_job), true))
            })
            .await?;

        Ok(claimed)
    }

    /// دالة انتقال موحّدة تفحص ملكية العقد عبر `lease_token` وتحدّث فهارس العقود والطابور
    /// بسياسة الحفظ قبل الالتزام (`Persist-Before-Commit`) دون إسقاط أي خطأ قرص.
    async fn transition_leased<R>(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        now: Instant,
        on_match: impl FnOnce(&mut JobRecord) -> (R, IndexUpdate),
    ) -> Result<Option<R>, StoreError> {
        let (outcome, _) = self
            .commit_mutation(now, |inner| {
                let (old_locked_until, outcome, index_update) = {
                    let Some(job) = inner.jobs.get_mut(&job_id) else {
                        return Ok((None, false));
                    };
                    let old_locked_until = match &job.status {
                        JobStatus::Leased {
                            lease_token: active_token,
                            locked_until,
                            ..
                        } if *active_token == lease_token => *locked_until,
                        _ => return Ok((None, false)),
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
                Ok((Some(outcome), true))
            })
            .await?;
        Ok(outcome)
    }

    /// تمديد إيجار مهمة جارية (`Heartbeat`) بشرط تطابق رمز التسييج `lease_token`.
    pub async fn renew_lease(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        lease_duration: Duration,
        now: Instant,
    ) -> Result<bool, StoreError> {
        let new_locked_until = now + lease_duration;
        Ok(self
            .transition_leased(job_id, lease_token, now, |job| {
                if let JobStatus::Leased { locked_until, .. } = &mut job.status {
                    *locked_until = new_locked_until;
                }
                ((), IndexUpdate::RenewLease(new_locked_until))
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
            .transition_leased(job_id, lease_token, Instant::now(), |job| {
                job.status = JobStatus::Completed;
                ((), IndexUpdate::None)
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
            .transition_leased(job_id, lease_token, now, |job| {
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
            .transition_leased(job_id, lease_token, Instant::now(), |job| {
                job.status = JobStatus::DeadLetter {
                    last_error: error_msg.into(),
                };
                ((), IndexUpdate::None)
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
            .transition_leased(job_id, lease_token, now, |job| {
                job.attempts = job.attempts.saturating_sub(1);
                job.status = JobStatus::Queued;
                job.run_at = now;
                ((), IndexUpdate::Requeue(now))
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
            let handler_fut = (ctx.handler)(job, job_cancel.clone());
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
                Err(JobError::CancelledForShutdown) => {
                    if let Some(err) = heartbeat_store_error {
                        TaskOutcome::StoreError(err)
                    } else if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else if ctx.cancel.is_cancelled() {
                        match ctx
                            .store
                            .release_lease(job_id, lease_token, Instant::now())
                            .await
                        {
                            Ok(true) => TaskOutcome::ReleasedOnShutdown,
                            Ok(false) => TaskOutcome::FencedStaleLease,
                            Err(err) => TaskOutcome::StoreError(err),
                        }
                    } else {
                        // إعادة CancelledForShutdown خارج إيقاف المجمّع تُعامَل كفشل مؤقت لمنع التكرار بلا محاولات
                        let delay = full_jitter_backoff(
                            ctx.config.base_backoff,
                            ctx.config.max_backoff,
                            attempt,
                            job_id.get().wrapping_mul(31) ^ u64::from(attempt),
                        );
                        match ctx
                            .store
                            .fail_or_dlq(
                                job_id,
                                lease_token,
                                JobError::CancelledForShutdown.to_string(),
                                delay,
                                Instant::now(),
                            )
                            .await
                        {
                            Ok(FailOutcome::MovedToDlq) => TaskOutcome::DeadLettered,
                            Ok(FailOutcome::Rescheduled) => TaskOutcome::Retried,
                            Ok(FailOutcome::StaleLeaseIgnored) => TaskOutcome::FencedStaleLease,
                            Err(err) => TaskOutcome::StoreError(err),
                        }
                    }
                }
                Err(JobError::Permanent(err)) => {
                    if let Some(store_err) = heartbeat_store_error {
                        TaskOutcome::StoreError(store_err)
                    } else if lease_lost {
                        TaskOutcome::FencedStaleLease
                    } else {
                        match ctx.store.dead_letter(job_id, lease_token, err).await {
                            Ok(DeadLetterOutcome::MovedToDlq) => TaskOutcome::DeadLettered,
                            Ok(DeadLetterOutcome::StaleLeaseIgnored) => {
                                TaskOutcome::FencedStaleLease
                            }
                            Err(store_err) => TaskOutcome::StoreError(store_err),
                        }
                    }
                }
                Err(JobError::Transient(err)) => {
                    if let Some(store_err) = heartbeat_store_error {
                        TaskOutcome::StoreError(store_err)
                    } else if lease_lost {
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
                            .await
                        {
                            Ok(FailOutcome::MovedToDlq) => TaskOutcome::DeadLettered,
                            Ok(FailOutcome::Rescheduled) => TaskOutcome::Retried,
                            Ok(FailOutcome::StaleLeaseIgnored) => TaskOutcome::FencedStaleLease,
                            Err(store_err) => TaskOutcome::StoreError(store_err),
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
