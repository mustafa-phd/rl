//! طبقة الديمومة لطابور المهام الدائم: سجل كتابة مسبقة (`Append-Only WAL`) مؤطَّر بـ `CRC32`،
//! استرداد الانهيار مع بتر الذيل الممزَّق (`Torn-Tail Truncation`)، وضغط نقاط التحقّق الذرّية
//! (`Atomic Checkpoint Compaction`) مع فصل أخطاء ما قبل `rename` عن فشل `dir.sync_all` بعدها.

use super::{JobId, JobRecord, JobStatus, LeaseToken, StoreError, StoreInner};
use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

pub(super) const SNAPSHOT_MAGIC: &[u8; 8] = b"DJOB0003";
pub(super) const SNAPSHOT_CHECKSUM_LEN: usize = 4;
pub(super) const WAL_MAGIC: &[u8; 8] = b"DJWL0001";
const WAL_ENTRY_VERSION: u8 = 1;
const WAL_FRAME_LEN_BYTES: usize = 4;
const WAL_FRAME_CRC_BYTES: usize = 4;
const MAX_WAL_FRAME_LEN: usize = 16 * 1024 * 1024;
const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;

pub(super) static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// سياسة ضغط نقاط التحقّق (`Checkpoint Compaction`) والاحتفاظ المحدود بالسجلات النهائية.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionPolicy {
    /// عدد سجلات WAL قبل تشغيل ضغط نقطة تحقّق ذرّية تلقائيًا.
    pub max_wal_entries: usize,
    /// حجم ملف WAL بالبايت قبل تشغيل ضغط نقطة تحقّق ذرّية تلقائيًا.
    pub max_wal_bytes: u64,
    /// الحد الأقصى لعدد السجلات النهائية (`Completed` و `DeadLetter`) المحتفظ بها بعد الضغط.
    pub max_retained_terminal_jobs: usize,
}

impl Default for CompactionPolicy {
    fn default() -> Self {
        Self {
            max_wal_entries: 256,
            max_wal_bytes: 256 * 1024,
            max_retained_terminal_jobs: 1_024,
        }
    }
}

/// انتقال واحد مضغوط ومُصدَّر بنسخة (`v1`) يُلحق بملف WAL قبل تثبيته في الذاكرة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WalEntry {
    Enqueue {
        id: JobId,
        idempotency_key: Arc<str>,
        payload: Arc<str>,
        max_attempts: NonZeroU32,
        run_at_ms: u64,
    },
    Claim {
        id: JobId,
        owner: Arc<str>,
        lease_token: LeaseToken,
        locked_until_ms: u64,
        attempts: u32,
    },
    RenewLease {
        id: JobId,
        lease_token: LeaseToken,
        locked_until_ms: u64,
    },
    AckCompleted {
        id: JobId,
        lease_token: LeaseToken,
    },
    Requeue {
        id: JobId,
        lease_token: LeaseToken,
        run_at_ms: u64,
    },
    DeadLetter {
        id: JobId,
        lease_token: Option<LeaseToken>,
        last_error: String,
    },
    ReleaseLease {
        id: JobId,
        lease_token: LeaseToken,
        run_at_ms: u64,
    },
}

/// سجل WAL مرفق برقم تسلسل رتيب (`wal_seq` / LSN) لمنع إعادة التطبيق بعد نقطة التحقّق.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SequencedWalEntry {
    pub(super) wal_seq: u64,
    pub(super) entry: WalEntry,
}

/// بيانات لقطة نقطة تحقّق مستخرَجة خارج قفل `std::sync::Mutex` لترميزها داخل `spawn_blocking`.
pub(super) struct CheckpointData {
    pub(super) next_id: NonZeroU64,
    pub(super) next_lease_token: NonZeroU64,
    pub(super) checkpoint_wal_seq: u64,
    pub(super) jobs: Vec<JobRecord>,
    pub(super) pruned_terminal_ids: Vec<JobId>,
}

/// فصل صريح بين فشل ما قبل `rename` (القرص لم يتغيّر) وفشل `dir.sync_all` بعد `rename` (الملف الجديد أصبح حيًا).
#[derive(Debug)]
pub(super) enum CheckpointWriteError {
    PreRename(StoreError),
    PostRenameDirSync(StoreError),
}

/// خطّاف حقن أعطال حتمي للاختبارات فقط لمحاكاة فشل `dir.sync_all` بعد `rename`.
#[cfg(test)]
#[derive(Debug, Default)]
pub(super) struct FaultInjector {
    fail_post_rename_dir_sync: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl FaultInjector {
    pub(super) fn set_fail_post_rename_dir_sync(&self, enabled: bool) {
        self.fail_post_rename_dir_sync
            .store(enabled, AtomicOrdering::Release);
    }

    fn take_post_rename_dir_sync_fault(&self) -> bool {
        self.fail_post_rename_dir_sync
            .swap(false, AtomicOrdering::AcqRel)
    }
}

pub(super) fn wal_path_for(checkpoint_path: &Path) -> PathBuf {
    let mut os: OsString = checkpoint_path.as_os_str().to_os_string();
    os.push(".wal");
    PathBuf::from(os)
}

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

pub(super) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

pub(super) fn now_epoch_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

pub(super) fn instant_to_epoch_ms(target: Instant, now_instant: Instant, now_ms: u64) -> u64 {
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

pub(super) fn epoch_ms_to_instant(target_ms: u64, now_instant: Instant, now_ms: u64) -> Instant {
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

fn persistence_err(msg: impl Into<String>) -> StoreError {
    StoreError::Persistence(msg.into())
}

struct BinaryReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinaryReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], StoreError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| persistence_err("binary payload length overflow"))?;
        if end > self.bytes.len() {
            return Err(persistence_err("unexpected EOF while decoding payload"));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        self.take(N)?
            .try_into()
            .map_err(|_| persistence_err(format!("failed decoding {N}-byte integer")))
    }

    fn read_u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32, StoreError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_str_slice(&mut self) -> Result<&'a str, StoreError> {
        let len = usize::try_from(self.read_u64()?)
            .map_err(|_| persistence_err("string length exceeds usize"))?;
        let slice = self.take(len)?;
        std::str::from_utf8(slice)
            .map_err(|err| persistence_err(format!("invalid UTF-8 in durable store: {err}")))
    }

    fn read_arc_str(&mut self) -> Result<Arc<str>, StoreError> {
        Ok(Arc::from(self.read_str_slice()?))
    }

    fn read_string(&mut self) -> Result<String, StoreError> {
        Ok(self.read_str_slice()?.to_owned())
    }
}

/// ترميز قائمة سجلات WAL في مخزن ثنائي مؤطَّر بـ `[len: u32][body][crc32: u32]` خارج قفل `Mutex`.
pub(super) fn encode_wal_frames(entries: &[SequencedWalEntry]) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::with_capacity(entries.len() * 64);
    let mut body = Vec::with_capacity(64);
    for sequenced in entries {
        body.clear();
        body.push(WAL_ENTRY_VERSION);
        body.extend_from_slice(&sequenced.wal_seq.to_le_bytes());
        match &sequenced.entry {
            WalEntry::Enqueue {
                id,
                idempotency_key,
                payload,
                max_attempts,
                run_at_ms,
            } => {
                body.push(1);
                body.extend_from_slice(&id.get().to_le_bytes());
                push_len_prefixed_str(&mut body, idempotency_key.as_ref());
                push_len_prefixed_str(&mut body, payload.as_ref());
                body.extend_from_slice(&max_attempts.get().to_le_bytes());
                body.extend_from_slice(&run_at_ms.to_le_bytes());
            }
            WalEntry::Claim {
                id,
                owner,
                lease_token,
                locked_until_ms,
                attempts,
            } => {
                body.push(2);
                body.extend_from_slice(&id.get().to_le_bytes());
                push_len_prefixed_str(&mut body, owner.as_ref());
                body.extend_from_slice(&lease_token.get().to_le_bytes());
                body.extend_from_slice(&locked_until_ms.to_le_bytes());
                body.extend_from_slice(&attempts.to_le_bytes());
            }
            WalEntry::RenewLease {
                id,
                lease_token,
                locked_until_ms,
            } => {
                body.push(3);
                body.extend_from_slice(&id.get().to_le_bytes());
                body.extend_from_slice(&lease_token.get().to_le_bytes());
                body.extend_from_slice(&locked_until_ms.to_le_bytes());
            }
            WalEntry::AckCompleted { id, lease_token } => {
                body.push(4);
                body.extend_from_slice(&id.get().to_le_bytes());
                body.extend_from_slice(&lease_token.get().to_le_bytes());
            }
            WalEntry::Requeue {
                id,
                lease_token,
                run_at_ms,
            } => {
                body.push(5);
                body.extend_from_slice(&id.get().to_le_bytes());
                body.extend_from_slice(&lease_token.get().to_le_bytes());
                body.extend_from_slice(&run_at_ms.to_le_bytes());
            }
            WalEntry::DeadLetter {
                id,
                lease_token,
                last_error,
            } => {
                body.push(6);
                body.extend_from_slice(&id.get().to_le_bytes());
                match lease_token {
                    Some(tok) => {
                        body.push(1);
                        body.extend_from_slice(&tok.get().to_le_bytes());
                    }
                    None => body.push(0),
                }
                push_len_prefixed_str(&mut body, last_error);
            }
            WalEntry::ReleaseLease {
                id,
                lease_token,
                run_at_ms,
            } => {
                body.push(7);
                body.extend_from_slice(&id.get().to_le_bytes());
                body.extend_from_slice(&lease_token.get().to_le_bytes());
                body.extend_from_slice(&run_at_ms.to_le_bytes());
            }
        }

        if body.len() > MAX_WAL_FRAME_LEN {
            return Err(persistence_err("WAL frame exceeds maximum allowed size"));
        }
        let frame_len = u32::try_from(body.len())
            .map_err(|_| persistence_err("WAL frame length exceeds u32"))?;
        let frame_start = out.len();
        out.extend_from_slice(&frame_len.to_le_bytes());
        out.extend_from_slice(&body);
        let crc = crc32_ieee(&out[frame_start..]);
        out.extend_from_slice(&crc.to_le_bytes());
    }
    Ok(out)
}

fn decode_wal_body(body: &[u8]) -> Result<SequencedWalEntry, StoreError> {
    let mut reader = BinaryReader::new(body);
    let version = reader.read_u8()?;
    if version != WAL_ENTRY_VERSION {
        return Err(persistence_err(format!(
            "unsupported WAL entry version {version}"
        )));
    }
    let wal_seq = reader.read_u64()?;
    let tag = reader.read_u8()?;
    let entry = match tag {
        1 => {
            let id = JobId::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL enqueue job id must be non-zero"))?;
            let idempotency_key = reader.read_arc_str()?;
            let payload = reader.read_arc_str()?;
            let max_attempts = NonZeroU32::new(reader.read_u32()?)
                .ok_or_else(|| persistence_err("WAL enqueue max_attempts must be non-zero"))?;
            let run_at_ms = reader.read_u64()?;
            WalEntry::Enqueue {
                id,
                idempotency_key,
                payload,
                max_attempts,
                run_at_ms,
            }
        }
        2 => {
            let id = JobId::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL claim job id must be non-zero"))?;
            let owner = reader.read_arc_str()?;
            let lease_token = LeaseToken::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL claim lease_token must be non-zero"))?;
            let locked_until_ms = reader.read_u64()?;
            let attempts = reader.read_u32()?;
            WalEntry::Claim {
                id,
                owner,
                lease_token,
                locked_until_ms,
                attempts,
            }
        }
        3 => {
            let id = JobId::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL renew job id must be non-zero"))?;
            let lease_token = LeaseToken::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL renew lease_token must be non-zero"))?;
            let locked_until_ms = reader.read_u64()?;
            WalEntry::RenewLease {
                id,
                lease_token,
                locked_until_ms,
            }
        }
        4 => {
            let id = JobId::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL ack job id must be non-zero"))?;
            let lease_token = LeaseToken::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL ack lease_token must be non-zero"))?;
            WalEntry::AckCompleted { id, lease_token }
        }
        5 => {
            let id = JobId::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL requeue job id must be non-zero"))?;
            let lease_token = LeaseToken::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL requeue lease_token must be non-zero"))?;
            let run_at_ms = reader.read_u64()?;
            WalEntry::Requeue {
                id,
                lease_token,
                run_at_ms,
            }
        }
        6 => {
            let id = JobId::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL dead_letter job id must be non-zero"))?;
            let lease_token = match reader.read_u8()? {
                0 => None,
                1 => Some(LeaseToken::new(reader.read_u64()?).ok_or_else(|| {
                    persistence_err("WAL dead_letter lease_token must be non-zero")
                })?),
                other => {
                    return Err(persistence_err(format!(
                        "invalid WAL dead_letter lease_token presence byte {other}"
                    )));
                }
            };
            let last_error = reader.read_string()?;
            WalEntry::DeadLetter {
                id,
                lease_token,
                last_error,
            }
        }
        7 => {
            let id = JobId::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL release_lease job id must be non-zero"))?;
            let lease_token = LeaseToken::new(reader.read_u64()?)
                .ok_or_else(|| persistence_err("WAL release_lease lease_token must be non-zero"))?;
            let run_at_ms = reader.read_u64()?;
            WalEntry::ReleaseLease {
                id,
                lease_token,
                run_at_ms,
            }
        }
        other => {
            return Err(persistence_err(format!("unknown WAL entry tag {other}")));
        }
    };

    if reader.pos != body.len() {
        return Err(persistence_err("unexpected trailing bytes in WAL frame"));
    }
    Ok(SequencedWalEntry { wal_seq, entry })
}

/// إلحاق إطارات WAL المرمّزة مسبقًا بالملف مع `sync_data()` داخل `spawn_blocking`.
/// يعيد الحجم الكلي الجديد لملف WAL بعد الإلحاق.
pub(super) fn append_wal_bytes_blocking(wal_path: &Path, frames: &[u8]) -> Result<u64, StoreError> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(wal_path)
        .map_err(|err| {
            persistence_err(format!(
                "failed opening WAL file {}: {err}",
                wal_path.display()
            ))
        })?;

    let current_len = file
        .metadata()
        .map_err(|err| {
            persistence_err(format!(
                "failed reading WAL metadata {}: {err}",
                wal_path.display()
            ))
        })?
        .len();

    let mut written = 0u64;
    if current_len == 0 {
        file.write_all(WAL_MAGIC).map_err(|err| {
            persistence_err(format!(
                "failed writing WAL magic header {}: {err}",
                wal_path.display()
            ))
        })?;
        written += WAL_MAGIC.len() as u64;
    }

    file.write_all(frames).map_err(|err| {
        persistence_err(format!(
            "failed appending WAL frames to {}: {err}",
            wal_path.display()
        ))
    })?;
    written += frames.len() as u64;

    file.sync_data().map_err(|err| {
        persistence_err(format!(
            "failed syncing WAL file {}: {err}",
            wal_path.display()
        ))
    })?;

    Ok(current_len + written)
}

/// استخراج بيانات نقطة التحقّق مع تحديد السجلات النهائية الزائدة عن سقف الاحتفاظ دون تعديل الذاكرة بعد.
pub(super) fn extract_checkpoint_data(
    inner: &StoreInner,
    max_retained_terminal_jobs: usize,
) -> CheckpointData {
    let excess = inner
        .terminal_order
        .len()
        .saturating_sub(max_retained_terminal_jobs);
    let mut pruned_terminal_ids = Vec::with_capacity(excess);
    let mut pruned_set: HashSet<JobId> = HashSet::with_capacity(excess);
    for &id in inner.terminal_order.iter().take(excess) {
        if let Some(rec) = inner.jobs.get(&id)
            && matches!(
                rec.status,
                JobStatus::Completed | JobStatus::DeadLetter { .. }
            )
            && pruned_set.insert(id)
        {
            pruned_terminal_ids.push(id);
        }
    }

    let jobs = inner
        .jobs
        .values()
        .filter(|rec| !pruned_set.contains(&rec.id))
        .cloned()
        .collect();

    CheckpointData {
        next_id: inner.next_id,
        next_lease_token: inner.next_lease_token,
        checkpoint_wal_seq: inner.wal_seq,
        jobs,
        pruned_terminal_ids,
    }
}

/// ترميز بيانات نقطة التحقّق `DJOB0003` المحمية بـ `CRC32` (تُستدعى خارج قفل `Mutex` داخل `spawn_blocking`).
pub(super) fn encode_checkpoint_data(
    data: &mut CheckpointData,
    now_instant: Instant,
    now_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + data.jobs.len() * 64);
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.extend_from_slice(&data.next_id.get().to_le_bytes());
    out.extend_from_slice(&data.next_lease_token.get().to_le_bytes());
    out.extend_from_slice(&data.checkpoint_wal_seq.to_le_bytes());

    data.jobs.sort_unstable_by_key(|r| r.id);
    out.extend_from_slice(&(data.jobs.len() as u64).to_le_bytes());

    for rec in &data.jobs {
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

#[cfg(test)]
pub(super) fn encode_snapshot(inner: &StoreInner, now_instant: Instant, now_ms: u64) -> Vec<u8> {
    let mut data = extract_checkpoint_data(inner, usize::MAX);
    encode_checkpoint_data(&mut data, now_instant, now_ms)
}

pub(super) fn decode_snapshot(
    bytes: &[u8],
    now_instant: Instant,
    now_ms: u64,
) -> Result<StoreInner, StoreError> {
    if bytes.len() < SNAPSHOT_MAGIC.len() + SNAPSHOT_CHECKSUM_LEN {
        return Err(persistence_err(
            "snapshot too short to contain header and checksum",
        ));
    }

    let (payload, checksum_tail) = bytes.split_at(bytes.len() - SNAPSHOT_CHECKSUM_LEN);
    let checksum_arr: [u8; 4] = checksum_tail
        .try_into()
        .map_err(|_| persistence_err("failed reading snapshot checksum"))?;
    let stored_checksum = u32::from_le_bytes(checksum_arr);
    let computed_checksum = crc32_ieee(payload);
    if stored_checksum != computed_checksum {
        return Err(persistence_err(format!(
            "snapshot checksum mismatch: expected {stored_checksum:#010x}, computed {computed_checksum:#010x}"
        )));
    }

    let mut reader = BinaryReader::new(payload);
    if reader.take(SNAPSHOT_MAGIC.len())? != SNAPSHOT_MAGIC {
        return Err(persistence_err(
            "invalid durable job store snapshot magic header",
        ));
    }

    let next_id = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| persistence_err("snapshot next_id must be non-zero"))?;
    let next_lease_token = NonZeroU64::new(reader.read_u64()?)
        .ok_or_else(|| persistence_err("snapshot next_lease_token must be non-zero"))?;
    let checkpoint_wal_seq = reader.read_u64()?;
    let job_count = usize::try_from(reader.read_u64()?)
        .map_err(|_| persistence_err("job_count exceeds usize"))?;

    let mut inner = StoreInner {
        next_id,
        next_lease_token,
        wal_seq: checkpoint_wal_seq,
        ..Default::default()
    };

    let mut terminal_order = VecDeque::new();

    for _ in 0..job_count {
        let id = JobId::new(reader.read_u64()?)
            .ok_or_else(|| persistence_err("snapshot job id must be non-zero"))?;
        if id.get() >= next_id.get() {
            return Err(persistence_err(format!(
                "snapshot next_id ({next_id}) must exceed job id ({id})"
            )));
        }
        let idempotency_key = reader.read_arc_str()?;
        let payload_str = reader.read_arc_str()?;
        let attempts = reader.read_u32()?;
        let max_attempts = NonZeroU32::new(reader.read_u32()?)
            .ok_or_else(|| persistence_err("snapshot max_attempts must be non-zero"))?;
        let run_at = epoch_ms_to_instant(reader.read_u64()?, now_instant, now_ms);

        let status = match reader.read_u8()? {
            0 => {
                inner.queued_index.insert((run_at, id));
                JobStatus::Queued
            }
            1 => {
                let owner = reader.read_arc_str()?;
                let lease_token = LeaseToken::new(reader.read_u64()?)
                    .ok_or_else(|| persistence_err("snapshot lease_token must be non-zero"))?;
                if lease_token.get() >= next_lease_token.get() {
                    return Err(persistence_err(format!(
                        "snapshot next_lease_token ({next_lease_token}) must exceed lease_token ({lease_token})"
                    )));
                }
                let locked_until = epoch_ms_to_instant(reader.read_u64()?, now_instant, now_ms);
                inner.leased_index.insert((locked_until, id));
                JobStatus::Leased {
                    owner,
                    lease_token,
                    locked_until,
                }
            }
            2 => {
                terminal_order.push_back(id);
                JobStatus::Completed
            }
            3 => {
                terminal_order.push_back(id);
                JobStatus::DeadLetter {
                    last_error: reader.read_string()?,
                }
            }
            tag => {
                return Err(persistence_err(format!(
                    "unknown job status tag {tag} in snapshot"
                )));
            }
        };

        if inner
            .by_idempotency_key
            .insert(Arc::clone(&idempotency_key), id)
            .is_some()
        {
            return Err(persistence_err(format!(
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
            return Err(persistence_err(format!(
                "duplicate job id in snapshot: {id}"
            )));
        }
    }

    if reader.pos != payload.len() {
        return Err(persistence_err("unexpected trailing bytes in snapshot"));
    }

    inner.terminal_order = terminal_order;
    Ok(inner)
}

/// حفظ ذرّي لنقطة التحقّق مع فصل صريح بين فشل ما قبل `rename` وفشل `dir.sync_all` بعدها.
pub(super) fn persist_checkpoint_atomic(
    target: &Path,
    payload: &[u8],
    #[cfg(test)] faults: Option<&FaultInjector>,
) -> Result<(), CheckpointWriteError> {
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
        return Err(CheckpointWriteError::PreRename(persistence_err(format!(
            "failed writing temp checkpoint {}: {err}",
            tmp_path.display()
        ))));
    }

    if let Err(err) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CheckpointWriteError::PreRename(persistence_err(format!(
            "failed atomic rename {} -> {}: {err}",
            tmp_path.display(),
            target.display()
        ))));
    }

    // بعد هذه النقطة أصبح ملف نقطة التحقّق الجديد حيًا على القرص؛
    // أي فشل في `dir.sync_all()` يُبلَّغ كـ `PostRenameDirSync` مع الحفاظ على تطابق الذاكرة.
    #[cfg(test)]
    if let Some(injector) = faults
        && injector.take_post_rename_dir_sync_fault()
    {
        return Err(CheckpointWriteError::PostRenameDirSync(
            StoreError::PostRenameDirSync(format!(
                "simulated parent directory sync failure for {}",
                parent.display()
            )),
        ));
    }

    let dir = File::open(parent).map_err(|err| {
        CheckpointWriteError::PostRenameDirSync(StoreError::PostRenameDirSync(format!(
            "failed opening parent directory {} for fsync: {err}",
            parent.display()
        )))
    })?;
    dir.sync_all().map_err(|err| {
        CheckpointWriteError::PostRenameDirSync(StoreError::PostRenameDirSync(format!(
            "failed fsyncing parent directory {}: {err}",
            parent.display()
        )))
    })?;

    Ok(())
}

/// استرداد الحالة من نقطة التحقّق ثم إعادة تشغيل إطارات WAL الصالحة (`wal_seq > checkpoint_wal_seq`)
/// وبتر أي ذيل ممزَّق (`Torn Tail`) حتميًا على القرص.
pub(super) struct RecoveredStore {
    pub(super) inner: StoreInner,
    pub(super) wal_entries: usize,
    pub(super) wal_bytes: u64,
}

pub(super) fn open_store_blocking(
    checkpoint_path: &Path,
    now_instant: Instant,
    now_ms: u64,
) -> Result<RecoveredStore, StoreError> {
    if let Some(parent) = checkpoint_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            persistence_err(format!(
                "failed creating parent directory {}: {err}",
                parent.display()
            ))
        })?;
    }

    let mut inner = match std::fs::read(checkpoint_path) {
        Ok(bytes) => decode_snapshot(&bytes, now_instant, now_ms)?,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let empty = StoreInner::default();
            let mut data = extract_checkpoint_data(&empty, usize::MAX);
            let bytes = encode_checkpoint_data(&mut data, now_instant, now_ms);
            persist_checkpoint_atomic(
                checkpoint_path,
                &bytes,
                #[cfg(test)]
                None,
            )
            .map_err(|e| match e {
                CheckpointWriteError::PreRename(err)
                | CheckpointWriteError::PostRenameDirSync(err) => err,
            })?;
            empty
        }
        Err(err) => {
            return Err(persistence_err(format!(
                "failed reading checkpoint {}: {err}",
                checkpoint_path.display()
            )));
        }
    };

    let wal_path = wal_path_for(checkpoint_path);
    let wal_bytes = match std::fs::read(&wal_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(RecoveredStore {
                inner,
                wal_entries: 0,
                wal_bytes: 0,
            });
        }
        Err(err) => {
            return Err(persistence_err(format!(
                "failed reading WAL {}: {err}",
                wal_path.display()
            )));
        }
    };

    if wal_bytes.is_empty() {
        return Ok(RecoveredStore {
            inner,
            wal_entries: 0,
            wal_bytes: 0,
        });
    }

    // إذا كان ملف WAL أقصر من الترويسة السحرية فهذا ذيل ممزَّق أثناء الإنشاء: نبتره إلى 0
    if wal_bytes.len() < WAL_MAGIC.len() {
        truncate_wal_file(&wal_path, 0)?;
        return Ok(RecoveredStore {
            inner,
            wal_entries: 0,
            wal_bytes: 0,
        });
    }

    if &wal_bytes[..WAL_MAGIC.len()] != WAL_MAGIC {
        return Err(persistence_err(
            "invalid durable job store WAL magic header",
        ));
    }

    let mut offset = WAL_MAGIC.len();
    let mut replayed_entries = 0usize;
    let mut truncated = false;

    while offset < wal_bytes.len() {
        let remaining = wal_bytes.len() - offset;
        if remaining < WAL_FRAME_LEN_BYTES {
            truncated = true;
            break;
        }
        let len_bytes: [u8; 4] = wal_bytes[offset..offset + WAL_FRAME_LEN_BYTES]
            .try_into()
            .map_err(|_| persistence_err("failed reading WAL frame length"))?;
        let frame_len = u32::from_le_bytes(len_bytes) as usize;
        if frame_len == 0 || frame_len > MAX_WAL_FRAME_LEN {
            truncated = true;
            break;
        }
        let total_frame_bytes = match WAL_FRAME_LEN_BYTES
            .checked_add(frame_len)
            .and_then(|v| v.checked_add(WAL_FRAME_CRC_BYTES))
        {
            Some(total) if total <= remaining => total,
            _ => {
                truncated = true;
                break;
            }
        };

        let frame_end = offset + total_frame_bytes;
        let body_start = offset + WAL_FRAME_LEN_BYTES;
        let body_end = body_start + frame_len;
        let crc_bytes: [u8; 4] = wal_bytes[body_end..frame_end]
            .try_into()
            .map_err(|_| persistence_err("failed reading WAL frame crc32"))?;
        let stored_crc = u32::from_le_bytes(crc_bytes);
        let computed_crc = crc32_ieee(&wal_bytes[offset..body_end]);
        if stored_crc != computed_crc {
            truncated = true;
            break;
        }

        let sequenced = decode_wal_body(&wal_bytes[body_start..body_end])?;
        if sequenced.wal_seq > inner.wal_seq {
            inner.apply_wal_entry(&sequenced.entry, None, now_instant, now_ms)?;
            inner.wal_seq = sequenced.wal_seq;
            replayed_entries += 1;
        }
        offset = frame_end;
    }

    if truncated {
        truncate_wal_file(&wal_path, offset as u64)?;
    }

    Ok(RecoveredStore {
        inner,
        wal_entries: replayed_entries,
        wal_bytes: offset as u64,
    })
}

fn truncate_wal_file(wal_path: &Path, valid_len: u64) -> Result<(), StoreError> {
    let file = OpenOptions::new()
        .write(true)
        .open(wal_path)
        .map_err(|err| {
            persistence_err(format!(
                "failed opening WAL {} for torn-tail truncation: {err}",
                wal_path.display()
            ))
        })?;
    file.set_len(valid_len).map_err(|err| {
        persistence_err(format!(
            "failed truncating torn WAL tail {} to {valid_len} bytes: {err}",
            wal_path.display()
        ))
    })?;
    file.sync_data().map_err(|err| {
        persistence_err(format!(
            "failed syncing truncated WAL {}: {err}",
            wal_path.display()
        ))
    })?;
    Ok(())
}

/// حذف ملف WAL القديم بعد نجاح ضغط نقطة التحقّق الجديدة ومزامنة المجلد الأب.
pub(super) fn remove_wal_after_checkpoint(wal_path: &Path) {
    if std::fs::remove_file(wal_path).is_ok()
        && let Some(parent) = wal_path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}
