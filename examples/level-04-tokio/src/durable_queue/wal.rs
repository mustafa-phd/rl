//! طبقة سجل الكتابة المسبقة (`Append-Only WAL`):
//! - دُفعة `WalBatch` على المكدّس أولًا (`Single`/`Many`) لتفادي تخصيص `Vec` على المسارات الفردية.
//! - ترميز الإطارات في مخزن `out` واحد مع حجز 4 بايت للطول وتعديله موضعيًا وإلحاق `CRC32` (IEEE).
//! - مزامنة المجلد الأب (`dir.sync_all()`) عند إنشاء ملف `.wal` جديد (`current_len == 0`) لضمان ديمومة POSIX.

use super::types::{JobId, LeaseToken, StoreError};
pub(super) use checksum_primitives::crc32_ieee;
#[cfg(test)]
use std::cell::Cell;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

pub(super) const WAL_MAGIC: &[u8; 8] = b"DJWL0001";
const WAL_ENTRY_VERSION: u8 = 1;
pub(super) const WAL_FRAME_LEN_BYTES: usize = 4;
pub(super) const WAL_FRAME_CRC_BYTES: usize = 4;
pub(super) const MAX_WAL_FRAME_LEN: usize = 16 * 1024 * 1024;

#[cfg(test)]
thread_local! {
    static WAL_PARENT_DIR_SYNC_COUNT: Cell<usize> = const { Cell::new(0) };
    static WAL_REMOVE_PARENT_DIR_SYNC_COUNT: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
pub(super) fn wal_parent_dir_sync_count() -> usize {
    WAL_PARENT_DIR_SYNC_COUNT.with(Cell::get)
}

#[cfg(test)]
pub(super) fn wal_remove_parent_dir_sync_count() -> usize {
    WAL_REMOVE_PARENT_DIR_SYNC_COUNT.with(Cell::get)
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
        last_error: Arc<str>,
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

/// دُفعة WAL مكدّسية أولًا (`Stack-First`): تتجنّب تخصيص `Vec` على الكومة في كل العمليات الفردية
/// (`enqueue`، `transition_leased`، و`claim_next` دون عقود منتهية إلى DLQ).
pub(super) enum WalBatch {
    Single((SequencedWalEntry, Option<Instant>)),
    Many(Vec<(SequencedWalEntry, Option<Instant>)>),
}

impl WalBatch {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Many(entries) => entries.len(),
        }
    }

    pub(super) fn as_slice(&self) -> &[(SequencedWalEntry, Option<Instant>)] {
        match self {
            Self::Single(entry) => std::slice::from_ref(entry),
            Self::Many(entries) => entries.as_slice(),
        }
    }
}

pub(super) fn wal_path_for(checkpoint_path: &Path) -> PathBuf {
    let mut os: OsString = checkpoint_path.as_os_str().to_os_string();
    os.push(".wal");
    PathBuf::from(os)
}

pub(super) fn parent_dir_or_current(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// أقصى أفق مستقبلي مسموح به عند استرداد طابع زمني محفوظ (100 عام بالملي-ثانية) لمنع قبول قيم تالفة مثل `u64::MAX`.
pub(super) const MAX_RECOVERY_HORIZON_MS: u64 = 100 * 365 * 24 * 60 * 60 * 1_000;

/// تحويل طابع [`SystemTime`] إلى ملّي-ثانية منذ `UNIX_EPOCH` بفشل مغلق ([`StoreError::ClockUnavailable`])
/// عند تراجع الساعة إلى ما قبل 1970 أو تجاوز سعة `u64`.
pub(super) fn system_time_to_epoch_ms(time: SystemTime) -> Result<u64, StoreError> {
    let millis = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::ClockUnavailable)?
        .as_millis();
    u64::try_from(millis).map_err(|_| StoreError::ClockUnavailable)
}

/// قراءة الساعة الجدارية الحالية بالملي-ثانية منذ `UNIX_EPOCH` بفشل مغلق دون إسقاط أخطاء الساعة إلى `0`.
pub(super) fn try_now_epoch_ms() -> Result<u64, StoreError> {
    system_time_to_epoch_ms(SystemTime::now())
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

/// تحويل طابع زمني محفوظ بالملي-ثانية إلى [`Instant`] رتيب باستخدام `checked_add` وأفق استرداد محدود،
/// مع رفض الفيضان أو القيم المستقبلية التالفة (مثل `u64::MAX`) عبر [`StoreError::Persistence`] دون `panic!`.
pub(super) fn try_epoch_ms_to_instant(
    target_ms: u64,
    now_instant: Instant,
    now_ms: u64,
) -> Result<Instant, StoreError> {
    if target_ms <= now_ms {
        return Ok(now_instant);
    }
    let delta_ms = target_ms - now_ms;
    if delta_ms > MAX_RECOVERY_HORIZON_MS {
        return Err(persistence_err(format!(
            "persisted timestamp delta ({delta_ms} ms) exceeds maximum recovery horizon ({MAX_RECOVERY_HORIZON_MS} ms)"
        )));
    }
    now_instant
        .checked_add(Duration::from_millis(delta_ms))
        .ok_or_else(|| {
            persistence_err(format!(
                "persisted timestamp delta ({delta_ms} ms) overflows monotonic Instant"
            ))
        })
}

pub(super) fn push_len_prefixed_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

pub(super) fn persistence_err(msg: impl Into<String>) -> StoreError {
    StoreError::Persistence(msg.into())
}

pub(super) struct BinaryReader<'a> {
    bytes: &'a [u8],
    pub(super) pos: usize,
}

impl<'a> BinaryReader<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(super) fn take(&mut self, len: usize) -> Result<&'a [u8], StoreError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| persistence_err("binary payload length overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| persistence_err("unexpected EOF while decoding payload"))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        self.take(N)?
            .try_into()
            .map_err(|_| persistence_err(format!("failed decoding {N}-byte integer")))
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.read_array::<1>()?[0])
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, StoreError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    pub(super) fn read_u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_str_slice(&mut self) -> Result<&'a str, StoreError> {
        let len = usize::try_from(self.read_u64()?)
            .map_err(|_| persistence_err("string length exceeds usize"))?;
        let slice = self.take(len)?;
        std::str::from_utf8(slice)
            .map_err(|err| persistence_err(format!("invalid UTF-8 in durable store: {err}")))
    }

    pub(super) fn read_arc_str(&mut self) -> Result<Arc<str>, StoreError> {
        Ok(Arc::from(self.read_str_slice()?))
    }

    pub(super) fn read_nonzero_u32(&mut self, ctx: &str) -> Result<NonZeroU32, StoreError> {
        NonZeroU32::new(self.read_u32()?)
            .ok_or_else(|| persistence_err(format!("{ctx} must be non-zero")))
    }

    pub(super) fn read_nonzero_u64(&mut self, ctx: &str) -> Result<NonZeroU64, StoreError> {
        NonZeroU64::new(self.read_u64()?)
            .ok_or_else(|| persistence_err(format!("{ctx} must be non-zero")))
    }

    pub(super) fn read_job_id(&mut self, ctx: &str) -> Result<JobId, StoreError> {
        JobId::new(self.read_u64()?)
            .ok_or_else(|| persistence_err(format!("{ctx} job id must be non-zero")))
    }

    pub(super) fn read_lease_token(&mut self, ctx: &str) -> Result<LeaseToken, StoreError> {
        LeaseToken::new(self.read_u64()?)
            .ok_or_else(|| persistence_err(format!("{ctx} lease_token must be non-zero")))
    }
}

/// ترميز قائمة سجلات WAL في مخزن `out` ثنائي واحد مؤطَّر بـ `[len: u32][body][crc32: u32]`:
/// يحجز 4 بايت لخانة الطول، يرمّز الجسم مباشرةً داخل `out` دون `Vec` وسيط، يُحدّث الطول موضعيًا،
/// ثم يُلحق `CRC32` على كامل `[len][body]` مع توافق سلكي مطابق بايتًا ببايت.
pub(super) fn encode_wal_frames<'a>(
    entries: impl IntoIterator<Item = &'a SequencedWalEntry>,
) -> Result<Vec<u8>, StoreError> {
    let iter = entries.into_iter();
    let mut out = Vec::with_capacity(iter.size_hint().0.saturating_mul(64));
    for sequenced in iter {
        let frame_start = out.len();
        out.extend_from_slice(&[0u8; WAL_FRAME_LEN_BYTES]);
        let body_start = out.len();

        out.push(WAL_ENTRY_VERSION);
        out.extend_from_slice(&sequenced.wal_seq.to_le_bytes());
        match &sequenced.entry {
            WalEntry::Enqueue {
                id,
                idempotency_key,
                payload,
                max_attempts,
                run_at_ms,
            } => {
                out.push(1);
                out.extend_from_slice(&id.get().to_le_bytes());
                push_len_prefixed_str(&mut out, idempotency_key.as_ref());
                push_len_prefixed_str(&mut out, payload.as_ref());
                out.extend_from_slice(&max_attempts.get().to_le_bytes());
                out.extend_from_slice(&run_at_ms.to_le_bytes());
            }
            WalEntry::Claim {
                id,
                owner,
                lease_token,
                locked_until_ms,
                attempts,
            } => {
                out.push(2);
                out.extend_from_slice(&id.get().to_le_bytes());
                push_len_prefixed_str(&mut out, owner.as_ref());
                out.extend_from_slice(&lease_token.get().to_le_bytes());
                out.extend_from_slice(&locked_until_ms.to_le_bytes());
                out.extend_from_slice(&attempts.to_le_bytes());
            }
            WalEntry::RenewLease {
                id,
                lease_token,
                locked_until_ms,
            } => {
                out.push(3);
                out.extend_from_slice(&id.get().to_le_bytes());
                out.extend_from_slice(&lease_token.get().to_le_bytes());
                out.extend_from_slice(&locked_until_ms.to_le_bytes());
            }
            WalEntry::AckCompleted { id, lease_token } => {
                out.push(4);
                out.extend_from_slice(&id.get().to_le_bytes());
                out.extend_from_slice(&lease_token.get().to_le_bytes());
            }
            WalEntry::Requeue {
                id,
                lease_token,
                run_at_ms,
            } => {
                out.push(5);
                out.extend_from_slice(&id.get().to_le_bytes());
                out.extend_from_slice(&lease_token.get().to_le_bytes());
                out.extend_from_slice(&run_at_ms.to_le_bytes());
            }
            WalEntry::DeadLetter {
                id,
                lease_token,
                last_error,
            } => {
                out.push(6);
                out.extend_from_slice(&id.get().to_le_bytes());
                match lease_token {
                    Some(tok) => {
                        out.push(1);
                        out.extend_from_slice(&tok.get().to_le_bytes());
                    }
                    None => out.push(0),
                }
                push_len_prefixed_str(&mut out, last_error.as_ref());
            }
            WalEntry::ReleaseLease {
                id,
                lease_token,
                run_at_ms,
            } => {
                out.push(7);
                out.extend_from_slice(&id.get().to_le_bytes());
                out.extend_from_slice(&lease_token.get().to_le_bytes());
                out.extend_from_slice(&run_at_ms.to_le_bytes());
            }
        }

        let body_len = out.len() - body_start;
        if body_len > MAX_WAL_FRAME_LEN {
            return Err(persistence_err("WAL frame exceeds maximum allowed size"));
        }
        let frame_len =
            u32::try_from(body_len).map_err(|_| persistence_err("WAL frame length exceeds u32"))?;
        let header_dst = out
            .get_mut(frame_start..body_start)
            .ok_or_else(|| persistence_err("WAL frame header range out of bounds"))?;
        header_dst.copy_from_slice(&frame_len.to_le_bytes());
        let frame_slice = out
            .get(frame_start..)
            .ok_or_else(|| persistence_err("WAL frame slice out of bounds"))?;
        let crc = crc32_ieee(frame_slice);
        out.extend_from_slice(&crc.to_le_bytes());
    }
    Ok(out)
}

pub(super) fn decode_wal_body(body: &[u8]) -> Result<SequencedWalEntry, StoreError> {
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
        1 => WalEntry::Enqueue {
            id: reader.read_job_id("WAL enqueue")?,
            idempotency_key: reader.read_arc_str()?,
            payload: reader.read_arc_str()?,
            max_attempts: reader.read_nonzero_u32("WAL enqueue max_attempts")?,
            run_at_ms: reader.read_u64()?,
        },
        2 => WalEntry::Claim {
            id: reader.read_job_id("WAL claim")?,
            owner: reader.read_arc_str()?,
            lease_token: reader.read_lease_token("WAL claim")?,
            locked_until_ms: reader.read_u64()?,
            attempts: reader.read_u32()?,
        },
        3 => WalEntry::RenewLease {
            id: reader.read_job_id("WAL renew")?,
            lease_token: reader.read_lease_token("WAL renew")?,
            locked_until_ms: reader.read_u64()?,
        },
        4 => WalEntry::AckCompleted {
            id: reader.read_job_id("WAL ack")?,
            lease_token: reader.read_lease_token("WAL ack")?,
        },
        5 => WalEntry::Requeue {
            id: reader.read_job_id("WAL requeue")?,
            lease_token: reader.read_lease_token("WAL requeue")?,
            run_at_ms: reader.read_u64()?,
        },
        6 => {
            let id = reader.read_job_id("WAL dead_letter")?;
            let lease_token = match reader.read_u8()? {
                0 => None,
                1 => Some(reader.read_lease_token("WAL dead_letter")?),
                other => {
                    return Err(persistence_err(format!(
                        "invalid WAL dead_letter lease_token presence byte {other}"
                    )));
                }
            };
            let last_error = reader.read_arc_str()?;
            WalEntry::DeadLetter {
                id,
                lease_token,
                last_error,
            }
        }
        7 => WalEntry::ReleaseLease {
            id: reader.read_job_id("WAL release_lease")?,
            lease_token: reader.read_lease_token("WAL release_lease")?,
            run_at_ms: reader.read_u64()?,
        },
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
/// عند إنشاء ملف `.wal` جديد (`current_len == 0`)، يُزامِن المجلد الأب (`dir.sync_all()`) لضمان
/// ديمومة مدخل الدليل على أنظمة POSIX بعد انقطاع الطاقة.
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

    if current_len == 0 {
        let parent = parent_dir_or_current(wal_path);
        let dir = File::open(parent).map_err(|err| {
            persistence_err(format!(
                "failed opening parent directory {} for new WAL fsync: {err}",
                parent.display()
            ))
        })?;
        dir.sync_all().map_err(|err| {
            persistence_err(format!(
                "failed fsyncing parent directory {} for new WAL: {err}",
                parent.display()
            ))
        })?;
        #[cfg(test)]
        WAL_PARENT_DIR_SYNC_COUNT.with(|count| count.set(count.get() + 1));
    }

    Ok(current_len + written)
}

pub(super) fn truncate_wal_file(wal_path: &Path, valid_len: u64) -> Result<(), StoreError> {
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
        && let Ok(dir) = File::open(parent_dir_or_current(wal_path))
    {
        let _ = dir.sync_all();
        #[cfg(test)]
        WAL_REMOVE_PARENT_DIR_SYNC_COUNT.with(|count| count.set(count.get() + 1));
    }
}
