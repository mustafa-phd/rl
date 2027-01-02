//! استرداد نقطة التحقّق وإعادة تشغيل سجل الكتابة المسبقة (`WAL`) مع بتر الذيل الممزّق (`Torn Tail`).

use super::super::state::StoreInner;
use super::super::types::{AdmissionLimits, JobStatus, StoreError};
use super::super::wal::{
    MAX_WAL_FRAME_LEN, WAL_FRAME_CRC_BYTES, WAL_FRAME_LEN_BYTES, WAL_MAGIC, crc32_ieee,
    decode_wal_body, persistence_err, truncate_wal_file, wal_path_for,
};
use super::{
    CheckpointScratch, CheckpointWriteError, MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_JOBS, MAX_WAL_BYTES,
    RecoveredStore, decode_snapshot_with_limits, encode_checkpoint_data_into,
    extract_checkpoint_data_into, persist_checkpoint_atomic,
};
use bounded_io_primitives::read_to_end_bounded;
use std::fs::File;
use std::io::{BufReader, ErrorKind, Read};
use std::path::Path;
use tokio::time::Instant;

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(tail) = buf.get_mut(filled..) else {
            break;
        };
        match reader.read(tail) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

pub(in super::super) fn open_store_blocking(
    checkpoint_path: &Path,
    now_instant: Instant,
    now_ms: u64,
) -> Result<RecoveredStore, StoreError> {
    open_store_blocking_with_limits(
        checkpoint_path,
        now_instant,
        now_ms,
        MAX_SNAPSHOT_BYTES,
        MAX_SNAPSHOT_JOBS,
        MAX_WAL_BYTES,
    )
}

enum WalFrameStep {
    Eof,
    Truncated,
    Frame {
        body_range: std::ops::Range<usize>,
        frame_end: u64,
    },
}

fn load_or_init_checkpoint(
    checkpoint_path: &Path,
    now_instant: Instant,
    now_ms: u64,
    max_snapshot_bytes: usize,
    max_snapshot_jobs: usize,
) -> Result<StoreInner, StoreError> {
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

    match File::open(checkpoint_path) {
        Ok(file) => {
            let bytes = read_to_end_bounded(file, max_snapshot_bytes).map_err(|err| {
                persistence_err(format!(
                    "failed reading checkpoint {}: {err}",
                    checkpoint_path.display()
                ))
            })?;
            decode_snapshot_with_limits(
                &bytes,
                now_instant,
                now_ms,
                max_snapshot_bytes,
                max_snapshot_jobs,
            )
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let empty = StoreInner::default();
            let mut scratch = CheckpointScratch::default();
            let header = extract_checkpoint_data_into(&empty, usize::MAX, &mut scratch);
            encode_checkpoint_data_into(header, &mut scratch, now_instant, now_ms);
            persist_checkpoint_atomic(
                checkpoint_path,
                &scratch.encoded,
                #[cfg(test)]
                None,
            )
            .map_err(|e| match e {
                CheckpointWriteError::PreRename(err)
                | CheckpointWriteError::PostRenameDirSync(err) => err,
            })?;
            Ok(empty)
        }
        Err(err) => Err(persistence_err(format!(
            "failed opening checkpoint {}: {err}",
            checkpoint_path.display()
        ))),
    }
}

fn has_trailing_bytes<R: Read>(reader: &mut R, wal_path: &Path) -> Result<bool, StoreError> {
    let mut probe = [0u8; 1];
    let read = read_exact_or_eof(reader, &mut probe).map_err(|err| {
        persistence_err(format!(
            "failed probing trailing WAL bytes in {}: {err}",
            wal_path.display()
        ))
    })?;
    Ok(read > 0)
}

fn read_wal_frame<R: Read>(
    reader: &mut R,
    wal_path: &Path,
    offset: u64,
    max_wal_bytes: u64,
    frame_buf: &mut Vec<u8>,
) -> Result<WalFrameStep, StoreError> {
    let mut len_bytes = [0u8; WAL_FRAME_LEN_BYTES];
    let len_read = read_exact_or_eof(reader, &mut len_bytes).map_err(|err| {
        persistence_err(format!(
            "failed reading WAL frame length from {}: {err}",
            wal_path.display()
        ))
    })?;
    if len_read == 0 {
        return Ok(WalFrameStep::Eof);
    }
    let Some(bytes_after_len) = offset.checked_add(len_read as u64) else {
        return Err(persistence_err(format!(
            "WAL {} offset overflow exceeding maximum allowed size ({max_wal_bytes} bytes)",
            wal_path.display()
        )));
    };
    if bytes_after_len > max_wal_bytes {
        return Err(persistence_err(format!(
            "WAL {} exceeds maximum allowed size ({max_wal_bytes} bytes)",
            wal_path.display()
        )));
    }
    if len_read < WAL_FRAME_LEN_BYTES {
        return Ok(WalFrameStep::Truncated);
    }

    let frame_len = u32::from_le_bytes(len_bytes) as usize;
    if frame_len == 0 {
        if has_trailing_bytes(reader, wal_path)? {
            return Err(persistence_err(format!(
                "corrupt zero-length WAL frame at offset {offset} in {} (trailing bytes follow)",
                wal_path.display()
            )));
        }
        return Ok(WalFrameStep::Truncated);
    }
    if frame_len > MAX_WAL_FRAME_LEN {
        return Ok(WalFrameStep::Truncated);
    }
    let Some(rest_expected) = frame_len.checked_add(WAL_FRAME_CRC_BYTES) else {
        return Ok(WalFrameStep::Truncated);
    };
    let Some(total_frame_bytes) = WAL_FRAME_LEN_BYTES.checked_add(rest_expected) else {
        return Ok(WalFrameStep::Truncated);
    };
    let Some(frame_end) = offset.checked_add(total_frame_bytes as u64) else {
        return Err(persistence_err(format!(
            "WAL {} offset overflow exceeding maximum allowed size ({max_wal_bytes} bytes)",
            wal_path.display()
        )));
    };

    let remaining_budget = max_wal_bytes.saturating_sub(bytes_after_len);
    let read_cap = (rest_expected as u64).min(remaining_budget.saturating_add(1));

    frame_buf.clear();
    frame_buf.extend_from_slice(&len_bytes);
    let rest_read = reader
        .take(read_cap)
        .read_to_end(frame_buf)
        .map_err(|err| {
            persistence_err(format!(
                "failed reading WAL frame from {}: {err}",
                wal_path.display()
            ))
        })?;
    if (rest_read as u64) > remaining_budget {
        return Err(persistence_err(format!(
            "WAL {} exceeds maximum allowed size ({max_wal_bytes} bytes)",
            wal_path.display()
        )));
    }
    if rest_read < rest_expected {
        return Ok(WalFrameStep::Truncated);
    }

    let body_start = WAL_FRAME_LEN_BYTES;
    let body_end = body_start + frame_len;
    let crc_bytes: [u8; 4] = frame_buf
        .get(body_end..body_end + WAL_FRAME_CRC_BYTES)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| persistence_err("failed reading WAL frame crc32"))?;
    let stored_crc = u32::from_le_bytes(crc_bytes);
    let computed_crc = crc32_ieee(frame_buf.get(..body_end).unwrap_or_default());
    if stored_crc != computed_crc {
        if has_trailing_bytes(reader, wal_path)? {
            return Err(persistence_err(format!(
                "mid-WAL CRC mismatch at offset {offset} in {} (trailing bytes follow corrupted frame)",
                wal_path.display()
            )));
        }
        return Ok(WalFrameStep::Truncated);
    }

    Ok(WalFrameStep::Frame {
        body_range: body_start..body_end,
        frame_end,
    })
}

fn replay_wal_file(
    wal_path: &Path,
    inner: &mut StoreInner,
    now_instant: Instant,
    now_ms: u64,
    max_wal_bytes: u64,
) -> Result<(usize, u64), StoreError> {
    let wal_file = match File::open(wal_path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => {
            return Err(persistence_err(format!(
                "failed opening WAL {}: {err}",
                wal_path.display()
            )));
        }
    };

    // فحص سريع لحجم البيانات الوصفية، متبوعًا بإنفاذ تدفّقي صارم على البايتات المقروءة فعلًا
    // حتى لا نعتمد على `metadata().len()` وحده عند تغيّر الملف أثناء القراءة.
    if wal_file
        .metadata()
        .is_ok_and(|meta| meta.len() > max_wal_bytes)
    {
        return Err(persistence_err(format!(
            "WAL {} exceeds maximum allowed size ({max_wal_bytes} bytes)",
            wal_path.display()
        )));
    }

    let mut reader = BufReader::new(wal_file);
    let mut magic_buf = [0u8; WAL_MAGIC.len()];
    let magic_read = read_exact_or_eof(&mut reader, &mut magic_buf).map_err(|err| {
        persistence_err(format!(
            "failed reading WAL header {}: {err}",
            wal_path.display()
        ))
    })?;

    if magic_read == 0 {
        return Ok((0, 0));
    }
    if (magic_read as u64) > max_wal_bytes {
        return Err(persistence_err(format!(
            "WAL {} exceeds maximum allowed size ({max_wal_bytes} bytes)",
            wal_path.display()
        )));
    }
    if magic_read < WAL_MAGIC.len() {
        drop(reader);
        truncate_wal_file(wal_path, 0)?;
        return Ok((0, 0));
    }
    if &magic_buf != WAL_MAGIC {
        return Err(persistence_err(
            "invalid durable job store WAL magic header",
        ));
    }

    let mut offset = WAL_MAGIC.len() as u64;
    let mut replayed_entries = 0usize;
    let mut truncated = false;
    let mut frame_buf = Vec::new();

    loop {
        match read_wal_frame(&mut reader, wal_path, offset, max_wal_bytes, &mut frame_buf)? {
            WalFrameStep::Eof => break,
            WalFrameStep::Truncated => {
                truncated = true;
                break;
            }
            WalFrameStep::Frame {
                body_range,
                frame_end,
            } => {
                let body = frame_buf
                    .get(body_range)
                    .ok_or_else(|| persistence_err("WAL frame body range out of bounds"))?;
                let sequenced = decode_wal_body(body)?;
                if sequenced.wal_seq > inner.wal_seq.current() {
                    inner.apply_wal_entry(sequenced.entry, None, now_instant, now_ms)?;
                    inner.wal_seq.advance_past(sequenced.wal_seq);
                    replayed_entries += 1;
                }
                offset = frame_end;
            }
        }
    }

    drop(reader);
    if truncated {
        truncate_wal_file(wal_path, offset)?;
    }

    Ok((replayed_entries, offset))
}

pub(in super::super) fn open_store_blocking_with_limits(
    checkpoint_path: &Path,
    now_instant: Instant,
    now_ms: u64,
    max_snapshot_bytes: usize,
    max_snapshot_jobs: usize,
    max_wal_bytes: u64,
) -> Result<RecoveredStore, StoreError> {
    let mut inner = load_or_init_checkpoint(
        checkpoint_path,
        now_instant,
        now_ms,
        max_snapshot_bytes,
        max_snapshot_jobs,
    )?;
    let wal_path = wal_path_for(checkpoint_path);
    let (wal_entries, wal_bytes) =
        replay_wal_file(&wal_path, &mut inner, now_instant, now_ms, max_wal_bytes)?;

    let active_live_bytes = inner
        .jobs
        .values()
        .filter(|rec| matches!(rec.status, JobStatus::Queued | JobStatus::Leased { .. }))
        .fold(0usize, |acc, rec| {
            acc.saturating_add(AdmissionLimits::serialized_enqueue_bytes(
                rec.idempotency_key.len(),
                rec.payload.len(),
            ))
        });

    Ok(RecoveredStore {
        inner,
        wal_entries,
        wal_bytes,
        active_live_bytes,
    })
}
