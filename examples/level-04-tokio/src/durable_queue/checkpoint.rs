//! ضغط نقاط التحقّق الذرّية (`DJOB0003`)، استرداد الانهيار مع بتر الذيل الممزّق (`Torn Tail`)،
//! وفصل أخطاء ما قبل `rename` عن فشل `dir.sync_all` بعدها مع حفظ `wal_bytes` طالما بقي `.wal` على القرص.

use super::state::StoreInner;
use super::types::{CompactionHealth, CompactionPolicy, JobId, JobRecord, JobStatus, StoreError};
use super::wal::{
    BinaryReader, crc32_ieee, instant_to_epoch_ms, parent_dir_or_current, persistence_err,
    push_len_prefixed_str, remove_wal_after_checkpoint, try_epoch_ms_to_instant, try_now_epoch_ms,
};
use std::collections::{HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use tokio::time::Instant;

pub(super) const SNAPSHOT_MAGIC: &[u8; 8] = b"DJOB0003";
pub(super) const SNAPSHOT_CHECKSUM_LEN: usize = 4;
/// الترويسة الثابتة + ذيل `CRC32` في ملف نقطة التحقّق (44 بايت).
pub(super) const SNAPSHOT_HEADER_OVERHEAD_BYTES: usize = 44;
/// البايتات الثابتة لكل سجل مهمة في نقطة التحقّق قبل المفتاح والحمولة (41 بايت).
pub(super) const SNAPSHOT_JOB_FIXED_OVERHEAD_BYTES: usize = 41;
/// الحد الأقصى لحجم ملف نقطة التحقّق عند الاسترداد (64 MiB).
pub(super) const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
/// الحد الأقصى لعدد المهام داخل نقطة تحقّق واحدة.
pub(super) const MAX_SNAPSHOT_JOBS: usize = 1_000_000;
/// الحد الأقصى لحجم ملف سجل الكتابة المسبقة (`WAL`) عند الاسترداد (128 MiB).
pub(super) const MAX_WAL_BYTES: u64 = 128 * 1024 * 1024;

pub(super) static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

const MIN_JOBS_SCRATCH_CAP: usize = 64;
const MIN_PRUNED_SCRATCH_CAP: usize = 64;
const MIN_ENCODED_SCRATCH_CAP: usize = 4 * 1024;

mod replay;
pub(super) use replay::open_store_blocking;
#[cfg(test)]
pub(super) use replay::open_store_blocking_with_limits;

const SCRATCH_SHRINK_MULTIPLIER: usize = 4;
const SCRATCH_SHRINK_TARGET_MULTIPLIER: usize = 2;

/// مخازن مؤقتة قابلة لإعادة الاستخدام عبر عمليات ضغط نقاط التحقّق (`Checkpoint Compaction`)
/// مملوكة حصريًا لـ [`DiskCommitState`] المسلسَل بقفل `commit_lock` لتفادي أي تخصيص كومة
/// داخل قفل `std::sync::Mutex<StoreInner>` في الحالة المستقرة.
#[derive(Default)]
pub(super) struct CheckpointScratch {
    pub(super) jobs: Vec<JobRecord>,
    pub(super) pruned_terminal_ids: Vec<JobId>,
    pub(super) pruned_set: HashSet<JobId>,
    pub(super) encoded: Vec<u8>,
}

impl CheckpointScratch {
    /// تنظيف المراجع المحتجزة وتقليص المخازن المتضخّمة خارج قفل `inner_arc.lock()` بعد انحسار الذروة.
    pub(super) fn finish_compaction(&mut self) {
        let jobs_len = self.jobs.len();
        let pruned_len = self.pruned_terminal_ids.len();
        let encoded_len = self.encoded.len();

        self.jobs.clear();
        self.pruned_terminal_ids.clear();
        self.pruned_set.clear();
        self.encoded.clear();

        shrink_vec_if_oversized(&mut self.jobs, jobs_len, MIN_JOBS_SCRATCH_CAP);
        shrink_vec_if_oversized(
            &mut self.pruned_terminal_ids,
            pruned_len,
            MIN_PRUNED_SCRATCH_CAP,
        );
        shrink_hashset_if_oversized(&mut self.pruned_set, pruned_len, MIN_PRUNED_SCRATCH_CAP);
        shrink_vec_if_oversized(&mut self.encoded, encoded_len, MIN_ENCODED_SCRATCH_CAP);
    }
}

fn shrink_vec_if_oversized<T>(buf: &mut Vec<T>, working_set: usize, floor: usize) {
    let base = working_set.max(floor);
    let threshold = base.saturating_mul(SCRATCH_SHRINK_MULTIPLIER);
    if buf.capacity() > threshold {
        buf.shrink_to(base.saturating_mul(SCRATCH_SHRINK_TARGET_MULTIPLIER));
    }
}

fn shrink_hashset_if_oversized<T: Eq + std::hash::Hash>(
    set: &mut HashSet<T>,
    working_set: usize,
    floor: usize,
) {
    let base = working_set.max(floor);
    let threshold = base.saturating_mul(SCRATCH_SHRINK_MULTIPLIER);
    if set.capacity() > threshold {
        set.shrink_to(base.saturating_mul(SCRATCH_SHRINK_TARGET_MULTIPLIER));
    }
}

#[derive(Default)]
pub(super) struct DiskCommitState {
    pub(super) wal_entries: usize,
    pub(super) wal_bytes: u64,
    pub(super) scratch: CheckpointScratch,
    pub(super) compaction_health: CompactionHealth,
}

/// ترويسة بيانات لقطة نقطة التحقّق المستخرَجة تحت قفل `std::sync::Mutex` لترميزها خارجه.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CheckpointHeader {
    pub(super) next_id: NonZeroU64,
    pub(super) next_lease_token: NonZeroU64,
    pub(super) checkpoint_wal_seq: u64,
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

/// استخراج بيانات نقطة التحقّق مباشرةً داخل مخازن [`CheckpointScratch`] القابلة لإعادة الاستخدام
/// مع تخطّي `pruned_set` بالكامل عند `excess == 0` وحجز السعة الدقيقة عند `excess > 0`.
pub(super) fn extract_checkpoint_data_into(
    inner: &StoreInner,
    max_retained_terminal_jobs: usize,
    scratch: &mut CheckpointScratch,
) -> CheckpointHeader {
    scratch.jobs.clear();
    scratch.pruned_terminal_ids.clear();
    scratch.pruned_set.clear();

    let excess = inner
        .terminal_order
        .len()
        .saturating_sub(max_retained_terminal_jobs);

    if excess == 0 {
        let total_jobs = inner.jobs.len();
        if scratch.jobs.capacity() < total_jobs {
            scratch.jobs.reserve_exact(total_jobs);
        }
        scratch.jobs.extend(inner.jobs.values().cloned());
    } else {
        if scratch.pruned_terminal_ids.capacity() < excess {
            scratch.pruned_terminal_ids.reserve_exact(excess);
        }
        if scratch.pruned_set.capacity() < excess {
            scratch.pruned_set.reserve(excess);
        }
        for &id in inner.terminal_order.iter().take(excess) {
            if let Some(rec) = inner.jobs.get(&id)
                && matches!(
                    rec.status,
                    JobStatus::Completed | JobStatus::DeadLetter { .. }
                )
                && scratch.pruned_set.insert(id)
            {
                scratch.pruned_terminal_ids.push(id);
            }
        }

        let retained_jobs = inner.jobs.len().saturating_sub(scratch.pruned_set.len());
        if scratch.jobs.capacity() < retained_jobs {
            scratch.jobs.reserve_exact(retained_jobs);
        }
        scratch.jobs.extend(
            inner
                .jobs
                .values()
                .filter(|rec| !scratch.pruned_set.contains(&rec.id))
                .cloned(),
        );
    }

    CheckpointHeader {
        next_id: inner.next_id,
        next_lease_token: inner.next_lease_token,
        checkpoint_wal_seq: inner.wal_seq.current(),
    }
}

/// حساب السعة الأولية لمخزن ترميز نقطة التحقّق بحساب مشبَّع آمن من الفيضان.
pub(super) const fn checkpoint_encode_capacity(job_count: usize) -> usize {
    64usize.saturating_add(job_count.saturating_mul(64))
}

/// ترميز بيانات نقطة التحقّق `DJOB0003` المحمية بـ `CRC32` مباشرةً داخل `scratch.encoded`
/// (تُستدعى خارج قفل `Mutex` داخل `spawn_blocking`).
pub(super) fn encode_checkpoint_data_into(
    header: CheckpointHeader,
    scratch: &mut CheckpointScratch,
    now_instant: Instant,
    now_ms: u64,
) {
    let out = &mut scratch.encoded;
    let jobs = &mut scratch.jobs;

    out.clear();
    let required_cap = checkpoint_encode_capacity(jobs.len());
    if out.capacity() < required_cap {
        out.reserve(required_cap);
    }
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.extend_from_slice(&header.next_id.get().to_le_bytes());
    out.extend_from_slice(&header.next_lease_token.get().to_le_bytes());
    out.extend_from_slice(&header.checkpoint_wal_seq.to_le_bytes());

    jobs.sort_unstable_by_key(|r| r.id);
    out.extend_from_slice(&(jobs.len() as u64).to_le_bytes());

    for rec in jobs.iter() {
        out.extend_from_slice(&rec.id.get().to_le_bytes());
        push_len_prefixed_str(out, rec.idempotency_key.as_ref());
        push_len_prefixed_str(out, rec.payload.as_ref());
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
                push_len_prefixed_str(out, owner.as_ref());
                out.extend_from_slice(&lease_token.get().to_le_bytes());
                let locked_until_ms = instant_to_epoch_ms(*locked_until, now_instant, now_ms);
                out.extend_from_slice(&locked_until_ms.to_le_bytes());
            }
            JobStatus::Completed => out.push(2),
            JobStatus::DeadLetter { last_error } => {
                out.push(3);
                push_len_prefixed_str(out, last_error.as_ref());
            }
        }
    }

    let checksum = crc32_ieee(out);
    out.extend_from_slice(&checksum.to_le_bytes());
}

#[cfg(test)]
pub(super) fn encode_snapshot(inner: &StoreInner, now_instant: Instant, now_ms: u64) -> Vec<u8> {
    let mut scratch = CheckpointScratch::default();
    let header = extract_checkpoint_data_into(inner, usize::MAX, &mut scratch);
    encode_checkpoint_data_into(header, &mut scratch, now_instant, now_ms);
    scratch.encoded
}

#[cfg(test)]
pub(super) fn decode_snapshot(
    bytes: &[u8],
    now_instant: Instant,
    now_ms: u64,
) -> Result<StoreInner, StoreError> {
    decode_snapshot_with_limits(
        bytes,
        now_instant,
        now_ms,
        MAX_SNAPSHOT_BYTES,
        MAX_SNAPSHOT_JOBS,
    )
}

fn validate_snapshot_job_attempts(
    id: JobId,
    status_tag: u8,
    attempts: u32,
    max_attempts: std::num::NonZeroU32,
) -> Result<(), StoreError> {
    match status_tag {
        0 if attempts >= max_attempts.get() => Err(persistence_err(format!(
            "snapshot queued job {id} has attempts ({attempts}) >= max_attempts ({max_attempts})"
        ))),
        1 if attempts == 0 || attempts > max_attempts.get() => Err(persistence_err(format!(
            "snapshot leased job {id} has out-of-range attempts ({attempts}) for max_attempts ({max_attempts})"
        ))),
        _ => Ok(()),
    }
}

pub(super) fn decode_snapshot_with_limits(
    bytes: &[u8],
    now_instant: Instant,
    now_ms: u64,
    max_snapshot_bytes: usize,
    max_snapshot_jobs: usize,
) -> Result<StoreInner, StoreError> {
    if bytes.len() > max_snapshot_bytes {
        return Err(persistence_err(format!(
            "snapshot size ({} bytes) exceeds maximum allowed ({max_snapshot_bytes} bytes)",
            bytes.len()
        )));
    }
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

    let next_id = reader.read_nonzero_u64("snapshot next_id")?;
    let next_lease_token = reader.read_nonzero_u64("snapshot next_lease_token")?;
    let checkpoint_wal_seq = reader.read_u64()?;
    let job_count = usize::try_from(reader.read_u64()?)
        .map_err(|_| persistence_err("job_count exceeds usize"))?;
    if job_count > max_snapshot_jobs {
        return Err(persistence_err(format!(
            "snapshot job_count ({job_count}) exceeds maximum allowed ({max_snapshot_jobs})"
        )));
    }

    let mut inner = StoreInner {
        next_id,
        next_lease_token,
        wal_seq: ttl_store::CheckedMonotonicCounter::new(checkpoint_wal_seq),
        ..Default::default()
    };

    let mut terminal_order = VecDeque::new();

    for _ in 0..job_count {
        let id = reader.read_job_id("snapshot")?;
        if id.get() >= next_id.get() {
            return Err(persistence_err(format!(
                "snapshot next_id ({next_id}) must exceed job id ({id})"
            )));
        }
        let idempotency_key = reader.read_arc_str()?;
        let payload_str = reader.read_arc_str()?;
        let attempts = reader.read_u32()?;
        let max_attempts = reader.read_nonzero_u32("snapshot max_attempts")?;
        let run_at = try_epoch_ms_to_instant(reader.read_u64()?, now_instant, now_ms)?;

        let status_tag = reader.read_u8()?;
        validate_snapshot_job_attempts(id, status_tag, attempts, max_attempts)?;
        let status = match status_tag {
            0 => {
                inner.queued_index.insert((run_at, id));
                JobStatus::Queued
            }
            1 => {
                let owner = reader.read_arc_str()?;
                let lease_token = reader.read_lease_token("snapshot")?;
                if lease_token.get() >= next_lease_token.get() {
                    return Err(persistence_err(format!(
                        "snapshot next_lease_token ({next_lease_token}) must exceed lease_token ({lease_token})"
                    )));
                }
                let locked_until =
                    try_epoch_ms_to_instant(reader.read_u64()?, now_instant, now_ms)?;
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
                    last_error: reader.read_arc_str()?,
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
    let parent = parent_dir_or_current(target);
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

/// ضغط نقطة تحقّق ذرّية داخل `spawn_blocking`:
/// - لا يُستدعى `encode_checkpoint_data_into` أو تقليص المخازن أبدًا تحت قفل `self.inner.lock()`.
/// - يُعيد استخدام مخازن [`CheckpointScratch`] في [`DiskCommitState`] لتفادي تخصيصات الكومة المتكررة.
/// - يُفصل فشل ما قبل `rename` عن فشل `dir.sync_all` بعدها لمنع انقسام الذاكرة عن القرص (`Split-Brain`).
/// - عند `PostRenameDirSync` يبقى ملف `.wal` القديم على القرص حتى ينجح ضغط لاحق، لذا يُحفَظ `commit_state.wal_bytes`.
pub(super) fn compact_checkpoint_blocking(
    inner_arc: &Arc<Mutex<StoreInner>>,
    checkpoint_path: &Path,
    wal_path: &Path,
    policy: CompactionPolicy,
    commit_state: &mut DiskCommitState,
    #[cfg(test)] faults: Option<&FaultInjector>,
) -> Result<(), StoreError> {
    let now_ms = try_now_epoch_ms()?;
    let header = {
        let inner = inner_arc.lock().map_err(|_| StoreError::StatePoisoned)?;
        extract_checkpoint_data_into(
            &inner,
            policy.max_retained_terminal_jobs(),
            &mut commit_state.scratch,
        )
    };
    encode_checkpoint_data_into(header, &mut commit_state.scratch, Instant::now(), now_ms);
    if commit_state.scratch.jobs.len() > MAX_SNAPSHOT_JOBS
        || commit_state.scratch.encoded.len() > MAX_SNAPSHOT_BYTES
    {
        commit_state.scratch.finish_compaction();
        return Err(persistence_err(
            "checkpoint exceeds hard recovery limits (MAX_SNAPSHOT_JOBS / MAX_SNAPSHOT_BYTES)",
        ));
    }

    let result = match persist_checkpoint_atomic(
        checkpoint_path,
        &commit_state.scratch.encoded,
        #[cfg(test)]
        faults,
    ) {
        Ok(()) => match inner_arc.lock() {
            Ok(mut inner) => {
                inner.prune_terminal_ids(&commit_state.scratch.pruned_terminal_ids);
                drop(inner);
                remove_wal_after_checkpoint(wal_path);
                commit_state.wal_entries = 0;
                commit_state.wal_bytes = 0;
                Ok(())
            }
            Err(_) => Err(StoreError::StatePoisoned),
        },
        Err(CheckpointWriteError::PreRename(err)) => Err(err),
        Err(CheckpointWriteError::PostRenameDirSync(err)) => {
            // نجح `rename` بالفعل وأصبح الملف المضغوط هو المرجع الحي على القرص؛
            // نُطبّق التقليم نفسه على الذاكرة حتى لا تنقسم عن القرص، ونُبقي ملف `.wal` القديم
            // مع الحفاظ على `commit_state.wal_bytes` الفعلي على القرص حتى ينجح ضغط لاحق يزيله.
            if let Ok(mut inner) = inner_arc.lock() {
                inner.prune_terminal_ids(&commit_state.scratch.pruned_terminal_ids);
                commit_state.wal_entries = 0;
                Err(err)
            } else {
                Err(StoreError::StatePoisoned)
            }
        }
    };

    commit_state.scratch.finish_compaction();
    result
}

/// استرداد الحالة من نقطة التحقّق ثم إعادة تشغيل إطارات WAL الصالحة (`wal_seq > checkpoint_wal_seq`)
/// وبتر أي ذيل ممزَّق (`Torn Tail`) حتميًا على القرص.
pub(super) struct RecoveredStore {
    pub(super) inner: StoreInner,
    pub(super) wal_entries: usize,
    pub(super) wal_bytes: u64,
    pub(super) active_live_bytes: usize,
}
