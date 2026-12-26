//! مسارات التثبيت على القرص (`WAL` وضغط نقاط التحقّق عبر `spawn_blocking`) لـ [`DurableJobStore`].

use super::super::checkpoint::{DiskCommitState, compact_checkpoint_blocking};
use super::super::types::StoreError;
use super::super::wal::{WalBatch, append_wal_bytes_blocking, encode_wal_frames};
#[cfg(test)]
use super::ScratchStats;
use super::{DurableJobStore, PersistenceBackend};
use std::sync::{Arc, PoisonError};
use tokio::time::Instant;

impl DurableJobStore {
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
    pub(in super::super) fn inject_post_rename_dir_sync_failure(&self, enabled: bool) {
        if let PersistenceBackend::Disk { faults, .. } = &self.backend {
            faults.set_fail_post_rename_dir_sync(enabled);
        }
    }

    /// قراءة عدّادات حالة التزام WAL الحالية لأغراض اختبارات الوحدة فقط.
    #[cfg(test)]
    pub(in super::super) async fn disk_commit_stats(&self) -> Option<(usize, u64)> {
        match &self.backend {
            PersistenceBackend::InMemory => None,
            PersistenceBackend::Disk { commit_lock, .. } => {
                let guard = commit_lock.lock().await;
                Some((guard.wal_entries, guard.wal_bytes))
            }
        }
    }

    /// قراءة أطوال وسعات مخازن [`CheckpointScratch`] لأغراض اختبارات الوحدة فقط.
    #[cfg(test)]
    pub(in super::super) async fn disk_scratch_stats(&self) -> Option<ScratchStats> {
        match &self.backend {
            PersistenceBackend::InMemory => None,
            PersistenceBackend::Disk { commit_lock, .. } => {
                let guard = commit_lock.lock().await;
                let s = &guard.scratch;
                Some(ScratchStats {
                    jobs_len: s.jobs.len(),
                    pruned_ids_len: s.pruned_terminal_ids.len(),
                    pruned_set_len: s.pruned_set.len(),
                    encoded_len: s.encoded.len(),
                    jobs_cap: s.jobs.capacity(),
                    pruned_ids_cap: s.pruned_terminal_ids.capacity(),
                    pruned_set_cap: s.pruned_set.capacity(),
                    encoded_cap: s.encoded.capacity(),
                })
            }
        }
    }

    /// حفظ سجل WAL واحد أو دفعة صغيرة (`WalBatch`) خارج `std::sync::Mutex` داخل `spawn_blocking`
    /// تحت `OwnedMutexGuard`، ثم تطبيقها على الذاكرة فقط بعد نجاح `sync_data()`،
    /// مع تشغيل ضغط نقطة التحقّق تلقائيًا عند تجاوز حدود [`CompactionPolicy`].
    pub(super) async fn persist_and_apply_disk(
        &self,
        mut tx_guard: tokio::sync::OwnedMutexGuard<DiskCommitState>,
        entries: WalBatch,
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

        let encoded_frames = encode_wal_frames(entries.as_slice().iter().map(|(seq, _)| seq))?;
        let inner_arc = Arc::clone(&self.inner);

        tokio::task::spawn_blocking(move || {
            let new_wal_bytes = append_wal_bytes_blocking(&wal_path, &encoded_frames)?;
            let added_entries = entries.len();
            {
                let mut inner = inner_arc.lock().unwrap_or_else(PoisonError::into_inner);
                match entries {
                    WalBatch::Single((sequenced, live_instant)) => {
                        inner.apply_wal_entry(sequenced.entry, live_instant, now, now_ms)?;
                        inner.wal_seq = sequenced.wal_seq;
                    }
                    WalBatch::Many(vec) => {
                        for (sequenced, live_instant) in vec {
                            inner.apply_wal_entry(sequenced.entry, live_instant, now, now_ms)?;
                            inner.wal_seq = sequenced.wal_seq;
                        }
                    }
                }
            }
            tx_guard.wal_entries = tx_guard.wal_entries.saturating_add(added_entries);
            tx_guard.wal_bytes = new_wal_bytes;

            if tx_guard.wal_entries >= policy.max_wal_entries()
                || tx_guard.wal_bytes >= policy.max_wal_bytes()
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
}
