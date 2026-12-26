//! واجهة [`DurableJobStore`] غير المتزامنة المدعومة بـ `WAL` ونقاط التحقّق عبر `spawn_blocking`
//! مع دُفعات `WalBatch` على المكدّس أولًا لتفادي تخصيص `Vec` في العمليات الفردية.

#[cfg(test)]
use super::checkpoint::FaultInjector;
use super::checkpoint::{
    CheckpointScratch, DiskCommitState, compact_checkpoint_blocking, open_store_blocking,
};
use super::state::StoreInner;
use super::types::{
    CompactionPolicy, DeadLetterOutcome, EnqueueOutcome, FailOutcome, JobId, JobRecord, JobStatus,
    LeaseToken, LeasedJob, StoreError,
};
use super::wal::{
    SequencedWalEntry, WalBatch, WalEntry, append_wal_bytes_blocking, encode_wal_frames,
    instant_to_epoch_ms, now_epoch_ms, wal_path_for,
};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

#[cfg(test)]
pub(super) struct ScratchStats {
    pub(super) jobs_len: usize,
    pub(super) pruned_ids_len: usize,
    pub(super) pruned_set_len: usize,
    pub(super) encoded_len: usize,
    pub(super) jobs_cap: usize,
    pub(super) pruned_ids_cap: usize,
    pub(super) pruned_set_cap: usize,
    pub(super) encoded_cap: usize,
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

/// مخزن طابور مهام دائم يدعم الحفظ الفعلي المقاوم للانهيار على القرص عبر [`DurableJobStore::open`]
/// بسجل كتابة مسبقة (`Append-Only WAL`) مؤطَّر بـ `CRC32` معزول في `spawn_blocking` وضغط دوري
/// لنقاط التحقّق الذرّية (`DJOB0003`)، أو وضع الذاكرة الخالصة عبر [`DurableJobStore::new`].
#[derive(Clone, Default)]
pub struct DurableJobStore {
    pub(super) inner: Arc<Mutex<StoreInner>>,
    backend: PersistenceBackend,
    notify: Arc<Notify>,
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
        let wal_path = Arc::new(wal_path_for(checkpoint_path.as_path()));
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
                    scratch: CheckpointScratch::default(),
                })),
                #[cfg(test)]
                faults: Arc::new(FaultInjector::default()),
            },
            notify: Arc::new(Notify::new()),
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
    pub(super) fn inject_post_rename_dir_sync_failure(&self, enabled: bool) {
        if let PersistenceBackend::Disk { faults, .. } = &self.backend {
            faults.set_fail_post_rename_dir_sync(enabled);
        }
    }

    /// قراءة عدّادات حالة التزام WAL الحالية لأغراض اختبارات الوحدة فقط.
    #[cfg(test)]
    pub(super) async fn disk_commit_stats(&self) -> Option<(usize, u64)> {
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
    pub(super) async fn disk_scratch_stats(&self) -> Option<ScratchStats> {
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
    async fn persist_and_apply_disk(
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
                    inner.apply_wal_entry(entry, Some(now), now, 0)?;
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

                self.persist_and_apply_disk(
                    tx_guard,
                    WalBatch::Single((sequenced, Some(now))),
                    now,
                    now_ms,
                )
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
                inner.apply_in_memory_claim(worker_id, lease_duration, now)
            }
            PersistenceBackend::Disk { commit_lock, .. } => {
                let tx_guard = Arc::clone(commit_lock).lock_owned().await;
                let now_ms = now_epoch_ms();
                let Some((batch, leased_job)) = ({
                    let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    inner.plan_disk_claim(worker_id, lease_duration, now, now_ms)?
                }) else {
                    return Ok(None);
                };

                self.persist_and_apply_disk(tx_guard, batch, now, now_ms)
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
                inner.apply_wal_entry(entry, live_instant, now, 0)?;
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

                self.persist_and_apply_disk(
                    tx_guard,
                    WalBatch::Single((sequenced, live_instant)),
                    now,
                    now_ms,
                )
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
        Ok(self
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
            .is_some())
    }

    /// تسجيل فشل محاولة: إعادة الجدولة بتراجع أُسّي أو النقل إلى DLQ عند بلوغ `max_attempts`.
    pub async fn fail_or_dlq(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        error_msg: impl Into<Arc<str>>,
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
        error_msg: impl Into<Arc<str>>,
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
}
