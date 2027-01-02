//! واجهة [`DurableJobStore`] غير المتزامنة المدعومة بـ `WAL` ونقاط التحقّق عبر `spawn_blocking`
//! مع دُفعات `WalBatch` على المكدّس أولًا لتفادي تخصيص `Vec` في العمليات الفردية.

#[cfg(test)]
use super::checkpoint::FaultInjector;
use super::checkpoint::{CheckpointScratch, DiskCommitState, MAX_WAL_BYTES, open_store_blocking};
use super::state::StoreInner;
use super::types::{
    AdmissionLimits, CompactionHealth, CompactionPolicy, DeadLetterOutcome, EnqueueOutcome,
    FailOutcome, JobId, JobRecord, JobStatus, LeaseToken, LeasedJob, StoreError,
};
use super::wal::{
    SequencedWalEntry, WAL_MAGIC, WalBatch, WalEntry, instant_to_epoch_ms, persistence_err,
    try_now_epoch_ms, wal_path_for,
};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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
mod persistence;
#[derive(Clone, Default)]
enum PersistenceBackend {
    #[default]
    InMemory,
    Disk {
        checkpoint_path: Arc<PathBuf>,
        wal_path: Arc<PathBuf>,
        policy: CompactionPolicy,
        commit_lock: Arc<tokio::sync::Mutex<DiskCommitState>>,
        #[cfg(test)]
        faults: Arc<FaultInjector>,
    },
}

/// مخزن طابور مهام دائم يدعم الحفظ على القرص بـ `WAL` ونقاط التحقّق عبر [`DurableJobStore::open`] أو الذاكرة عبر [`DurableJobStore::new`].
#[derive(Clone)]
pub struct DurableJobStore {
    pub(super) inner: Arc<Mutex<StoreInner>>,
    backend: PersistenceBackend,
    notify: Arc<Notify>,
    admission_limits: AdmissionLimits,
    live_bytes: Arc<AtomicUsize>,
    wal_byte_cap: u64,
}

impl Default for DurableJobStore {
    fn default() -> Self {
        Self::new()
    }
}

fn leased_job_with_token(
    inner: &StoreInner,
    job_id: JobId,
    lease_token: LeaseToken,
) -> Option<&JobRecord> {
    let job = inner.jobs.get(&job_id)?;
    matches!(job.status, JobStatus::Leased { lease_token: active, .. } if active == lease_token)
        .then_some(job)
}

type PlannedEnqueue = Result<(JobId, usize, u64, WalEntry), JobId>;

impl DurableJobStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(StoreInner::default())),
            backend: PersistenceBackend::InMemory,
            notify: Arc::new(Notify::new()),
            admission_limits: AdmissionLimits::default(),
            live_bytes: Arc::new(AtomicUsize::new(0)),
            wal_byte_cap: MAX_WAL_BYTES,
        }
    }
    #[cfg(test)]
    pub(super) fn new_with_admission_limits(admission_limits: AdmissionLimits) -> Self {
        Self {
            admission_limits,
            ..Self::default()
        }
    }
    /// فتح أو إنشاء مخزن دائم على القرص بسياسة الضغط الافتراضية.
    pub async fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        Self::open_with_policy(path, CompactionPolicy::default()).await
    }
    /// فتح أو إنشاء مخزن دائم بسياسة ضغط واحتفاظ مخصّصة ([`CompactionPolicy`]).
    pub async fn open_with_policy(
        path: impl Into<PathBuf>,
        policy: CompactionPolicy,
    ) -> Result<Self, StoreError> {
        Self::open_with_policies(path, policy, AdmissionLimits::default(), MAX_WAL_BYTES).await
    }

    pub(super) async fn open_with_policies(
        path: impl Into<PathBuf>,
        policy: CompactionPolicy,
        admission_limits: AdmissionLimits,
        wal_byte_cap: u64,
    ) -> Result<Self, StoreError> {
        let checkpoint_path = Arc::new(path.into());
        let wal_path = Arc::new(wal_path_for(checkpoint_path.as_path()));
        let (now_instant, now_ms) = (Instant::now(), try_now_epoch_ms()?);
        let p = Arc::clone(&checkpoint_path);
        let rec = tokio::task::spawn_blocking(move || open_store_blocking(&p, now_instant, now_ms))
            .await
            .map_err(|err| persistence_err(format!("open persistence task failed: {err}")))??;
        let state = DiskCommitState {
            wal_entries: rec.wal_entries,
            wal_bytes: rec.wal_bytes,
            scratch: CheckpointScratch::default(),
            compaction_health: CompactionHealth::default(),
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(rec.inner)),
            backend: PersistenceBackend::Disk {
                checkpoint_path,
                wal_path,
                policy,
                commit_lock: Arc::new(tokio::sync::Mutex::new(state)),
                #[cfg(test)]
                faults: Arc::new(FaultInjector::default()),
            },
            notify: Arc::new(Notify::new()),
            admission_limits,
            live_bytes: Arc::new(AtomicUsize::new(rec.active_live_bytes)),
            wal_byte_cap: wal_byte_cap.min(MAX_WAL_BYTES),
        })
    }

    fn check_admission_limits(
        &self,
        inner: &StoreInner,
        key: &str,
        payload: &str,
    ) -> Result<usize, StoreError> {
        let lim = self.admission_limits;
        let (klen, plen) = (key.len(), payload.len());
        let active_jobs = inner
            .queued_index
            .len()
            .saturating_add(inner.leased_index.len());
        let entry_bytes = AdmissionLimits::serialized_enqueue_bytes(klen, plen);
        let current_bytes = self.live_bytes.load(Ordering::Acquire);
        if klen > lim.max_key_bytes() {
            return Err(StoreError::KeyTooLarge {
                len: klen,
                max: lim.max_key_bytes(),
            });
        }
        if plen > lim.max_payload_bytes() {
            return Err(StoreError::PayloadTooLarge {
                len: plen,
                max: lim.max_payload_bytes(),
            });
        }
        if active_jobs >= lim.max_active_jobs() {
            return Err(StoreError::QueueFull {
                active_jobs,
                max_active_jobs: lim.max_active_jobs(),
            });
        }
        if current_bytes.saturating_add(entry_bytes) > lim.max_total_live_bytes() {
            return Err(StoreError::LiveByteBudgetExceeded {
                current_bytes,
                entry_bytes,
                max_bytes: lim.max_total_live_bytes(),
            });
        }
        Ok(entry_bytes)
    }

    fn release_live_bytes(&self, bytes: usize) {
        if bytes > 0 {
            let _ = self
                .live_bytes
                .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                    Some(c.saturating_sub(bytes))
                });
        }
    }

    fn retired_terminal_bytes_since(inner: &StoreInner, prev_len: usize) -> usize {
        let mut total = 0usize;
        for id in inner.terminal_order.iter().skip(prev_len) {
            if let Some(r) = inner.jobs.get(id) {
                total = total.saturating_add(AdmissionLimits::serialized_enqueue_bytes(
                    r.idempotency_key.len(),
                    r.payload.len(),
                ));
            }
        }
        total
    }

    fn plan_enqueue_locked(
        &self,
        inner: &StoreInner,
        key: impl AsRef<str> + Into<Arc<str>>,
        payload: impl AsRef<str> + Into<Arc<str>>,
        max_attempts: NonZeroU32,
        run_at_ms: u64,
        with_wal_seq: bool,
    ) -> Result<PlannedEnqueue, StoreError> {
        if let Some(&existing_id) = inner.by_idempotency_key.get(key.as_ref()) {
            return Ok(Err(existing_id));
        }
        let entry_bytes = self.check_admission_limits(inner, key.as_ref(), payload.as_ref())?;
        let id = inner.peek_next_job_id()?;
        let wal_seq = if with_wal_seq {
            inner.peek_next_wal_seq()?
        } else {
            0
        };
        let (idempotency_key, payload) = (key.into(), payload.into());
        let entry = WalEntry::Enqueue {
            id,
            idempotency_key,
            payload,
            max_attempts,
            run_at_ms,
        };
        Ok(Ok((id, entry_bytes, wal_seq, entry)))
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

    /// إدراج مهمة جديدة بفرض فهرس فريد على `idempotency_key` وحدود القبول بصفر تخصيص على المكرّر.
    pub async fn enqueue(
        &self,
        idempotency_key: impl AsRef<str> + Into<Arc<str>>,
        payload: impl AsRef<str> + Into<Arc<str>>,
        max_attempts: NonZeroU32,
        now: Instant,
    ) -> Result<EnqueueOutcome, StoreError> {
        let (k, p) = (idempotency_key, payload);
        match &self.backend {
            PersistenceBackend::InMemory => {
                let id = {
                    let mut inner = self.inner.lock().map_err(|_| StoreError::StatePoisoned)?;
                    match self.plan_enqueue_locked(&inner, k, p, max_attempts, 0, false)? {
                        Err(existing) => return Ok(EnqueueOutcome::Duplicate(existing)),
                        Ok((id, bytes, _, entry)) => {
                            inner.apply_wal_entry(entry, Some(now), now, 0)?;
                            self.live_bytes.fetch_add(bytes, Ordering::AcqRel);
                            id
                        }
                    }
                };
                self.notify.notify_one();
                Ok(EnqueueOutcome::Enqueued(id))
            }
            PersistenceBackend::Disk { commit_lock, .. } => {
                let mut tx_guard = Arc::clone(commit_lock).lock_owned().await;
                let now_ms = try_now_epoch_ms()?;
                {
                    let inner = self.inner.lock().map_err(|_| StoreError::StatePoisoned)?;
                    if let Some(&id) = inner.by_idempotency_key.get(k.as_ref()) {
                        return Ok(EnqueueOutcome::Duplicate(id));
                    }
                    self.check_admission_limits(&inner, k.as_ref(), p.as_ref())?;
                }
                let frame =
                    AdmissionLimits::wal_enqueue_frame_bytes(k.as_ref().len(), p.as_ref().len());
                let projected = |cur: u64| {
                    cur.saturating_add(u64::from(cur == 0) * (WAL_MAGIC.len() as u64))
                        .saturating_add(frame)
                };
                if projected(tx_guard.wal_bytes) > self.wal_byte_cap {
                    drop(tx_guard);
                    self.sync_to_disk().await?;
                    tx_guard = Arc::clone(commit_lock).lock_owned().await;
                    if projected(tx_guard.wal_bytes) > self.wal_byte_cap {
                        return Err(persistence_err(format!(
                            "WAL append exceeds recovery cap ({} bytes)",
                            self.wal_byte_cap
                        )));
                    }
                }
                let (id, bytes, seq) = {
                    let inner = self.inner.lock().map_err(|_| StoreError::StatePoisoned)?;
                    match self.plan_enqueue_locked(&inner, k, p, max_attempts, now_ms, true)? {
                        Err(existing) => return Ok(EnqueueOutcome::Duplicate(existing)),
                        Ok((id, bytes, wal_seq, entry)) => {
                            (id, bytes, SequencedWalEntry { wal_seq, entry })
                        }
                    }
                };
                self.persist_and_apply_disk(
                    tx_guard,
                    WalBatch::Single((seq, Some(now))),
                    now,
                    now_ms,
                )
                .await?;
                self.live_bytes.fetch_add(bytes, Ordering::AcqRel);
                self.notify.notify_one();
                Ok(EnqueueOutcome::Enqueued(id))
            }
        }
    }

    /// سحب ذرّي للمهمة التالية الجاهزة (`Queued` أو `Leased` منتهي الإيجار) بصفر تخصيص عند الخمول.
    pub async fn claim_next(
        &self,
        worker_id: impl Into<Arc<str>>,
        lease_duration: Duration,
        now: Instant,
    ) -> Result<Option<LeasedJob>, StoreError> {
        match &self.backend {
            PersistenceBackend::InMemory => {
                let mut inner = self.inner.lock().map_err(|_| StoreError::StatePoisoned)?;
                let prev = inner.terminal_order.len();
                let res = inner.apply_in_memory_claim(worker_id, lease_duration, now)?;
                self.release_live_bytes(Self::retired_terminal_bytes_since(&inner, prev));
                Ok(res)
            }
            PersistenceBackend::Disk { commit_lock, .. } => {
                let tx_guard = Arc::clone(commit_lock).lock_owned().await;
                let now_ms = try_now_epoch_ms()?;
                let (prev, batch, leased_job) = {
                    let mut inner = self.inner.lock().map_err(|_| StoreError::StatePoisoned)?;
                    let prev = inner.terminal_order.len();
                    let Some((batch, leased)) =
                        inner.plan_disk_claim(worker_id, lease_duration, now, now_ms)?
                    else {
                        return Ok(None);
                    };
                    (prev, batch, leased)
                };
                self.persist_and_apply_disk(tx_guard, batch, now, now_ms)
                    .await?;
                let retired = {
                    let inner = self.inner.lock().map_err(|_| StoreError::StatePoisoned)?;
                    Self::retired_terminal_bytes_since(&inner, prev)
                };
                self.release_live_bytes(retired);
                Ok(leased_job)
            }
        }
    }

    async fn transition_leased<R>(
        &self,
        job_id: JobId,
        lease_token: LeaseToken,
        now: Instant,
        plan_entry: impl FnOnce(&JobRecord, u64) -> Result<(R, WalEntry, Option<Instant>), StoreError>,
    ) -> Result<Option<R>, StoreError> {
        let retired_of = |job: &JobRecord, e: &WalEntry| {
            matches!(
                e,
                WalEntry::AckCompleted { .. } | WalEntry::DeadLetter { .. }
            )
            .then(|| {
                AdmissionLimits::serialized_enqueue_bytes(
                    job.idempotency_key.len(),
                    job.payload.len(),
                )
            })
            .unwrap_or(0)
        };
        match &self.backend {
            PersistenceBackend::InMemory => {
                let mut inner = self.inner.lock().map_err(|_| StoreError::StatePoisoned)?;
                let Some(job) = leased_job_with_token(&inner, job_id, lease_token) else {
                    return Ok(None);
                };
                let (outcome, entry, live_instant) = plan_entry(job, 0)?;
                let retired = retired_of(job, &entry);
                inner.apply_wal_entry(entry, live_instant, now, 0)?;
                self.release_live_bytes(retired);
                Ok(Some(outcome))
            }
            PersistenceBackend::Disk { commit_lock, .. } => {
                let tx_guard = Arc::clone(commit_lock).lock_owned().await;
                let (outcome, seq, live_instant, now_ms, retired) = {
                    let inner = self.inner.lock().map_err(|_| StoreError::StatePoisoned)?;
                    let Some(job) = leased_job_with_token(&inner, job_id, lease_token) else {
                        return Ok(None);
                    };
                    let (now_ms, wal_seq) = (try_now_epoch_ms()?, inner.peek_next_wal_seq()?);
                    let (outcome, entry, live_instant) = plan_entry(job, now_ms)?;
                    let retired = retired_of(job, &entry);
                    (
                        outcome,
                        SequencedWalEntry { wal_seq, entry },
                        live_instant,
                        now_ms,
                        retired,
                    )
                };
                self.persist_and_apply_disk(
                    tx_guard,
                    WalBatch::Single((seq, live_instant)),
                    now,
                    now_ms,
                )
                .await?;
                self.release_live_bytes(retired);
                Ok(Some(outcome))
            }
        }
    }

    /// تمديد إيجار مهمة جارية (`Heartbeat`) باستعارة مشتركة `&LeasedJob`.
    pub async fn renew_lease(
        &self,
        job: &LeasedJob,
        lease_duration: Duration,
        now: Instant,
    ) -> Result<bool, StoreError> {
        let (id, tok) = (job.id(), job.lease_token());
        let dl = now
            .checked_add(lease_duration)
            .ok_or_else(|| persistence_err("lease renewal deadline overflows monotonic Instant"))?;
        Ok(self
            .transition_leased(id, tok, now, |_, ms| {
                let locked_until_ms = instant_to_epoch_ms(dl, now, ms);
                Ok((
                    (),
                    WalEntry::RenewLease {
                        id,
                        lease_token: tok,
                        locked_until_ms,
                    },
                    Some(dl),
                ))
            })
            .await?
            .is_some())
    }

    /// تأكيد اكتمال المهمة بعد حفظ الأثر الجانبي (`ACK after commit`) مع استهلاك مقبض [`LeasedJob`] بالقيمة.
    ///
    /// يرفض المترجم (`E0382`) تنفيذ انتقالَين نهائيَين على نفس عقد الإيجار لأن [`LeasedJob`] غير قابل للاستنساخ:
    ///
    /// ```compile_fail,E0382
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
    /// let _ = store.ack_completed(leased).await;
    /// // ❌ خطأ ترجمة E0382: استُهلك `leased` بالفعل ولا يمكن فشله أو إعادة جدولته بعد التأكيد
    /// let _ = store.fail_or_dlq(leased, "duplicate terminal", Duration::from_secs(1), now).await;
    /// # }
    /// ```
    pub async fn ack_completed(&self, job: LeasedJob) -> Result<bool, StoreError> {
        let (id, lease_token) = (job.id(), job.lease_token());
        Ok(self
            .transition_leased(id, lease_token, Instant::now(), |_, _| {
                Ok(((), WalEntry::AckCompleted { id, lease_token }, None))
            })
            .await?
            .is_some())
    }

    /// تسجيل فشل محاولة باستهلاك [`LeasedJob`]: إعادة الجدولة بتراجع أُسّي أو النقل إلى DLQ عند بلوغ `max_attempts`.
    pub async fn fail_or_dlq(
        &self,
        job: LeasedJob,
        error_msg: impl Into<Arc<str>>,
        backoff_delay: Duration,
        now: Instant,
    ) -> Result<FailOutcome, StoreError> {
        let (id, lease_token) = (job.id(), job.lease_token());
        let Some(res) = self
            .transition_leased(id, lease_token, now, |record, now_ms| {
                if record.attempts >= record.max_attempts.get() {
                    let entry = WalEntry::DeadLetter {
                        id,
                        lease_token: Some(lease_token),
                        last_error: error_msg.into(),
                    };
                    Ok((FailOutcome::MovedToDlq, entry, None))
                } else {
                    let run_at = now.checked_add(backoff_delay).ok_or_else(|| {
                        persistence_err("retry backoff deadline overflows monotonic Instant")
                    })?;
                    let run_at_ms = instant_to_epoch_ms(run_at, now, now_ms);
                    Ok((
                        FailOutcome::Rescheduled,
                        WalEntry::Requeue {
                            id,
                            lease_token,
                            run_at_ms,
                        },
                        Some(run_at),
                    ))
                }
            })
            .await?
        else {
            return Ok(FailOutcome::StaleLeaseIgnored);
        };
        self.notify.notify_one();
        Ok(res)
    }

    /// نقل فوري لمهمة إلى طابور الرسائل الميتة (`DLQ`) باستهلاك [`LeasedJob`].
    pub async fn dead_letter(
        &self,
        job: LeasedJob,
        error_msg: impl Into<Arc<str>>,
    ) -> Result<DeadLetterOutcome, StoreError> {
        let (id, tok) = (job.id(), job.lease_token());
        let moved = self
            .transition_leased(id, tok, Instant::now(), |_, _| {
                let last_error = error_msg.into();
                let entry = WalEntry::DeadLetter {
                    id,
                    lease_token: Some(tok),
                    last_error,
                };
                Ok(((), entry, None))
            })
            .await?
            .is_some();
        if moved {
            self.notify.notify_one();
            return Ok(DeadLetterOutcome::MovedToDlq);
        }
        Ok(DeadLetterOutcome::StaleLeaseIgnored)
    }

    /// تحرير مبكر لعقد الإيجار عند الإيقاف الآمن باستهلاك [`LeasedJob`] دون احتساب محاولة فاشلة.
    pub async fn release_lease(&self, job: LeasedJob, now: Instant) -> Result<bool, StoreError> {
        let (id, tok) = (job.id(), job.lease_token());
        let ok = self
            .transition_leased(id, tok, now, |_, ms| {
                let run_at_ms = instant_to_epoch_ms(now, now, ms);
                Ok((
                    (),
                    WalEntry::ReleaseLease {
                        id,
                        lease_token: tok,
                        run_at_ms,
                    },
                    Some(now),
                ))
            })
            .await?
            .is_some();
        if ok {
            self.notify.notify_one();
        }
        Ok(ok)
    }

    /// أقرب موعد استحقاق في الفهارس النشطة، أو `None` عند فراغ الطابور النشط.
    pub fn next_wake_deadline(&self) -> Result<Option<Instant>, StoreError> {
        let inner = self.inner.lock().map_err(|_| StoreError::StatePoisoned)?;
        let q = inner.queued_index.first().map(|&(t, _)| t);
        let l = inner.leased_index.first().map(|&(t, _)| t);
        Ok(q.into_iter().chain(l).min())
    }

    /// مستقبل إشعار يُوقِظ العامل فورًا عند إدراج أو تحرير أو إعادة جدولة مهمة.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    /// قراءة لقطة من سجل مهمة لأغراض الفحص والاختبار.
    pub fn get_job(&self, job_id: JobId) -> Result<Option<JobRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| StoreError::StatePoisoned)?
            .jobs
            .get(&job_id)
            .cloned())
    }
}
