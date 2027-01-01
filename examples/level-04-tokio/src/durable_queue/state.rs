//! آلة الحالة في الذاكرة للطابور الدائم: الفهارس النشطة، تطبيق سجلات `WAL`، وتخطيط سحب المهام.

use super::types::{JobId, JobRecord, JobStatus, LeaseToken, LeasedJob, StoreError};
use super::wal::{
    SequencedWalEntry, WalBatch, WalEntry, instant_to_epoch_ms, persistence_err,
    try_epoch_ms_to_instant,
};
use std::collections::{BTreeSet, HashMap, VecDeque, hash_map::Entry};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use ttl_store::CheckedMonotonicCounter;

pub(super) struct StoreInner {
    pub(super) next_id: NonZeroU64,
    pub(super) next_lease_token: NonZeroU64,
    pub(super) wal_seq: CheckedMonotonicCounter,
    pub(super) queued_index: BTreeSet<(Instant, JobId)>,
    pub(super) leased_index: BTreeSet<(Instant, JobId)>,
    pub(super) jobs: HashMap<JobId, JobRecord>,
    pub(super) by_idempotency_key: HashMap<Arc<str>, JobId>,
    pub(super) terminal_order: VecDeque<JobId>,
}

impl Default for StoreInner {
    fn default() -> Self {
        Self {
            next_id: NonZeroU64::MIN,
            next_lease_token: NonZeroU64::MIN,
            wal_seq: CheckedMonotonicCounter::new(0),
            queued_index: BTreeSet::new(),
            leased_index: BTreeSet::new(),
            jobs: HashMap::new(),
            by_idempotency_key: HashMap::new(),
            terminal_order: VecDeque::new(),
        }
    }
}

impl StoreInner {
    pub(super) fn peek_next_job_id(&self) -> Result<JobId, StoreError> {
        self.next_id
            .checked_add(1)
            .ok_or(StoreError::JobIdExhausted)?;
        Ok(JobId::from_non_zero(self.next_id))
    }

    pub(super) fn peek_next_lease_token(&self) -> Result<LeaseToken, StoreError> {
        self.next_lease_token
            .checked_add(1)
            .ok_or(StoreError::LeaseTokenExhausted)?;
        Ok(LeaseToken::from_non_zero(self.next_lease_token))
    }

    pub(super) fn peek_next_wal_seq(&self) -> Result<u64, StoreError> {
        self.wal_seq
            .try_peek_next()
            .map_err(|_| StoreError::WalSequenceExhausted)
    }

    #[cfg(test)]
    pub(super) fn mint_job_id(&mut self) -> Result<JobId, StoreError> {
        let next = self
            .next_id
            .checked_add(1)
            .ok_or(StoreError::JobIdExhausted)?;
        let id = JobId::from_non_zero(self.next_id);
        self.next_id = next;
        Ok(id)
    }

    #[cfg(test)]
    pub(super) fn mint_lease_token(&mut self) -> Result<LeaseToken, StoreError> {
        let next = self
            .next_lease_token
            .checked_add(1)
            .ok_or(StoreError::LeaseTokenExhausted)?;
        let token = LeaseToken::from_non_zero(self.next_lease_token);
        self.next_lease_token = next;
        Ok(token)
    }

    fn advance_next_id_past(&mut self, id: JobId) -> Result<(), StoreError> {
        let min_next = id
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(StoreError::JobIdExhausted)?;
        if self.next_id < min_next {
            self.next_id = min_next;
        }
        Ok(())
    }

    fn advance_next_lease_token_past(&mut self, token: LeaseToken) -> Result<(), StoreError> {
        let min_next = token
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(StoreError::LeaseTokenExhausted)?;
        if self.next_lease_token < min_next {
            self.next_lease_token = min_next;
        }
        Ok(())
    }

    fn apply_enqueue(
        &mut self,
        id: JobId,
        idempotency_key: Arc<str>,
        payload: Arc<str>,
        max_attempts: NonZeroU32,
        run_at: Instant,
    ) -> Result<(), StoreError> {
        self.advance_next_id_past(id)?;
        self.by_idempotency_key
            .insert(Arc::clone(&idempotency_key), id);
        let record = JobRecord {
            id,
            idempotency_key,
            payload,
            status: JobStatus::Queued,
            attempts: 0,
            max_attempts,
            run_at,
        };
        self.jobs.insert(id, record);
        self.queued_index.insert((run_at, id));
        Ok(())
    }

    fn apply_claim(
        &mut self,
        id: JobId,
        owner: Arc<str>,
        lease_token: LeaseToken,
        attempts: u32,
        locked_until: Instant,
    ) -> Result<(), StoreError> {
        self.advance_next_lease_token_past(lease_token)?;
        if let Some(job) = self.jobs.get_mut(&id) {
            match job.status {
                JobStatus::Queued => {
                    self.queued_index.remove(&(job.run_at, id));
                }
                JobStatus::Leased {
                    locked_until: prev_locked,
                    ..
                } => {
                    self.leased_index.remove(&(prev_locked, id));
                }
                JobStatus::Completed | JobStatus::DeadLetter { .. } => {}
            }
            job.attempts = attempts;
            job.status = JobStatus::Leased {
                owner,
                lease_token,
                locked_until,
            };
            self.leased_index.insert((locked_until, id));
        }
        Ok(())
    }

    fn apply_renew_lease(&mut self, id: JobId, lease_token: LeaseToken, new_locked_until: Instant) {
        let old_locked_until = self.jobs.get_mut(&id).and_then(|job| {
            if let JobStatus::Leased {
                lease_token: active,
                locked_until,
                ..
            } = &mut job.status
                && *active == lease_token
            {
                let old = *locked_until;
                *locked_until = new_locked_until;
                Some(old)
            } else {
                None
            }
        });
        if let Some(old_ts) = old_locked_until {
            self.leased_index.remove(&(old_ts, id));
            self.leased_index.insert((new_locked_until, id));
        }
    }

    fn apply_ack_completed(&mut self, id: JobId, lease_token: LeaseToken) {
        let old_locked_until = self.jobs.get_mut(&id).and_then(|job| {
            if let JobStatus::Leased {
                lease_token: active,
                locked_until,
                ..
            } = &job.status
                && *active == lease_token
            {
                let old = *locked_until;
                job.status = JobStatus::Completed;
                Some(old)
            } else {
                None
            }
        });
        if let Some(old_ts) = old_locked_until {
            self.leased_index.remove(&(old_ts, id));
            self.terminal_order.push_back(id);
        }
    }

    fn apply_requeue(
        &mut self,
        id: JobId,
        lease_token: LeaseToken,
        run_at: Instant,
        decrement_attempts: bool,
    ) {
        let old_locked_until = self.jobs.get_mut(&id).and_then(|job| {
            if let JobStatus::Leased {
                lease_token: active,
                locked_until,
                ..
            } = &job.status
                && *active == lease_token
            {
                let old = *locked_until;
                if decrement_attempts {
                    job.attempts = job.attempts.saturating_sub(1);
                }
                job.status = JobStatus::Queued;
                job.run_at = run_at;
                Some(old)
            } else {
                None
            }
        });
        if let Some(old_ts) = old_locked_until {
            self.leased_index.remove(&(old_ts, id));
            self.queued_index.insert((run_at, id));
        }
    }

    fn apply_dead_letter(
        &mut self,
        id: JobId,
        lease_token: Option<LeaseToken>,
        last_error: Arc<str>,
    ) {
        let removed = self.jobs.get_mut(&id).and_then(|job| {
            let allowed = match (&job.status, lease_token) {
                (
                    JobStatus::Leased {
                        lease_token: active,
                        locked_until,
                        ..
                    },
                    Some(expected),
                ) if *active == expected => Some(Some(*locked_until)),
                (JobStatus::Leased { locked_until, .. }, None) => Some(Some(*locked_until)),
                (JobStatus::Queued, None) => Some(None),
                _ => None,
            };
            if let Some(old_locked) = allowed {
                let old_run_at = job.run_at;
                job.status = JobStatus::DeadLetter { last_error };
                Some((old_locked, old_run_at))
            } else {
                None
            }
        });
        if let Some((old_locked, old_run_at)) = removed {
            if let Some(ts) = old_locked {
                self.leased_index.remove(&(ts, id));
            } else {
                self.queued_index.remove(&(old_run_at, id));
            }
            self.terminal_order.push_back(id);
        }
    }

    /// تطبيق سجل WAL واحد على الحالة في الذاكرة (يُستخدم موحَّدًا في التشغيل الحي وعند الاسترداد من القرص).
    pub(super) fn apply_wal_entry(
        &mut self,
        entry: WalEntry,
        live_instant: Option<Instant>,
        now_instant: Instant,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let resolve = |ms: u64| match live_instant {
            Some(instant) => Ok(instant),
            None => try_epoch_ms_to_instant(ms, now_instant, now_ms),
        };
        match entry {
            WalEntry::Enqueue {
                id,
                idempotency_key,
                payload,
                max_attempts,
                run_at_ms,
            } => self.apply_enqueue(
                id,
                idempotency_key,
                payload,
                max_attempts,
                resolve(run_at_ms)?,
            )?,
            WalEntry::Claim {
                id,
                owner,
                lease_token,
                locked_until_ms,
                attempts,
            } => self.apply_claim(id, owner, lease_token, attempts, resolve(locked_until_ms)?)?,
            WalEntry::RenewLease {
                id,
                lease_token,
                locked_until_ms,
            } => self.apply_renew_lease(id, lease_token, resolve(locked_until_ms)?),
            WalEntry::AckCompleted { id, lease_token } => {
                self.apply_ack_completed(id, lease_token);
            }
            WalEntry::Requeue {
                id,
                lease_token,
                run_at_ms,
            } => self.apply_requeue(id, lease_token, resolve(run_at_ms)?, false),
            WalEntry::DeadLetter {
                id,
                lease_token,
                last_error,
            } => self.apply_dead_letter(id, lease_token, last_error),
            WalEntry::ReleaseLease {
                id,
                lease_token,
                run_at_ms,
            } => self.apply_requeue(id, lease_token, resolve(run_at_ms)?, true),
        }
        Ok(())
    }

    /// تقليم السجلات النهائية (`Completed`/`DeadLetter`) الأقدم التي استُبعدت في نقطة التحقّق المضغوطة.
    pub(super) fn prune_terminal_ids(&mut self, pruned_ids: &[JobId]) {
        for &id in pruned_ids {
            if let Entry::Occupied(entry) = self.jobs.entry(id)
                && matches!(
                    entry.get().status,
                    JobStatus::Completed | JobStatus::DeadLetter { .. }
                )
            {
                self.by_idempotency_key
                    .remove(&entry.remove().idempotency_key);
            }
        }
        while let Some(&id) = self.terminal_order.front()
            && !self.jobs.contains_key(&id)
        {
            self.terminal_order.pop_front();
        }
    }
}

pub(super) struct ClaimCandidate {
    pub(super) id: JobId,
    pub(super) idempotency_key: Arc<str>,
    pub(super) payload: Arc<str>,
    pub(super) next_attempt: u32,
    pub(super) max_attempts: NonZeroU32,
}

pub(super) struct ClaimPlan {
    pub(super) orphaned_leased: Vec<(Instant, JobId)>,
    pub(super) expired_dlq: Vec<(JobId, NonZeroU32)>,
    pub(super) candidate: Option<ClaimCandidate>,
}

impl ClaimPlan {
    pub(super) fn has_work(&self) -> bool {
        !self.orphaned_leased.is_empty() || !self.expired_dlq.is_empty() || self.candidate.is_some()
    }
}

/// فحص قراءة فقط تحت قفل قصير لتحديد المهمة المرشّحة للسحب أو العقود المنتهية
/// دون أي تخصيص على المسار الخامل (`Vec::new()` لا يخصّص على الكومة).
pub(super) fn plan_claim_locked(inner: &StoreInner, now: Instant) -> Result<ClaimPlan, StoreError> {
    let mut orphaned_leased: Vec<(Instant, JobId)> = Vec::new();
    let mut expired_dlq: Vec<(JobId, NonZeroU32)> = Vec::new();
    let mut candidate_id: Option<JobId> = None;

    for &(locked_until, id) in &inner.leased_index {
        if locked_until > now {
            break;
        }
        let Some(job) = inner.jobs.get(&id) else {
            orphaned_leased.push((locked_until, id));
            continue;
        };
        if job.attempts >= job.max_attempts.get() {
            expired_dlq.push((id, job.max_attempts));
        } else {
            candidate_id = Some(id);
            break;
        }
    }

    if candidate_id.is_none() {
        for &(run_at, id) in &inner.queued_index {
            if run_at > now {
                break;
            }
            let Some(job) = inner.jobs.get(&id) else {
                continue;
            };
            if job.attempts >= job.max_attempts.get() {
                expired_dlq.push((id, job.max_attempts));
            } else {
                candidate_id = Some(id);
                break;
            }
        }
    }

    if candidate_id.is_some() && inner.next_lease_token.checked_add(1).is_none() {
        return Err(StoreError::LeaseTokenExhausted);
    }

    let candidate = match candidate_id.and_then(|id| inner.jobs.get(&id)) {
        Some(job) => {
            let next_attempt = job.attempts.checked_add(1).ok_or_else(|| {
                persistence_err(format!(
                    "job {} attempts ({}) overflows u32 on claim",
                    job.id, job.attempts
                ))
            })?;
            Some(ClaimCandidate {
                id: job.id,
                idempotency_key: Arc::clone(&job.idempotency_key),
                payload: Arc::clone(&job.payload),
                next_attempt,
                max_attempts: job.max_attempts,
            })
        }
        None => None,
    };

    Ok(ClaimPlan {
        orphaned_leased,
        expired_dlq,
        candidate,
    })
}

fn expired_dlq_entry(id: JobId, max_attempts: NonZeroU32) -> WalEntry {
    WalEntry::DeadLetter {
        id,
        lease_token: None,
        last_error: Arc::from(format!(
            "lease expired after exhausting max_attempts ({max_attempts})"
        )),
    }
}

fn build_claim_entry(
    cand: ClaimCandidate,
    owner: Arc<str>,
    lease_token: LeaseToken,
    locked_until_ms: u64,
) -> (WalEntry, LeasedJob) {
    let entry = WalEntry::Claim {
        id: cand.id,
        owner,
        lease_token,
        locked_until_ms,
        attempts: cand.next_attempt,
    };
    let leased = LeasedJob::new(
        cand.id,
        cand.idempotency_key,
        cand.payload,
        lease_token,
        cand.next_attempt,
        cand.max_attempts,
    );
    (entry, leased)
}

impl StoreInner {
    /// تنفيذ السحب مباشرةً في وضع الذاكرة دون تخصيص على المسار الخامل.
    pub(super) fn apply_in_memory_claim(
        &mut self,
        worker_id: impl Into<Arc<str>>,
        lease_duration: Duration,
        now: Instant,
    ) -> Result<Option<LeasedJob>, StoreError> {
        let plan = plan_claim_locked(self, now)?;
        if !plan.has_work() {
            return Ok(None);
        }
        for entry in plan.orphaned_leased {
            self.leased_index.remove(&entry);
        }
        for (id, max_attempts) in plan.expired_dlq {
            self.apply_wal_entry(expired_dlq_entry(id, max_attempts), None, now, 0)?;
        }
        let Some(cand) = plan.candidate else {
            return Ok(None);
        };
        let lease_token = self.peek_next_lease_token()?;
        let locked_until = now
            .checked_add(lease_duration)
            .ok_or_else(|| persistence_err("lease deadline overflows monotonic Instant"))?;
        let (claim_entry, leased) = build_claim_entry(cand, worker_id.into(), lease_token, 0);
        self.apply_wal_entry(claim_entry, Some(locked_until), now, 0)?;
        Ok(Some(leased))
    }

    /// تخطيط دُفعة `WalBatch` لعملية السحب في وضع القرص مع المسار المكدّسي (`WalBatch::Single`) عند غياب DLQ.
    pub(super) fn plan_disk_claim(
        &mut self,
        worker_id: impl Into<Arc<str>>,
        lease_duration: Duration,
        now: Instant,
        now_ms: u64,
    ) -> Result<Option<(WalBatch, Option<LeasedJob>)>, StoreError> {
        let plan = plan_claim_locked(self, now)?;
        if !plan.has_work() {
            return Ok(None);
        }
        for entry in plan.orphaned_leased {
            self.leased_index.remove(&entry);
        }
        if plan.expired_dlq.is_empty() && plan.candidate.is_none() {
            return Ok(None);
        }

        if plan.expired_dlq.is_empty()
            && let Some(cand) = plan.candidate
        {
            let lease_token = self.peek_next_lease_token()?;
            let wal_seq = self.peek_next_wal_seq()?;
            let locked_until = now
                .checked_add(lease_duration)
                .ok_or_else(|| persistence_err("lease deadline overflows monotonic Instant"))?;
            let locked_until_ms = instant_to_epoch_ms(locked_until, now, now_ms);
            let (entry, leased) =
                build_claim_entry(cand, worker_id.into(), lease_token, locked_until_ms);
            return Ok(Some((
                WalBatch::Single((SequencedWalEntry { wal_seq, entry }, Some(locked_until))),
                Some(leased),
            )));
        }

        let batch_len = plan.expired_dlq.len() + usize::from(plan.candidate.is_some());
        let batch_count = u64::try_from(batch_len).map_err(|_| StoreError::WalSequenceExhausted)?;
        let mut seq_iter = self
            .wal_seq
            .try_peek_batch(batch_count)
            .map_err(|_| StoreError::WalSequenceExhausted)?;
        let mut entries = Vec::with_capacity(batch_len);
        for (id, max_attempts) in plan.expired_dlq {
            let wal_seq = seq_iter.next().ok_or(StoreError::WalSequenceExhausted)?;
            entries.push((
                SequencedWalEntry {
                    wal_seq,
                    entry: expired_dlq_entry(id, max_attempts),
                },
                None,
            ));
        }
        let leased_job = if let Some(cand) = plan.candidate {
            let lease_token = self.peek_next_lease_token()?;
            let locked_until = now
                .checked_add(lease_duration)
                .ok_or_else(|| persistence_err("lease deadline overflows monotonic Instant"))?;
            let locked_until_ms = instant_to_epoch_ms(locked_until, now, now_ms);
            let wal_seq = seq_iter.next().ok_or(StoreError::WalSequenceExhausted)?;
            let (entry, leased) =
                build_claim_entry(cand, worker_id.into(), lease_token, locked_until_ms);
            entries.push((SequencedWalEntry { wal_seq, entry }, Some(locked_until)));
            Some(leased)
        } else {
            None
        };
        Ok(Some((WalBatch::Many(entries), leased_job)))
    }
}
