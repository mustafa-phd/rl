//! تذكرة `RAII` ([`IdempotencyLease`]) ونتيجة الحجز ([`IdempotencyDecision`]) لمخزن التكافؤ.

use std::error::Error;
use std::fmt;

use ttl_store::keyed::{BlindedKey, KeyDomain};
use ttl_store::{Clock, TtlEntryRef};

use crate::config::IdempotencyError;
use crate::{CompletedEntry, IdempotencyStore};

/// نتيجة فحص مفتاح التكافؤ قبل تنفيذ عملية غير متكافئة.
pub enum IdempotencyDecision<'a, D: KeyDomain, V> {
    /// تم حجز المفتاح ذرّيًا — نفّذ العملية ثم استهلك [`IdempotencyLease`] عبر `complete_at`/`complete` أو `abort`.
    Proceed(IdempotencyLease<'a, D, V>),
    /// تم العثور على استجابة مكتملة مطابقة لبصمة الحمولة — أعدها فورًا دون إعادة التنفيذ.
    Replay(V),
}

impl<D: KeyDomain, V: fmt::Debug> fmt::Debug for IdempotencyDecision<'_, D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proceed(lease) => f.debug_tuple("Proceed").field(lease).finish(),
            Self::Replay(value) => f.debug_tuple("Replay").field(value).finish(),
        }
    }
}

impl<D: KeyDomain, V: PartialEq> PartialEq for IdempotencyDecision<'_, D, V> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Proceed(lhs), Self::Proceed(rhs)) => lhs == rhs,
            (Self::Replay(lhs), Self::Replay(rhs)) => lhs == rhs,
            _ => false,
        }
    }
}

impl<D: KeyDomain, V: Eq> Eq for IdempotencyDecision<'_, D, V> {}

/// تذكرة `RAII` معتمة وأحادية النقل (`Move-Only`) لحجز مفتاح تكافؤ جارٍ (`InFlight`).
///
/// إذا أُسقطت التذكرة دون استدعاء [`Self::complete_at`] أو [`Self::complete`] أو [`Self::abort`]
/// (بسبب عودة مبكرة بـ `?` أو `panic`) فإنها تحرّر حجز `InFlight` تلقائيًا بشرط تطابق رقم الجيل،
/// وبصفر تخصيص كومة.
pub struct IdempotencyLease<'a, D: KeyDomain, V> {
    pub(crate) store: &'a IdempotencyStore<D, V>,
    pub(crate) blinded_key: BlindedKey<D>,
    pub(crate) generation: u64,
    pub(crate) settled: bool,
}

impl<D: KeyDomain, V> fmt::Debug for IdempotencyLease<'_, D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotencyLease")
            .field("blinded_key", &self.blinded_key)
            .field("generation", &self.generation)
            .field("settled", &self.settled)
            .finish()
    }
}

impl<D: KeyDomain, V> PartialEq for IdempotencyLease<'_, D, V> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.store, other.store)
            && self.blinded_key == other.blinded_key
            && self.generation == other.generation
    }
}

impl<D: KeyDomain, V> Eq for IdempotencyLease<'_, D, V> {}

/// خطأ تسوية تذكرة [`IdempotencyLease`] عبر [`IdempotencyStore::complete_at`] أو
/// [`IdempotencyStore::complete`] أو [`IdempotencyStore::abort`].
///
/// عند تمرير تذكرة تخص مخزنًا آخر، يُعيد [`Self::StoreMismatch`] التذكرة غير المستهلَكة
/// بالملكية إلى المستدعي دون إسقاطها، مما يُبقي قفل `inflight` الحي على المخزن الأصلي سليمًا.
#[non_exhaustive]
pub enum LeaseSettlementError<'a, D: KeyDomain, V> {
    /// التذكرة تنتمي إلى مخزن تكافؤ آخر؛ أُعيدت التذكرة غير مستهلَكة دون تحرير قفل المخزن الأصلي.
    StoreMismatch { lease: IdempotencyLease<'a, D, V> },
    /// خطأ تسوية على المخزن المالك نفسه (مثل [`IdempotencyError::StaleLease`] أو خطأ الساعة).
    Idempotency(IdempotencyError),
}

impl<'a, D: KeyDomain, V> LeaseSettlementError<'a, D, V> {
    /// يستعيد التذكرة غير المستهلَكة عند حدوث تعارض مخزن، أو يعيد `None` للأخطاء الأخرى.
    pub fn into_lease(self) -> Option<IdempotencyLease<'a, D, V>> {
        match self {
            Self::StoreMismatch { lease } => Some(lease),
            Self::Idempotency(_) => None,
        }
    }

    /// يعيد مرجعًا إلى [`IdempotencyError`] الداخلي إذا كان الخطأ من المخزن المالك نفسه.
    pub const fn as_idempotency_error(&self) -> Option<&IdempotencyError> {
        match self {
            Self::StoreMismatch { .. } => None,
            Self::Idempotency(err) => Some(err),
        }
    }
}

impl<D: KeyDomain, V> fmt::Debug for LeaseSettlementError<'_, D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StoreMismatch { lease } => f
                .debug_struct("StoreMismatch")
                .field("lease", lease)
                .finish(),
            Self::Idempotency(err) => f.debug_tuple("Idempotency").field(err).finish(),
        }
    }
}

impl<D: KeyDomain, V> PartialEq for LeaseSettlementError<'_, D, V> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::StoreMismatch { lease: lhs }, Self::StoreMismatch { lease: rhs }) => lhs == rhs,
            (Self::Idempotency(lhs), Self::Idempotency(rhs)) => lhs == rhs,
            _ => false,
        }
    }
}

impl<D: KeyDomain, V> Eq for LeaseSettlementError<'_, D, V> {}

impl<D: KeyDomain, V> fmt::Display for LeaseSettlementError<'_, D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StoreMismatch { .. } => {
                f.write_str("idempotency lease belongs to a different store instance")
            }
            Self::Idempotency(err) => err.fmt(f),
        }
    }
}

impl<D: KeyDomain, V> Error for LeaseSettlementError<'_, D, V> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StoreMismatch { .. } => None,
            Self::Idempotency(err) => Some(err),
        }
    }
}

impl<D: KeyDomain, V> From<IdempotencyError> for LeaseSettlementError<'_, D, V> {
    fn from(err: IdempotencyError) -> Self {
        Self::Idempotency(err)
    }
}

impl<D: KeyDomain, V> IdempotencyLease<'_, D, V> {
    /// يعيد رقم الجيل الفريد المرتبط بهذا الحجز داخل جدول `inflight`.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// ينقل الحجز من `inflight` إلى `completed` عند الطابع الزمني `now_unix` إذا كانت التذكرة ما زالت
    /// تملك الجيل الحي داخل `inflight`، وإلا يعيد [`IdempotencyError::StaleLease`] دون تعديل أي سجل أحدث.
    pub fn complete_at(mut self, response: V, now_unix: u64) -> Result<(), IdempotencyError> {
        let mut guard = self
            .store
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tables = &mut *guard;
        let pending = tables.watermark.stage(now_unix);
        let effective_now = pending.effective_now();
        let deadline = pending
            .try_deadline(self.store.config().completed_ttl_secs().max(1))
            .map_err(IdempotencyError::Clock)?;
        self.settled = true;
        let inflight_entry = match tables.inflight.occupied_entry(&self.blinded_key) {
            Some(occ) => {
                let is_live = occ.expires_at_unix().is_none_or(|exp| exp > effective_now);
                if is_live && occ.generation() == self.generation {
                    Some(occ.remove())
                } else {
                    None
                }
            }
            None => None,
        };
        let Some(inflight_entry) = inflight_entry else {
            return Err(IdempotencyError::StaleLease);
        };
        let effective_now = pending.commit();

        let entry_value = CompletedEntry {
            request_fingerprint: inflight_entry.request_fingerprint,
            response,
        };
        match tables
            .completed
            .entry_live_ref(&self.blinded_key, effective_now)
        {
            TtlEntryRef::Occupied(mut occ) => {
                *occ.get_mut() = entry_value;
                let _ = occ.update_expiry(Some(deadline.as_unix()));
            }
            TtlEntryRef::Vacant(vac) => {
                // `completed` uses `OverflowPolicy::EvictSoonest`, so insert succeeds whenever max_completed > 0.
                let _ = vac.insert_deadline(entry_value, deadline);
            }
        }
        Ok(())
    }

    /// ينقل الحجز من `inflight` إلى `completed` باستخدام الساعة الجدارية `clock`.
    pub fn complete(self, response: V, clock: &dyn Clock) -> Result<(), IdempotencyError> {
        let now_unix = clock.now_unix_secs()?;
        self.complete_at(response, now_unix)
    }

    /// يحرّر حجز `inflight` صراحةً عند فشل عابر إذا كانت التذكرة ما زالت تطابق جيل السجل،
    /// وإلا يعيد [`IdempotencyError::StaleLease`] دون المساس بأي حجز أحدث أو سجل مكتمل.
    pub fn abort(mut self) -> Result<(), IdempotencyError> {
        self.settled = true;
        let mut guard = self
            .store
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(occ) = guard.inflight.occupied_entry(&self.blinded_key) else {
            return Err(IdempotencyError::StaleLease);
        };
        if occ.generation() != self.generation {
            return Err(IdempotencyError::StaleLease);
        }
        let _ = occ.remove();
        Ok(())
    }
}

impl<D: KeyDomain, V> Drop for IdempotencyLease<'_, D, V> {
    fn drop(&mut self) {
        if !self.settled {
            let mut guard = self
                .store
                .tables
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(occ) = guard.inflight.occupied_entry(&self.blinded_key)
                && occ.generation() == self.generation
            {
                let _ = occ.remove();
            }
        }
    }
}
