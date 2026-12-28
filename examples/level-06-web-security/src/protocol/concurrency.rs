//! حراس الحجز الذرّي بمفتاح التكافؤ (`IdempotentReservationGuard`) والحصص الذرّية (`AtomicQuotaGuard`).

use crate::key_domains::ReservationKeyDomain;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use ttl_store::keyed::{BlindedKey, KeyBlinder};
use ttl_store::{BoundedTtlStore, OverflowPolicy, TtlEntry};
use zeroize::ZeroizeOnDrop;

const DEFAULT_MAX_SEEN_KEYS: usize = 10_000;

/// أخطاء الحجز الذرّي وتجاوز الحصص وتضارب مفاتيح التكافؤ.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReservationError {
    #[error("insufficient balance or quota for reservation")]
    LimitOverrun,
    #[error("reservation requires a non-empty idempotency key and amount > 0")]
    InvalidReservation,
    #[error("idempotency key reused with a different amount")]
    IdempotencyConflict,
    #[error("reservation state lock poisoned")]
    StatePoisoned,
    #[error("OS CSPRNG unavailable while initializing reservation guard")]
    RngUnavailable,
}

/// نتيجة حجز رصيد متكافئ (`Idempotent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationOutcome {
    /// تم تنفيذ الحجز لأول مرة، مع الرصيد المتبقي الجديد.
    Reserved { remaining: u64 },
    /// تم إعادة طلب بنفس مفتاح التكافؤ؛ أُعيدت النتيجة دون خصم مزدوج.
    Replayed { remaining: u64 },
}

#[derive(Debug)]
struct GuardState {
    remaining: u64,
    next_seq: u64,
    seen_keys: BoundedTtlStore<BlindedKey<ReservationKeyDomain>, u64>,
}

/// حارس حجز ذرّي بمفتاح تكافؤ يمنع تجاوز الحد (Limit Overrun) وسباقات التزامن (Single-Packet Race).
///
/// # قيد الإخلاء بالترتيب (FIFO Eviction Limitation)
/// عندما يمتلئ جدول `seen_keys` ويصل إلى `max_keys`، يُخلى أقدم مفتاح تكافؤ وفق سياسة **FIFO**.
/// إذا أعاد العميل إرسال مفتاح تكافؤ قديم بعد إخلائه، فسيُعامَل كطلب حجز جديد (مما قد يسبّب
/// خصمًا مزدوجًا). لذلك في **بيئات الإنتاج** يجب حفظ مفاتيح التكافؤ في قاعدة بيانات مع
/// قيد **`UNIQUE`** وفترة احتفاظ (**TTL**) أطول صراحةً من نافذة إعادة المحاولة للعميل
/// (Client Retry Window).
#[derive(Debug)]
pub struct IdempotentReservationGuard {
    blinder: KeyBlinder<ReservationKeyDomain>,
    state: Mutex<GuardState>,
}

impl Drop for IdempotentReservationGuard {
    fn drop(&mut self) {
        if let Ok(state) = self.state.get_mut() {
            state.seen_keys.clear();
        }
    }
}

impl ZeroizeOnDrop for IdempotentReservationGuard {}

impl IdempotentReservationGuard {
    /// ينشئ حارسًا برصيد أولي محدد وسقف افتراضي لعدد المفاتيح المخزَّنة دون `panic!`.
    pub fn try_new(initial_balance: u64) -> Result<Self, ReservationError> {
        Self::try_with_max_keys(initial_balance, DEFAULT_MAX_SEEN_KEYS)
    }

    /// ينشئ حارسًا برصيد أولي محدد وسقف صريح لعدد مفاتيح التكافؤ المخزَّنة لمنع نمو الذاكرة بلا حد دون `panic!`.
    pub fn try_with_max_keys(
        initial_balance: u64,
        max_keys: usize,
    ) -> Result<Self, ReservationError> {
        let blinder = KeyBlinder::try_new().map_err(|_| ReservationError::RngUnavailable)?;
        let seen_keys = BoundedTtlStore::new(max_keys.max(1), OverflowPolicy::EvictSoonest);
        Ok(Self {
            blinder,
            state: Mutex::new(GuardState {
                remaining: initial_balance,
                next_seq: 1,
                seen_keys,
            }),
        })
    }

    /// يحجز مبلغًا بشكل ذرّي؛ إذا تكرّر `idempotency_key` بنفس المبلغ لا يُخصم مجددًا.
    pub fn reserve(
        &self,
        idempotency_key: &str,
        amount: u64,
    ) -> Result<ReservationOutcome, ReservationError> {
        if idempotency_key.is_empty() || amount == 0 {
            return Err(ReservationError::InvalidReservation);
        }
        let blinded = self.blinder.blind(idempotency_key);
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ReservationError::StatePoisoned)?;
        let state = &mut *guard;
        match state.seen_keys.entry(blinded) {
            TtlEntry::Occupied(occ) => {
                if *occ.get() != amount {
                    return Err(ReservationError::IdempotencyConflict);
                }
                Ok(ReservationOutcome::Replayed {
                    remaining: state.remaining,
                })
            }
            TtlEntry::Vacant(vac) => {
                if amount > state.remaining {
                    return Err(ReservationError::LimitOverrun);
                }
                let seq = state.next_seq;
                state.next_seq = state.next_seq.saturating_add(1);
                state.remaining -= amount;
                let _ = vac.insert(amount, seq);
                Ok(ReservationOutcome::Reserved {
                    remaining: state.remaining,
                })
            }
        }
    }

    /// يعيد الرصيد المتبقي الحالي.
    pub fn remaining(&self) -> Result<u64, ReservationError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| ReservationError::StatePoisoned)?;
        Ok(guard.remaining)
    }

    /// يعيد عدد مفاتيح التكافؤ المخزَّنة حاليًا.
    pub fn tracked_keys_len(&self) -> Result<usize, ReservationError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| ReservationError::StatePoisoned)?;
        Ok(guard.seen_keys.len())
    }
}

/// حارس حصة خالٍ من الأقفال (`Lock-Free CAS`) باستخدام `AtomicU64::compare_exchange_weak`
/// لمنع سباق `TOCTOU` / `Limit Overrun` حتى تحت هجوم الحزمة الواحدة (`Single-Packet Attack`).
#[derive(Debug)]
pub struct AtomicQuotaGuard {
    remaining: AtomicU64,
}

impl AtomicQuotaGuard {
    pub fn new(initial_quota: u64) -> Self {
        Self {
            remaining: AtomicU64::new(initial_quota),
        }
    }

    /// يحاول خصم `amount` بشكل ذرّي بحلقة Compare-And-Swap؛ يفشل بـ `LimitOverrun`
    /// دون أي نافذة TOCTOU بين القراءة والكتابة.
    pub fn try_consume(&self, amount: u64) -> Result<u64, ReservationError> {
        if amount == 0 {
            return Err(ReservationError::InvalidReservation);
        }
        let mut current = self.remaining.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_sub(amount) else {
                return Err(ReservationError::LimitOverrun);
            };
            match self.remaining.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(observed) => current = observed,
            }
        }
    }

    pub fn remaining(&self) -> u64 {
        self.remaining.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservation_guard_blinds_idempotency_keys_and_redacts_debug() {
        let guard = IdempotentReservationGuard::try_with_max_keys(100, 4).unwrap();
        assert_eq!(
            guard.reserve("res-secret-key-1", 25),
            Ok(ReservationOutcome::Reserved { remaining: 75 })
        );
        assert_eq!(
            guard.reserve("res-secret-key-1", 25),
            Ok(ReservationOutcome::Replayed { remaining: 75 })
        );
        let rendered = format!("{guard:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("res-secret-key-1"));
    }
}
