//! حراس الحجز الذرّي بمفتاح التكافؤ (`IdempotentReservationGuard`) والحصص الذرّية (`AtomicQuotaGuard`).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

const DEFAULT_MAX_SEEN_KEYS: usize = 10_000;

/// أخطاء الحجز الذرّي وتجاوز الحصص وتضارب مفاتيح التكافؤ.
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
    max_keys: usize,
    seen_keys: HashMap<Arc<str>, u64>,
    key_order: VecDeque<Arc<str>>,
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
    state: Mutex<GuardState>,
}

impl IdempotentReservationGuard {
    /// ينشئ حارسًا برصيد أولي محدد وسقف افتراضي لعدد المفاتيح المخزَّنة.
    pub fn new(initial_balance: u64) -> Self {
        Self::with_max_keys(initial_balance, DEFAULT_MAX_SEEN_KEYS)
    }

    /// ينشئ حارسًا برصيد أولي محدد وسقف صريح لعدد مفاتيح التكافؤ المخزَّنة لمنع نمو الذاكرة بلا حد.
    pub fn with_max_keys(initial_balance: u64, max_keys: usize) -> Self {
        Self {
            state: Mutex::new(GuardState {
                remaining: initial_balance,
                max_keys: max_keys.max(1),
                seen_keys: HashMap::new(),
                key_order: VecDeque::new(),
            }),
        }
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
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ReservationError::StatePoisoned)?;
        if let Some(&prev_amount) = guard.seen_keys.get(idempotency_key) {
            if prev_amount != amount {
                return Err(ReservationError::IdempotencyConflict);
            }
            return Ok(ReservationOutcome::Replayed {
                remaining: guard.remaining,
            });
        }

        if amount > guard.remaining {
            return Err(ReservationError::LimitOverrun);
        }

        while guard.seen_keys.len() >= guard.max_keys {
            if let Some(oldest) = guard.key_order.pop_front() {
                guard.seen_keys.remove(&oldest);
            } else {
                break;
            }
        }

        guard.remaining -= amount;
        let key_shared: Arc<str> = Arc::from(idempotency_key);
        guard.seen_keys.insert(Arc::clone(&key_shared), amount);
        guard.key_order.push_back(key_shared);
        Ok(ReservationOutcome::Reserved {
            remaining: guard.remaining,
        })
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
    fn reservation_guard_shares_arc_keys_between_table_and_fifo_queue() {
        let guard = IdempotentReservationGuard::with_max_keys(100, 4);
        assert_eq!(
            guard.reserve("res-key-1", 25),
            Ok(ReservationOutcome::Reserved { remaining: 75 })
        );
        let state = guard.state.lock().unwrap();
        let (map_key, _) = state
            .seen_keys
            .get_key_value("res-key-1")
            .expect("reservation key must exist");
        let queue_key = state.key_order.front().expect("queue key must exist");
        assert!(Arc::ptr_eq(map_key, queue_key));
        assert_eq!(Arc::strong_count(map_key), 2);
    }
}
