#![forbid(unsafe_code)]

//! مخزن تكافؤ (`Idempotency-Key`) موحّد بجدولين مفصولين داخل قفل واحد (`Mutex`):
//! - `inflight`: يستخدم [`OverflowPolicy::RejectOnFull`] لمنع طرد الطلبات الجارية وتفادي سباق `TOCTOU`.
//! - `completed`: يستخدم [`OverflowPolicy::EvictSoonest`] لحفظ الاستجابات المكتملة بذاكرة محكومة دون
//!   تجويع جدول `inflight`.
//!
//! يوفّر تذكرة `RAII` ([`IdempotencyLease`]) تلغي الحجز تلقائيًا عند الإسقاط (`Drop`) إذا لم تُستهلَك
//! عبر `complete` أو `abort`، ويقارن بصمات الحمولة بزمن ثابت عبر [`CtDigest32`].

mod config;
mod fingerprinted;
mod lease;

use std::fmt;
use std::sync::Mutex;

use secret_primitives::CtDigest32;
use ttl_store::keyed::{BlindedKey, KeyBlinder, KeyDomain, KeyInput};
use ttl_store::{BoundedTtlStore, Clock, MonotonicWatermark, OverflowPolicy, TtlEntryRef};
use zeroize::ZeroizeOnDrop;

pub use self::config::{
    DEFAULT_COMPLETED_TTL_SECS, DEFAULT_INFLIGHT_TTL_SECS, DEFAULT_MAX_COMPLETED_IDEMPOTENCY,
    DEFAULT_MAX_INFLIGHT_IDEMPOTENCY, IdempotencyConfig, IdempotencyError,
};
pub use self::fingerprinted::FingerprintedIdempotencyStore;
pub use self::lease::{IdempotencyDecision, IdempotencyLease, LeaseSettlementError};

#[derive(Debug)]
pub(crate) struct InFlightEntry {
    pub(crate) request_fingerprint: CtDigest32,
}

#[derive(Debug)]
pub(crate) struct CompletedEntry<V> {
    pub(crate) request_fingerprint: CtDigest32,
    pub(crate) response: V,
}

pub(crate) struct IdempotencyTables<D: KeyDomain, V> {
    pub(crate) inflight: BoundedTtlStore<BlindedKey<D>, InFlightEntry>,
    pub(crate) completed: BoundedTtlStore<BlindedKey<D>, CompletedEntry<V>>,
    pub(crate) watermark: MonotonicWatermark,
}

/// مخزن تكافؤ (`Idempotency-Key`) محدود السعة ومعزول بالنطاق `D`، يفصل جدول الطلبات الجارية
/// (`inflight` بسياسة `RejectOnFull`) عن جدول الاستجابات المكتملة (`completed` بسياسة `EvictSoonest`)
/// مع تعمية مفاتيح خالية من القفل ([`KeyBlinder`]) ومقارنة بصمات ثابتة الزمن ([`CtDigest32`]).
pub struct IdempotencyStore<D: KeyDomain, V> {
    config: IdempotencyConfig,
    blinder: KeyBlinder<D>,
    pub(crate) tables: Mutex<IdempotencyTables<D, V>>,
}

impl<D: KeyDomain, V> Drop for IdempotencyStore<D, V> {
    fn drop(&mut self) {
        if let Ok(tables) = self.tables.get_mut() {
            tables.inflight.clear();
            tables.completed.clear();
        }
    }
}

impl<D: KeyDomain, V: ZeroizeOnDrop> ZeroizeOnDrop for IdempotencyStore<D, V> {}

impl<D: KeyDomain, V> fmt::Debug for IdempotencyStore<D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotencyStore")
            .field("config", &self.config)
            .field("blinder", &self.blinder)
            .finish_non_exhaustive()
    }
}

impl<D: KeyDomain, V> IdempotencyStore<D, V> {
    /// ينشئ مخزن تكافؤ جديدًا بمفتاح تعمية عشوائي من عشوائية النظام (`CSPRNG`).
    pub fn try_new(config: IdempotencyConfig) -> Result<Self, IdempotencyError> {
        let blinder = KeyBlinder::try_new()?;
        Ok(Self::from_blinder(blinder, config))
    }

    /// ينشئ مخزن تكافؤ باستخدام معمّي مفاتيح مُهيّأ مسبقًا (مثل مفتاح مشتق عبر HKDF/HMAC).
    pub fn from_blinder(blinder: KeyBlinder<D>, config: IdempotencyConfig) -> Self {
        let inflight = BoundedTtlStore::new(config.max_inflight(), OverflowPolicy::RejectOnFull);
        let completed = BoundedTtlStore::new(config.max_completed(), OverflowPolicy::EvictSoonest);
        Self {
            config,
            blinder,
            tables: Mutex::new(IdempotencyTables {
                inflight,
                completed,
                watermark: MonotonicWatermark::new(),
            }),
        }
    }

    /// يعيد إعدادات المخزن الحالية.
    pub const fn config(&self) -> IdempotencyConfig {
        self.config
    }

    /// يعيد مرجعًا إلى معمّي المفاتيح الداخلي لحساب [`BlindedKey`] خارج القفل عند الحاجة.
    pub const fn blinder(&self) -> &KeyBlinder<D> {
        &self.blinder
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    pub fn watermark(&self) -> Option<u64> {
        self.tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .watermark
            .current()
    }

    /// يفحص المفتاح عند الطابع الزمني `now_unix` ذرّيًا:
    /// - يعيد `Ok(IdempotencyDecision::Replay(v))` إذا كانت الاستجابة مكتملة وبصمة الحمولة مطابقة.
    /// - يعيد `Err(IdempotencyError::PayloadMismatch)` إذا اختلفت بصمة الحمولة.
    /// - يعيد `Err(IdempotencyError::InFlightConflict)` إذا كان الطلب ما زال جاريًا بنفس البصمة.
    /// - يعيد `Err(IdempotencyError::CapacityExceeded)` إذا امتلأ جدول `inflight`.
    /// - وإلا يحجز المفتاح ويعيد `Ok(IdempotencyDecision::Proceed(lease))`.
    pub fn reserve_at<'a, K: KeyInput<D>>(
        &'a self,
        key: K,
        request_fingerprint: CtDigest32,
        now_unix: u64,
    ) -> Result<IdempotencyDecision<'a, D, V>, IdempotencyError>
    where
        V: Clone,
    {
        let blinded_key = key.into_blinded_key(&self.blinder);

        let mut guard = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tables = &mut *guard;
        let pending = tables.watermark.stage(now_unix);
        let effective_now = pending.effective_now();
        let deadline = pending
            .try_deadline(self.config.inflight_ttl_secs().max(1))
            .map_err(IdempotencyError::Clock)?;

        if let Some(existing) = tables.completed.get_live(&blinded_key, effective_now) {
            if existing.request_fingerprint == request_fingerprint {
                let response = existing.response.clone();
                let effective_now = pending.commit();
                tables.completed.prune_expired(effective_now);
                return Ok(IdempotencyDecision::Replay(response));
            }
            return Err(IdempotencyError::PayloadMismatch);
        }

        if let Some(existing) = tables.inflight.get_live(&blinded_key, effective_now) {
            if existing.request_fingerprint == request_fingerprint {
                return Err(IdempotencyError::InFlightConflict);
            }
            return Err(IdempotencyError::PayloadMismatch);
        }

        let has_inflight_capacity = tables.inflight.len() < tables.inflight.max_entries()
            || tables.inflight.get(&blinded_key).is_some()
            || tables
                .inflight
                .earliest_live_expiry()
                .is_some_and(|exp| exp <= effective_now);
        if !has_inflight_capacity {
            return Err(IdempotencyError::CapacityExceeded);
        }

        let effective_now = pending.commit();
        tables.completed.prune_expired(effective_now);

        match tables.inflight.entry_live_ref(&blinded_key, effective_now) {
            TtlEntryRef::Occupied(occ) => {
                if occ.get().request_fingerprint == request_fingerprint {
                    Err(IdempotencyError::InFlightConflict)
                } else {
                    Err(IdempotencyError::PayloadMismatch)
                }
            }
            TtlEntryRef::Vacant(vac) => {
                let generation = vac
                    .insert_deadline(
                        InFlightEntry {
                            request_fingerprint,
                        },
                        deadline,
                    )
                    .map_err(|_| IdempotencyError::CapacityExceeded)?;

                Ok(IdempotencyDecision::Proceed(IdempotencyLease {
                    store: self,
                    blinded_key,
                    generation,
                    settled: false,
                }))
            }
        }
    }

    /// يفحص المفتاح ذرّيًا باستخدام الساعة الجدارية `clock`.
    pub fn reserve<'a, K: KeyInput<D>>(
        &'a self,
        key: K,
        request_fingerprint: CtDigest32,
        clock: &dyn Clock,
    ) -> Result<IdempotencyDecision<'a, D, V>, IdempotencyError>
    where
        V: Clone,
    {
        let now_unix = clock.now_unix_secs()?;
        self.reserve_at(key, request_fingerprint, now_unix)
    }

    /// يكمل حجزًا عند الطابع الزمني `now_unix` (مغلّف مريح حول [`IdempotencyLease::complete_at`]).
    ///
    /// عند تمرير تذكرة تنتمي لمخزن آخر، يعيد [`LeaseSettlementError::StoreMismatch`] محمّلًا بالتذكرة
    /// غير المستهلَكة دون إسقاطها أو تحرير قفل المخزن الأصلي.
    pub fn complete_at<'a>(
        &self,
        lease: IdempotencyLease<'a, D, V>,
        response: V,
        now_unix: u64,
    ) -> Result<(), LeaseSettlementError<'a, D, V>> {
        if !std::ptr::eq(self, lease.store) {
            return Err(LeaseSettlementError::StoreMismatch { lease });
        }
        lease
            .complete_at(response, now_unix)
            .map_err(LeaseSettlementError::Idempotency)
    }

    /// يكمل حجزًا باستخدام الساعة الجدارية `clock` (مغلّف مريح حول [`IdempotencyLease::complete`]).
    ///
    /// عند تمرير تذكرة تنتمي لمخزن آخر، يعيد [`LeaseSettlementError::StoreMismatch`] محمّلًا بالتذكرة
    /// غير المستهلَكة دون إسقاطها أو تحرير قفل المخزن الأصلي.
    pub fn complete<'a>(
        &self,
        lease: IdempotencyLease<'a, D, V>,
        response: V,
        clock: &dyn Clock,
    ) -> Result<(), LeaseSettlementError<'a, D, V>> {
        if !std::ptr::eq(self, lease.store) {
            return Err(LeaseSettlementError::StoreMismatch { lease });
        }
        lease
            .complete(response, clock)
            .map_err(LeaseSettlementError::Idempotency)
    }

    /// يُلغي حجزًا صراحةً (مغلّف مريح حول [`IdempotencyLease::abort`]).
    ///
    /// عند تمرير تذكرة تنتمي لمخزن آخر، يعيد [`LeaseSettlementError::StoreMismatch`] محمّلًا بالتذكرة
    /// غير المستهلَكة دون إسقاطها أو تحرير قفل المخزن الأصلي.
    pub fn abort<'a>(
        &self,
        lease: IdempotencyLease<'a, D, V>,
    ) -> Result<(), LeaseSettlementError<'a, D, V>> {
        if !std::ptr::eq(self, lease.store) {
            return Err(LeaseSettlementError::StoreMismatch { lease });
        }
        lease.abort().map_err(LeaseSettlementError::Idempotency)
    }

    /// عدد السجلات الحالية في جدول `inflight`.
    pub fn inflight_len(&self) -> usize {
        self.tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .inflight
            .len()
    }

    /// عدد السجلات الحالية في جدول `completed`.
    pub fn completed_len(&self) -> usize {
        self.tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .completed
            .len()
    }

    /// إجمالي السجلات المخزّنة في كلا الجدولين (`inflight + completed`).
    pub fn len(&self) -> usize {
        let guard = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.inflight.len() + guard.completed.len()
    }

    /// يعيد `true` إذا كان كلا الجدولين فارغَين.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests;
