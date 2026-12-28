//! مخزن تكافؤ (`Idempotency-Key`) موحّد بجدولين مفصولين داخل قفل واحد (`Mutex`):
//! - `inflight`: يستخدم [`OverflowPolicy::RejectOnFull`] لمنع طرد الطلبات الجارية وتفادي سباق `TOCTOU`.
//! - `completed`: يستخدم [`OverflowPolicy::EvictSoonest`] لحفظ الاستجابات المكتملة بذاكرة محكومة دون
//!   تجويع جدول `inflight`.
//!
//! يوفّر تذكرة `RAII` ([`IdempotencyLease`]) تلغي الحجز تلقائيًا عند الإسقاط (`Drop`) إذا لم تُستهلَك
//! عبر `complete` أو `abort`، ويقارن بصمات الحمولة بزمن ثابت عبر [`CtDigest32`].

use std::error::Error;
use std::fmt;
use std::sync::Mutex;

use secret_primitives::CtDigest32;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::clock::{Clock, ClockError};
use crate::entry::TtlEntryRef;
use crate::keyed::blinder::{BlindedKey, KeyBlinder, KeyDomain, KeyInput};
use crate::store::{BoundedTtlStore, OverflowPolicy};

/// السقف الافتراضي لعدد الطلبات الجارية (`InFlight`) المتزامنة.
pub const DEFAULT_MAX_INFLIGHT_IDEMPOTENCY: usize = 1_024;

/// السقف الافتراضي لعدد الاستجابات المكتملة (`Completed`) المخزّنة للإعادة.
pub const DEFAULT_MAX_COMPLETED_IDEMPOTENCY: usize = 4_096;

/// المهلة الافتراضية بالثواني لبقاء مفتاح في حالة `InFlight` قبل تحريره تلقائيًا.
pub const DEFAULT_INFLIGHT_TTL_SECS: u64 = 60;

/// المهلة الافتراضية بالثواني للاحتفاظ باستجابة مكتملة في `Completed`.
pub const DEFAULT_COMPLETED_TTL_SECS: u64 = 600;

/// إعدادات السعة والمهل الزمنية لمخزن [`IdempotencyStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdempotencyConfig {
    pub max_inflight: usize,
    pub max_completed: usize,
    pub inflight_ttl_secs: u64,
    pub completed_ttl_secs: u64,
}

impl Default for IdempotencyConfig {
    fn default() -> Self {
        Self {
            max_inflight: DEFAULT_MAX_INFLIGHT_IDEMPOTENCY,
            max_completed: DEFAULT_MAX_COMPLETED_IDEMPOTENCY,
            inflight_ttl_secs: DEFAULT_INFLIGHT_TTL_SECS,
            completed_ttl_secs: DEFAULT_COMPLETED_TTL_SECS,
        }
    }
}

impl IdempotencyConfig {
    /// ينشئ إعدادًا موحّد السعة والمهلة للجدولين (`inflight` و`completed`).
    pub const fn new(max_entries: usize, ttl_secs: u64) -> Self {
        Self {
            max_inflight: max_entries,
            max_completed: max_entries,
            inflight_ttl_secs: ttl_secs,
            completed_ttl_secs: ttl_secs,
        }
    }

    /// يضبط السقف الأقصى لجدول الطلبات الجارية (`inflight`).
    pub const fn with_max_inflight(mut self, max_inflight: usize) -> Self {
        self.max_inflight = max_inflight;
        self
    }

    /// يضبط السقف الأقصى لجدول الاستجابات المكتملة (`completed`).
    pub const fn with_max_completed(mut self, max_completed: usize) -> Self {
        self.max_completed = max_completed;
        self
    }

    /// يضبط مهلة `TTL` بالثواني لحجوزات `inflight`.
    pub const fn with_inflight_ttl_secs(mut self, inflight_ttl_secs: u64) -> Self {
        self.inflight_ttl_secs = inflight_ttl_secs;
        self
    }

    /// يضبط مهلة `TTL` بالثواني للاستجابات المخزّنة في `completed`.
    pub const fn with_completed_ttl_secs(mut self, completed_ttl_secs: u64) -> Self {
        self.completed_ttl_secs = completed_ttl_secs;
        self
    }
}

/// أخطاء عمليات مخزن [`IdempotencyStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdempotencyError {
    /// المفتاح محجوز حاليًا لطلب متزامن بنفس بصمة الحمولة (`409 Conflict`).
    InFlightConflict,
    /// أُعيد استخدام المفتاح ببصمة حمولة مختلفة (`409`/`422`).
    PayloadMismatch,
    /// امتلأ جدول `inflight` النشط ولا يمكن طرد الحجوزات الجارية (`503 Service Unavailable`).
    CapacityExceeded,
    /// انتهت صلاحية التذكرة أو استُبدل المفتاح بجيل أحدث أو أُكمل مسبقًا.
    StaleLease,
    /// فشلت الساعة الجدارية في توفير طابع زمني صالح (فشل مغلق).
    Clock(ClockError),
    /// تعذّر الحصول على عشوائية النظام لتهيئة معمّي المفاتيح.
    RandomnessUnavailable(getrandom::Error),
}

impl fmt::Display for IdempotencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InFlightConflict => {
                f.write_str("idempotency key is currently locked by an in-flight request")
            }
            Self::PayloadMismatch => {
                f.write_str("idempotency key reused with a different request payload")
            }
            Self::CapacityExceeded => f.write_str(
                "idempotency inflight capacity exceeded; retry after active keys expire",
            ),
            Self::StaleLease => {
                f.write_str("idempotency lease is stale, expired, or no longer in-flight")
            }
            Self::Clock(err) => write!(f, "idempotency clock error: {err}"),
            Self::RandomnessUnavailable(err) => {
                write!(
                    f,
                    "OS CSPRNG unavailable for idempotency key blinder: {err}"
                )
            }
        }
    }
}

impl Error for IdempotencyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Clock(err) => Some(err),
            Self::RandomnessUnavailable(err) => Some(err),
            Self::InFlightConflict
            | Self::PayloadMismatch
            | Self::CapacityExceeded
            | Self::StaleLease => None,
        }
    }
}

impl From<ClockError> for IdempotencyError {
    fn from(err: ClockError) -> Self {
        Self::Clock(err)
    }
}

impl From<getrandom::Error> for IdempotencyError {
    fn from(err: getrandom::Error) -> Self {
        Self::RandomnessUnavailable(err)
    }
}

#[derive(Debug)]
struct InFlightEntry {
    request_fingerprint: CtDigest32,
}

#[derive(Debug)]
struct CompletedEntry<V> {
    request_fingerprint: CtDigest32,
    response: V,
}

struct IdempotencyTables<D: KeyDomain, V> {
    inflight: BoundedTtlStore<BlindedKey<D>, InFlightEntry>,
    completed: BoundedTtlStore<BlindedKey<D>, CompletedEntry<V>>,
}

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
    store: &'a IdempotencyStore<D, V>,
    blinded_key: BlindedKey<D>,
    request_fingerprint: CtDigest32,
    generation: u64,
    settled: bool,
}

impl<D: KeyDomain, V> fmt::Debug for IdempotencyLease<'_, D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdempotencyLease")
            .field("blinded_key", &self.blinded_key)
            .field("request_fingerprint", &self.request_fingerprint)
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

impl<D: KeyDomain, V> IdempotencyLease<'_, D, V> {
    /// يعيد رقم الجيل الفريد المرتبط بهذا الحجز داخل جدول `inflight`.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// ينقل الحجز من `inflight` إلى `completed` عند الطابع الزمني `now_unix` إذا كانت التذكرة ما زالت
    /// تملك الجيل الحي داخل `inflight`، وإلا يعيد [`IdempotencyError::StaleLease`] دون تعديل أي سجل أحدث.
    pub fn complete_at(mut self, response: V, now_unix: u64) -> Result<(), IdempotencyError> {
        self.settled = true;
        let mut guard = self
            .store
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let owns_live_lease = match guard.inflight.occupied_entry(&self.blinded_key) {
            Some(occ) => {
                let is_live = occ.expires_at_unix().is_none_or(|exp| exp > now_unix);
                if is_live && occ.generation() == self.generation {
                    let _ = occ.remove();
                    true
                } else {
                    false
                }
            }
            None => false,
        };
        if !owns_live_lease {
            return Err(IdempotencyError::StaleLease);
        }

        let expires_at = now_unix.saturating_add(self.store.config.completed_ttl_secs);
        let entry_value = CompletedEntry {
            request_fingerprint: self.request_fingerprint.clone(),
            response,
        };
        match guard.completed.entry_live_ref(&self.blinded_key, now_unix) {
            TtlEntryRef::Occupied(mut occ) => {
                *occ.get_mut() = entry_value;
                let _ = occ.update_expiry(Some(expires_at));
            }
            TtlEntryRef::Vacant(vac) => {
                // `completed` uses `OverflowPolicy::EvictSoonest`, so insert succeeds whenever max_completed > 0.
                let _ = vac.insert(entry_value, expires_at);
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
        self.request_fingerprint.zeroize();
    }
}

/// مخزن تكافؤ (`Idempotency-Key`) محدود السعة ومعزول بالنطاق `D`، يفصل جدول الطلبات الجارية
/// (`inflight` بسياسة `RejectOnFull`) عن جدول الاستجابات المكتملة (`completed` بسياسة `EvictSoonest`)
/// مع تعمية مفاتيح خالية من القفل ([`KeyBlinder`]) ومقارنة بصمات ثابتة الزمن ([`CtDigest32`]).
pub struct IdempotencyStore<D: KeyDomain, V> {
    config: IdempotencyConfig,
    blinder: KeyBlinder<D>,
    tables: Mutex<IdempotencyTables<D, V>>,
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
        let inflight = BoundedTtlStore::new(config.max_inflight, OverflowPolicy::RejectOnFull);
        let completed = BoundedTtlStore::new(config.max_completed, OverflowPolicy::EvictSoonest);
        Self {
            config,
            blinder,
            tables: Mutex::new(IdempotencyTables {
                inflight,
                completed,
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
        guard.completed.prune_expired(now_unix);

        if let Some(existing) = guard.completed.get_live(&blinded_key, now_unix) {
            if existing.request_fingerprint == request_fingerprint {
                return Ok(IdempotencyDecision::Replay(existing.response.clone()));
            }
            return Err(IdempotencyError::PayloadMismatch);
        }

        match guard.inflight.entry_live_ref(&blinded_key, now_unix) {
            TtlEntryRef::Occupied(occ) => {
                if occ.get().request_fingerprint == request_fingerprint {
                    Err(IdempotencyError::InFlightConflict)
                } else {
                    Err(IdempotencyError::PayloadMismatch)
                }
            }
            TtlEntryRef::Vacant(vac) => {
                let expires_at = now_unix.saturating_add(self.config.inflight_ttl_secs);
                let generation = vac
                    .insert(
                        InFlightEntry {
                            request_fingerprint: request_fingerprint.clone(),
                        },
                        expires_at,
                    )
                    .map_err(|_| IdempotencyError::CapacityExceeded)?;

                Ok(IdempotencyDecision::Proceed(IdempotencyLease {
                    store: self,
                    blinded_key,
                    request_fingerprint,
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
    pub fn complete_at(
        &self,
        lease: IdempotencyLease<'_, D, V>,
        response: V,
        now_unix: u64,
    ) -> Result<(), IdempotencyError> {
        if !std::ptr::eq(self, lease.store) {
            return Err(IdempotencyError::StaleLease);
        }
        lease.complete_at(response, now_unix)
    }

    /// يكمل حجزًا باستخدام الساعة الجدارية `clock` (مغلّف مريح حول [`IdempotencyLease::complete`]).
    pub fn complete(
        &self,
        lease: IdempotencyLease<'_, D, V>,
        response: V,
        clock: &dyn Clock,
    ) -> Result<(), IdempotencyError> {
        if !std::ptr::eq(self, lease.store) {
            return Err(IdempotencyError::StaleLease);
        }
        lease.complete(response, clock)
    }

    /// يُلغي حجزًا صراحةً (مغلّف مريح حول [`IdempotencyLease::abort`]).
    pub fn abort(&self, lease: IdempotencyLease<'_, D, V>) -> Result<(), IdempotencyError> {
        if !std::ptr::eq(self, lease.store) {
            return Err(IdempotencyError::StaleLease);
        }
        lease.abort()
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
mod tests {
    use super::*;
    use crate::clock::FixedClock;
    use secret_primitives::SecretKeyBytes;

    crate::define_key_domains! {
        TestIdemDomain => b"ttl_store.test.idempotency.v1",
    }

    fn digest(byte: u8) -> CtDigest32 {
        CtDigest32::new([byte; 32])
    }

    #[test]
    fn completed_entries_do_not_starve_inflight_leases() {
        let config = IdempotencyConfig::new(2, 100);
        let store = IdempotencyStore::<TestIdemDomain, u32>::from_blinder(
            KeyBlinder::from_key(SecretKeyBytes::new([0x11; 32])),
            config,
        );

        // Fill `completed` table (cap = 2) and verify `inflight` still has full capacity (2).
        for (idx, key) in ["c1", "c2", "c3"].into_iter().enumerate() {
            let IdempotencyDecision::Proceed(lease) = store
                .reserve_at(key, digest(idx as u8 + 1), 1_000 + idx as u64)
                .unwrap()
            else {
                panic!("expected Proceed");
            };
            lease
                .complete_at(100 + idx as u32, 1_000 + idx as u64)
                .unwrap();
        }
        // `completed` uses EvictSoonest, so c1 was evicted and c2/c3 remain (len == 2), while inflight == 0.
        assert_eq!(store.completed_len(), 2);
        assert_eq!(store.inflight_len(), 0);

        let _l1 = match store.reserve_at("in1", digest(0xA1), 1_010).unwrap() {
            IdempotencyDecision::Proceed(lease) => lease,
            IdempotencyDecision::Replay(_) => panic!("expected Proceed"),
        };
        let _l2 = match store.reserve_at("in2", digest(0xA2), 1_011).unwrap() {
            IdempotencyDecision::Proceed(lease) => lease,
            IdempotencyDecision::Replay(_) => panic!("expected Proceed"),
        };
        assert_eq!(store.inflight_len(), 2);

        // Third concurrent inflight fails closed with CapacityExceeded without evicting in1/in2.
        assert_eq!(
            store.reserve_at("in3", digest(0xA3), 1_012),
            Err(IdempotencyError::CapacityExceeded)
        );
        assert_eq!(
            store.reserve_at("in1", digest(0xA1), 1_012),
            Err(IdempotencyError::InFlightConflict)
        );
    }

    #[test]
    fn dropping_unsettled_lease_automatically_rolls_back_inflight() {
        let store = IdempotencyStore::<TestIdemDomain, u32>::try_new(IdempotencyConfig::new(4, 60))
            .unwrap();
        {
            let IdempotencyDecision::Proceed(lease) =
                store.reserve_at("k-drop", digest(0x22), 1_000).unwrap()
            else {
                panic!("expected Proceed");
            };
            assert_eq!(store.inflight_len(), 1);
            drop(lease);
        }
        assert_eq!(store.inflight_len(), 0);

        let IdempotencyDecision::Proceed(lease2) =
            store.reserve_at("k-drop", digest(0x22), 1_001).unwrap()
        else {
            panic!("expected Proceed after RAII drop rollback");
        };
        let clock = FixedClock::new(1_001);
        lease2.complete(42, &clock).unwrap();
        assert_eq!(
            store.reserve("k-drop", digest(0x22), &clock),
            Ok(IdempotencyDecision::Replay(42))
        );
    }

    #[test]
    fn stale_lease_drop_and_complete_do_not_clobber_newer_generation() {
        let store = IdempotencyStore::<TestIdemDomain, u32>::try_new(IdempotencyConfig::new(4, 10))
            .unwrap();

        let IdempotencyDecision::Proceed(lease_a) =
            store.reserve_at("k-race", digest(0x33), 1_000).unwrap()
        else {
            panic!("expected Proceed for worker A");
        };
        // After expiry (1010), worker B takes over the key.
        let IdempotencyDecision::Proceed(lease_b) =
            store.reserve_at("k-race", digest(0x33), 1_015).unwrap()
        else {
            panic!("expected Proceed for worker B");
        };

        // Worker A dropping or attempting complete/abort must not remove or overwrite worker B.
        assert_eq!(
            lease_a.complete_at(999, 1_016),
            Err(IdempotencyError::StaleLease)
        );
        assert_eq!(
            store.reserve_at("k-race", digest(0x33), 1_016),
            Err(IdempotencyError::InFlightConflict)
        );

        lease_b.complete_at(777, 1_016).unwrap();
        assert_eq!(
            store.reserve_at("k-race", digest(0x33), 1_017),
            Ok(IdempotencyDecision::Replay(777))
        );
    }

    #[test]
    fn payload_digest_mismatch_rejected_for_both_inflight_and_completed() {
        let store = IdempotencyStore::<TestIdemDomain, u32>::try_new(IdempotencyConfig::new(4, 60))
            .unwrap();
        let IdempotencyDecision::Proceed(lease) =
            store.reserve_at("k-fp", digest(0x44), 1_000).unwrap()
        else {
            panic!("expected Proceed");
        };
        assert_eq!(
            store.reserve_at("k-fp", digest(0x45), 1_001),
            Err(IdempotencyError::PayloadMismatch)
        );
        lease.complete_at(1, 1_002).unwrap();
        assert_eq!(
            store.reserve_at("k-fp", digest(0x45), 1_003),
            Err(IdempotencyError::PayloadMismatch)
        );
    }
}
