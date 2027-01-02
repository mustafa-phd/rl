//! محدِّدات معدل الطلبات محدودة الذاكرة (`FixedWindowLimiter` و`SplitLockoutStore`) فوق
//! [`BoundedTtlStore`] و[`KeyBlinder`] مع تعمية مفاتيح صفرية التخصيص على المكدّس،
//! وتصفير الأسرار عند الإسقاط (`ZeroizeOnDrop`)، وتنسيق `Debug` محجوب تحت `#![forbid(unsafe_code)]`.

use std::error::Error;
use std::fmt;
use std::sync::Mutex;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::clock::{AtomicMonotonicWatermark, MonotonicWatermark};
use crate::entry::FutureDeadline;
use crate::keyed::{BlindedKey, KeyBlinder, KeyDomain};
use crate::{BoundedTtlStore, OverflowPolicy, TtlEntry};

/// أخطاء تحديد معدل الطلبات وتهيئة معمّي المفاتيح.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitError {
    /// تعذّر الحصول على عشوائية آمنة تشفيريًا من نظام التشغيل عند تهيئة معمّي المفاتيح.
    RngUnavailable,
    /// تجاوز المفتاح السقف المسموح به ضمن النافذة الزمنية الحالية؛ يُعاد السماح عند `retry_after_unix`.
    LimitExceeded { retry_after_unix: u64 },
    /// تجاوز حساب موعد الانتهاء أو القفل حدود `u64::MAX` (فيضان زمني).
    ClockOverflow,
    /// تسمّم قفل محدِّد المعدل بعد ذعر خيط آخر أثناء التعديل (فشل مغلق).
    StatePoisoned,
}

impl fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RngUnavailable => {
                f.write_str("OS CSPRNG unavailable while initializing rate limiter")
            }
            Self::LimitExceeded { retry_after_unix } => {
                write!(
                    f,
                    "rate limit exceeded until unix timestamp {retry_after_unix}"
                )
            }
            Self::ClockOverflow => f.write_str("clock timestamp or deadline overflowed u64::MAX"),
            Self::StatePoisoned => f.write_str("rate limiter lock poisoned"),
        }
    }
}

impl Error for RateLimitError {}

/// حالة عدّاد نافذة ثابتة (`window_start`, `count`) مُصفَّرة حتميًا عند الإسقاط.
#[derive(Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct FixedWindowCounter {
    window_start: u64,
    count: u32,
}

struct FixedWindowState<D: KeyDomain> {
    buckets: BoundedTtlStore<BlindedKey<D>, FixedWindowCounter>,
    watermark: MonotonicWatermark,
}

/// محدِّد معدل طلبات بنافذة ثابتة محدود السعة لكل مفتاح فوق [`BoundedTtlStore`] مع [`KeyBlinder`]
/// خارج قفل [`Mutex`] (تعمية مفاتيح على المكدّس بصفر تخصيصات كومة عند الفحص أو الرفض).
pub struct FixedWindowLimiter<D: KeyDomain> {
    max_requests: u32,
    window_secs: u64,
    max_entries: usize,
    blinder: KeyBlinder<D>,
    buckets: Mutex<FixedWindowState<D>>,
}

impl<D: KeyDomain> fmt::Debug for FixedWindowLimiter<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("FixedWindowLimiter");
        ds.field("max_requests", &self.max_requests)
            .field("window_secs", &self.window_secs);
        match self.buckets.lock() {
            Ok(guard) => {
                ds.field("tracked_keys", &guard.buckets.len());
            }
            Err(_) => {
                ds.field("tracked_keys", &"<poisoned>");
            }
        }
        ds.field("blinder", &"[REDACTED]")
            .field("buckets", &"[REDACTED]")
            .finish()
    }
}

impl<D: KeyDomain> Drop for FixedWindowLimiter<D> {
    fn drop(&mut self) {
        if let Ok(state) = self.buckets.get_mut() {
            state.buckets.clear();
        }
    }
}

impl<D: KeyDomain> ZeroizeOnDrop for FixedWindowLimiter<D> {}

impl<D: KeyDomain> FixedWindowLimiter<D> {
    /// ينشئ محدِّدًا محدود السعة يسمح بحد أقصى `max_requests` خلال `window_secs` لكل مفتاح
    /// بسياسة إخلاء [`OverflowPolicy::EvictSoonest`].
    pub fn try_new(
        max_requests: u32,
        window_secs: u64,
        max_entries: usize,
    ) -> Result<Self, RateLimitError> {
        Self::try_with_overflow_policy(
            max_requests,
            window_secs,
            max_entries,
            OverflowPolicy::EvictSoonest,
        )
    }

    /// ينشئ محدِّدًا محدود السعة مع سياسة امتلاء صريحة ([`OverflowPolicy`]).
    pub fn try_with_overflow_policy(
        max_requests: u32,
        window_secs: u64,
        max_entries: usize,
        policy: OverflowPolicy,
    ) -> Result<Self, RateLimitError> {
        let blinder = KeyBlinder::try_new().map_err(|_| RateLimitError::RngUnavailable)?;
        let max_entries = max_entries.max(1);
        let store = BoundedTtlStore::new(max_entries, policy);
        Ok(Self {
            max_requests: max_requests.max(1),
            window_secs: window_secs.max(1),
            max_entries,
            blinder,
            buckets: Mutex::new(FixedWindowState {
                buckets: store,
                watermark: MonotonicWatermark::new(),
            }),
        })
    }

    /// يفحص ويستهلك وحدة حصّة واحدة لمفتاح نصي مفرد عند الطابع الزمني `now_unix`.
    pub fn check_at(&self, key: &str, now_unix: u64) -> Result<(), RateLimitError> {
        self.check_parts_at(&[key.as_bytes()], now_unix)
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    pub fn watermark(&self) -> Result<Option<u64>, RateLimitError> {
        let guard = self
            .buckets
            .lock()
            .map_err(|_| RateLimitError::StatePoisoned)?;
        Ok(guard.watermark.current())
    }

    /// يفحص ويستهلك وحدة حصّة واحدة لمفتاح مركّب (`&[&[u8]]`) بتعمية على المكدّس خارج القفل
    /// بصفر تخصيصات كومة عند المسار الدافئ والرفض، مع تثبيت العلامة المائية فقط عند القبول.
    pub fn check_parts_at(&self, parts: &[&[u8]], now_unix: u64) -> Result<(), RateLimitError> {
        let blinded = self.blinder.blind_parts(parts);
        let mut guard = self
            .buckets
            .lock()
            .map_err(|_| RateLimitError::StatePoisoned)?;
        let state = &mut *guard;
        let pending = state.watermark.stage(now_unix);
        let effective_now = pending.effective_now();
        let next_expiry = pending
            .try_deadline(self.window_secs)
            .map_err(|_| RateLimitError::ClockOverflow)?;

        if let Some(entry) = state.buckets.get_live(&blinded, effective_now) {
            if effective_now.saturating_sub(entry.window_start) < self.window_secs
                && entry.count >= self.max_requests
            {
                let retry_after_unix = FutureDeadline::after(entry.window_start, self.window_secs)
                    .ok_or(RateLimitError::ClockOverflow)?
                    .as_unix();
                return Err(RateLimitError::LimitExceeded { retry_after_unix });
            }
        } else {
            let max_entries = state.buckets.max_entries();
            let has_capacity = max_entries > 0
                && (state.buckets.len() < max_entries
                    || state.buckets.get(&blinded).is_some()
                    || state
                        .buckets
                        .earliest_live_expiry()
                        .is_some_and(|exp| exp <= effective_now)
                    || (state.buckets.overflow_policy() == OverflowPolicy::EvictSoonest
                        && state.buckets.earliest_live_expiry().is_some()));
            if !has_capacity {
                return Err(RateLimitError::LimitExceeded {
                    retry_after_unix: next_expiry.as_unix(),
                });
            }
        }

        let effective_now = pending.commit();
        state.buckets.prune_expired(effective_now);

        match state.buckets.entry(blinded) {
            TtlEntry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if effective_now.saturating_sub(entry.window_start) >= self.window_secs {
                    entry.window_start = effective_now;
                    entry.count = 1;
                    let _ = occ.update_expiry(Some(next_expiry.as_unix()));
                    return Ok(());
                }
                if entry.count >= self.max_requests {
                    let retry_after_unix =
                        FutureDeadline::after(entry.window_start, self.window_secs)
                            .ok_or(RateLimitError::ClockOverflow)?
                            .as_unix();
                    return Err(RateLimitError::LimitExceeded { retry_after_unix });
                }
                entry.count = entry.count.saturating_add(1);
                Ok(())
            }
            TtlEntry::Vacant(vac) => {
                let counter = FixedWindowCounter {
                    window_start: effective_now,
                    count: 1,
                };
                if vac.insert_deadline(counter, next_expiry).is_err() {
                    return Err(RateLimitError::LimitExceeded {
                        retry_after_unix: next_expiry.as_unix(),
                    });
                }
                Ok(())
            }
        }
    }

    /// يزيل السجلات المنتهية عند `now_unix` ويعيد عدد السجلات المُزالة (أو `0` عند فيضان أفق النافذة دون تعديل العلامة المائية).
    pub fn prune_expired(&self, now_unix: u64) -> Result<usize, RateLimitError> {
        let mut guard = self
            .buckets
            .lock()
            .map_err(|_| RateLimitError::StatePoisoned)?;
        let Ok(effective_now) = guard
            .watermark
            .try_observe_with_horizon(now_unix, self.window_secs)
        else {
            return Ok(0);
        };
        Ok(guard.buckets.prune_expired(effective_now))
    }

    /// يفرّغ عدّاد مفتاح محدّد (إن وُجد) مع الحفاظ على العلامة المائية الرتيبة.
    pub fn reset(&self, key: &str) -> Result<(), RateLimitError> {
        let blinded = self.blinder.blind(key);
        let mut guard = self
            .buckets
            .lock()
            .map_err(|_| RateLimitError::StatePoisoned)?;
        let _ = guard.buckets.remove(&blinded);
        Ok(())
    }

    /// يمسح جميع السجلات المتتبَّعة مع الحفاظ على العلامة المائية الرتيبة.
    pub fn clear(&self) -> Result<(), RateLimitError> {
        let mut guard = self
            .buckets
            .lock()
            .map_err(|_| RateLimitError::StatePoisoned)?;
        guard.buckets.clear();
        Ok(())
    }

    /// يعيد عدد المفاتيح المتتبَّعة حاليًا.
    pub fn len(&self) -> Result<usize, RateLimitError> {
        let guard = self
            .buckets
            .lock()
            .map_err(|_| RateLimitError::StatePoisoned)?;
        Ok(guard.buckets.len())
    }

    /// يعيد `true` إذا لم توجد مفاتيح متتبَّعة حاليًا.
    pub fn is_empty(&self) -> Result<bool, RateLimitError> {
        Ok(self.len()? == 0)
    }

    /// يعيد السقف الأقصى لعدد المفاتيح المتتبَّعة.
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }
}

/// سياسة نافذة إخفاق وقفل زمني (`max_failures`, `window_secs`, `lockout_secs`) بحدود دنيا موجبة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutPolicy {
    max_failures: u32,
    window_secs: u64,
    lockout_secs: u64,
}

impl LockoutPolicy {
    /// ينشئ سياسة قفل زمني مع ضمان قيم موجبة (`>= 1`).
    pub const fn new(max_failures: u32, window_secs: u64, lockout_secs: u64) -> Self {
        Self {
            max_failures: if max_failures == 0 { 1 } else { max_failures },
            window_secs: if window_secs == 0 { 1 } else { window_secs },
            lockout_secs: if lockout_secs == 0 { 1 } else { lockout_secs },
        }
    }

    /// الحد الأقصى للإخفاقات قبل تفعيل القفل.
    pub const fn max_failures(self) -> u32 {
        self.max_failures
    }

    /// طول نافذة عدّ الإخفاقات بالثواني.
    pub const fn window_secs(self) -> u64 {
        self.window_secs
    }

    /// مدة القفل الزمني بالثواني عند بلوغ السقف.
    pub const fn lockout_secs(self) -> u64 {
        self.lockout_secs
    }
}

/// حالة إخفاق وقفل زمني لمفتاح واحد مُصفَّرة حتميًا عند الإسقاط.
#[derive(Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LockoutWindowState {
    window_start: u64,
    failures: u32,
    locked_until: Option<u64>,
}

impl LockoutWindowState {
    /// ينشئ حالة ابتدائية فارغة تبدأ عند `now_unix`.
    pub const fn new(now_unix: u64) -> Self {
        Self {
            window_start: now_unix,
            failures: 0,
            locked_until: None,
        }
    }

    /// عدد الإخفاقات المسجّلة ضمن النافذة الحالية.
    pub const fn failures(&self) -> u32 {
        self.failures
    }

    /// طابع انتهاء القفل إن كان المفتاح مقفلًا.
    pub const fn locked_until(&self) -> Option<u64> {
        self.locked_until
    }

    /// يعيد طابع انتهاء القفل إذا كان القفل نشطًا عند `now_unix`.
    pub const fn active_lockout(&self, now_unix: u64) -> Option<u64> {
        match self.locked_until {
            Some(unlock_at) if now_unix < unlock_at => Some(unlock_at),
            _ => None,
        }
    }

    /// يحسب طابع انتهاء صلاحية السجل داخل مخزن `TTL` بجمع مُتحقَّق منه.
    pub fn expires_at(&self, policy: LockoutPolicy) -> Result<u64, RateLimitError> {
        match self.locked_until {
            Some(unlock_at) => Ok(unlock_at),
            None => FutureDeadline::after(self.window_start, policy.window_secs())
                .map(FutureDeadline::as_unix)
                .ok_or(RateLimitError::ClockOverflow),
        }
    }

    /// يسجّل إخفاقًا جديدًا عند `now_unix` وفق `policy` بجمع مُتحقَّق منه (تحقق قبل التعديل)
    /// ويعيد `Ok(Some(unlock_at))` عند القفل أو `Err(RateLimitError::ClockOverflow)` عند الفيضان.
    pub fn record_failure(
        &mut self,
        now_unix: u64,
        policy: LockoutPolicy,
    ) -> Result<Option<u64>, RateLimitError> {
        if let Some(unlock_at) = self.locked_until
            && now_unix < unlock_at
        {
            return Ok(Some(unlock_at));
        }

        let reset_window = self.locked_until.is_some()
            || now_unix.saturating_sub(self.window_start) >= policy.window_secs();
        let (next_window_start, next_failures) = if reset_window {
            (now_unix, 1)
        } else {
            (self.window_start, self.failures.saturating_add(1))
        };

        if next_failures >= policy.max_failures() {
            let unlock_at = FutureDeadline::after(now_unix, policy.lockout_secs())
                .ok_or(RateLimitError::ClockOverflow)?
                .as_unix();
            self.window_start = next_window_start;
            self.failures = next_failures;
            self.locked_until = Some(unlock_at);
            return Ok(Some(unlock_at));
        }

        let _ = FutureDeadline::after(next_window_start, policy.window_secs())
            .ok_or(RateLimitError::ClockOverflow)?;
        self.window_start = next_window_start;
        self.failures = next_failures;
        self.locked_until = None;
        Ok(None)
    }
}

/// مخزن قفل ثنائي الجدول (غير مقفل + مقفل) مع تعمية مفاتيح وإخلاء `O(log N)` يعطي الأولوية
/// لإخلاء السجلات غير المقفلة أولًا عند الامتلاء لمنع القفل العالمي.
pub struct SplitLockoutStore<D: KeyDomain> {
    policy: LockoutPolicy,
    max_entries: usize,
    blinder: KeyBlinder<D>,
    watermark: AtomicMonotonicWatermark,
    unlocked: BoundedTtlStore<BlindedKey<D>, LockoutWindowState>,
    locked: BoundedTtlStore<BlindedKey<D>, LockoutWindowState>,
}

impl<D: KeyDomain> fmt::Debug for SplitLockoutStore<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SplitLockoutStore")
            .field("policy", &self.policy)
            .field("max_entries", &self.max_entries)
            .field("unlocked_len", &self.unlocked.len())
            .field("locked_len", &self.locked.len())
            .field("blinder", &"[REDACTED]")
            .finish()
    }
}

impl<D: KeyDomain> Drop for SplitLockoutStore<D> {
    fn drop(&mut self) {
        self.unlocked.clear();
        self.locked.clear();
    }
}

impl<D: KeyDomain> ZeroizeOnDrop for SplitLockoutStore<D> {}

impl<D: KeyDomain> SplitLockoutStore<D> {
    /// ينشئ مخزن قفل ثنائي الجدول بسقف `max_entries` وسياسة `policy`.
    pub fn try_new(policy: LockoutPolicy, max_entries: usize) -> Result<Self, RateLimitError> {
        let max_entries = max_entries.max(1);
        let blinder = KeyBlinder::try_new().map_err(|_| RateLimitError::RngUnavailable)?;
        Ok(Self {
            policy,
            max_entries,
            blinder,
            watermark: AtomicMonotonicWatermark::new(),
            unlocked: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
            locked: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
        })
    }

    /// يعيد سياسة القفل المهيّأة لهذا المخزن.
    pub const fn policy(&self) -> LockoutPolicy {
        self.policy
    }

    /// يزيل السجلات المنتهية من جدولي غير المقفل والمقفل عند `now_unix` وفق العلامة المائية الرتيبة
    /// مع التحقق المسبق من أفق `max(window_secs, lockout_secs)` دون تعديل العلامة المائية عند الفيضان.
    pub fn prune_expired(&mut self, now_unix: u64) {
        let horizon = self.policy.window_secs().max(self.policy.lockout_secs());
        let Ok(effective_now) = self.watermark.try_observe_with_horizon(now_unix, horizon) else {
            return;
        };
        self.unlocked.prune_expired(effective_now);
        self.locked.prune_expired(effective_now);
    }

    /// إجمالي عدد المفاتيح المتتبَّعة عبر الجدولين.
    pub fn len(&self) -> usize {
        self.unlocked.len() + self.locked.len()
    }

    /// يعيد `true` إذا كان كلا الجدولين فارغين.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// عدد المفاتيح غير المقفلة حاليًا.
    pub fn unlocked_len(&self) -> usize {
        self.unlocked.len()
    }

    /// عدد المفاتيح المقفلة حاليًا.
    pub fn locked_len(&self) -> usize {
        self.locked.len()
    }

    /// يعيد مرجعًا لحالة مفتاح إن كان متتبَّعًا في أي من الجدولين.
    pub fn get(&self, key: &str) -> Option<&LockoutWindowState> {
        let blinded = self.blinder.blind(key);
        self.locked
            .get(&blinded)
            .or_else(|| self.unlocked.get(&blinded))
    }

    /// يفحص ما إذا كان المفتاح مقفلًا حاليًا عند `now_unix` وفق العلامة المائية الرتيبة
    /// ويعيد `Some(unlock_at)` إن كان كذلك.
    pub fn active_lockout(&self, key: &str, now_unix: u64) -> Option<u64> {
        let effective_now = self.watermark.effective_now(now_unix);
        let blinded = self.blinder.blind(key);
        self.locked
            .get(&blinded)
            .and_then(|state| state.active_lockout(effective_now))
    }

    /// يسجّل إخفاقًا للمفتاح عند `now_unix` وينقله بين الجدولين حسب حالة القفل مع إخلاء
    /// `O(log N)` عند الامتلاء (غير المقفل أولًا ثم المقفل)، ويعيد `Ok(Some(unlock_at))` إذا قُفل
    /// أو `Err(RateLimitError::ClockOverflow)` عند فيضان الطابع الزمني دون تعديل الحالة.
    pub fn record_failure(
        &mut self,
        key: &str,
        now_unix: u64,
    ) -> Result<Option<u64>, RateLimitError> {
        let effective_now = self.watermark.effective_now(now_unix);
        FutureDeadline::after(effective_now, self.policy.window_secs())
            .ok_or(RateLimitError::ClockOverflow)?;
        FutureDeadline::after(effective_now, self.policy.lockout_secs())
            .ok_or(RateLimitError::ClockOverflow)?;
        self.watermark.observe(effective_now);

        let blinded = self.blinder.blind(key);
        if let Some(mut occ) = self.locked.occupied_entry(&blinded) {
            let locked_until = occ.get_mut().record_failure(effective_now, self.policy)?;
            let new_exp = occ.get().expires_at(self.policy)?;
            if locked_until.is_some() {
                occ.update_expiry(Some(new_exp));
            } else {
                let state = occ.remove();
                self.unlocked
                    .insert(blinded, state, new_exp, effective_now)
                    .map_err(|_| RateLimitError::LimitExceeded {
                        retry_after_unix: new_exp,
                    })?;
            }
            return Ok(locked_until);
        }
        if let Some(mut occ) = self.unlocked.occupied_entry(&blinded) {
            let locked_until = occ.get_mut().record_failure(effective_now, self.policy)?;
            let new_exp = occ.get().expires_at(self.policy)?;
            if locked_until.is_some() {
                let state = occ.remove();
                self.locked
                    .insert(blinded, state, new_exp, effective_now)
                    .map_err(|_| RateLimitError::LimitExceeded {
                        retry_after_unix: new_exp,
                    })?;
            } else {
                occ.update_expiry(Some(new_exp));
            }
            return Ok(locked_until);
        }

        let mut state = LockoutWindowState::new(effective_now);
        let locked_until = state.record_failure(effective_now, self.policy)?;
        let exp = state.expires_at(self.policy)?;
        if self.len() >= self.max_entries {
            self.prune_expired(effective_now);
            if self.len() >= self.max_entries && !self.unlocked.evict_one_soonest() {
                let _ = self.locked.evict_one_soonest();
            }
        }
        if locked_until.is_some() {
            self.locked
                .insert(blinded, state, exp, effective_now)
                .map_err(|_| RateLimitError::LimitExceeded {
                    retry_after_unix: exp,
                })?;
        } else {
            self.unlocked
                .insert(blinded, state, exp, effective_now)
                .map_err(|_| RateLimitError::LimitExceeded {
                    retry_after_unix: exp,
                })?;
        }
        Ok(locked_until)
    }
}

#[cfg(test)]
#[path = "rate_limit_poison_tests.rs"]
mod poison_tests;
