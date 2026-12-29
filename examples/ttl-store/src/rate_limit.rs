//! محدِّدات معدل الطلبات محدودة الذاكرة (`FixedWindowLimiter` و`SplitLockoutStore`) فوق
//! [`BoundedTtlStore`] و[`KeyBlinder`] مع تعمية مفاتيح صفرية التخصيص على المكدّس،
//! وتصفير الأسرار عند الإسقاط (`ZeroizeOnDrop`)، وتنسيق `Debug` محجوب تحت `#![forbid(unsafe_code)]`.

use std::error::Error;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use zeroize::{Zeroize, ZeroizeOnDrop};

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
        }
    }
}

impl Error for RateLimitError {}

/// حالة عدّاد نافذة ثابتة (`window_start`, `count`) مُصفَّرة حتميًا عند الإسقاط.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct FixedWindowCounter {
    window_start: u64,
    count: u32,
}

/// محدِّد معدل طلبات بنافذة ثابتة محدود السعة لكل مفتاح فوق [`BoundedTtlStore`] مع [`KeyBlinder`]
/// خارج قفل [`Mutex`] (تعمية مفاتيح على المكدّس بصفر تخصيصات كومة عند الفحص أو الرفض).
pub struct FixedWindowLimiter<D: KeyDomain> {
    max_requests: u32,
    window_secs: u64,
    blinder: KeyBlinder<D>,
    buckets: Mutex<BoundedTtlStore<BlindedKey<D>, FixedWindowCounter>>,
}

impl<D: KeyDomain> fmt::Debug for FixedWindowLimiter<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tracked_keys = self
            .buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("FixedWindowLimiter")
            .field("max_requests", &self.max_requests)
            .field("window_secs", &self.window_secs)
            .field("tracked_keys", &tracked_keys)
            .field("blinder", &"[REDACTED]")
            .field("buckets", &"[REDACTED]")
            .finish()
    }
}

impl<D: KeyDomain> Drop for FixedWindowLimiter<D> {
    fn drop(&mut self) {
        if let Ok(buckets) = self.buckets.get_mut() {
            buckets.clear();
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
        let store = BoundedTtlStore::new(max_entries.max(1), policy);
        Ok(Self {
            max_requests: max_requests.max(1),
            window_secs: window_secs.max(1),
            blinder,
            buckets: Mutex::new(store),
        })
    }

    /// يفحص ويستهلك وحدة حصّة واحدة لمفتاح نصي مفرد عند الطابع الزمني `now_unix`.
    pub fn check_at(&self, key: &str, now_unix: u64) -> Result<(), RateLimitError> {
        self.check_parts_at(&[key.as_bytes()], now_unix)
    }

    /// يفحص ويستهلك وحدة حصّة واحدة لمفتاح مركّب (`&[&[u8]]`) بتعمية على المكدّس خارج القفل
    /// بصفر تخصيصات كومة عند المسار الدافئ والرفض.
    pub fn check_parts_at(&self, parts: &[&[u8]], now_unix: u64) -> Result<(), RateLimitError> {
        let blinded = self.blinder.blind_parts(parts);
        let mut guard = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        guard.prune_expired(now_unix);

        match guard.entry(blinded) {
            TtlEntry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if now_unix.saturating_sub(entry.window_start) >= self.window_secs {
                    entry.window_start = now_unix;
                    entry.count = 1;
                    let _ = occ.update_expiry(Some(now_unix.saturating_add(self.window_secs)));
                    return Ok(());
                }
                if entry.count >= self.max_requests {
                    return Err(RateLimitError::LimitExceeded {
                        retry_after_unix: entry.window_start.saturating_add(self.window_secs),
                    });
                }
                entry.count = entry.count.saturating_add(1);
                Ok(())
            }
            TtlEntry::Vacant(vac) => {
                let expires_at = now_unix.saturating_add(self.window_secs);
                let counter = FixedWindowCounter {
                    window_start: now_unix,
                    count: 1,
                };
                if vac.insert(counter, expires_at).is_err() {
                    return Err(RateLimitError::LimitExceeded {
                        retry_after_unix: expires_at,
                    });
                }
                Ok(())
            }
        }
    }

    /// يزيل السجلات المنتهية عند `now_unix` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&self, now_unix: u64) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .prune_expired(now_unix)
    }

    /// يفرّغ عدّاد مفتاح محدّد (إن وُجد).
    pub fn reset(&self, key: &str) {
        let blinded = self.blinder.blind(key);
        let _ = self
            .buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&blinded);
    }

    /// يمسح جميع السجلات المتتبَّعة.
    pub fn clear(&self) {
        self.buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// يعيد عدد المفاتيح المتتبَّعة حاليًا.
    pub fn len(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// يعيد `true` إذا لم توجد مفاتيح متتبَّعة حاليًا.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// يعيد السقف الأقصى لعدد المفاتيح المتتبَّعة.
    pub fn max_entries(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .max_entries()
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
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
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

    /// يحسب طابع انتهاء صلاحية السجل داخل مخزن `TTL`.
    pub const fn expires_at(&self, policy: LockoutPolicy) -> u64 {
        match self.locked_until {
            Some(unlock_at) => unlock_at,
            None => self.window_start.saturating_add(policy.window_secs()),
        }
    }

    /// يسجّل إخفاقًا جديدًا عند `now_unix` وفق `policy` ويعيد `Some(unlock_at)` عند القفل.
    pub fn record_failure(&mut self, now_unix: u64, policy: LockoutPolicy) -> Option<u64> {
        if let Some(unlock_at) = self.locked_until {
            if now_unix < unlock_at {
                return Some(unlock_at);
            }
            self.locked_until = None;
            self.failures = 0;
            self.window_start = now_unix;
        }

        if now_unix.saturating_sub(self.window_start) >= policy.window_secs() {
            self.window_start = now_unix;
            self.failures = 0;
        }

        self.failures = self.failures.saturating_add(1);
        if self.failures >= policy.max_failures() {
            let unlock_at = now_unix.saturating_add(policy.lockout_secs());
            self.locked_until = Some(unlock_at);
            return Some(unlock_at);
        }

        None
    }
}

/// مخزن قفل ثنائي الجدول (غير مقفل + مقفل) مع تعمية مفاتيح وإخلاء `O(log N)` يعطي الأولوية
/// لإخلاء السجلات غير المقفلة أولًا عند الامتلاء لمنع القفل العالمي.
pub struct SplitLockoutStore<D: KeyDomain> {
    policy: LockoutPolicy,
    max_entries: usize,
    blinder: KeyBlinder<D>,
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
            unlocked: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
            locked: BoundedTtlStore::new(max_entries, OverflowPolicy::RejectOnFull),
        })
    }

    /// يزيل السجلات المنتهية من جدولي غير المقفل والمقفل عند `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) {
        self.unlocked.prune_expired(now_unix);
        self.locked.prune_expired(now_unix);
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

    /// يفحص ما إذا كان المفتاح مقفلًا حاليًا عند `now_unix` ويعيد `Some(unlock_at)` إن كان كذلك.
    pub fn active_lockout(&self, key: &str, now_unix: u64) -> Option<u64> {
        let blinded = self.blinder.blind(key);
        self.locked
            .get(&blinded)
            .and_then(|state| state.active_lockout(now_unix))
    }

    /// يسجّل إخفاقًا للمفتاح عند `now_unix` وينقله بين الجدولين حسب حالة القفل مع إخلاء
    /// `O(log N)` عند الامتلاء (غير المقفل أولًا ثم المقفل)، ويعيد `Some(unlock_at)` إذا قُفل.
    pub fn record_failure(&mut self, key: &str, now_unix: u64) -> Option<u64> {
        let blinded = self.blinder.blind(key);
        if let Some(mut occ) = self.locked.occupied_entry(&blinded) {
            let locked_until = occ.get_mut().record_failure(now_unix, self.policy);
            let new_exp = occ.get().expires_at(self.policy);
            if locked_until.is_some() {
                occ.update_expiry(Some(new_exp));
            } else {
                let state = occ.remove();
                let _ = self.unlocked.insert(blinded, state, new_exp, now_unix);
            }
            return locked_until;
        }
        if let Some(mut occ) = self.unlocked.occupied_entry(&blinded) {
            let locked_until = occ.get_mut().record_failure(now_unix, self.policy);
            let new_exp = occ.get().expires_at(self.policy);
            if locked_until.is_some() {
                let state = occ.remove();
                let _ = self.locked.insert(blinded, state, new_exp, now_unix);
            } else {
                occ.update_expiry(Some(new_exp));
            }
            return locked_until;
        }

        let mut state = LockoutWindowState::new(now_unix);
        let locked_until = state.record_failure(now_unix, self.policy);
        let exp = state.expires_at(self.policy);
        if self.len() >= self.max_entries {
            self.prune_expired(now_unix);
            if self.len() >= self.max_entries && !self.unlocked.evict_one_soonest() {
                let _ = self.locked.evict_one_soonest();
            }
        }
        if locked_until.is_some() {
            let _ = self.locked.insert(blinded, state, exp, now_unix);
        } else {
            let _ = self.unlocked.insert(blinded, state, exp, now_unix);
        }
        locked_until
    }
}
