//! محدِّد محاولات الدخول ثنائي الطبقة (`IP/Subnet` + الحساب) ضد التخمين و`Global Login DoS`.

use crate::key_domains::{LoginAccountRateLimitDomain, LoginIpRateLimitDomain};
use thiserror::Error;
use ttl_store::keyed::{BlindedKey, KeyBlinder, KeyedTtlStore};
use ttl_store::{BoundedTtlStore, OverflowPolicy, TtlEntry};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[allow(unused_imports)]
use super::otp::dummy_credential_work;

const DEFAULT_MAX_RATE_LIMIT_ENTRIES: usize = 10_000;

/// حالة وجود الحساب عند حدّ تسجيل الدخول لمنع التباس القيم المنطقية وإغلاق قنوات تعداد المستخدمين.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AccountPresence {
    /// الحساب موجود فعليًا في قاعدة البيانات ويمكن تتبّع إخفاقاته في جدول الحسابات.
    Existing,
    /// الحساب غير موجود: يُمنع حجز سجل في جدول الحسابات لمنع `Global Login DoS` مع توحيد الاستجابة.
    NonExistent,
}

/// أخطاء تحديد معدل المحاولات والقفل الزمني.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RateLimitError {
    #[error("account temporarily locked until unix timestamp {unlock_at}")]
    AccountLocked { unlock_at: u64 },
    #[error("client IP/subnet temporarily rate-limited until unix timestamp {unlock_at}")]
    IpRateLimited { unlock_at: u64 },
    #[error("OS CSPRNG unavailable while initializing login rate limiter")]
    RngUnavailable,
}

#[derive(Debug, Zeroize, ZeroizeOnDrop)]
struct FailureState {
    window_start: u64,
    failures: u32,
    locked_until: Option<u64>,
}

/// محدِّد محاولات الدخول ثنائي الطبقة (IP/Subnet منفصل عن الحسابات) مع نافذة قفل زمني
/// ضد هجمات التخمين (`Brute Force`) و **Global Login DoS**.
///
/// ## التصميم الأمني لمنع `Global Login DoS` وتعداد المستخدمين
/// 1. **فصل جدول IP/Subnet (`ip_records`) عن جدول الحسابات (`records`):**
///    إغراق نقطة الدخول بآلاف أسماء المستخدمين العشوائية غير الموجودة لا يحجز أي خانة
///    في جدول الحسابات أبدًا (`account_exists == false`)، فلا يمكن للمهاجم إخراج المستخدمين
///    الشرعيين أو قفل النظام عالميًا.
/// 2. **إخلاء آمن لجدول IP عند الامتلاء:** عند امتلاء جدول `ip_records` بعد تنظيف السجلات
///    المنتهية، يُخلى أقدم سجل IP غير مقفل (أو الأقرب لانتهاء القفل) بدلًا من قفل جميع عناوين
///    IP الجديدة عالميًا.
/// 3. **منع تعداد المستخدمين (User Enumeration):** عند `account_exists == false` يجب على
///    المستدعي تنفيذ عمل وهمي متكافئ الزمن (مثل [`dummy_credential_work`] أو `Argon2id` وهمي)
///    وإرجاع رسالة خطأ موحّدة (`InvalidCredentials`).
#[derive(Debug)]
pub struct LoginRateLimiter {
    max_failures: u32,
    window_secs: u64,
    lockout_secs: u64,
    records: KeyedTtlStore<LoginAccountRateLimitDomain, FailureState>,
    ip_max_failures: u32,
    ip_window_secs: u64,
    ip_lockout_secs: u64,
    ip_max_entries: usize,
    ip_blinder: KeyBlinder<LoginIpRateLimitDomain>,
    unlocked_ip_records: BoundedTtlStore<BlindedKey<LoginIpRateLimitDomain>, FailureState>,
    locked_ip_records: BoundedTtlStore<BlindedKey<LoginIpRateLimitDomain>, FailureState>,
}

impl Drop for LoginRateLimiter {
    fn drop(&mut self) {
        self.records.clear();
        self.unlocked_ip_records.clear();
        self.locked_ip_records.clear();
    }
}

impl ZeroizeOnDrop for LoginRateLimiter {}

impl LoginRateLimiter {
    /// ينشئ محدِّدًا جديدًا بسقف محاولات ونافذة عدّ ومدة قفل بالثواني وسقف افتراضي للسجلات دون `panic!`.
    pub fn try_new(
        max_failures: u32,
        window_secs: u64,
        lockout_secs: u64,
    ) -> Result<Self, RateLimitError> {
        Self::try_with_max_entries(
            max_failures,
            window_secs,
            lockout_secs,
            DEFAULT_MAX_RATE_LIMIT_ENTRIES,
        )
    }

    /// ينشئ محدِّدًا جديدًا مع سقف صريح لعدد المفاتيح المتتبَّعة لمنع استنزاف الذاكرة دون `panic!`.
    pub fn try_with_max_entries(
        max_failures: u32,
        window_secs: u64,
        lockout_secs: u64,
        max_entries: usize,
    ) -> Result<Self, RateLimitError> {
        Self::try_with_ip_and_account_limits(
            max_failures,
            window_secs,
            lockout_secs,
            max_entries,
            max_failures.saturating_mul(5).max(1),
            window_secs,
            lockout_secs,
            max_entries,
        )
    }

    /// ينشئ محدِّدًا بحدود منفصلة صريحة لطبقة الحسابات وطبقة `IP/Subnet` دون `panic!`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_with_ip_and_account_limits(
        account_max_failures: u32,
        account_window_secs: u64,
        account_lockout_secs: u64,
        account_max_entries: usize,
        ip_max_failures: u32,
        ip_window_secs: u64,
        ip_lockout_secs: u64,
        ip_max_entries: usize,
    ) -> Result<Self, RateLimitError> {
        let records =
            KeyedTtlStore::try_new(account_max_entries.max(1), OverflowPolicy::RejectOnFull)
                .map_err(|_| RateLimitError::RngUnavailable)?;
        let ip_max_entries = ip_max_entries.max(1);
        let ip_blinder = KeyBlinder::try_new().map_err(|_| RateLimitError::RngUnavailable)?;
        let unlocked_ip_records =
            BoundedTtlStore::new(ip_max_entries, OverflowPolicy::RejectOnFull);
        let locked_ip_records = BoundedTtlStore::new(ip_max_entries, OverflowPolicy::RejectOnFull);
        Ok(Self {
            max_failures: account_max_failures.max(1),
            window_secs: account_window_secs.max(1),
            lockout_secs: account_lockout_secs.max(1),
            records,
            ip_max_failures: ip_max_failures.max(1),
            ip_window_secs: ip_window_secs.max(1),
            ip_lockout_secs: ip_lockout_secs.max(1),
            ip_max_entries,
            ip_blinder,
            unlocked_ip_records,
            locked_ip_records,
        })
    }

    fn entry_expires_at(state: &FailureState, window_secs: u64) -> u64 {
        state
            .locked_until
            .unwrap_or_else(|| state.window_start.saturating_add(window_secs))
    }

    /// يزيل السجلات المنتهية صلاحيتها عند `now_unix` من جدولي الحسابات و IP بزمن `O(k log n)`.
    pub fn prune_expired(&mut self, now_unix: u64) {
        self.records.prune_expired(now_unix);
        self.unlocked_ip_records.prune_expired(now_unix);
        self.locked_ip_records.prune_expired(now_unix);
    }

    /// يعيد عدد مفاتيح الحسابات المتتبَّعة حاليًا.
    pub fn tracked_keys_len(&self) -> usize {
        self.records.len()
    }

    /// يعيد عدد مفاتيح `IP/Subnet` المتتبَّعة حاليًا.
    pub fn tracked_ip_keys_len(&self) -> usize {
        self.unlocked_ip_records.len() + self.locked_ip_records.len()
    }

    /// يتحقق مما إذا كان الطلب (بعنوان `client_ip` واسم `account`) مسموحًا له بمحاولة دخول.
    ///
    /// - يفحص أولًا قفل `client_ip` في جدول `locked_ip_records` (بلا قفل عالمي عند امتلاء الجدول).
    /// - إذا كان `account_presence == AccountPresence::Existing` وكان الحساب متتبَّعًا بالفعل في `records`،
    ///   يفحص قفله ويسمح بالمرور إذا لم يكن مقفلًا (حتى أثناء تشبّع الجدول).
    /// - إذا لم يكن الحساب متتبَّعًا في `records` (سواء كان `Existing` أو `NonExistent`)،
    ///   يفحص تشبّع جدول الحسابات عبر `saturated_unlock_at` ويرفض بشكل مغلق موحّد
    ///   (`AccountLocked`) دون إدراج أي سجل في `records` — لمنع قناة تعداد المستخدمين
    ///   (HTTP 429 مقابل HTTP 401) أثناء التشبّع.
    pub fn check_login_allowed(
        &self,
        client_ip: &str,
        account: &str,
        account_presence: AccountPresence,
        now_unix: u64,
    ) -> Result<(), RateLimitError> {
        let blinded_ip = self.ip_blinder.blind(client_ip);
        if let Some(ip_state) = self.locked_ip_records.get(&blinded_ip)
            && let Some(unlock_at) = ip_state.locked_until
            && now_unix < unlock_at
        {
            return Err(RateLimitError::IpRateLimited { unlock_at });
        }
        if account_presence == AccountPresence::Existing
            && let Some(acct_state) = self.records.get(account)
        {
            if let Some(unlock_at) = acct_state.locked_until
                && now_unix < unlock_at
            {
                return Err(RateLimitError::AccountLocked { unlock_at });
            }
            return Ok(());
        }
        if let Some(unlock_at) = self.saturated_unlock_at(now_unix) {
            return Err(RateLimitError::AccountLocked { unlock_at });
        }
        Ok(())
    }

    /// يسجّل محاولة دخول فاشلة مع فصل `client_ip` عن `account`:
    ///
    /// - يسجّل دائمًا ضد `client_ip` عبر جدولي `unlocked_ip_records` و `locked_ip_records`
    ///   بإخلاء `O(log N)` (غير المقفل أولًا ثم المقفل) لكبح إغراق المصدر دون استنزاف الكومة.
    /// - لا يحجز أي سجل في جدول الحسابات `records` إذا كان `account_presence == AccountPresence::NonExistent`
    ///   (يمنع `Global Login DoS` عبر آلاف أسماء المستخدمين الوهمية)، ويعيد خطأ تشبّع موحّد
    ///   (`AccountLocked`) عند امتلاء جدول الحسابات لمنع تعداد المستخدمين.
    /// - على المستدعي تنفيذ عمل وهمي ثابت الزمن ([`dummy_credential_work`] أو `Argon2id` وهمي)
    ///   وإرجاع استجابة موحّدة لمنع تعداد المستخدمين.
    pub fn record_login_failure(
        &mut self,
        client_ip: &str,
        account: &str,
        account_presence: AccountPresence,
        now_unix: u64,
    ) -> Result<(), RateLimitError> {
        // 1) طبقة IP/Subnet (بصمة HMAC واحدة وجدولان منفصلان للمقفل/غير المقفل بإخلاء O(log N))
        let blinded_ip = self.ip_blinder.blind(client_ip);
        let ip_locked = if let Some(mut occ) = self.locked_ip_records.occupied_entry(&blinded_ip) {
            let locked = Self::increment_failure_state(
                occ.get_mut(),
                now_unix,
                self.ip_max_failures,
                self.ip_window_secs,
                self.ip_lockout_secs,
            );
            let new_exp = Self::entry_expires_at(occ.get(), self.ip_window_secs);
            if locked.is_some() {
                occ.update_expiry(Some(new_exp));
            } else {
                let state = occ.remove();
                let _ = self
                    .unlocked_ip_records
                    .insert(blinded_ip, state, new_exp, now_unix);
            }
            locked
        } else if let Some(mut occ) = self.unlocked_ip_records.occupied_entry(&blinded_ip) {
            let locked = Self::increment_failure_state(
                occ.get_mut(),
                now_unix,
                self.ip_max_failures,
                self.ip_window_secs,
                self.ip_lockout_secs,
            );
            let new_exp = Self::entry_expires_at(occ.get(), self.ip_window_secs);
            if locked.is_some() {
                let state = occ.remove();
                let _ = self
                    .locked_ip_records
                    .insert(blinded_ip, state, new_exp, now_unix);
            } else {
                occ.update_expiry(Some(new_exp));
            }
            locked
        } else {
            let mut ip_state = FailureState {
                window_start: now_unix,
                failures: 0,
                locked_until: None,
            };
            let locked = Self::increment_failure_state(
                &mut ip_state,
                now_unix,
                self.ip_max_failures,
                self.ip_window_secs,
                self.ip_lockout_secs,
            );
            let exp = Self::entry_expires_at(&ip_state, self.ip_window_secs);
            if self.tracked_ip_keys_len() >= self.ip_max_entries {
                self.unlocked_ip_records.prune_expired(now_unix);
                self.locked_ip_records.prune_expired(now_unix);
                if self.tracked_ip_keys_len() >= self.ip_max_entries
                    && !self.unlocked_ip_records.evict_one_soonest()
                {
                    let _ = self.locked_ip_records.evict_one_soonest();
                }
            }
            if locked.is_some() {
                let _ = self
                    .locked_ip_records
                    .insert(blinded_ip, ip_state, exp, now_unix);
            } else {
                let _ = self
                    .unlocked_ip_records
                    .insert(blinded_ip, ip_state, exp, now_unix);
            }
            locked
        };

        // 2) طبقة الحساب: تُخصَّص فقط للحسابات الموجودة فعليًا، مع ردّ تشبّع موحّد لغير الموجودة
        let acct_locked = match account_presence {
            AccountPresence::Existing => match self.record_failure(account, now_unix) {
                Ok(()) => None,
                Err(RateLimitError::AccountLocked { unlock_at }) => Some(unlock_at),
                Err(e) => return Err(e),
            },
            AccountPresence::NonExistent => self.saturated_unlock_at(now_unix),
        };

        if let Some(unlock_at) = ip_locked {
            return Err(RateLimitError::IpRateLimited { unlock_at });
        }
        if let Some(unlock_at) = acct_locked {
            return Err(RateLimitError::AccountLocked { unlock_at });
        }
        Ok(())
    }

    /// يصفر عدّاد الإخفاقات للحساب بعد تسجيل دخول ناجح مع الإبقاء على عدّاد `IP`
    /// لمنع المهاجم من تصفير عدّاد IP عبر تسجيل دخول ناجح لحساب يملكه.
    pub fn record_login_success(&mut self, _client_ip: &str, account: &str) {
        self.records.remove(account);
    }

    fn increment_failure_state(
        entry: &mut FailureState,
        now_unix: u64,
        max_failures: u32,
        window_secs: u64,
        lockout_secs: u64,
    ) -> Option<u64> {
        if let Some(unlock_at) = entry.locked_until {
            if now_unix < unlock_at {
                return Some(unlock_at);
            }
            entry.locked_until = None;
            entry.failures = 0;
            entry.window_start = now_unix;
        }

        if now_unix.saturating_sub(entry.window_start) >= window_secs {
            entry.window_start = now_unix;
            entry.failures = 0;
        }

        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= max_failures {
            let unlock_at = now_unix.saturating_add(lockout_secs);
            entry.locked_until = Some(unlock_at);
            return Some(unlock_at);
        }

        None
    }

    fn saturated_unlock_at(&self, now_unix: u64) -> Option<u64> {
        if self.records.len() < self.records.max_entries() {
            return None;
        }
        match self.records.earliest_live_expiry() {
            Some(earliest) if earliest <= now_unix => None,
            Some(earliest) => Some(earliest),
            None => Some(now_unix.saturating_add(self.lockout_secs)),
        }
    }

    /// يتحقق مما إذا كان المفتاح (البريد أو IP) مسموحًا له بمحاولة دخول في الوقت الحالي.
    pub fn check_allowed(&self, key: &str, now_unix: u64) -> Result<(), RateLimitError> {
        if let Some(state) = self.records.get(key) {
            if let Some(unlock_at) = state.locked_until
                && now_unix < unlock_at
            {
                return Err(RateLimitError::AccountLocked { unlock_at });
            }
            return Ok(());
        }
        if let Some(unlock_at) = self.saturated_unlock_at(now_unix) {
            return Err(RateLimitError::AccountLocked { unlock_at });
        }
        Ok(())
    }

    /// يسجّل محاولة فاشلة ويُفعّل القفل الزمني عند بلوغ السقف.
    pub fn record_failure(&mut self, key: &str, now_unix: u64) -> Result<(), RateLimitError> {
        let blinded = self.records.blinder().blind(key);
        let locked = match self.records.entry(&blinded) {
            TtlEntry::Occupied(mut occ) => {
                let locked = Self::increment_failure_state(
                    occ.get_mut(),
                    now_unix,
                    self.max_failures,
                    self.window_secs,
                    self.lockout_secs,
                );
                let new_exp = Self::entry_expires_at(occ.get(), self.window_secs);
                occ.update_expiry(Some(new_exp));
                locked
            }
            TtlEntry::Vacant(vac) => {
                let mut state = FailureState {
                    window_start: now_unix,
                    failures: 0,
                    locked_until: None,
                };
                let locked = Self::increment_failure_state(
                    &mut state,
                    now_unix,
                    self.max_failures,
                    self.window_secs,
                    self.lockout_secs,
                );
                let exp = Self::entry_expires_at(&state, self.window_secs);
                let window_start = state.window_start;
                let failures = state.failures;
                let locked_until = state.locked_until;
                if vac.insert(state, exp).is_err() {
                    self.prune_expired(now_unix);
                    if let Some(unlock_at) = self.saturated_unlock_at(now_unix) {
                        return Err(RateLimitError::AccountLocked { unlock_at });
                    }
                    let retry_state = FailureState {
                        window_start,
                        failures,
                        locked_until,
                    };
                    if self
                        .records
                        .insert(&blinded, retry_state, exp, now_unix)
                        .is_err()
                    {
                        let unlock_at = self
                            .saturated_unlock_at(now_unix)
                            .unwrap_or_else(|| now_unix.saturating_add(self.lockout_secs));
                        return Err(RateLimitError::AccountLocked { unlock_at });
                    }
                }
                locked
            }
        };

        if let Some(unlock_at) = locked {
            return Err(RateLimitError::AccountLocked { unlock_at });
        }
        Ok(())
    }

    /// يصفر عدّاد الإخفاقات بعد تسجيل دخول ناجح.
    pub fn record_success(&mut self, key: &str) {
        self.records.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_rate_limiter_updates_failures_in_place_and_redacts_blinded_keys() {
        let mut limiter =
            LoginRateLimiter::try_with_ip_and_account_limits(3, 60, 120, 4, 5, 60, 120, 4).unwrap();
        assert_eq!(
            limiter.record_login_failure(
                "203.0.113.10",
                "alice@example.com",
                AccountPresence::Existing,
                1_000
            ),
            Ok(())
        );
        assert_eq!(
            limiter.record_login_failure(
                "203.0.113.10",
                "alice@example.com",
                AccountPresence::Existing,
                1_001
            ),
            Ok(())
        );
        let blinded_ip = limiter.ip_blinder.blind("203.0.113.10");
        assert_eq!(
            limiter
                .unlocked_ip_records
                .get(&blinded_ip)
                .unwrap()
                .failures,
            2
        );
        assert_eq!(
            limiter.records.get("alice@example.com").unwrap().failures,
            2
        );
        let rendered = format!("{limiter:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("203.0.113.10"));
        assert!(!rendered.contains("alice@example.com"));
    }

    #[test]
    fn ip_table_full_locked_eviction_and_single_failure_lockout_stay_bounded() {
        // ip_max_failures == 1: brand-new IPs go straight into locked_ip_records.
        let mut limiter =
            LoginRateLimiter::try_with_ip_and_account_limits(5, 60, 120, 8, 1, 60, 30, 2).unwrap();

        assert_eq!(
            limiter.record_login_failure(
                "198.51.100.1",
                "ghost-1",
                AccountPresence::NonExistent,
                1_000
            ),
            Err(RateLimitError::IpRateLimited { unlock_at: 1_030 })
        );
        assert_eq!(
            limiter.record_login_failure(
                "198.51.100.2",
                "ghost-2",
                AccountPresence::NonExistent,
                1_010
            ),
            Err(RateLimitError::IpRateLimited { unlock_at: 1_040 })
        );
        assert_eq!(limiter.locked_ip_records.len(), 2);
        assert_eq!(limiter.unlocked_ip_records.len(), 0);
        assert_eq!(limiter.tracked_ip_keys_len(), 2);

        // Full locked table: fallback evicts soonest-expiring locked IP (198.51.100.1 @ 1030).
        assert_eq!(
            limiter.record_login_failure(
                "198.51.100.3",
                "ghost-3",
                AccountPresence::NonExistent,
                1_015
            ),
            Err(RateLimitError::IpRateLimited { unlock_at: 1_045 })
        );
        assert_eq!(limiter.tracked_ip_keys_len(), 2);
        assert!(
            limiter
                .check_login_allowed(
                    "198.51.100.1",
                    "ghost-1",
                    AccountPresence::NonExistent,
                    1_016
                )
                .is_ok()
        );
        assert_eq!(
            limiter.check_login_allowed(
                "198.51.100.2",
                "ghost-2",
                AccountPresence::NonExistent,
                1_016
            ),
            Err(RateLimitError::IpRateLimited { unlock_at: 1_040 })
        );
        assert_eq!(
            limiter.check_login_allowed(
                "198.51.100.3",
                "ghost-3",
                AccountPresence::NonExistent,
                1_016
            ),
            Err(RateLimitError::IpRateLimited { unlock_at: 1_045 })
        );

        // At t=1040, 198.51.100.2 is expired and pruned before fallback eviction, preserving 198.51.100.3.
        assert_eq!(
            limiter.record_login_failure(
                "198.51.100.4",
                "ghost-4",
                AccountPresence::NonExistent,
                1_040
            ),
            Err(RateLimitError::IpRateLimited { unlock_at: 1_070 })
        );
        assert_eq!(limiter.tracked_ip_keys_len(), 2);
        assert_eq!(
            limiter.check_login_allowed(
                "198.51.100.3",
                "ghost-3",
                AccountPresence::NonExistent,
                1_041
            ),
            Err(RateLimitError::IpRateLimited { unlock_at: 1_045 })
        );
    }

    #[test]
    fn failure_state_and_rate_limiter_implement_zeroize_on_drop() {
        rl_test_utils::assert_zeroize_on_drop::<FailureState>();
        rl_test_utils::assert_zeroize_on_drop::<LoginRateLimiter>();
    }
}
