//! محدِّد محاولات الدخول ثنائي الطبقة (`IP/Subnet` + الحساب) ضد التخمين و`Global Login DoS`.

use crate::key_domains::{LoginAccountRateLimitDomain, LoginIpRateLimitDomain};
use thiserror::Error;
use ttl_store::keyed::KeyedTtlStore;
use ttl_store::rate_limit::{
    LockoutPolicy, LockoutWindowState, RateLimitError as TtlRateLimitError, SplitLockoutStore,
};
use ttl_store::{AtomicMonotonicWatermark, FutureDeadline, OverflowPolicy, TtlEntry};
use zeroize::ZeroizeOnDrop;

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
    #[error("clock timestamp or deadline overflowed u64::MAX")]
    ClockOverflow,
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
///    IP الجديدة عالميًا عبر [`SplitLockoutStore`].
/// 3. **منع تعداد المستخدمين (User Enumeration):** عند `account_exists == false` يجب على
///    المستدعي تنفيذ عمل وهمي متكافئ الزمن (مثل [`dummy_credential_work`] أو `Argon2id` وهمي)
///    وإرجاع رسالة خطأ موحّدة (`InvalidCredentials`).
#[derive(Debug)]
pub struct LoginRateLimiter {
    account_policy: LockoutPolicy,
    watermark: AtomicMonotonicWatermark,
    records: KeyedTtlStore<LoginAccountRateLimitDomain, LockoutWindowState>,
    ip_records: SplitLockoutStore<LoginIpRateLimitDomain>,
}

impl Drop for LoginRateLimiter {
    fn drop(&mut self) {
        self.records.clear();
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
        let account_policy = LockoutPolicy::new(
            account_max_failures,
            account_window_secs,
            account_lockout_secs,
        );
        let ip_policy = LockoutPolicy::new(ip_max_failures, ip_window_secs, ip_lockout_secs);
        let ip_records = SplitLockoutStore::try_new(ip_policy, ip_max_entries.max(1))
            .map_err(|_| RateLimitError::RngUnavailable)?;
        Ok(Self {
            account_policy,
            watermark: AtomicMonotonicWatermark::new(),
            records,
            ip_records,
        })
    }

    fn map_ttl_rate_limit_error(err: TtlRateLimitError) -> RateLimitError {
        match err {
            TtlRateLimitError::ClockOverflow => RateLimitError::ClockOverflow,
            TtlRateLimitError::LimitExceeded { retry_after_unix } => {
                RateLimitError::IpRateLimited {
                    unlock_at: retry_after_unix,
                }
            }
            _ => RateLimitError::RngUnavailable,
        }
    }

    fn validate_policy_deadlines(
        effective_now: u64,
        policy: LockoutPolicy,
    ) -> Result<(), RateLimitError> {
        FutureDeadline::after(effective_now, policy.window_secs())
            .ok_or(RateLimitError::ClockOverflow)?;
        FutureDeadline::after(effective_now, policy.lockout_secs())
            .ok_or(RateLimitError::ClockOverflow)?;
        Ok(())
    }

    /// يزيل السجلات المنتهية صلاحيتها عند `now_unix` من جدولي الحسابات و IP بزمن `O(k log n)`.
    ///
    /// يتحقق أولًا من عدم فيضان مهل نافذة العدّ والقفل قبل تقديم العلامة المائية الرتيبة
    /// حتى لا يسمّم طابع زمني فائض (`u64::MAX`) الطلبات اللاحقة.
    pub fn prune_expired(&mut self, now_unix: u64) {
        let effective_now = self.watermark.effective_now(now_unix);
        if Self::validate_policy_deadlines(effective_now, self.ip_records.policy()).is_err()
            || Self::validate_policy_deadlines(effective_now, self.account_policy).is_err()
        {
            return;
        }
        let effective_now = self.watermark.observe(effective_now);
        self.records.prune_expired(effective_now);
        self.ip_records.prune_expired(effective_now);
    }

    /// يعيد عدد مفاتيح الحسابات المتتبَّعة حاليًا.
    pub fn tracked_keys_len(&self) -> usize {
        self.records.len()
    }

    /// يعيد عدد مفاتيح `IP/Subnet` المتتبَّعة حاليًا.
    pub fn tracked_ip_keys_len(&self) -> usize {
        self.ip_records.len()
    }

    /// يتحقق مما إذا كان الطلب (بعنوان `client_ip` واسم `account`) مسموحًا له بمحاولة دخول.
    ///
    /// - يفحص أولًا قفل `client_ip` في `ip_records` (بلا قفل عالمي عند امتلاء الجدول).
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
        let effective_now = self.watermark.effective_now(now_unix);
        Self::validate_policy_deadlines(effective_now, self.ip_records.policy())?;
        Self::validate_policy_deadlines(effective_now, self.account_policy)?;

        if let Some(unlock_at) = self.ip_records.active_lockout(client_ip, effective_now) {
            return Err(RateLimitError::IpRateLimited { unlock_at });
        }
        if account_presence == AccountPresence::Existing
            && let Some(acct_state) = self.records.get(account)
        {
            if let Some(unlock_at) = acct_state.active_lockout(effective_now) {
                return Err(RateLimitError::AccountLocked { unlock_at });
            }
            return Ok(());
        }
        if let Some(unlock_at) = self.saturated_unlock_at(effective_now)? {
            return Err(RateLimitError::AccountLocked { unlock_at });
        }
        Ok(())
    }

    /// يسجّل محاولة دخول فاشلة مع فصل `client_ip` عن `account`:
    ///
    /// - يسجّل دائمًا ضد `client_ip` عبر [`SplitLockoutStore`] بإخلاء `O(log N)` (غير المقفل أولًا
    ///   ثم المقفل) لكبح إغراق المصدر دون استنزاف الكومة.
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
        let effective_now = self.watermark.effective_now(now_unix);
        Self::validate_policy_deadlines(effective_now, self.ip_records.policy())?;
        Self::validate_policy_deadlines(effective_now, self.account_policy)?;
        let effective_now = self.watermark.observe(effective_now);

        let ip_locked = self
            .ip_records
            .record_failure(client_ip, effective_now)
            .map_err(Self::map_ttl_rate_limit_error)?;

        let acct_locked = match account_presence {
            AccountPresence::Existing => match self.record_failure(account, effective_now) {
                Ok(()) => None,
                Err(RateLimitError::AccountLocked { unlock_at }) => Some(unlock_at),
                Err(e) => return Err(e),
            },
            AccountPresence::NonExistent => self.saturated_unlock_at(effective_now)?,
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

    fn saturated_unlock_at(&self, now_unix: u64) -> Result<Option<u64>, RateLimitError> {
        let effective_now = self.watermark.effective_now(now_unix);
        if self.records.len() < self.records.max_entries() {
            return Ok(None);
        }
        match self.records.earliest_live_expiry() {
            Some(earliest) if earliest <= effective_now => Ok(None),
            Some(earliest) => Ok(Some(earliest)),
            None => {
                let unlock_at =
                    FutureDeadline::after(effective_now, self.account_policy.lockout_secs())
                        .ok_or(RateLimitError::ClockOverflow)?
                        .as_unix();
                Ok(Some(unlock_at))
            }
        }
    }

    /// يتحقق مما إذا كان المفتاح (البريد أو IP) مسموحًا له بمحاولة دخول في الوقت الحالي.
    pub fn check_allowed(&self, key: &str, now_unix: u64) -> Result<(), RateLimitError> {
        let effective_now = self.watermark.effective_now(now_unix);
        Self::validate_policy_deadlines(effective_now, self.account_policy)?;

        if let Some(state) = self.records.get(key) {
            if let Some(unlock_at) = state.active_lockout(effective_now) {
                return Err(RateLimitError::AccountLocked { unlock_at });
            }
            return Ok(());
        }
        if let Some(unlock_at) = self.saturated_unlock_at(effective_now)? {
            return Err(RateLimitError::AccountLocked { unlock_at });
        }
        Ok(())
    }

    /// يسجّل محاولة فاشلة ويُفعّل القفل الزمني عند بلوغ السقف.
    pub fn record_failure(&mut self, key: &str, now_unix: u64) -> Result<(), RateLimitError> {
        let effective_now = self.watermark.effective_now(now_unix);
        Self::validate_policy_deadlines(effective_now, self.ip_records.policy())?;
        Self::validate_policy_deadlines(effective_now, self.account_policy)?;
        let effective_now = self.watermark.observe(effective_now);

        let blinded = self.records.blinder().blind(key);
        let locked = match self.records.entry(&blinded) {
            TtlEntry::Occupied(mut occ) => {
                let locked = occ
                    .get_mut()
                    .record_failure(effective_now, self.account_policy)
                    .map_err(|_| RateLimitError::ClockOverflow)?;
                let new_exp = occ
                    .get()
                    .expires_at(self.account_policy)
                    .map_err(|_| RateLimitError::ClockOverflow)?;
                occ.update_expiry(Some(new_exp));
                locked
            }
            TtlEntry::Vacant(vac) => {
                let mut state = LockoutWindowState::new(effective_now);
                let locked = state
                    .record_failure(effective_now, self.account_policy)
                    .map_err(|_| RateLimitError::ClockOverflow)?;
                let exp = state
                    .expires_at(self.account_policy)
                    .map_err(|_| RateLimitError::ClockOverflow)?;
                if let Err(err) = vac.insert_or_return(state, exp) {
                    let retry_state = err.into_value();
                    self.prune_expired(effective_now);
                    if let Some(unlock_at) = self.saturated_unlock_at(effective_now)? {
                        return Err(RateLimitError::AccountLocked { unlock_at });
                    }
                    if self
                        .records
                        .insert(&blinded, retry_state, exp, effective_now)
                        .is_err()
                    {
                        let unlock_at = match self.saturated_unlock_at(effective_now)? {
                            Some(unlock_at) => unlock_at,
                            None => FutureDeadline::after(
                                effective_now,
                                self.account_policy.lockout_secs(),
                            )
                            .ok_or(RateLimitError::ClockOverflow)?
                            .as_unix(),
                        };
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
        assert_eq!(
            limiter.ip_records.get("203.0.113.10").unwrap().failures(),
            2
        );
        assert_eq!(
            limiter.records.get("alice@example.com").unwrap().failures(),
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
        assert_eq!(limiter.ip_records.locked_len(), 2);
        assert_eq!(limiter.ip_records.unlocked_len(), 0);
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
        rl_test_utils::assert_zeroize_on_drop::<LockoutWindowState>();
        rl_test_utils::assert_zeroize_on_drop::<LoginRateLimiter>();
    }
}
