//! سجل الجلسات المُعمّى المحدود بالسعة ([`BlindedSessionRegistry`]) وحالات وأخطاء التحقق.

use std::error::Error;
use std::fmt;

use secret_primitives::SecretKeyBytes;
use ttl_store::keyed::{KeyDomain, MonotonicKeyedTtlStore};
use ttl_store::{ClockError, OverflowPolicy, TtlEntry};
use zeroize::ZeroizeOnDrop;

/// السقف الافتراضي لعدد الجلسات النشطة في [`BlindedSessionRegistry`].
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// المهلة الافتراضية لصلاحية الجلسة بالثواني (`1` ساعة).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3_600;

/// نتيجة التحقق المفصّل من حالة جلسة في [`BlindedSessionRegistry::verify_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus<T> {
    /// الجلسة موجودة وحية عند اللحظة الزمنية المفحوصة.
    Live(T),
    /// الجلسة موجودة في السجل لكنها انتهت صلاحيتها ولم تُقلَّم بعد.
    Expired,
    /// رمز الجلسة فارغ أو غير مسجَّل أو تم إلغاؤه.
    Unknown,
}

/// أخطاء سجل الجلسات المُعمّى ([`BlindedSessionRegistry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionRegistryError {
    /// رمز الجلسة فارغ أو يتكوّن من مسافات بيضاء فقط.
    EmptyToken,
    /// مهلة صلاحية الجلسة (`ttl_secs`) تساوي صفرًا أو تسبّب فيضانًا زمنيًا.
    InvalidTtl,
    /// رمز الجلسة مسجَّل بالفعل وما زال حيًا في السجل.
    DuplicateToken,
    /// امتلأت سعة السجل تحت سياسة [`OverflowPolicy::RejectOnFull`].
    CapacityExceeded,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل (`getrandom`).
    RngUnavailable,
    /// تعذّر قراءة وقت الساعة الجدارية من نظام التشغيل (مثل ساعة تسبق حقبة Unix).
    ClockUnavailable,
    /// رمز الجلسة غير موجود أو تم إلغاؤه مسبقًا.
    UnknownToken,
    /// انتهت صلاحية الجلسة قبل محاولة تدويرها.
    ExpiredToken,
}

impl fmt::Display for SessionRegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyToken => f.write_str("session token must not be empty or whitespace"),
            Self::InvalidTtl => f.write_str("session TTL must be greater than zero"),
            Self::DuplicateToken => f.write_str("session token is already registered and live"),
            Self::CapacityExceeded => f.write_str("session registry capacity exceeded"),
            Self::RngUnavailable => f.write_str("OS CSPRNG unavailable for session registry"),
            Self::ClockUnavailable => {
                f.write_str("system wall clock unavailable for session registry")
            }
            Self::UnknownToken => f.write_str("session token not found or revoked"),
            Self::ExpiredToken => f.write_str("session token has expired"),
        }
    }
}

impl Error for SessionRegistryError {}

impl From<ClockError> for SessionRegistryError {
    #[inline]
    fn from(err: ClockError) -> Self {
        match err {
            ClockError::ClockOverflow => Self::InvalidTtl,
            _ => Self::ClockUnavailable,
        }
    }
}

/// يعيد الطابع الزمني الحالي بتوقيت Unix بالثواني ويفشل مغلقًا عند خطأ ساعة النظام.
#[inline]
pub fn current_unix_timestamp() -> Result<u64, SessionRegistryError> {
    ttl_store::current_unix_secs().map_err(Into::into)
}

/// سجل جلسات مُعمّى عام ومحدود السعة (`BlindedSessionRegistry<D, C>`) فوق [`MonotonicKeyedTtlStore<D, C>`].
///
/// - لا يخزّن رموز الجلسات الخام في الذاكرة؛ كل رمز يُعمّى على المكدس عبر `HMAC-SHA256` إلى بصمة 32 بايت.
/// - يفرض علامة مائية زمنية رتيبة ذرّية عبر `&self` لمنع إحياء الجلسات المنتهية بعد تراجع ساعة النظام
///   (`NTP Clock Rollback`) مع الحفاظ الصارم على العلامة المائية عند [`Self::clear`].
/// - يتحقق من الجلسات الحية بزمن `O(1)` وبصفر تخصيصات كومة ([`Self::verify`]، [`Self::verify_status`]).
/// - يفرض سقف السعة، ومهلة الصلاحية (`TTL`) المُتحقَّق منها، ورفض الرموز الفارغة أو المكرّرة، والتدوير (`1:1`)،
///   والإلغاء الصريح، والتقليم، وتصفير المفاتيح عند الإسقاط (`ZeroizeOnDrop` عند `C: ZeroizeOnDrop`)، وحجب `Debug`.
///
/// ```compile_fail,E0277
/// use session_primitives::BlindedSessionRegistry;
/// use zeroize::ZeroizeOnDrop;
///
/// ttl_store::define_key_domains! {
///     TestDomain => b"session_primitives.zeroize_guard.registry",
/// }
///
/// fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
///
/// // ❌ خطأ ترجمة E0277: String لا يطبّق ZeroizeOnDrop
/// assert_zeroize_on_drop::<BlindedSessionRegistry<TestDomain, String>>();
/// ```
pub struct BlindedSessionRegistry<D: KeyDomain, C> {
    store: MonotonicKeyedTtlStore<D, C>,
    default_ttl_secs: u64,
}

impl<D: KeyDomain, C> Drop for BlindedSessionRegistry<D, C> {
    fn drop(&mut self) {
        self.store.clear();
    }
}

impl<D: KeyDomain, C: ZeroizeOnDrop> ZeroizeOnDrop for BlindedSessionRegistry<D, C> {}

impl<D: KeyDomain, C> fmt::Debug for BlindedSessionRegistry<D, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindedSessionRegistry")
            .field("store", &"[REDACTED]")
            .field("len", &self.store.len())
            .field("max_entries", &self.store.max_entries())
            .field("default_ttl_secs", &self.default_ttl_secs)
            .finish()
    }
}

impl<D: KeyDomain, C> BlindedSessionRegistry<D, C> {
    /// ينشئ سجل جلسات مُعمّى بالسعة والمهلة الافتراضيتين ([`DEFAULT_MAX_SESSIONS`]،
    /// [`DEFAULT_SESSION_TTL_SECS`]) وسياسة [`OverflowPolicy::RejectOnFull`] دون `panic!`.
    pub fn try_with_defaults() -> Result<Self, SessionRegistryError> {
        Self::try_with_capacity(DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS)
    }

    /// ينشئ سجل جلسات مُعمّى بسقف سعة ومهلة `TTL` صريحين وسياسة [`OverflowPolicy::RejectOnFull`] دون `panic!`.
    pub fn try_with_capacity(
        max_entries: usize,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        Self::try_new(max_entries, OverflowPolicy::RejectOnFull, default_ttl_secs)
    }

    /// ينشئ سجل جلسات مُعمّى بمفتاح `HMAC-SHA256` عشوائي من نظام التشغيل دون `panic!`.
    pub fn try_new(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        if default_ttl_secs == 0 {
            return Err(SessionRegistryError::InvalidTtl);
        }
        let store = MonotonicKeyedTtlStore::try_new(max_entries, overflow_policy)
            .map_err(|_| SessionRegistryError::RngUnavailable)?;
        Ok(Self {
            store,
            default_ttl_secs,
        })
    }

    /// ينشئ سجل جلسات مُعمّى بمفتاح `HMAC-SHA256` محدَّد صراحةً من المستدعي.
    pub fn from_key(
        hmac_key: SecretKeyBytes<32>,
        max_entries: usize,
        overflow_policy: OverflowPolicy,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        if default_ttl_secs == 0 {
            return Err(SessionRegistryError::InvalidTtl);
        }
        Ok(Self {
            store: MonotonicKeyedTtlStore::from_key(hmac_key, max_entries, overflow_policy),
            default_ttl_secs,
        })
    }

    /// يسجّل جلسة جديدة بالمهلة الافتراضية بدءًا من وقت الساعة الجدارية الحالي (فشل مغلق عند خطأ الساعة).
    pub fn register_now(&mut self, token: &str, claims: C) -> Result<(), SessionRegistryError> {
        let now_unix = current_unix_timestamp()?;
        self.register(token, claims, now_unix)
    }

    /// يسجّل جلسة جديدة بمهلة الصلاحية الافتراضية عند اللحظة `now_unix` مع فشل مغلق ضد الرموز
    /// الفارغة أو المكرّرة أو امتلاء السعة.
    pub fn register(
        &mut self,
        token: &str,
        claims: C,
        now_unix: u64,
    ) -> Result<(), SessionRegistryError> {
        self.register_with_ttl(token, claims, now_unix, self.default_ttl_secs)
    }

    /// يسجّل جلسة جديدة بمهلة صلاحية صريحة `ttl_secs` عند اللحظة `now_unix`.
    pub fn register_with_ttl(
        &mut self,
        token: &str,
        claims: C,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), SessionRegistryError> {
        let deadline = self
            .store
            .try_deadline_for(now_unix, ttl_secs)
            .map_err(|_| SessionRegistryError::InvalidTtl)?;
        if token.trim().is_empty() {
            return Err(SessionRegistryError::EmptyToken);
        }
        match self.store.entry_live(token, now_unix) {
            TtlEntry::Occupied(_) => Err(SessionRegistryError::DuplicateToken),
            TtlEntry::Vacant(vac) => {
                vac.insert_deadline(claims, deadline)
                    .map_err(|_| SessionRegistryError::CapacityExceeded)?;
                Ok(())
            }
        }
    }

    /// يدوّر رمز الجلسة بالمهلة الافتراضية (`1:1` حتى عند امتلاء السعة القصوى) مع التحقق المسبق
    /// من صلاحية الرمز القديم وعدم تصادم الرمز الجديد قبل حذف الجلسة القديمة.
    pub fn rotate<F>(
        &mut self,
        old_token: &str,
        new_token: &str,
        now_unix: u64,
        update_claims: F,
    ) -> Result<(), SessionRegistryError>
    where
        F: FnOnce(C) -> C,
    {
        self.rotate_with_ttl(
            old_token,
            new_token,
            now_unix,
            self.default_ttl_secs,
            update_claims,
        )
    }

    /// يدوّر رمز الجلسة بمهلة صلاحية صريحة `ttl_secs` (`1:1` حتى عند امتلاء السعة القصوى).
    pub fn rotate_with_ttl<F>(
        &mut self,
        old_token: &str,
        new_token: &str,
        now_unix: u64,
        ttl_secs: u64,
        update_claims: F,
    ) -> Result<(), SessionRegistryError>
    where
        F: FnOnce(C) -> C,
    {
        let deadline = self
            .store
            .try_deadline_for(now_unix, ttl_secs)
            .map_err(|_| SessionRegistryError::InvalidTtl)?;
        if old_token.trim().is_empty() || new_token.trim().is_empty() {
            return Err(SessionRegistryError::EmptyToken);
        }
        match self.verify_status(old_token, now_unix) {
            SessionStatus::Live(_) => {}
            SessionStatus::Expired => return Err(SessionRegistryError::ExpiredToken),
            SessionStatus::Unknown => return Err(SessionRegistryError::UnknownToken),
        }
        if new_token == old_token || self.store.get_live(new_token, now_unix).is_some() {
            return Err(SessionRegistryError::DuplicateToken);
        }
        let old_claims = self
            .store
            .remove(old_token)
            .ok_or(SessionRegistryError::UnknownToken)?;
        let new_claims = update_claims(old_claims);
        match self.store.entry_live(new_token, now_unix) {
            TtlEntry::Occupied(_) => Err(SessionRegistryError::DuplicateToken),
            TtlEntry::Vacant(vac) => {
                vac.insert_deadline(new_claims, deadline)
                    .map_err(|_| SessionRegistryError::CapacityExceeded)?;
                Ok(())
            }
        }
    }

    /// يتحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي ويعيد مرجعًا للمطالبات `C` إذا كانت حية
    /// (فشل مغلق عند خطأ ساعة النظام، بزمن `O(1)` وبصفر تخصيصات كومة).
    #[inline]
    pub fn verify_now(&self, token: &str) -> Result<Option<&C>, SessionRegistryError> {
        let now_unix = current_unix_timestamp()?;
        Ok(self.verify(token, now_unix))
    }

    /// يتحقق من رمز الجلسة ويعيد مرجعًا للمطالبات `C` فقط إذا كانت الجلسة حية عند `now_unix`
    /// بزمن `O(1)` وبصفر تخصيصات كومة.
    #[inline]
    pub fn verify(&self, token: &str, now_unix: u64) -> Option<&C> {
        if token.trim().is_empty() {
            return None;
        }
        self.store.get_live(token, now_unix)
    }

    /// يتحقق من رمز الجلسة عند `now_unix` ويميّز بين الجلسة الحية والمنتهية وغير المعروفة
    /// بزمن `O(1)` وبصفر تخصيصات كومة دون كشف مطالبات الجلسات المنتهية.
    #[inline]
    pub fn verify_status(&self, token: &str, now_unix: u64) -> SessionStatus<&C> {
        if token.trim().is_empty() {
            return SessionStatus::Unknown;
        }
        if let Some(claims) = self.store.get_live(token, now_unix) {
            return SessionStatus::Live(claims);
        }
        if self.store.get(token).is_some() {
            SessionStatus::Expired
        } else {
            SessionStatus::Unknown
        }
    }

    /// يُلغي جلسة فورًا ويعيد `true` إذا كانت موجودة.
    pub fn revoke(&mut self, token: &str) -> bool {
        if token.trim().is_empty() {
            return false;
        }
        self.store.remove(token).is_some()
    }

    /// يقلّم جميع الجلسات المنتهية صلاحيتها عند اللحظة `now_unix` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.store.prune_expired(now_unix)
    }

    /// يفرغ جميع الجلسات ويصفّر البصمات في موضعها.
    pub fn clear(&mut self) {
        self.store.clear();
    }

    /// يعيد عدد الجلسات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// يعيد `true` إذا كان السجل فارغًا.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// يعيد السقف الأقصى لعدد الجلسات.
    pub fn max_entries(&self) -> usize {
        self.store.max_entries()
    }

    /// يعيد مهلة الصلاحية الافتراضية بالثواني.
    pub fn default_ttl_secs(&self) -> u64 {
        self.default_ttl_secs
    }

    /// يعيد آخر علامة مائية رتيبة مرصودة، أو `None` إذا لم يُرصد أي طابع زمني بعد.
    #[inline]
    pub fn watermark(&self) -> Option<u64> {
        self.store.watermark()
    }

    /// يعيد الطابع الزمني الفعّال غير المتناقص (`max(watermark, now_unix)`) دون تعديل العلامة المائية.
    #[inline]
    pub fn effective_now(&self, now_unix: u64) -> u64 {
        self.store.effective_now(now_unix)
    }
}
