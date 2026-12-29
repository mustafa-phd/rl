//! سجل الجلسات المُعمّى المحدود بالسعة ([`BlindedSessionRegistry`]) وحالات وأخطاء التحقق،
//! مع دعم فصل معمّي المفاتيح ([`KeyBlinder`]) خارج أقفال التزامن (`RwLock`/`Mutex`)
//! وواجهات المفاتيح المُعمّاة مسبقًا (`*_blinded`).

use std::error::Error;
use std::fmt;

use secret_primitives::SecretKeyBytes;
use ttl_store::keyed::{BlindedKey, KeyBlinder, KeyDomain, MonotonicKeyedTtlStore};
use ttl_store::{ClockError, FutureDeadline, OverflowPolicy, TtlEntry};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(test)]
std::thread_local! {
    static TEST_HMAC_BLIND_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// السقف الافتراضي لعدد الجلسات النشطة في [`BlindedSessionRegistry`].
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;

/// المهلة الافتراضية لصلاحية الجلسة بالثواني (`1` ساعة).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3_600;

/// نتيجة التحقق المفصّل من حالة جلسة في [`BlindedSessionRegistry::verify_status`]
/// أو [`BlindedSessionRegistry::verify_status_blinded`].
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
    /// السجل مفصول عن معمّي المفاتيح (`KeyBlinder`)؛ يجب استخدام دوال `*_blinded` بمفتاح مُعمّى مسبقًا.
    BlinderDetached,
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
            Self::BlinderDetached => {
                f.write_str("session registry uses an external KeyBlinder; use *_blinded methods")
            }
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

/// مدخل داخلي يحفظ المطالبات مع طابع الانتهاء لتمكين فحص [`SessionStatus`] ببحث واحد في الخريطة.
struct RegistryEntry<C> {
    claims: Option<C>,
    expires_at_unix: u64,
}

impl<C> Drop for RegistryEntry<C> {
    fn drop(&mut self) {
        self.expires_at_unix.zeroize();
    }
}

impl<C: ZeroizeOnDrop> ZeroizeOnDrop for RegistryEntry<C> {}

/// سجل جلسات مُعمّى عام ومحدود السعة (`BlindedSessionRegistry<D, C>`) فوق [`MonotonicKeyedTtlStore`].
///
/// - لا يخزّن رموز الجلسات الخام في الذاكرة؛ كل رمز يُعمّى على المكدس عبر `HMAC-SHA256` إلى بصمة 32 بايت
///   ([`BlindedKey<D>`]).
/// - يدعم فصل [`KeyBlinder<D>`] غير القابل للتعديل خارج أقفال `RwLock`/`Mutex` عبر
///   [`Self::try_split`] و[`Self::try_split_with_capacity`] و[`Self::new_with_external_blinder`]،
///   بحيث لا يُجرى أي حساب `HMAC-SHA256` أثناء امتلاك القفل.
/// - يفرض علامة مائية زمنية رتيبة ذرّية عبر `&self` لمنع إحياء الجلسات المنتهية بعد تراجع ساعة النظام
///   (`NTP Clock Rollback`) مع الحفاظ الصارم على العلامة المائية عند [`Self::clear`].
/// - يتحقق من الجلسات الحية والمنتهية وغير المعروفة ببحث واحد `O(1)` وبصفر تخصيصات كومة
///   ([`Self::verify_blinded`]، [`Self::verify_status_blinded`]، [`Self::verify`]، [`Self::verify_status`]).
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
    store: MonotonicKeyedTtlStore<D, RegistryEntry<C>>,
    blinder_attached: bool,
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
            blinder_attached: true,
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
            blinder_attached: true,
            default_ttl_secs,
        })
    }

    /// ينشئ زوجًا مفصولًا `(KeyBlinder<D>, BlindedSessionRegistry<D, C>)` بسقف سعة ومهلة `TTL`
    /// صريحين وسياسة [`OverflowPolicy::RejectOnFull`] بحيث يبقى [`KeyBlinder<D>`] غير قابل للتعديل
    /// خارج قفل `RwLock`/`Mutex` بينما يحتفظ السجل المقفول بالمخزن فقط.
    pub fn try_split_with_capacity(
        max_entries: usize,
        default_ttl_secs: u64,
    ) -> Result<(KeyBlinder<D>, Self), SessionRegistryError> {
        Self::try_split(max_entries, OverflowPolicy::RejectOnFull, default_ttl_secs)
    }

    /// ينشئ زوجًا مفصولًا `(KeyBlinder<D>, BlindedSessionRegistry<D, C>)` بحيث يُجرى حساب
    /// `HMAC-SHA256` بالكامل خارج أقفال التزامن وتُمرَّر المفاتيح المُعمّاة عبر دوال `*_blinded`.
    pub fn try_split(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
        default_ttl_secs: u64,
    ) -> Result<(KeyBlinder<D>, Self), SessionRegistryError> {
        if default_ttl_secs == 0 {
            return Err(SessionRegistryError::InvalidTtl);
        }
        let blinder = KeyBlinder::try_new().map_err(|_| SessionRegistryError::RngUnavailable)?;
        let registry =
            Self::new_with_external_blinder(max_entries, overflow_policy, default_ttl_secs)?;
        Ok((blinder, registry))
    }

    /// ينشئ سجل جلسات مقترنًا بمعمّي مفاتيح خارجي ([`KeyBlinder<D>`]) دون استخدام مفتاح `HMAC`
    /// داخلي؛ يقبل هذا السجل دوال `*_blinded` فقط ويفشل مغلقًا عند استدعاء دوال النصوص الخام.
    pub fn new_with_external_blinder(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
        default_ttl_secs: u64,
    ) -> Result<Self, SessionRegistryError> {
        if default_ttl_secs == 0 {
            return Err(SessionRegistryError::InvalidTtl);
        }
        Ok(Self {
            store: MonotonicKeyedTtlStore::from_key(
                SecretKeyBytes::new([0u8; 32]),
                max_entries,
                overflow_policy,
            ),
            blinder_attached: false,
            default_ttl_secs,
        })
    }

    /// يعيد مرجعًا لمعمّي المفاتيح الداخلي إن كان السجل يملك معمّيًا داخليًا، أو `None` إذا كان مفصولًا.
    #[inline]
    pub fn blinder(&self) -> Option<&KeyBlinder<D>> {
        self.blinder_attached.then(|| self.store.blinder())
    }

    #[inline]
    fn blind_token(&self, token: &str) -> Option<BlindedKey<D>> {
        let blinder = self.blinder()?;
        #[cfg(test)]
        TEST_HMAC_BLIND_COUNT.with(|c| c.set(c.get() + 1));
        Some(blinder.blind(token))
    }

    #[inline]
    fn try_deadline_for(
        &self,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<FutureDeadline, SessionRegistryError> {
        self.store
            .try_deadline_for(now_unix, ttl_secs)
            .map_err(|_| SessionRegistryError::InvalidTtl)
    }

    // ---- واجهة المفاتيح المُعمّاة مسبقًا (Lock-Free Blinding) ----

    /// يسجّل جلسة جديدة بمفتاح مُعمّى مسبقًا ([`BlindedKey<D>`]) بالمهلة الافتراضية عند `now_unix`
    /// دون إجراء أي عملية `HMAC-SHA256` داخل السجل.
    pub fn register_blinded(
        &mut self,
        key: &BlindedKey<D>,
        claims: C,
        now_unix: u64,
    ) -> Result<(), SessionRegistryError> {
        self.register_blinded_with_ttl(key, claims, now_unix, self.default_ttl_secs)
    }

    /// يسجّل جلسة جديدة بمفتاح مُعمّى مسبقًا ([`BlindedKey<D>`]) بمهلة صريحة `ttl_secs`
    /// عند `now_unix` دون إجراء أي عملية `HMAC-SHA256` داخل السجل.
    pub fn register_blinded_with_ttl(
        &mut self,
        key: &BlindedKey<D>,
        claims: C,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(), SessionRegistryError> {
        let deadline = self.try_deadline_for(now_unix, ttl_secs)?;
        match self.store.entry_live(key, now_unix) {
            TtlEntry::Occupied(_) => Err(SessionRegistryError::DuplicateToken),
            TtlEntry::Vacant(vac) => {
                let entry = RegistryEntry {
                    claims: Some(claims),
                    expires_at_unix: deadline.as_unix(),
                };
                vac.insert_deadline(entry, deadline)
                    .map_err(|_| SessionRegistryError::CapacityExceeded)?;
                Ok(())
            }
        }
    }

    /// يدوّر الجلسة بمفتاحَين مُعمَّيَين مسبقًا (`old_key` و`new_key`) بالمهلة الافتراضية (`1:1` حتى
    /// عند امتلاء السعة القصوى) دون إجراء أي عملية `HMAC-SHA256` داخل السجل.
    pub fn rotate_blinded<F>(
        &mut self,
        old_key: &BlindedKey<D>,
        new_key: &BlindedKey<D>,
        now_unix: u64,
        update_claims: F,
    ) -> Result<(), SessionRegistryError>
    where
        F: FnOnce(C) -> C,
    {
        self.rotate_blinded_with_ttl(
            old_key,
            new_key,
            now_unix,
            self.default_ttl_secs,
            update_claims,
        )
    }

    /// يدوّر الجلسة بمفتاحَين مُعمَّيَين مسبقًا بمهلة صريحة `ttl_secs` (`1:1` حتى عند امتلاء السعة القصوى)
    /// مع رفض تساوي المفتاحَين والتحقق من صلاحية القديم وعدم تصادم الجديد قبل أي حذف أو تعديل.
    pub fn rotate_blinded_with_ttl<F>(
        &mut self,
        old_key: &BlindedKey<D>,
        new_key: &BlindedKey<D>,
        now_unix: u64,
        ttl_secs: u64,
        update_claims: F,
    ) -> Result<(), SessionRegistryError>
    where
        F: FnOnce(C) -> C,
    {
        let deadline = self.try_deadline_for(now_unix, ttl_secs)?;
        if old_key == new_key {
            return Err(SessionRegistryError::DuplicateToken);
        }
        match self.verify_status_blinded(old_key, now_unix) {
            SessionStatus::Live(_) => {}
            SessionStatus::Expired => return Err(SessionRegistryError::ExpiredToken),
            SessionStatus::Unknown => return Err(SessionRegistryError::UnknownToken),
        }
        if self.verify_blinded(new_key, now_unix).is_some() {
            return Err(SessionRegistryError::DuplicateToken);
        }
        let mut old_entry = self
            .store
            .remove(old_key)
            .ok_or(SessionRegistryError::UnknownToken)?;
        let old_claims = old_entry
            .claims
            .take()
            .ok_or(SessionRegistryError::UnknownToken)?;
        let new_claims = update_claims(old_claims);
        match self.store.entry_live(new_key, now_unix) {
            TtlEntry::Occupied(_) => Err(SessionRegistryError::DuplicateToken),
            TtlEntry::Vacant(vac) => {
                let entry = RegistryEntry {
                    claims: Some(new_claims),
                    expires_at_unix: deadline.as_unix(),
                };
                vac.insert_deadline(entry, deadline)
                    .map_err(|_| SessionRegistryError::CapacityExceeded)?;
                Ok(())
            }
        }
    }

    /// يتحقق من مفتاح مُعمّى مسبقًا ويعيد مرجعًا للمطالبات `C` فقط إذا كانت الجلسة حية عند `now_unix`
    /// ببحث واحد `O(1)` وبصفر تخصيصات كومة وصفر عمليات `HMAC-SHA256`.
    #[inline]
    pub fn verify_blinded(&self, key: &BlindedKey<D>, now_unix: u64) -> Option<&C> {
        match self.verify_status_blinded(key, now_unix) {
            SessionStatus::Live(claims) => Some(claims),
            SessionStatus::Expired | SessionStatus::Unknown => None,
        }
    }

    /// يتحقق من مفتاح مُعمّى مسبقًا عند `now_unix` ويميّز بين الجلسة الحية والمنتهية وغير المعروفة
    /// ببحث واحد `O(1)` وبصفر تخصيصات كومة وصفر عمليات `HMAC-SHA256`.
    #[inline]
    pub fn verify_status_blinded(&self, key: &BlindedKey<D>, now_unix: u64) -> SessionStatus<&C> {
        let effective_now = self.store.observe_time(now_unix);
        match self.store.get(key) {
            Some(entry) if effective_now < entry.expires_at_unix => entry
                .claims
                .as_ref()
                .map_or(SessionStatus::Unknown, SessionStatus::Live),
            Some(_) => SessionStatus::Expired,
            None => SessionStatus::Unknown,
        }
    }

    /// يُلغي جلسة بمفتاحها المُعمّى مسبقًا ويعيد `true` إذا كانت موجودة دون إجراء `HMAC-SHA256`.
    #[inline]
    pub fn revoke_blinded(&mut self, key: &BlindedKey<D>) -> bool {
        self.store.remove(key).is_some()
    }

    // ---- واجهة النصوص الخام المريحة (تعمية أحادية التمريرة ثم تفويض إلى *_blinded) ----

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
        let _ = self.try_deadline_for(now_unix, ttl_secs)?;
        if token.trim().is_empty() {
            return Err(SessionRegistryError::EmptyToken);
        }
        let key = self
            .blind_token(token)
            .ok_or(SessionRegistryError::BlinderDetached)?;
        self.register_blinded_with_ttl(&key, claims, now_unix, ttl_secs)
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

    /// يدوّر رمز الجلسة بمهلة صلاحية صريحة `ttl_secs` (`1:1` حتى عند امتلاء السعة القصوى)
    /// مع تعمية كل من `old_token` و`new_token` مرة واحدة فقط (بحد أقصى عمليتَي `HMAC-SHA256`).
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
        let _ = self.try_deadline_for(now_unix, ttl_secs)?;
        if old_token.trim().is_empty() || new_token.trim().is_empty() {
            return Err(SessionRegistryError::EmptyToken);
        }
        if old_token == new_token {
            return Err(SessionRegistryError::DuplicateToken);
        }
        let old_key = self
            .blind_token(old_token)
            .ok_or(SessionRegistryError::BlinderDetached)?;
        let new_key = self
            .blind_token(new_token)
            .ok_or(SessionRegistryError::BlinderDetached)?;
        self.rotate_blinded_with_ttl(&old_key, &new_key, now_unix, ttl_secs, update_claims)
    }

    /// يتحقق من رمز الجلسة مقابل وقت الساعة الجدارية الحالي ويعيد مرجعًا للمطالبات `C` إذا كانت حية
    /// (فشل مغلق عند خطأ ساعة النظام، بزمن `O(1)` وبصفر تخصيصات كومة).
    #[inline]
    pub fn verify_now(&self, token: &str) -> Result<Option<&C>, SessionRegistryError> {
        let now_unix = current_unix_timestamp()?;
        Ok(self.verify(token, now_unix))
    }

    /// يتحقق من رمز الجلسة ويعيد مرجعًا للمطالبات `C` فقط إذا كانت الجلسة حية عند `now_unix`
    /// بعملية `HMAC-SHA256` واحدة وبحث واحد `O(1)` وبصفر تخصيصات كومة.
    #[inline]
    pub fn verify(&self, token: &str, now_unix: u64) -> Option<&C> {
        if token.trim().is_empty() {
            return None;
        }
        let key = self.blind_token(token)?;
        self.verify_blinded(&key, now_unix)
    }

    /// يتحقق من رمز الجلسة عند `now_unix` ويميّز بين الجلسة الحية والمنتهية وغير المعروفة
    /// بعملية `HMAC-SHA256` واحدة وبحث واحد `O(1)` وبصفر تخصيصات كومة دون كشف مطالبات الجلسات المنتهية.
    #[inline]
    pub fn verify_status(&self, token: &str, now_unix: u64) -> SessionStatus<&C> {
        if token.trim().is_empty() {
            return SessionStatus::Unknown;
        }
        let Some(key) = self.blind_token(token) else {
            return SessionStatus::Unknown;
        };
        self.verify_status_blinded(&key, now_unix)
    }

    /// يُلغي جلسة فورًا ويعيد `true` إذا كانت موجودة.
    pub fn revoke(&mut self, token: &str) -> bool {
        if token.trim().is_empty() {
            return false;
        }
        let Some(key) = self.blind_token(token) else {
            return false;
        };
        self.revoke_blinded(&key)
    }

    /// يقلّم جميع الجلسات المنتهية صلاحيتها عند اللحظة `now_unix` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.store.prune_expired(now_unix)
    }

    /// يفرغ جميع الجلسات ويصفّر البصمات في موضعها مع الحفاظ الصارم على العلامة المائية الرتيبة.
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

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
