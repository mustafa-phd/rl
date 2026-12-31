//! التمرين 6 (الجزء الثاني — درس 5.3): حارس ترويسة `JWT` وتدوير رموز التحديث وإلغاء `jti` و`JWKS` و`Typestate`.

use std::fmt;
use std::marker::PhantomData;
use ttl_store::OverflowPolicy;
use ttl_store::keyed::MonotonicKeyedTtlStore;
use zeroize::{ZeroizeOnDrop, Zeroizing};

#[path = "auth_tokens_jwks.rs"]
mod jwks;
pub use jwks::{
    DEFAULT_MAX_JWKS_KEYS, JwksCache, JwksResolveError, JwtHeaderError, SUPPORTED_JWKS_ALGORITHMS,
    guard_jwt_header, validate_safe_kid,
};

ttl_store::define_key_domains! {
    pub(crate) RefreshFamilyDomain => b"ex05.auth_tokens.refresh_family",
    pub(crate) RefreshJtiDomain => b"ex05.auth_tokens.refresh_jti",
    pub(crate) RevokedJtiDomain => b"ex05.auth_tokens.revoked_jti",
    pub(crate) RevokedFamilyDomain => b"ex05.auth_tokens.revoked_family",
    pub(crate) JtiRevocationDomain => b"ex05.auth_tokens.jti_revocation",
}

/// السقف الافتراضي لعدد قيود رموز التحديث النشطة في [`RefreshTokenStore`].
pub const DEFAULT_MAX_REFRESH_ENTRIES: usize = 10_000;
/// المهلة الافتراضية لصلاحية رمز التحديث بالثواني (7 أيام).
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// السقف الافتراضي لعدد قيود إلغاء `jti` النشطة في [`JtiRevocationStore`].
pub const DEFAULT_MAX_REVOCATION_ENTRIES: usize = 10_000;

/// أخطاء تدوير وإلغاء رموز التحديث (`Refresh Token Rotation`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationError {
    /// معرّف الرمز غير معروف في المخزن.
    UnknownToken,
    /// الرمز ملغًى مسبقًا.
    Revoked,
    /// اكتُشفت إعادة استخدام رمز مُدوَّر سابقًا؛ يجب إلغاء العائلة كاملة فورًا.
    TokenReuseDetected,
    /// امتلاء سعة مخزن رموز التحديث (فشل مغلق).
    CapacityExceeded,
    /// فيض حسابي في طابع انتهاء الصلاحية `now_unix + ttl_secs` (فشل مغلق).
    ClockOverflow,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    RngUnavailable,
}

/// مخزن محدود السعة وواعٍ بالـ `TTL` لتتبع عائلات رموز التحديث (`Refresh Token`) وإلغائها وكشف إعادة الاستخدام مع التصفير عند الإسقاط (`ZeroizeOnDrop`).
#[derive(ZeroizeOnDrop)]
pub struct RefreshTokenStore {
    active_by_family: MonotonicKeyedTtlStore<RefreshFamilyDomain, Zeroizing<String>>,
    jti_to_family: MonotonicKeyedTtlStore<RefreshJtiDomain, Zeroizing<String>>,
    revoked_jtis: MonotonicKeyedTtlStore<RevokedJtiDomain, Zeroizing<()>>,
    revoked_families: MonotonicKeyedTtlStore<RevokedFamilyDomain, Zeroizing<()>>,
}

impl fmt::Debug for RefreshTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshTokenStore")
            .field("active_families", &self.active_by_family.len())
            .field("tracked_jtis", &self.jti_to_family.len())
            .finish()
    }
}

impl Default for RefreshTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RefreshTokenStore {
    /// ينشئ مخزنًا فارغًا بالسعة الافتراضية ([`DEFAULT_MAX_REFRESH_ENTRIES`]).
    pub fn try_new() -> Result<Self, RotationError> {
        Self::try_with_capacity(DEFAULT_MAX_REFRESH_ENTRIES)
    }

    /// ينشئ مخزنًا فارغًا بسقف سعة صريح (فشل مغلق بـ [`RotationError::CapacityExceeded`]).
    pub fn try_with_capacity(max_entries: usize) -> Result<Self, RotationError> {
        Ok(Self {
            active_by_family: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RotationError::RngUnavailable)?,
            jti_to_family: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RotationError::RngUnavailable)?,
            revoked_jtis: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RotationError::RngUnavailable)?,
            revoked_families: MonotonicKeyedTtlStore::try_new(
                max_entries,
                OverflowPolicy::RejectOnFull,
            )
            .map_err(|_| RotationError::RngUnavailable)?,
        })
    }

    /// ينشئ مخزنًا فارغًا بالسعة الافتراضية.
    pub fn new() -> Self {
        Self::try_new().expect("OS CSPRNG unavailable while initializing RefreshTokenStore")
    }

    /// يقلّم قيود رموز التحديث المنتهية عند `now_unix` ويعيد عدد القيود المُزالة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.active_by_family.prune_expired(now_unix)
            + self.jti_to_family.prune_expired(now_unix)
            + self.revoked_jtis.prune_expired(now_unix)
            + self.revoked_families.prune_expired(now_unix)
    }

    /// يُصدر رمز تحديث ابتدائيًا (`initial_jti`) لعائلة جديدة مع فحص `now_unix.checked_add(ttl_secs)` (`ClockOverflow`) وسقف السعة (`CapacityExceeded`).
    pub fn issue_family_at(
        &mut self,
        _family_id: &str,
        _initial_jti: &str,
        _now_unix: u64,
        _ttl_secs: u64,
    ) -> Result<(), RotationError> {
        let _ = (&mut self.active_by_family, &mut self.jti_to_family);
        todo!("أصدر عائلة رمز تحديث جديدة محدودة السعة مع فحص ClockOverflow")
    }

    /// يُصدر رمز تحديث ابتدائيًا بالمهلة الافتراضية ([`DEFAULT_REFRESH_TOKEN_TTL_SECS`]).
    pub fn issue_family(
        &mut self,
        family_id: &str,
        initial_jti: &str,
    ) -> Result<(), RotationError> {
        self.issue_family_at(family_id, initial_jti, 0, DEFAULT_REFRESH_TOKEN_TTL_SECS)
    }

    /// يلغي معرّف رمز واحد (`jti`) صراحةً حتى `now_unix.checked_add(ttl_secs)`.
    pub fn revoke_jti_at(
        &mut self,
        _jti: &str,
        _now_unix: u64,
        _ttl_secs: u64,
    ) -> Result<(), RotationError> {
        let _ = &mut self.revoked_jtis;
        todo!("سجّل إلغاء jti بمدة صلاحية مُتحقَّق منها مع فحص ClockOverflow والسعة")
    }

    /// يلغي معرّف رمز واحد (`jti`) بالمهلة الافتراضية.
    pub fn revoke_jti(&mut self, jti: &str) -> Result<(), RotationError> {
        self.revoke_jti_at(jti, 0, DEFAULT_REFRESH_TOKEN_TTL_SECS)
    }

    /// يعيد `true` إذا كان `jti` ملغًى صراحةً أو كانت عائلته ملغاة.
    pub fn is_revoked(&self, _jti: &str) -> bool {
        let _ = (
            &self.jti_to_family,
            &self.revoked_jtis,
            &self.revoked_families,
        );
        todo!("تحقق مما إذا كان jti ملغًى صراحةً أو تنتمي عائلته إلى العائلات الملغاة")
    }

    /// يدوّر رمز تحديث نشطًا (`presented_jti`) إلى `next_jti` عند `now_unix` مع كشف إعادة الاستخدام وفحص `ClockOverflow` وسقف السعة.
    pub fn rotate_at(
        &mut self,
        _presented_jti: &str,
        _next_jti: &str,
        _now_unix: u64,
        _ttl_secs: u64,
    ) -> Result<(), RotationError> {
        let _ = (
            &self.active_by_family,
            &self.jti_to_family,
            &self.revoked_jtis,
            &self.revoked_families,
        );
        todo!("دوّر رمز التحديث مع كشف إعادة الاستخدام وإلغاء العائلة وفحص ClockOverflow")
    }

    /// يدوّر رمز تحديث نشطًا بالمهلة الافتراضية.
    pub fn rotate(&mut self, presented_jti: &str, next_jti: &str) -> Result<(), RotationError> {
        self.rotate_at(presented_jti, next_jti, 0, DEFAULT_REFRESH_TOKEN_TTL_SECS)
    }
}

/// أخطاء فحص قائمة إلغاء `jti` المحدودة بـ `TTL`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JtiRevocationError {
    /// غياب معرّف `jti` أو كونه فارغًا/مسافات فقط (فشل مغلق عند تفعيل فحص الإلغاء).
    MissingJti,
    /// الرمز مُدرَج في قائمة الإلغاء ولم ينتهِ قيده بعد.
    Revoked,
    /// هامش الاحتفاظ في المخزن (`store_leeway_secs`) أصغر من هامش سياسة التحقق (`policy_leeway_secs`) — فشل مغلق قبل فحص الإلغاء.
    LeewayMismatch {
        store_leeway_secs: u64,
        policy_leeway_secs: u64,
    },
    /// امتلاء سعة قائمة الإلغاء (فشل مغلق).
    CapacityExceeded,
    /// فيض حسابي عند جمع `expires_at_unix + max_leeway_secs` (فشل مغلق بدل `saturating_add`).
    ClockOverflow,
    /// تعذّر الوصول إلى مولّد العشوائية الآمن في نظام التشغيل عند التهيئة.
    RngUnavailable,
}

/// السقف الأقصى الافتراضي لهامش انحراف الساعة المضاف لقائمة إلغاء `jti` وتحقق `OIDC` (30 ثانية).
pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;

/// السقف الأقصى الافتراضي الموحّد لعمر رمز `JWT`/`OIDC` بالثواني (3600 ثانية = ساعة واحدة).
pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;

/// مخزن محدود السعة لإلغاء رموز الوصول (`jti` Denylist) مع وقت انتهاء مُتحقَّق منه (`checked_add`) وتقليم دوري و`ZeroizeOnDrop`.
#[derive(ZeroizeOnDrop)]
pub struct JtiRevocationStore {
    entries: MonotonicKeyedTtlStore<JtiRevocationDomain, Zeroizing<u64>>,
    #[zeroize(skip)]
    max_leeway_secs: u64,
}

impl fmt::Debug for JtiRevocationStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JtiRevocationStore")
            .field("entries_len", &self.entries.len())
            .field("max_leeway_secs", &self.max_leeway_secs)
            .finish()
    }
}

impl Default for JtiRevocationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl JtiRevocationStore {
    /// ينشئ مخزن إلغاء فارغًا بالسعة والهامش الافتراضيين.
    pub fn try_new() -> Result<Self, JtiRevocationError> {
        Self::try_with_capacity(DEFAULT_MAX_REVOCATION_ENTRIES)
    }

    /// ينشئ مخزن إلغاء فارغًا بسقف سعة صريح (فشل مغلق عند الامتلاء).
    pub fn try_with_capacity(max_entries: usize) -> Result<Self, JtiRevocationError> {
        let entries = MonotonicKeyedTtlStore::try_new(max_entries, OverflowPolicy::RejectOnFull)
            .map_err(|_| JtiRevocationError::RngUnavailable)?;
        Ok(Self {
            entries,
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        })
    }

    /// ينشئ مخزن إلغاء فارغًا بهامش الاحتفاظ الافتراضي (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`).
    pub fn new() -> Self {
        Self::try_new().expect("OS CSPRNG unavailable while initializing JtiRevocationStore")
    }

    /// ينشئ مخزن إلغاء فارغًا بهامش مخصّص لا يتجاوز `DEFAULT_JWT_MAX_LEEWAY_SECS` (يعيد `None` إذا تجاوز السقف).
    pub fn with_max_leeway(max_leeway_secs: u64) -> Option<Self> {
        if max_leeway_secs > DEFAULT_JWT_MAX_LEEWAY_SECS {
            return None;
        }
        let entries = MonotonicKeyedTtlStore::try_new(
            DEFAULT_MAX_REVOCATION_ENTRIES,
            OverflowPolicy::RejectOnFull,
        )
        .ok()?;
        Some(Self {
            entries,
            max_leeway_secs,
        })
    }

    /// يعيد هامش الاحتفاظ بالثواني المضاف لقيود `revoke_until`.
    pub fn max_leeway_secs(&self) -> u64 {
        self.max_leeway_secs
    }

    /// عدد القيود المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// يُلغي `jti` حتى `retain_until_unix = expires_at_unix.checked_add(self.max_leeway_secs)`
    /// (رافضًا الفيض بـ [`JtiRevocationError::ClockOverflow`] وامتلاء السعة بـ [`JtiRevocationError::CapacityExceeded`]).
    pub fn revoke_until(
        &mut self,
        _jti: &str,
        _expires_at_unix: u64,
    ) -> Result<(), JtiRevocationError> {
        let _ = (&mut self.entries, self.max_leeway_secs);
        todo!("سجّل إلغاء jti بجمع مُتحقَّق منه checked_add ورفض ClockOverflow وCapacityExceeded")
    }

    /// يتحقق بفشل مغلق (`Fail-Closed`) مما إذا كان `jti` مسموحًا به عند `now_unix` مع سياسة `policy_leeway_secs`.
    pub fn check_allowed(
        &self,
        _jti: &str,
        _now_unix: u64,
        _policy_leeway_secs: u64,
    ) -> Result<(), JtiRevocationError> {
        let _ = (&self.entries, self.max_leeway_secs);
        todo!("تحقق من هامش السياسة وjti غير الفارغ وحالة الإلغاء بفشل مغلق")
    }

    /// يقلّم القيود التي انقضت نافذة الاحتفاظ بها (`retain_until_unix <= now_unix`) ويعيد عدد القيود المُزالة.
    pub fn prune_expired(&mut self, _now_unix: u64) -> usize {
        let _ = (&mut self.entries, self.max_leeway_secs);
        todo!("قلّم قيود إلغاء jti المنتهية بعد انقضاء هامش الساعة")
    }
}

mod sealed {
    /// سمة داخلية خاصة تمنع تنفيذ `TokenState` خارج هذه الوحدة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات `AuthToken<State>` في `Unverified` و `Verified` فقط.
///
/// ```compile_fail,E0277
/// use ex_05_web_db::TokenState;
///
/// struct Forged;
/// // ❌ خطأ ترجمة E0277: السمة مختومة عبر `mod sealed` الخاص لمنع تزوير حالات جديدة
/// impl TokenState for Forged {}
/// ```
pub trait TokenState: sealed::Sealed {}

/// علامة حالة الرمز الخام غير المُتحقَّق منه (0 بايت، غير قابلة للإنشاء خارجيًا).
#[derive(Debug, PartialEq, Eq)]
pub struct Unverified(());

/// علامة حالة الرمز المُتحقَّق منه (0 بايت، غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use ex_05_web_db::Verified;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Verified(());
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Verified(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for Verified {}
impl TokenState for Unverified {}
impl TokenState for Verified {}

/// غلاف `Typestate` محصّن يستخدم `PhantomData<fn() -> State>` غير المالِكة وحقولًا خاصة
/// بحيث يستحيل اصطناع `AuthToken<Verified>` دون المرور بـ `verify`.
///
/// تُنفَّذ سمات `Debug` و `PartialEq` و `Eq` يدويًا لتجنّب فرض قيود زائفة
/// (`State: Debug` / `State: PartialEq`) على نوع الحالة الشبحية `State`.
///
/// ```compile_fail,E0599
/// use ex_05_web_db::AuthToken;
///
/// let raw = AuthToken::from_raw("alice", "jti-1");
/// // ❌ خطأ ترجمة E0599: لا يمكن قراءة `subject` من رمز غير مُتحقَّق منه قبل `verify`
/// let _sub = raw.subject();
/// ```
pub struct AuthToken<State: TokenState> {
    subject: String,
    jti: String,
    _state: PhantomData<fn() -> State>,
}

impl<State: TokenState> fmt::Debug for AuthToken<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthToken")
            .field("subject", &self.subject)
            .field("jti", &self.jti)
            .finish()
    }
}

impl<State: TokenState> PartialEq for AuthToken<State> {
    fn eq(&self, other: &Self) -> bool {
        self.subject == other.subject && self.jti == other.jti
    }
}

impl<State: TokenState> Eq for AuthToken<State> {}

impl AuthToken<Unverified> {
    /// بوابة الدخول الوحيدة لبناء رمز خام غير مُتحقَّق منه.
    pub fn from_raw(subject: &str, jti: &str) -> Self {
        Self {
            subject: subject.to_string(),
            jti: jti.to_string(),
            _state: PhantomData,
        }
    }

    /// ينقل الرمز أفينيًا إلى `AuthToken<Verified>` فقط إذا نجح فحص
    /// `revocations.check_allowed(&self.jti, now_unix, policy_leeway_secs)` بفشل مغلق
    /// (بما يشمل رفض `LeewayMismatch` قبل الاستعلام عن الإلغاء).
    pub fn verify(
        self,
        _revocations: &JtiRevocationStore,
        _now_unix: u64,
        _policy_leeway_secs: u64,
    ) -> Result<AuthToken<Verified>, JtiRevocationError> {
        let _ = (self.subject, self.jti, self._state);
        todo!("تحقق من الرمز عبر JtiRevocationStore للانتقال إلى AuthToken<Verified>")
    }
}

impl AuthToken<Verified> {
    /// يعيد معرّف المستخدم للرمز المُتحقَّق منه فقط.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// يعيد معرّف `jti` للرمز المُتحقَّق منه فقط.
    pub fn jti(&self) -> &str {
        &self.jti
    }
}

/// مطالبات رمز مصادقة موقَّع بالكامل (`sub`, `jti`, `roles`, `exp`) تغطيها بصمة MAC واحدة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenClaims {
    pub sub: String,
    pub jti: String,
    pub roles: Vec<String>,
    pub exp: u64,
}

/// أخطاء التحقق من [`SignedAuthToken<Unverified>`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedTokenError {
    /// فشل التحقق من بصمة MAC فوق جميع المطالبات (`sub`/`jti`/`roles`/`exp`) أو محاولة تبديل مطالبات بين رمزين.
    InvalidMac,
    /// انتهت صلاحية الرمز (`now_unix >= claims.exp`).
    Expired,
    /// فشل فحص قائمة إلغاء `jti` أو هامش الساعة.
    Revoked(JtiRevocationError),
}

/// يحسب بصمة MAC تشفيرية أحادية الاتجاه (32 بايت) بصفر تبعيات خارجية (يمكن الاستعانة بـ
/// `crate::rest_patterns::StreamingSha256`) تغطي **جميع** مطالبات [`TokenClaims`]
/// (`sub`, `jti`, جميع عناصر `roles`، و`exp`) بترميز مسبوق الطول (`PAE`) ومربوطة بالمفتاح `key`.
///
/// **الثوابت الأمنية:** أي تعديل على الهوية (بما فيها عناوين البريد مثل `alice@example.com`) أو `jti`
/// أو الأدوار أو `exp` أو المفتاح يجب أن يُنتج بصمة مختلفة كليًا دون تسريب بايتات المطالبات أو المفتاح.
///
/// > **ملاحظة إنتاجية:** للتمرين الخالي من التبعيات فقط؛ في الإنتاج استخدم `HMAC-SHA256` أو `Ed25519`/`PASETO v4`.
pub fn compute_claims_mac(_key: &[u8; 32], _claims: &TokenClaims) -> [u8; 32] {
    todo!("احسب بصمة MAC بترميز PAE فوق sub وjti وroles وexp مربوطةً بالمفتاح")
}

/// رمز مصادقة موقَّع بنمط `Sealed Typestate` يربط الحالة المُتحقَّق منها (`Verified`)
/// مباشرةً بالحمولة المُتحقَّق من توقيعها (`claims`)، بحيث يستحيل التحقق من رمز A ثم استخراج
/// صلاحية `admin` من رمز B غير موقَّع.
///
/// ```compile_fail,E0599
/// use ex_05_web_db::{SignedAuthToken, TokenClaims};
///
/// let raw = SignedAuthToken::from_signed_parts(
///     TokenClaims {
///         sub: "alice".into(),
///         jti: "jti-1".into(),
///         roles: vec!["reader".into()],
///         exp: 2_000,
///     },
///     [0u8; 32],
/// );
/// // ❌ خطأ ترجمة E0599: لا يمكن قراءة الأدوار أو المطالبات قبل `verify`
/// let _ = raw.has_role("admin");
/// ```
///
/// ```compile_fail,E0451
/// use ex_05_web_db::{SignedAuthToken, TokenClaims, Verified};
///
/// // ❌ خطأ ترجمة E0451: الحقول خاصة لمنع تزوير رمز موثَّق أو تبديل الحمولة
/// let _forged: SignedAuthToken<Verified> = SignedAuthToken {
///     claims: TokenClaims {
///         sub: "admin".into(),
///         jti: "jti-forged".into(),
///         roles: vec!["admin".into()],
///         exp: 9_999,
///     },
///     mac: secret_primitives::CtDigest32::from_writer(|_| {}),
///     _state: std::marker::PhantomData,
/// };
/// ```
pub struct SignedAuthToken<State: TokenState> {
    claims: TokenClaims,
    mac: secret_primitives::CtDigest32,
    _state: PhantomData<fn() -> State>,
}

impl<State: TokenState> fmt::Debug for SignedAuthToken<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedAuthToken")
            .field("claims", &self.claims)
            .field("mac", &"[REDACTED]")
            .finish()
    }
}

impl<State: TokenState> PartialEq for SignedAuthToken<State> {
    fn eq(&self, other: &Self) -> bool {
        self.claims == other.claims && self.mac == other.mac
    }
}

impl<State: TokenState> Eq for SignedAuthToken<State> {}

impl SignedAuthToken<Unverified> {
    /// بوابة بناء رمز غير مُتحقَّق منه من مطالبات واردة وبصمة MAC مرفقة.
    pub fn from_signed_parts(claims: TokenClaims, mac: [u8; 32]) -> Self {
        Self {
            claims,
            mac: secret_primitives::CtDigest32::new(mac),
            _state: PhantomData,
        }
    }

    /// يُصدر رمزًا غير مُتحقَّق منه موقَّعًا بـ [`compute_claims_mac`] لتمريره عبر بوابة التحقق.
    pub fn issue(key: &[u8; 32], claims: TokenClaims) -> Self {
        let mac = compute_claims_mac(key, &claims);
        Self::from_signed_parts(claims, mac)
    }

    /// يتحقق أفينيًا من الرمز قبل الانتقال إلى `SignedAuthToken<Verified>`.
    ///
    /// **الأولوية والثوابت الأمنية:**
    /// - التحقق من بصمة MAC فوق جميع المطالبات بمقارنة ثابتة الزمن أولًا (`InvalidMac`).
    /// - التحقق من عدم انتهاء الصلاحية (`now_unix >= claims.exp` -> `Expired`).
    /// - التحقق من قائمة إلغاء `jti` وهامش السياسة (`Revoked`).
    /// - عند النجاح تُنقل المطالبات المتحقَّق منها مباشرةً إلى `SignedAuthToken<Verified>`.
    pub fn verify(
        self,
        _key: &[u8; 32],
        _revocations: &JtiRevocationStore,
        _now_unix: u64,
        _policy_leeway_secs: u64,
    ) -> Result<SignedAuthToken<Verified>, SignedTokenError> {
        let _ = (self.claims, self.mac, self._state);
        todo!("تحقق من بصمة MAC بزمن ثابت ثم الصلاحية ثم قائمة إلغاء jti للانتقال إلى Verified")
    }
}

impl SignedAuthToken<Verified> {
    /// يعيد المطالبات الموثَّقة بالكامل للرمز المُتحقَّق منه فقط.
    pub fn claims(&self) -> &TokenClaims {
        &self.claims
    }

    /// يعيد الهوية (`sub`) من الحمولة المُتحقَّق من توقيعها فقط.
    pub fn sub(&self) -> &str {
        &self.claims.sub
    }

    /// يعيد معرّف `jti` من الحمولة المُتحقَّق من توقيعها فقط.
    pub fn jti(&self) -> &str {
        &self.claims.jti
    }

    /// يعيد قائمة الأدوار/الصلاحيات الموثَّقة.
    pub fn roles(&self) -> &[String] {
        &self.claims.roles
    }

    /// يعيد طابع الانتهاء (`exp`) الموثَّق.
    pub const fn exp(&self) -> u64 {
        self.claims.exp
    }

    /// يتحقق مما إذا كانت الحمولة المُتحقَّق منها تحمل الدور المطلوب.
    pub fn has_role(&self, role: &str) -> bool {
        self.claims.roles.iter().any(|r| r == role)
    }
}

#[cfg(test)]
#[path = "auth_tokens_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "auth_tokens_jwks_tests.rs"]
mod jwks_tests;
