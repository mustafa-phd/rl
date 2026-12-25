//! التمرين 6 (الجزء الثاني — درس 5.3): حارس ترويسة  وتدوير رموز التحديث وإلغاء  و  و .

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::marker::PhantomData;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// أخطاء حارس ترويسة `JWT` قبل التحقق من التوقيع.
#[non_exhaustive]
pub enum JwtHeaderError {
    /// محاولة استخدام `alg: none` (بأي حالة أحرف أو مسافات محيطة مثل `"none"` أو `"None"` أو `" none "`).
    AlgNoneRejected,
    /// الخوارزمية المعلنة في الترويسة لا تطابق الخوارزمية المثبّتة (`pinned_alg`).
    AlgorithmMismatch,
    /// غياب معرّف المفتاح `kid` أو عدم أمانه (`validate_safe_kid`) أو عدم وجوده ضمن قائمة المفاتيح المسموحة (`allowed_kids`).
    InvalidKeyId,
}

/// حارس صارم لترويسة `JWT` يمنع هجمات خلط الخوارزميات (`Algorithm Confusion`) و `alg: none` وحقن `kid`:
///
/// 1. ارفض `"none"` بأي حالة أحرف وبعد قصّ المسافات المحيطة بخطأ `AlgNoneRejected`.
/// 2. ارفض أي خوارزمية لا تطابق `pinned_alg` حرفيًا بخطأ `AlgorithmMismatch`.
/// 3. ارفض غياب `kid` أو فشله في قواعد الأمان ([`validate_safe_kid`]) أو عدم وجوده ضمن `allowed_kids` بخطأ `InvalidKeyId`.
/// 4. وإلا أعد `Ok(())`.
pub fn guard_jwt_header(
    _alg: &str,
    _pinned_alg: &str,
    _kid: Option<&str>,
    _allowed_kids: &[&str],
) -> Result<(), JwtHeaderError> {
    todo!("implement guard_jwt_header")
}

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
}

/// مخزن في الذاكرة لتتبع عائلات رموز التحديث (`Refresh Token`) وإلغائها وكشف إعادة الاستخدام.
#[derive(Debug, Default)]
pub struct RefreshTokenStore {
    /// الخريطة: `family_id -> active_jti` للرمز النشط حاليًا في كل عائلة.
    active_by_family: HashMap<String, String>,
    /// الخريطة: `jti -> family_id` لجميع الرموز الصادرة (النشطة والقديمة).
    jti_to_family: HashMap<String, String>,
    /// مجموعة `jti` الملغاة صراحةً.
    revoked_jtis: HashSet<String>,
    /// مجموعة العائلات الملغاة بالكامل بعد كشف إعادة الاستخدام.
    revoked_families: HashSet<String>,
}

impl RefreshTokenStore {
    /// ينشئ مخزنًا فارغًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يُصدر رمز تحديث ابتدائيًا (`initial_jti`) لعائلة جلسة جديدة (`family_id`).
    pub fn issue_family(&mut self, family_id: &str, initial_jti: &str) {
        self.active_by_family
            .insert(family_id.to_string(), initial_jti.to_string());
        self.jti_to_family
            .insert(initial_jti.to_string(), family_id.to_string());
    }

    /// يلغي معرّف رمز واحد (`jti`) صراحةً.
    pub fn revoke_jti(&mut self, _jti: &str) {
        todo!("implement RefreshTokenStore::revoke_jti")
    }

    /// يعيد `true` إذا كان `jti` ملغًى صراحةً أو كانت عائلته ملغاة.
    pub fn is_revoked(&self, _jti: &str) -> bool {
        todo!("implement RefreshTokenStore::is_revoked")
    }

    /// يدوّر رمز تحديث نشطًا (`presented_jti`) إلى `next_jti` مع كشف إعادة الاستخدام:
    ///
    /// 1. إذا لم يكن `presented_jti` مسجّلًا في `jti_to_family`، أعد `Err(RotationError::UnknownToken)`.
    /// 2. إذا كان `presented_jti` ملغًى صراحةً أو كانت عائلته ضمن `revoked_families`، أعد `Err(RotationError::Revoked)`.
    /// 3. إذا لم يطابق `presented_jti` الرمز النشط حاليًا لتلك العائلة (`active_by_family`), فهذه محاولة
    ///    إعادة استخدام (`Reuse`): أضف العائلة إلى `revoked_families` وأعد `Err(RotationError::TokenReuseDetected)`.
    /// 4. وإلا حدّث الرمز النشط للعائلة إلى `next_jti`، وسجّل `next_jti -> family_id`، وأعد `Ok(())`.
    pub fn rotate(&mut self, _presented_jti: &str, _next_jti: &str) -> Result<(), RotationError> {
        let _ = (
            &self.active_by_family,
            &self.jti_to_family,
            &self.revoked_jtis,
            &self.revoked_families,
        );
        todo!("implement RefreshTokenStore::rotate")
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
}

/// السقف الأقصى الافتراضي لهامش انحراف الساعة المضاف لقائمة إلغاء `jti` وتحقق `OIDC` (30 ثانية).
pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;

/// السقف الأقصى الافتراضي الموحّد لعمر رمز `JWT`/`OIDC` بالثواني (3600 ثانية = ساعة واحدة).
pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;

/// مخزن في الذاكرة لإلغاء رموز الوصول (`jti` Denylist) مع وقت انتهاء شامل لهامش الساعة (`TTL + leeway`) وتقليم دوري.
#[derive(Debug)]
pub struct JtiRevocationStore {
    /// الخريطة: `jti -> retain_until_unix` (`expires_at_unix.saturating_add(max_leeway_secs)`).
    entries: HashMap<String, u64>,
    /// هامش انحراف الساعة المضاف تلقائيًا لحماية نافذة الإلغاء من بعث الرموز الملغاة.
    max_leeway_secs: u64,
}

impl Default for JtiRevocationStore {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        }
    }
}

impl JtiRevocationStore {
    /// ينشئ مخزن إلغاء فارغًا بهامش الاحتفاظ الافتراضي (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`).
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ مخزن إلغاء فارغًا بهامش مخصّص لا يتجاوز `DEFAULT_JWT_MAX_LEEWAY_SECS` (يعيد `None` إذا تجاوز السقف).
    pub fn with_max_leeway(max_leeway_secs: u64) -> Option<Self> {
        if max_leeway_secs > DEFAULT_JWT_MAX_LEEWAY_SECS {
            return None;
        }
        Some(Self {
            entries: HashMap::new(),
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

    /// يُلغي `jti` حتى `retain_until_unix = expires_at_unix.saturating_add(self.max_leeway_secs)`
    /// (إذا وُجد قيد سابق يُحتفَظ بوقت الاحتفاظ الأطول) حتى لا يُبعَث الرمز أثناء نافذة هامش الساعة.
    pub fn revoke_until(&mut self, _jti: &str, _expires_at_unix: u64) {
        let _ = (&self.entries, self.max_leeway_secs);
        todo!("implement JtiRevocationStore::revoke_until")
    }

    /// يتحقق مما إذا كان `jti` مسموحًا به عند `now_unix` مع سياسة هامش ساعة `policy_leeway_secs` بفشل مغلق (`Fail-Closed`):
    ///
    /// 1. إذا كان هامش الاحتفاظ في المخزن أصغر من `policy_leeway_secs`، أعد فورًا `LeewayMismatch`
    ///    **قبل** فحص `jti` أو الاستعلام في المخزن.
    /// 2. إذا كان `jti` فارغًا أو مسافات بيضاء فقط، أعد `MissingJti`.
    /// 3. أزِح الوقت الحالي للخلف بمقدار `policy_leeway_secs` بحساب مشبَع دون فيضان سالب؛
    ///    إذا وُجد قيد للـ `jti` ولم ينقضِ موعد احتفاظه بعد، أعد `Revoked`.
    /// 4. وإلا أعد `Ok(())`.
    pub fn check_allowed(
        &self,
        _jti: &str,
        _now_unix: u64,
        _policy_leeway_secs: u64,
    ) -> Result<(), JtiRevocationError> {
        let _ = (&self.entries, self.max_leeway_secs);
        todo!("implement JtiRevocationStore::check_allowed")
    }

    /// يقلّم القيود التي انقضت نافذة الاحتفاظ بها (`retain_until_unix <= now_unix`) ويعيد عدد القيود المُزالة.
    ///
    /// لا يجوز حذف القيد عند `expires_at_unix` وحده ما دام ضمن نافذة `max_leeway_secs`.
    pub fn prune_expired(&mut self, _now_unix: u64) -> usize {
        let _ = (&self.entries, self.max_leeway_secs);
        todo!("implement JtiRevocationStore::prune_expired")
    }
}

/// قائمة الخوارزميات المسموحة مسبقًا لمفاتيح `JWKS` غير المتماثلة قبل أي بحث في الكاش أو تحديث.
pub const SUPPORTED_JWKS_ALGORITHMS: &[&str] = &["EdDSA"];

/// أخطاء حلّ مفاتيح `JWKS` مع التحديث الديناميكي وحارس التبريد.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwksResolveError {
    /// الخوارزمية المعلنة في الترويسة (`header_alg`) أو داخل مدخل `JWKS` غير مدرجة في `SUPPORTED_JWKS_ALGORITHMS`.
    UnsupportedAlgorithm,
    /// معرّف المفتاح `kid` يحتوي محارف أو مسارات غير آمنة أو يتجاوز 128 بايت.
    UnsafeKeyId,
    /// معرّف المفتاح `kid` غير موجود حتى بعد محاولة التحديث أو أثناء فترة التبريد.
    UnknownKeyId,
    /// خوارزمية الترويسة (`alg`) لا تطابق الخوارزمية المثبّتة للمفتاح داخل `JWKS`.
    AlgorithmMismatch,
    /// فشل جلب مفاتيح `JWKS` من المصدر.
    RefreshFailed,
    /// عادت قائمة مفاتيح `JWKS` فارغة (`[]`)، فتُرفض دون مسح الكاش الصالح.
    EmptyJwks,
    /// تحتوي استجابة `JWKS` أو الطلب على معرّف `kid` فارغ، فيُرفض دون مسح الكاش الصالح.
    EmptyKeyId,
    /// تحتوي استجابة `JWKS` أو المفاتيح المبدئية على معرّف `kid` مكرر، فتُرفض دون مسح الكاش الصالح.
    DuplicateKeyId,
}

/// يتحقق نقيًا بـ `std` من أمان معرّف المفتاح `kid` قبل أي بحث أو تحديث `JWKS`:
///
/// - يرفض `kid` الفارغ بـ `Err(JwksResolveError::EmptyKeyId)`.
/// - يرفض `"."` أو `".."` أو أي طول يتجاوز `128` بايت أو أي محرف خارج `[A-Za-z0-9._-]`
///   (بما في ذلك `/` و`\` و`\0` والمسافات) بـ `Err(JwksResolveError::UnsafeKeyId)`.
pub fn validate_safe_kid(_kid: &str) -> Result<(), JwksResolveError> {
    todo!("implement validate_safe_kid")
}

/// كاش مفاتيح `JWKS` مبسّط يربط `kid -> pinned_alg` مع فترة تبريد دنيا (`cooldown_secs`)
/// لمنع تضخيم الحرمان من الخدمة (`DoS Amplification`) عند إغراق `kid` عشوائية.
#[derive(Debug)]
pub struct JwksCache {
    keys: HashMap<String, String>,
    cooldown_secs: u64,
    last_refresh_unix: Option<u64>,
}

impl JwksCache {
    /// ينشئ كاش `JWKS` بمفاتيح مبدئية وفترة تبريد دنيا بالثواني بفشل مغلق (`Fail-Closed`).
    ///
    /// - يسمح بقائمة مبدئية فارغة (`&[]`) لبدء التشغيل الكسول.
    /// - يرفض أي `kid` فارغ (`EmptyKeyId`) أو غير آمن (`UnsafeKeyId`) أو مكرر (`DuplicateKeyId`)،
    ///   وأي خوارزمية مبدئية غير مدرجة في `SUPPORTED_JWKS_ALGORITHMS` (`UnsupportedAlgorithm`).
    pub fn try_new(
        _initial_keys: &[(&str, &str)],
        _cooldown_secs: u64,
    ) -> Result<Self, JwksResolveError> {
        todo!("implement JwksCache::try_new")
    }

    /// مرادف مختصر لـ [`JwksCache::try_new`] ينشئ كاش `JWKS` بفشل مغلق.
    pub fn new(
        initial_keys: &[(&str, &str)],
        cooldown_secs: u64,
    ) -> Result<Self, JwksResolveError> {
        Self::try_new(initial_keys, cooldown_secs)
    }

    /// يحلّ `kid` ويتحقق من تثبيت `header_alg` ضد قائمة السماح والخوارزمية المسجّلة في `JWKS`:
    ///
    /// 1. **حارس ما قبل الكاش (`Pre-Lookup Gate`):** قبل أي بحث في الكاش أو استدعاء `refresh`
    ///    أو تحديث طابع آخر تحديث:
    ///    - ارفض أي `header_alg` خارج `SUPPORTED_JWKS_ALGORITHMS` بـ `UnsupportedAlgorithm`.
    ///    - تحقّق من أمان `kid` عبر [`validate_safe_kid`] (`EmptyKeyId` أو `UnsafeKeyId`).
    /// 2. **المسار السريع:** إن وُجد `kid` في الكاش، طابق `header_alg` مع الخوارزمية المثبّتة
    ///    (وإلا `AlgorithmMismatch`) دون استدعاء `refresh`.
    /// 3. **المسار البطيء (عند غياب `kid`):**
    ///    - إذا لم تنقضِ فترة التبريد `cooldown_secs` منذ آخر تحديث (بحساب مشبَع)، لا تستدعِ `refresh`
    ///      وأعد فورًا `UnknownKeyId`.
    ///    - وإلا استدعِ `refresh` مرة واحدة، وسجّل وقت التحديث الجديد **فور عودتها**
    ///      قبل فحص الفشل أو صحة الحمولة حتى يظل التبريد فعّالًا بعد الفشل أو الحمولة المشوَّهة:
    ///      - عند غياب النتيجة (`None`) أعد `RefreshFailed` مع الحفاظ على الكاش الحالي.
    ///      - عند عودة قائمة فارغة أعد `EmptyJwks` دون مسح الكاش الحالي.
    ///      - تحقّق من كل مدخل جديد (أمان `kid`، دعم الخوارزمية، عدم تكرار `kid`) قبل استبدال الكاش الحالي.
    ///      - بعد نجاح جميع الفحوصات فقط استبدل الكاش وأعد البحث عن `kid` ومطابقة الخوارزمية.
    pub fn resolve_and_pin_alg<F>(
        &mut self,
        _kid: &str,
        _header_alg: &str,
        _now_unix: u64,
        _refresh: F,
    ) -> Result<(), JwksResolveError>
    where
        F: FnOnce() -> Option<Vec<(String, String)>>,
    {
        let _ = (&self.keys, self.cooldown_secs, self.last_refresh_unix);
        todo!("implement JwksCache::resolve_and_pin_alg")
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
        todo!("implement AuthToken::verify")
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

/// يحسب بصمة MAC تعليمية (32 بايت) بصفر تبعيات خارجية تغطي **جميع** مطالبات [`TokenClaims`]
/// (`sub`, `jti`, عدد الأدوار وكل دور في `roles`, و`exp`) بترميز مسبوق الطول (`PAE`) ومربوط بالمفتاح `key`
/// بحيث يكشف التحقق أي عبث بالهوية أو الأدوار أو تاريخ الانتهاء أو تبديل مطالبات بين رمزين.
///
/// > **ملاحظة أمنية:** للتمرين الخالي من التبعيات فقط؛ في الإنتاج استخدم `HMAC-SHA256` أو `Ed25519`/`PASETO v4`.
pub fn compute_claims_mac(_key: &[u8; 32], _claims: &TokenClaims) -> [u8; 32] {
    todo!(
        "implement compute_claims_mac covering sub, jti, roles, and exp with PAE length-prefixing"
    )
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
///     mac: [0u8; 32],
///     _state: std::marker::PhantomData,
/// };
/// ```
pub struct SignedAuthToken<State: TokenState> {
    claims: TokenClaims,
    mac: [u8; 32],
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
            mac,
            _state: PhantomData,
        }
    }

    /// يُصدر رمزًا غير مُتحقَّق منه موقَّعًا بـ [`compute_claims_mac`] لتمريره عبر بوابة التحقق.
    pub fn issue(key: &[u8; 32], claims: TokenClaims) -> Self {
        let mac = compute_claims_mac(key, &claims);
        Self::from_signed_parts(claims, mac)
    }

    /// يتحقق أفينيًا من الرمز بالترتيب الصارم قبل الانتقال إلى `SignedAuthToken<Verified>`:
    ///
    /// 1. أعد حساب MAC فوق جميع المطالبات (`sub`, `jti`, `roles`, `exp`) عبر [`compute_claims_mac`]
    ///    وقارنها بزمن ثابت (`crate::api_keys::ct_digest_eq`)؛ عند الفشل أعد `Err(SignedTokenError::InvalidMac)`.
    /// 2. تحقّق من الانتهاء مقابل الساعة المحقونة `now_unix`: إذا كان `now_unix >= self.claims.exp`
    ///    أعد `Err(SignedTokenError::Expired)`.
    /// 3. تحقّق من قائمة الإلغاء عبر `revocations.check_allowed(&self.claims.jti, now_unix, policy_leeway_secs)`
    ///    وحوّل أي خطأ إلى `Err(SignedTokenError::Revoked(err))`.
    /// 4. انقل `self.claims` و`self.mac` مباشرةً إلى `SignedAuthToken<Verified>` بحيث ترتبط الحالة
    ///    الموثَّقة حصريًا بالحمولة التي اجتازت التحقق التشفيري.
    pub fn verify(
        self,
        _key: &[u8; 32],
        _revocations: &JtiRevocationStore,
        _now_unix: u64,
        _policy_leeway_secs: u64,
    ) -> Result<SignedAuthToken<Verified>, SignedTokenError> {
        let _ = (self.claims, self.mac, self._state);
        todo!("implement SignedAuthToken::verify")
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
