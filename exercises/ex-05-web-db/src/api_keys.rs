//! التمرين 10 (درس 5.3ب): معمارية مفاتيح API الإنتاجية بصفر تبعيات خارجية:
//! - تحليل بادئة البيئة (`EnvPrefix`: `sk_live_`/`sk_test_`) وحصر `key_id` بأحرف ASCII أبجدية رقمية أو `'-'` وفرض طول الجزء السري.
//! - تغليف صارم لجميع حقول `ParsedApiKey` و`ApiKeyRecord` و`VerifiedApiKey` مع حراس `compile_fail,E0451` وحالة مغلقة `ApiKeyStatus`.
//! - ربط `[env_prefix, key_id, secret]` ببصمة PAE مسبوقة الطول، والتحقق **MAC-first** بزمن ثابت مع خطأ معتم (`InvalidKey`)
//!   ومقارنة وهمية عبر `std::hint::black_box` قبل كشف حالة الإلغاء أو الانتهاء أو النطاقات (`ApiKeyError::MissingScope` بصفر تخصيص).
//! - سقف سعة صريح (`max_entries`) مع تقليم المنتهي (`prune_expired`) وتدوير المفاتيح بلا توقف عبر نافذة المفتاحين النشطين.

#![forbid(unsafe_code)]

use std::borrow::Borrow;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use secret_primitives::{CtDigest32, SecretKeyBytes};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// الحد الأدنى لطول الجزء السري في مفتاح API (43 حرفًا تقابل 32 بايت Base64url = 256 بت).
pub const MIN_SECRET_CHARS: usize = 43;

/// السقف الافتراضي لعدد مفاتيح API المخزّنة في [`ApiKeyStore`].
pub const DEFAULT_MAX_API_KEYS: usize = 10_000;

/// يتحقق من أن `key_id` غير فارغ ويحتوي فقط على أحرف ASCII أبجدية رقمية أو `'-'`.
fn is_valid_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// يتحقق من أن نطاق صلاحية مفتاح API غير فارغ وخالٍ من محارف التحكّم والمسافات البيضاء.
fn is_valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && !scope
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

/// نطاق صلاحية مفتاح API محقَّق الصحة (غير فارغ وخالٍ من محارف التحكّم والمسافات) بنوع جديد مغلَّف.
///
/// الحقل الداخلي خاص لمنع بناء [`ApiKeyScope`] غير مفحوص من خارج الوحدة:
///
/// ```compile_fail,E0423
/// use ex_05_web_db::api_keys::ApiKeyScope;
///
/// // ❌ خطأ ترجمة E0423: الحقل الداخلي خاص ولا يمكن تجاوز ApiKeyScope::parse
/// let _forged = ApiKeyScope(String::new());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApiKeyScope(String);

impl ApiKeyScope {
    /// يحلّل ويتحقق من صحة نطاق الصلاحية (`scope`).
    pub fn parse(raw: &str) -> Result<Self, ApiKeyError> {
        if !is_valid_scope(raw) {
            return Err(ApiKeyError::MalformedFormat);
        }
        Ok(Self(raw.to_string()))
    }

    /// يعيد شريحة النص المستعارة لنطاق الصلاحية.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ApiKeyScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ApiKeyScope {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for ApiKeyScope {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for ApiKeyScope {
    type Error = ApiKeyError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

/// أخطاء تحليل والتحقق وتدوير مفاتيح API بصفر تخصيص كومة.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeyError {
    /// صيغة المفتاح أو البادئة أو `key_id` غير صالحة.
    MalformedFormat,
    /// طول الجزء السري أقل من الحد الأدنى المطلوب (`MIN_SECRET_CHARS`).
    WeakSecret,
    /// خطأ مصادقة معتم (`key_id` غير معروف أو اختلاف `env_prefix` أو فشل بصمة MAC).
    InvalidKey,
    /// معرّف المفتاح غير موجود في المخزن (في عمليات الإدارة مثل `rotate_with_grace` و`revoke`).
    UnknownKeyId,
    /// معرّف المفتاح الجديد مستخدم مسبقًا في المخزن.
    DuplicateKeyId,
    /// المفتاح ملغًى صراحةً (يُعاد بعد نجاح التحقق من MAC فقط).
    Revoked,
    /// انتهت صلاحية المفتاح (`now_unix >= exp`) (يُعاد بعد نجاح التحقق من MAC فقط).
    Expired,
    /// المفتاح لا يملك النطاق المطلوب (يُعاد بعد نجاح التحقق من MAC فقط بصفر تخصيص كومة).
    MissingScope,
    /// امتلأت سعة المخزن (`len >= max_entries`).
    CapacityExceeded,
}

/// بادئة بيئة مفتاح API المعتمدة (`sk_live` أو `sk_test`) بنوع `Copy` بلا تخصيص كومة.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvPrefix {
    Live,
    Test,
}

impl EnvPrefix {
    /// يعيد التمثيل النصي الثابت للبادئة.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "sk_live",
            Self::Test => "sk_test",
        }
    }

    /// يحلّل بادئة البيئة النصية إلى [`EnvPrefix`] أو يعيد [`ApiKeyError::MalformedFormat`].
    pub fn parse(raw: &str) -> Result<Self, ApiKeyError> {
        match raw {
            "sk_live" => Ok(Self::Live),
            "sk_test" => Ok(Self::Test),
            _ => Err(ApiKeyError::MalformedFormat),
        }
    }
}

impl fmt::Debug for EnvPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for EnvPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// حالة دورة حياة مفتاح API بنوع مغلق يمنع الحالات المتناقضة (نشط وملغًى معًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeyStatus {
    /// مفتاح نشط بصلاحية اختيارية (`expires_at_unix`).
    Active { expires_at_unix: Option<u64> },
    /// مفتاح ملغًى نهائيًا لا يقبل أي تحقق أو تدوير.
    Revoked,
}

impl ApiKeyStatus {
    /// يعيد `true` إذا كان المفتاح ملغًى.
    pub const fn is_revoked(self) -> bool {
        matches!(self, Self::Revoked)
    }

    /// يعيد طابع انتهاء الصلاحية إذا كان المفتاح نشطًا، أو `None` إذا كان ملغًى أو بلا انتهاء.
    pub const fn expires_at_unix(self) -> Option<u64> {
        match self {
            Self::Active { expires_at_unix } => expires_at_unix,
            Self::Revoked => None,
        }
    }
}

/// الأجزاء المفكّكة لمفتاح API قادم في الطلب: `<env_prefix>_<key_id>_<secret>`.
///
/// الحقول الداخلية خاصة لمنع تزوير [`ParsedApiKey`] دون المرور ببوابة [`ParsedApiKey::parse`]:
///
/// ```compile_fail,E0451
/// use ex_05_web_db::api_keys::{EnvPrefix, ParsedApiKey};
///
/// // ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع بناء ParsedApiKey مباشرة خارج ParsedApiKey::parse
/// let _forged = ParsedApiKey {
///     env_prefix: EnvPrefix::Live,
///     key_id: "k-01",
///     secret: "short",
/// };
/// ```
pub struct ParsedApiKey<'a> {
    env_prefix: EnvPrefix,
    key_id: &'a str,
    secret: &'a str,
}

impl fmt::Debug for ParsedApiKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedApiKey")
            .field("env_prefix", &self.env_prefix)
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl<'a> ParsedApiKey<'a> {
    /// يحلّل مفتاح API الخام إلى أجزائه (`env_prefix`, `key_id`, `secret`).
    ///
    /// **العقد وحالات الحافة:**
    /// - يقبل فقط بادئتي `"sk_live_"` أو `"sk_test_"` (`MalformedFormat` لغيرهما).
    /// - يفصل المعرّف عن السر عند أول `'_'` بعد البادئة؛ يجب أن يكون `key_id` غير فارغ ومكوّنًا فقط
    ///   من أحرف ASCII أبجدية رقمية أو `'-'` (`MalformedFormat` عند المخالفة).
    /// - يجب ألّا يقل طول الجزء السري عن `MIN_SECRET_CHARS` (`WeakSecret` عند المخالفة).
    pub fn parse(_raw: &'a str) -> Result<Self, ApiKeyError> {
        todo!(
            "حلّل مفتاح API في `ParsedApiKey::parse`: تحقّق من البادئة و`key_id` والحد الأدنى لطول السرّ"
        )
    }

    /// يعيد بادئة البيئة المحقَّقة ([`EnvPrefix`]).
    pub const fn env_prefix(&self) -> EnvPrefix {
        self.env_prefix
    }

    /// يعيد معرّف المفتاح العلني (`key_id`).
    pub const fn key_id(&self) -> &'a str {
        self.key_id
    }

    /// يعيد الجزء السري المستعار لحساب البصمة فقط.
    pub const fn secret(&self) -> &'a str {
        self.secret
    }
}

/// يحسب بصمة تشفيرية أحادية الاتجاه (`HMAC-SHA256` أو `SHA-256` مفتاحي فوق ترميز **PAE** مسبوق الطول،
/// بطول 32 بايت) تربط `pepper` مع `[env_prefix, key_id, secret]` بصفر تبعيات خارجية (يمكن الاستعانة بـ
/// `crate::rest_patterns::StreamingSha256`).
///
/// **الثوابت الأمنية:**
/// - **أحادية الاتجاه وعدم تسريب السر:** يجب ألّا تخزّن البصمة أو تسرّب أي مقاطع خام من `secret` أو `pepper`
///   أو `key_id`، وأن تُظهر أثر الانهيار (`Avalanche`) عند تغيير بت واحد في أي مدخل.
/// - **منع تصادم الحدود (PAE):** يجب أن تختلف البصمة بين `("ab", "c")` و`("a", "bc")` وعند تبديل `env_prefix` أو `pepper`.
///
/// > **ملاحظة إنتاجية:** في الإنتاج استخدم `HMAC-SHA256` القياسي مع `zeroize` كما في `examples/level-05-web-db/src/api_keys.rs`.
pub fn educational_keyed_digest(
    _pepper: &[u8; 32],
    _env_prefix: &str,
    _key_id: &str,
    _secret: &str,
) -> [u8; 32] {
    todo!(
        "احسب البصمة المفتاحية `educational_keyed_digest` فوق ترميز PAE مسبوق الطول لـ `[env_prefix, key_id, secret]`"
    )
}

/// قارن بصمتَين بطول 32 بايت بزمن ثابت (دون خروج مبكر).
///
/// > **ملاحظة أمنية مهمة:** `std::hint::black_box` تلميح قياس أداء ولا يقدّم ضمانًا تشفيريًا رسميًا؛
/// > وحلقة المقارنة اليدوية هنا مخصّصة لهذا التمرين الخالي من التبعيات فقط؛
/// > قد يُحسّن مترجم LLVM الحلقة اليدوية إلى خروج مبكر (`early exit`) يكسر ثبات الزمن،
/// > بينما يجب في الشيفرة الإنتاجية استخدام `subtle::ConstantTimeEq` (كما في `examples/level-05-web-db/src/api_keys.rs`).
pub fn ct_digest_eq(_a: &[u8; 32], _b: &[u8; 32]) -> bool {
    todo!("قارن البصمتين في `ct_digest_eq` بزمن ثابت دون خروج مبكر")
}

/// سجل مفتاح API المخزّن (بصمة فقط — دون تخزين السرّ الخام أبدًا).
/// يحجب البصمة في `Debug` ويقارنها بزمن ثابت عبر [`ct_digest_eq`] ويصفّرها عند الإسقاط.
///
/// جميع الحقول خاصة لمنع تزوير السجل أو تعديل البصمة والحالة مباشرة من خارج [`ApiKeyStore`]:
///
/// ```compile_fail,E0616
/// use ex_05_web_db::api_keys::ApiKeyRecord;
///
/// // ❌ خطأ ترجمة E0616: الحقول الخاصة تمنع قراءة أو تعديل حقول ApiKeyRecord خارج ApiKeyStore
/// fn leak_digest(record: &ApiKeyRecord) {
///     let _ = &record.digest;
/// }
/// ```
///
/// `ApiKeyRecord` أحادي الملكية ولا يطبّق `Clone` حتى لا تتسرب نسخ إضافية من البصمة أو المالك:
///
/// ```compile_fail,E0599
/// use ex_05_web_db::api_keys::ApiKeyRecord;
///
/// fn forbid_clone(record: ApiKeyRecord) {
///     let _dup = record.clone();
/// }
/// ```
pub struct ApiKeyRecord {
    key_id: Arc<str>,
    owner_id: String,
    env_prefix: EnvPrefix,
    digest: CtDigest32,
    scopes: HashSet<ApiKeyScope>,
    status: ApiKeyStatus,
}

impl ApiKeyRecord {
    /// يعيد معرّف المفتاح العلني (`key_id`).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// يعيد معرّف مالك المفتاح (`owner_id`).
    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    /// يعيد بادئة البيئة المرتبطة بالسجل.
    pub const fn env_prefix(&self) -> EnvPrefix {
        self.env_prefix
    }

    /// يعيد مجموعة النطاقات الممنوحة للسجل.
    pub fn scopes(&self) -> &HashSet<ApiKeyScope> {
        &self.scopes
    }

    /// يعيد حالة دورة الحياة المغلقة للسجل (`Active` أو `Revoked`).
    pub const fn status(&self) -> ApiKeyStatus {
        self.status
    }
}

impl fmt::Debug for ApiKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyRecord")
            .field("key_id", &self.key_id)
            .field("owner_id", &self.owner_id)
            .field("env_prefix", &self.env_prefix)
            .field("digest", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .field("status", &self.status)
            .finish()
    }
}

impl PartialEq for ApiKeyRecord {
    fn eq(&self, other: &Self) -> bool {
        self.key_id == other.key_id
            && self.owner_id == other.owner_id
            && self.env_prefix == other.env_prefix
            && ct_digest_eq(self.digest.as_bytes(), other.digest.as_bytes())
            && self.scopes == other.scopes
            && self.status == other.status
    }
}

impl Eq for ApiKeyRecord {}

impl Drop for ApiKeyRecord {
    fn drop(&mut self) {
        self.digest.zeroize();
        self.owner_id.zeroize();
    }
}

impl ZeroizeOnDrop for ApiKeyRecord {}

/// هوية العميل بعد نجاح التحقق من مفتاح API باستعارة صفرية النسخ دون تخصيص كومة أو `Clone`.
///
/// الحقول الداخلية خاصة لمنع تزوير [`VerifiedApiKey`] خارج [`ApiKeyStore::verify`]:
///
/// ```compile_fail,E0451
/// use std::collections::HashSet;
/// use ex_05_web_db::api_keys::VerifiedApiKey;
///
/// // ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع تزوير VerifiedApiKey خارج ApiKeyStore::verify
/// let scopes = HashSet::new();
/// let _forged = VerifiedApiKey {
///     key_id: "k-01",
///     owner_id: "admin",
///     scopes: &scopes,
/// };
/// ```
///
/// `VerifiedApiKey` غير قابل للاستنساخ (`!Clone`) لمنع تكاثر قدرات التفويض خارج نطاق الاستعارة:
///
/// ```compile_fail,E0599
/// use ex_05_web_db::api_keys::VerifiedApiKey;
///
/// fn forbid_clone(verified: VerifiedApiKey<'_>) {
///     let _dup = verified.clone();
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedApiKey<'a> {
    key_id: &'a str,
    owner_id: &'a str,
    scopes: &'a HashSet<ApiKeyScope>,
}

impl<'a> VerifiedApiKey<'a> {
    /// يعيد معرّف المفتاح الموثَّق (`key_id`) باستعارة صفرية النسخ.
    pub const fn key_id(&self) -> &'a str {
        self.key_id
    }

    /// يعيد معرّف مالك المفتاح الموثَّق (`owner_id`) باستعارة صفرية النسخ.
    pub const fn owner_id(&self) -> &'a str {
        self.owner_id
    }

    /// يعيد مجموعة النطاقات الممنوحة للمفتاح الموثَّق باستعارة صفرية النسخ.
    pub const fn scopes(&self) -> &'a HashSet<ApiKeyScope> {
        self.scopes
    }
}

/// مخزن مفاتيح API محدود السعة يدعم التحقق **MAC-first** بزمن ثابت وتقليم المنتهي وتدوير المفاتيح بلا توقف.
pub struct ApiKeyStore {
    pepper: SecretKeyBytes<32>,
    records: HashMap<Arc<str>, ApiKeyRecord>,
    max_entries: usize,
}

impl Drop for ApiKeyStore {
    fn drop(&mut self) {
        self.records.clear();
        self.pepper.zeroize();
    }
}

impl ZeroizeOnDrop for ApiKeyStore {}

impl fmt::Debug for ApiKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyStore")
            .field("pepper", &"[REDACTED]")
            .field("record_count", &self.records.len())
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl ApiKeyStore {
    /// ينشئ مخزن مفاتيح محميًا بمفتاح فلفل (`pepper`) وسقف السعة الافتراضي ([`DEFAULT_MAX_API_KEYS`]).
    pub fn new(pepper: [u8; 32]) -> Self {
        Self::with_capacity(pepper, DEFAULT_MAX_API_KEYS)
    }

    /// ينشئ مخزن مفاتيح محميًا بمفتاح فلفل (`pepper`) وسقف سعة صريح (`max_entries`).
    pub fn with_capacity(pepper: [u8; 32], max_entries: usize) -> Self {
        Self {
            pepper: SecretKeyBytes::new(pepper),
            records: HashMap::new(),
            max_entries,
        }
    }

    /// يعيد عدد سجلات المفاتيح المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// يعيد السقف الأقصى لعدد المفاتيح المسموح بتخزينها.
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// يقلّم جميع المفاتيح النشطة التي انتهت صلاحيتها (`expires_at_unix <= now_unix`)
    /// ويعيد عدد السجلات المُزالة (دون حذف السجلات الدائمة أو غير المنتهية).
    pub fn prune_expired(&mut self, _now_unix: u64) -> usize {
        let _ = (&self.records, self.max_entries);
        todo!(
            "قلّم المفاتيح النشطة المنتهية في `ApiKeyStore::prune_expired` وأعد عدد السجلات المُزالة"
        )
    }

    /// يُصدر مفتاح API جديدًا ويخزّن بصمته فقط، ثم يعيد النص الخام `<env_prefix>_<key_id>_<secret>`.
    pub fn issue(
        &mut self,
        env_prefix: &str,
        key_id: &str,
        owner_id: &str,
        secret: &str,
        scopes: &[ApiKeyScope],
        expires_at_unix: Option<u64>,
    ) -> Result<String, ApiKeyError> {
        let env_prefix = EnvPrefix::parse(env_prefix)?;
        if !is_valid_key_id(key_id) {
            return Err(ApiKeyError::MalformedFormat);
        }
        if secret.len() < MIN_SECRET_CHARS {
            return Err(ApiKeyError::WeakSecret);
        }
        let current_len = self.records.len();
        let shared_key_id: Arc<str> = Arc::from(key_id);
        match self.records.entry(Arc::clone(&shared_key_id)) {
            Entry::Occupied(_) => Err(ApiKeyError::DuplicateKeyId),
            Entry::Vacant(vacant) => {
                if current_len >= self.max_entries {
                    return Err(ApiKeyError::CapacityExceeded);
                }
                let env_str = env_prefix.as_str();
                let digest = CtDigest32::new(educational_keyed_digest(
                    self.pepper.as_bytes(),
                    env_str,
                    key_id,
                    secret,
                ));
                vacant.insert(ApiKeyRecord {
                    key_id: shared_key_id,
                    owner_id: owner_id.to_string(),
                    env_prefix,
                    digest,
                    scopes: scopes.iter().cloned().collect(),
                    status: ApiKeyStatus::Active { expires_at_unix },
                });
                Ok(format!("{env_str}_{key_id}_{secret}"))
            }
        }
    }

    /// يتحقق من مفتاح API وفق ترتيب **MAC-first** لمنع تسريب حالة المفتاح لمهاجم لا يملك السرّ.
    ///
    /// **الثوابت الأمنية والعقد:**
    /// - تحليل المفتاح أولًا (`MalformedFormat` / `WeakSecret`) ثم اشتقاق البصمة المرشّحة قبل كشف أي حالة سجل.
    /// - غياب `key_id` أو اختلاف `env_prefix` أو فشل مقارنة MAC ثابتة الزمن (`ct_digest_eq`) تُعيد جميعها
    ///   الخطأ المعتم `InvalidKey` دون كشف وجود السجل أو إلغائه أو انتهائه أو نطاقاته (مع مقارنة وهمية عند غياب السجل).
    /// - بعد ثبوت صحة البصمة والبادئة فقط: تُفحَص الحالة بالترتيب `Revoked` -> `Expired` (`now_unix >= exp`)
    ///   -> `MissingScope`، وعند النجاح يُعاد `VerifiedApiKey`.
    pub fn verify(
        &self,
        _raw_key: &str,
        _required_scope: &str,
        _now_unix: u64,
    ) -> Result<VerifiedApiKey<'_>, ApiKeyError> {
        let _ = (&self.pepper, &self.records, self.max_entries);
        todo!(
            "تحقّق من مفتاح API في `ApiKeyStore::verify` بترتيب MAC-first قبل فحص الإلغاء والانتهاء والنطاقات"
        )
    }

    /// يدوّر مفتاحًا نشطًا بلا توقف عبر نافذة سماح (`grace_window_secs`) دون إتلاف المفتاح القديم عند أي فشل.
    ///
    /// **العقد وحالات الحافة:**
    /// - يرفض `old_key_id` غير الموجود (`UnknownKeyId`) أو الملغى (`Revoked`) أو المنتهي أصلًا (`Expired`).
    /// - يجب التحقق مسبقًا من صلاحية `new_key_id` (`MalformedFormat`/`DuplicateKeyId`) وقوة `new_secret`
    ///   (`WeakSecret`) وتوفر السعة (`CapacityExceeded`) قبل تعديل تاريخ انتهاء المفتاح القديم.
    /// - عند النجاح يُقصَّر انتهاء المفتاح القديم إلى `min(old_exp, now_unix + grace_window_secs)` (بحساب مشبَع)
    ///   ويُصدَر المفتاح الجديد بنفس البيئة والمالك والنطاقات وبلا تاريخ انتهاء.
    pub fn rotate_with_grace(
        &mut self,
        _old_key_id: &str,
        _new_key_id: &str,
        _new_secret: &str,
        _now_unix: u64,
        _grace_window_secs: u64,
    ) -> Result<String, ApiKeyError> {
        todo!(
            "دوّر المفتاح النشط في `ApiKeyStore::rotate_with_grace` ذرّيًا مع نافذة السماح بعد التحقق من جميع الشروط"
        )
    }

    /// يُبطِل مفتاحًا فورًا عند الاشتباه بتسريبه.
    pub fn revoke(&mut self, _key_id: &str) -> Result<(), ApiKeyError> {
        todo!("أبطل المفتاح في `ApiKeyStore::revoke` أو أعد `UnknownKeyId` عند غيابه")
    }
}

#[cfg(test)]
#[path = "api_keys_tests.rs"]
mod tests;
