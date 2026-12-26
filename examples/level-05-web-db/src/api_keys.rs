//! الدرس 5.3ب: معمارية مفاتيح API الإنتاجية — بادئة مميّزة (`sk_live_<key_id>_<secret>`)،
//! تخزين بصمة `HMAC-SHA256` بمفتاح فلفل (`Pepper`) داخل [`KeyedTtlStore`] محدود السعة
//! وبمفاتيح مُعمّاة (`BlindedKey`) دون حفظ السرّ الخام أبدًا،
//! التحقق بزمن ثابت (`subtle::ConstantTimeEq`)، صلاحيات بأقل امتياز (`Scopes`) بصفر تخصيص
//! عند الرفض، انتهاء الصلاحية وتقليم `O(k log n)` والإلغاء، وتدوير المفاتيح بلا توقف عبر نافذة المفتاحين النشطين.

use std::borrow::Borrow;
use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

pub use secret_primitives::CtDigest32;
use secret_primitives::SecretString;
use subtle::ConstantTimeEq;
use thiserror::Error;
pub use token_primitives::ApiKeyPepper;
use token_primitives::{
    base64url_decoded_len_validated, base64url_encode, compute_hs256_mac_pae,
    constant_time_dummy_digest_eq,
};
use ttl_store::keyed::KeyedTtlStore;
use ttl_store::{OverflowPolicy, TtlEntry};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::key_domains::ApiKeyDomain;

/// الحد الأدنى لإنتروبيا الجزء السري من مفتاح API (32 بايت = 256 بت).
pub const MIN_API_KEY_SECRET_BYTES: usize = 32;

/// السقف الافتراضي لعدد مفاتيح API النشطة المخزّنة في [`ApiKeyStore`].
pub const DEFAULT_MAX_API_KEYS: usize = 10_000;

/// يتحقق من أن `key_id` غير فارغ ويحتوي فقط على أحرف ASCII أبجدية رقمية أو `-`.
fn is_valid_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// يتحقق من أن `owner_id` غير فارغ ولا يحتوي على مسافات بيضاء أو محارف تحكّم ASCII.
fn is_valid_owner_id(owner_id: &str) -> bool {
    !owner_id.is_empty()
        && !owner_id
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

/// يحسب بصمة `HMAC-SHA256` لمفتاح API بالتدفق المباشر فوق `PAE([env_prefix, key_id, secret])` دون أي تخصيص كومة.
pub fn compute_api_key_mac(
    pepper: &ApiKeyPepper,
    env_prefix: &str,
    key_id: &str,
    secret: &str,
) -> CtDigest32 {
    compute_hs256_mac_pae(
        pepper,
        &[env_prefix.as_bytes(), key_id.as_bytes(), secret.as_bytes()],
    )
}

/// أخطاء تحليل والتحقق وإدارة مفاتيح API بصفر تخصيص كومة.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum ApiKeyError {
    #[error("malformed API key format (expected '<env_prefix>_<key_id>_<secret>')")]
    MalformedFormat,
    #[error("API key secret entropy is too short")]
    WeakSecret,
    #[error("invalid API key")]
    InvalidKey,
    #[error("duplicate API key ID")]
    DuplicateKeyId,
    #[error("unknown API key ID")]
    UnknownKeyId,
    #[error("API key has been revoked")]
    Revoked,
    #[error("API key has expired")]
    Expired,
    #[error("API key missing required scope")]
    MissingScope,
    #[error("API key store capacity exceeded")]
    CapacityExceeded,
    #[error("OS CSPRNG unavailable while initializing API key store")]
    RngUnavailable,
}

/// معرّف مفتاح API محقَّق الصحة (`[A-Za-z0-9-]+` وغير فارغ) بنوع جديد يمنع تمرير `&str` خام غير مفحوص.
///
/// الحقل الداخلي خاص لمنع بناء [`ApiKeyId`] غير مفحوص من خارج الوحدة:
///
/// ```compile_fail,E0423
/// use std::sync::Arc;
/// use level_05_web_db::api_keys::ApiKeyId;
///
/// // ❌ خطأ ترجمة E0423: الحقل الداخلي خاص ولا يمكن تجاوز ApiKeyId::parse
/// let _forged = ApiKeyId(Arc::from("bad:id"));
/// ```
pub struct ApiKeyId(Arc<str>);

impl Clone for ApiKeyId {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl PartialEq for ApiKeyId {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for ApiKeyId {}

impl std::hash::Hash for ApiKeyId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Debug for ApiKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ApiKeyId").field(&self.0).finish()
    }
}

impl ApiKeyId {
    /// يحلّل ويتحقق من صحة `key_id` (غير فارغ ومحصور بـ ASCII أبجدية رقمية أو `'-'`).
    pub fn parse(raw: &str) -> Result<Self, ApiKeyError> {
        if !is_valid_key_id(raw) {
            return Err(ApiKeyError::MalformedFormat);
        }
        Ok(Self(Arc::from(raw)))
    }

    /// يعيد شريحة النص المستعارة لمعرّف المفتاح.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn as_arc(&self) -> Arc<str> {
        Arc::clone(&self.0)
    }
}

impl fmt::Display for ApiKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ApiKeyId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for ApiKeyId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for ApiKeyId {
    type Error = ApiKeyError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

/// معرّف مالك مفتاح API محقَّق الصحة (غير فارغ وخالٍ من محارف التحكّم والمسافات) بنوع جديد مغلَّف.
///
/// الحقل الداخلي خاص لمنع بناء [`OwnerId`] غير مفحوص من خارج الوحدة:
///
/// ```compile_fail,E0423
/// use std::sync::Arc;
/// use level_05_web_db::api_keys::OwnerId;
///
/// // ❌ خطأ ترجمة E0423: الحقل الداخلي خاص ولا يمكن تجاوز OwnerId::parse
/// let _forged = OwnerId(Arc::from(""));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OwnerId(Arc<str>);

impl OwnerId {
    /// يحلّل ويتحقق من صحة معرّف المالك (`owner_id`).
    pub fn parse(raw: &str) -> Result<Self, ApiKeyError> {
        if !is_valid_owner_id(raw) {
            return Err(ApiKeyError::MalformedFormat);
        }
        Ok(Self(Arc::from(raw)))
    }

    /// يعيد شريحة النص المستعارة لمعرّف المالك.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn as_arc(&self) -> Arc<str> {
        Arc::clone(&self.0)
    }
}

impl fmt::Display for OwnerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for OwnerId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for OwnerId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for OwnerId {
    type Error = ApiKeyError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

/// مفتاح API خام يُسلَّم للمستخدم مرة واحدة فقط عند الإنشاء ولا يُخزَّن أبدًا في قاعدة البيانات.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IssuedApiKey(SecretString);

impl IssuedApiKey {
    /// يعرض النص الخام للمفتاح عند لحظة الإصدار فقط.
    pub fn expose_once(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for IssuedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedApiKey([REDACTED])")
    }
}

/// الأجزاء المفكّكة لمفتاح API قادم في الطلب: `<env_prefix>_<key_id>_<secret>`.
///
/// الحقول الداخلية خاصة لمنع تزوير [`ParsedApiKey`] دون المرور ببوابة التحقق [`ParsedApiKey::parse`]:
///
/// ```compile_fail,E0451
/// use level_05_web_db::api_keys::{EnvPrefix, ParsedApiKey};
///
/// // ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع بناء ParsedApiKey مباشرة خارج ParsedApiKey::parse
/// let _forged = ParsedApiKey {
///     env_prefix: EnvPrefix::Live,
///     key_id: "k01",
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
    /// يحلّل مفتاحًا بالصيغة `sk_live_<key_id>_<secret>` أو `sk_test_<key_id>_<secret>`.
    pub fn parse(raw: &'a str) -> Result<Self, ApiKeyError> {
        let (env_prefix, rest) = if let Some(r) = raw.strip_prefix("sk_live_") {
            (EnvPrefix::Live, r)
        } else if let Some(r) = raw.strip_prefix("sk_test_") {
            (EnvPrefix::Test, r)
        } else {
            return Err(ApiKeyError::MalformedFormat);
        };

        let (key_id, secret) = rest.split_once('_').ok_or(ApiKeyError::MalformedFormat)?;
        if !is_valid_key_id(key_id) {
            return Err(ApiKeyError::MalformedFormat);
        }

        let decoded_len =
            base64url_decoded_len_validated(secret).map_err(|_| ApiKeyError::MalformedFormat)?;
        if decoded_len < MIN_API_KEY_SECRET_BYTES {
            return Err(ApiKeyError::WeakSecret);
        }

        Ok(Self {
            env_prefix,
            key_id,
            secret,
        })
    }

    /// يعيد بادئة البيئة المحقَّقة ([`EnvPrefix`]).
    pub const fn env_prefix(&self) -> EnvPrefix {
        self.env_prefix
    }

    /// يعيد معرّف المفتاح العلني (`key_id`) باستعارة صفرية النسخ.
    pub const fn key_id(&self) -> &'a str {
        self.key_id
    }

    /// يعيد الجزء السري المستعار لحساب بصمة التحقق فقط.
    pub const fn secret(&self) -> &'a str {
        self.secret
    }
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

/// مرادف دلالي لبيئة مفتاح API ([`EnvPrefix`]) ببايت واحد على المكدس دون تخصيص كومة.
pub type ApiKeyEnv = EnvPrefix;

/// حالة دورة حياة مفتاح API بنوع مغلق يمنع الحالات المتناقضة (نشط ومُلغًى معًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeyStatus {
    /// مفتاح نشط بصلاحية اختيارية (`expires_at_unix`).
    Active { expires_at_unix: Option<u64> },
    /// مفتاح مُلغًى نهائيًا لا يقبل أي تحقق أو تدوير.
    Revoked,
}

impl ApiKeyStatus {
    /// يعيد `true` إذا كان المفتاح مُلغًى.
    pub const fn is_revoked(self) -> bool {
        matches!(self, Self::Revoked)
    }

    /// يعيد طابع انتهاء الصلاحية إذا كان المفتاح نشطًا، أو `None` إذا كان مُلغًى أو بلا انتهاء.
    pub const fn expires_at_unix(self) -> Option<u64> {
        match self {
            Self::Active { expires_at_unix } => expires_at_unix,
            Self::Revoked => None,
        }
    }
}

/// سجل مفتاح API المخزّن في قاعدة البيانات (بصمة `HMAC-SHA256` فقط — صفر نص خام!).
///
/// جميع الحقول خاصة لمنع تزوير السجل أو كشف/تعديل البصمة والحالة مباشرة من خارج [`ApiKeyStore`]:
///
/// ```compile_fail,E0451
/// use std::collections::HashSet;
/// use std::sync::Arc;
/// use level_05_web_db::api_keys::{ApiKeyRecord, ApiKeyStatus, CtDigest32, EnvPrefix};
///
/// // ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع بناء أو تعديل ApiKeyRecord خارج ApiKeyStore
/// let _forged = ApiKeyRecord {
///     key_id: Arc::from("k01"),
///     owner_id: Arc::from("admin"),
///     env_prefix: EnvPrefix::Live,
///     digest: CtDigest32::from_writer(|out| out.fill(0)),
///     scopes: Arc::new(HashSet::new()),
///     status: ApiKeyStatus::Active { expires_at_unix: None },
/// };
/// ```
#[derive(Debug, Clone)]
pub struct ApiKeyRecord {
    key_id: Arc<str>,
    owner_id: Arc<str>,
    env_prefix: EnvPrefix,
    digest: CtDigest32,
    scopes: Arc<HashSet<String>>,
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
    pub fn scopes(&self) -> &HashSet<String> {
        &self.scopes
    }

    /// يعيد حالة دورة الحياة المغلقة للسجل (`Active` أو `Revoked`).
    pub const fn status(&self) -> ApiKeyStatus {
        self.status
    }
}

impl Drop for ApiKeyRecord {
    fn drop(&mut self) {
        self.digest.zeroize();
    }
}

impl ZeroizeOnDrop for ApiKeyRecord {}

/// هوية العميل المستعارة بعد نجاح التحقق من مفتاح API دون نسخ في المسار الساخن.
///
/// الحقول الداخلية خاصة لمنع تزوير [`VerifiedApiKey`] خارج [`ApiKeyStore::verify`]:
///
/// ```compile_fail,E0451
/// use std::collections::HashSet;
/// use level_05_web_db::api_keys::VerifiedApiKey;
///
/// let scopes = HashSet::new();
/// // ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع تزوير VerifiedApiKey خارج ApiKeyStore::verify
/// let _forged = VerifiedApiKey {
///     key_id: "k01",
///     owner_id: "admin",
///     scopes: &scopes,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedApiKey<'a> {
    key_id: &'a str,
    owner_id: &'a str,
    scopes: &'a HashSet<String>,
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
    pub const fn scopes(&self) -> &'a HashSet<String> {
        self.scopes
    }
}

/// مخزن مفاتيح API محدود السعة فوق [`KeyedTtlStore`] بمفاتيح مُعمّاة (`BlindedKey<ApiKeyDomain>`)،
/// يدعم البحث بـ `O(1)`، التحقق ثابت الزمن (`MAC-First`)، تقليم المنتهي بـ `O(k log n)`، وتدوير المفاتيح بلا توقف.
pub struct ApiKeyStore {
    pepper: ApiKeyPepper,
    records: KeyedTtlStore<ApiKeyDomain, ApiKeyRecord>,
}

impl Drop for ApiKeyStore {
    fn drop(&mut self) {
        self.pepper.zeroize();
        self.records.clear();
    }
}

impl ZeroizeOnDrop for ApiKeyStore {}

impl fmt::Debug for ApiKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyStore")
            .field("pepper", &"[REDACTED]")
            .field("record_count", &self.records.len())
            .field("max_entries", &self.records.max_entries())
            .finish()
    }
}

impl ApiKeyStore {
    /// ينشئ مخزن مفاتيح API محميًا بمفتاح فلفل خادمي وسقف السعة الافتراضي ([`DEFAULT_MAX_API_KEYS`]) دون `panic!`.
    pub fn try_new(pepper: ApiKeyPepper) -> Result<Self, ApiKeyError> {
        Self::try_with_capacity(pepper, DEFAULT_MAX_API_KEYS)
    }

    /// ينشئ مخزن مفاتيح API محميًا بمفتاح فلفل خادمي وسقف سعة صريح تحت سياسة [`OverflowPolicy::RejectOnFull`].
    pub fn try_with_capacity(
        pepper: ApiKeyPepper,
        max_entries: usize,
    ) -> Result<Self, ApiKeyError> {
        let records = KeyedTtlStore::try_new(max_entries, OverflowPolicy::RejectOnFull)
            .map_err(|_| ApiKeyError::RngUnavailable)?;
        Ok(Self { pepper, records })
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
    pub fn max_entries(&self) -> usize {
        self.records.max_entries()
    }

    /// يقلّم جميع المفاتيح المنتهية صلاحيتها عند اللحظة `now_unix` بزمن `O(k log n)` ويعيد عدد السجلات المُزالة.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.records.prune_expired(now_unix)
    }

    fn insert_new_key(
        &mut self,
        env_prefix: EnvPrefix,
        key_id: &ApiKeyId,
        owner_id: Arc<str>,
        secret_entropy: &[u8; MIN_API_KEY_SECRET_BYTES],
        scopes: Arc<HashSet<String>>,
        expires_at_unix: Option<u64>,
    ) -> Result<IssuedApiKey, ApiKeyError> {
        let key_id_str = key_id.as_str();
        let secret_b64 = Zeroizing::new(base64url_encode(secret_entropy));
        let env_str = env_prefix.as_str();
        let digest = compute_api_key_mac(&self.pepper, env_str, key_id_str, &secret_b64);
        let record = ApiKeyRecord {
            key_id: key_id.as_arc(),
            owner_id,
            env_prefix,
            digest,
            scopes,
            status: ApiKeyStatus::Active { expires_at_unix },
        };

        match self.records.entry(key_id_str) {
            TtlEntry::Occupied(_) => return Err(ApiKeyError::DuplicateKeyId),
            TtlEntry::Vacant(vacant) => match expires_at_unix {
                Some(exp) => {
                    vacant
                        .insert(record, exp)
                        .map_err(|_| ApiKeyError::CapacityExceeded)?;
                }
                None => {
                    vacant
                        .insert_permanent(record)
                        .map_err(|_| ApiKeyError::CapacityExceeded)?;
                }
            },
        }

        Ok(IssuedApiKey(SecretString::new(format!(
            "{env_str}_{key_id_str}_{}",
            secret_b64.as_str()
        ))))
    }

    /// يُصدر مفتاح API جديدًا من 32 بايت إنتروبيا (256-bit) بمدخلات محقَّقة الأنواع ويخزّن البصمة فقط.
    pub fn issue(
        &mut self,
        env_prefix: EnvPrefix,
        key_id: &ApiKeyId,
        owner_id: &OwnerId,
        secret_entropy: &[u8; MIN_API_KEY_SECRET_BYTES],
        scopes: &[&str],
        expires_at_unix: Option<u64>,
    ) -> Result<IssuedApiKey, ApiKeyError> {
        let scopes: Arc<HashSet<String>> =
            Arc::new(scopes.iter().map(|s| (*s).to_string()).collect());
        self.insert_new_key(
            env_prefix,
            key_id,
            owner_id.as_arc(),
            secret_entropy,
            scopes,
            expires_at_unix,
        )
    }

    /// يتحقق من مفتاح API بنهج MAC-أولًا وبزمن ثابت (`subtle::ConstantTimeEq`)
    /// قبل أي فحص لحالة السجل (`status` / `scopes`) لمنع كواشف الحالة، وبصفر تخصيص كومة.
    pub fn verify(
        &self,
        raw_key: &str,
        required_scope: &str,
        now_unix: u64,
    ) -> Result<VerifiedApiKey<'_>, ApiKeyError> {
        let parsed = ParsedApiKey::parse(raw_key)?;
        let candidate = compute_api_key_mac(
            &self.pepper,
            parsed.env_prefix.as_str(),
            parsed.key_id,
            parsed.secret,
        );

        let Some(record) = self.records.get(parsed.key_id) else {
            // مقارنة وهمية ثابتة الزمن عند غياب key_id لإخفاء وجود المفتاح وإرجاع خطأ واحد معتم
            let _ = constant_time_dummy_digest_eq(&candidate);
            return Err(ApiKeyError::InvalidKey);
        };

        let mac_matches = bool::from(candidate.ct_eq(&record.digest));
        if !mac_matches || record.env_prefix != parsed.env_prefix {
            return Err(ApiKeyError::InvalidKey);
        }

        match record.status {
            ApiKeyStatus::Revoked => return Err(ApiKeyError::Revoked),
            ApiKeyStatus::Active { expires_at_unix } => {
                if expires_at_unix.is_some_and(|exp| now_unix >= exp) {
                    return Err(ApiKeyError::Expired);
                }
            }
        }
        if !record.scopes.contains(required_scope) {
            return Err(ApiKeyError::MissingScope);
        }

        Ok(VerifiedApiKey {
            key_id: &record.key_id,
            owner_id: &record.owner_id,
            scopes: &record.scopes,
        })
    }

    /// يبدأ تدويرًا بلا توقف: يتحقق من صلاحية المفتاح القديم وتوفّر `new_key_id` قبل أي تعديل،
    /// ثم يُصدر المفتاح الجديد بصلاحية صريحة بمشاركة البيانات الوصفية عبر `Arc::clone` ويُبقي القديم نشطًا
    /// لنافذة سماح (`grace_window_secs`) مع تحديث كومة الانتهاء في [`KeyedTtlStore`].
    pub fn rotate_with_grace(
        &mut self,
        old_key_id: &str,
        new_key_id: &str,
        new_secret_entropy: &[u8; MIN_API_KEY_SECRET_BYTES],
        now_unix: u64,
        grace_window_secs: u64,
        new_expires_at_unix: Option<u64>,
    ) -> Result<IssuedApiKey, ApiKeyError> {
        let parsed_new_id = ApiKeyId::parse(new_key_id)?;
        let (env_prefix, owner_id, scopes) = {
            let old = self
                .records
                .get(old_key_id)
                .ok_or(ApiKeyError::UnknownKeyId)?;
            match old.status {
                ApiKeyStatus::Revoked => return Err(ApiKeyError::Revoked),
                ApiKeyStatus::Active { expires_at_unix } => {
                    if expires_at_unix.is_some_and(|exp| now_unix >= exp) {
                        return Err(ApiKeyError::Expired);
                    }
                }
            }
            (
                old.env_prefix,
                Arc::clone(&old.owner_id),
                Arc::clone(&old.scopes),
            )
        };

        let issued = self.insert_new_key(
            env_prefix,
            &parsed_new_id,
            owner_id,
            new_secret_entropy,
            scopes,
            new_expires_at_unix,
        )?;

        let grace_exp = now_unix.saturating_add(grace_window_secs);
        if let Some(mut occ) = self.records.occupied_entry(old_key_id) {
            let updated_exp = match &mut occ.get_mut().status {
                ApiKeyStatus::Active { expires_at_unix } => {
                    let next = Some(expires_at_unix.map_or(grace_exp, |prev| prev.min(grace_exp)));
                    *expires_at_unix = next;
                    next
                }
                ApiKeyStatus::Revoked => None,
            };
            if updated_exp.is_some() {
                occ.update_expiry(updated_exp);
            }
        }

        Ok(issued)
    }

    /// يُبطِل مفتاحًا فورًا عند الاشتباه بتسريبه.
    pub fn revoke(&mut self, key_id: &str) -> Result<(), ApiKeyError> {
        let rec = self
            .records
            .get_mut(key_id)
            .ok_or(ApiKeyError::UnknownKeyId)?;
        rec.status = ApiKeyStatus::Revoked;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kid(raw: &str) -> ApiKeyId {
        ApiKeyId::parse(raw).unwrap()
    }

    fn owner(raw: &str) -> OwnerId {
        OwnerId::parse(raw).unwrap()
    }

    #[test]
    fn api_key_issue_verify_scope_and_zero_downtime_rotation() {
        let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xA5; 32])).unwrap();
        let entropy_v1 = [0x12; 32];
        let entropy_v2 = [0x34; 32];

        let key_v1 = store
            .issue(
                EnvPrefix::Live,
                &kid("k01"),
                &owner("svc-billing"),
                &entropy_v1,
                &["invoices:read", "invoices:write"],
                Some(2000),
            )
            .unwrap();

        // 1) التحقق بنطاق مسموح ينجح
        let verified = store
            .verify(key_v1.expose_once(), "invoices:read", 1000)
            .unwrap();
        assert_eq!(verified.owner_id(), "svc-billing");
        assert_eq!(verified.key_id(), "k01");
        assert!(verified.scopes().contains("invoices:read"));

        // 2) رفض نطاق غير ممنوح (أقل صلاحية) بصفر تخصيص كومة
        assert_eq!(
            store.verify(key_v1.expose_once(), "admin:delete", 1000),
            Err(ApiKeyError::MissingScope)
        );

        // 3) رفض سرّ مزوّر بنفس key_id بخطأ واحد معتم
        let forged = format!("sk_live_k01_{}", base64url_encode(&[0xFF; 32]));
        assert_eq!(
            store.verify(&forged, "invoices:read", 1000),
            Err(ApiKeyError::InvalidKey)
        );

        // 4) تدوير بلا توقف: نافذة سماح 300 ثانية (1000 -> 1300) يعمل فيها المفتاحان معًا
        let key_v2 = store
            .rotate_with_grace("k01", "k02", &entropy_v2, 1000, 300, Some(5000))
            .unwrap();
        assert!(
            store
                .verify(key_v1.expose_once(), "invoices:read", 1200)
                .is_ok()
        );
        assert!(
            store
                .verify(key_v2.expose_once(), "invoices:read", 1200)
                .is_ok()
        );

        // 5) بعد انتهاء نافذة السماح (1300): ينتهي k01 ويبقى k02 نشطًا حتى انتهاء صلاحيته الصريحة
        assert_eq!(
            store.verify(key_v1.expose_once(), "invoices:read", 1300),
            Err(ApiKeyError::Expired)
        );
        assert!(
            store
                .verify(key_v2.expose_once(), "invoices:read", 1300)
                .is_ok()
        );
        assert_eq!(
            store.verify(key_v2.expose_once(), "invoices:read", 5000),
            Err(ApiKeyError::Expired)
        );

        // 6) تقليم k01 بعد نافذة السماح يزيله من كومة الانتهاء ويبقي k02
        assert_eq!(store.prune_expired(1300), 1);
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.verify(key_v1.expose_once(), "invoices:read", 1301),
            Err(ApiKeyError::InvalidKey)
        );

        // 7) الإلغاء الفوري لـ k02
        store.revoke("k02").unwrap();
        assert_eq!(
            store.verify(key_v2.expose_once(), "invoices:read", 1301),
            Err(ApiKeyError::Revoked)
        );
    }

    #[test]
    fn verify_hides_existence_prefix_revocation_and_expiry_oracles_before_mac() {
        let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0xA5; 32])).unwrap();
        let secret_active = [0x11; 32];
        let secret_revoked = [0x22; 32];
        let secret_expired = [0x33; 32];
        let wrong_secret_b64 = base64url_encode(&[0xEE; 32]);
        let svc_a = owner("svc-a");

        let active_key = store
            .issue(
                EnvPrefix::Live,
                &kid("k-active"),
                &svc_a,
                &secret_active,
                &["read"],
                Some(2000),
            )
            .unwrap();
        let revoked_key = store
            .issue(
                EnvPrefix::Live,
                &kid("k-revoked"),
                &svc_a,
                &secret_revoked,
                &["read"],
                Some(2000),
            )
            .unwrap();
        store.revoke("k-revoked").unwrap();
        let expired_key = store
            .issue(
                EnvPrefix::Live,
                &kid("k-expired"),
                &svc_a,
                &secret_expired,
                &["read"],
                Some(500),
            )
            .unwrap();

        // 1) key_id غير موجود -> InvalidKey
        let unknown = format!("sk_live_k-unknown_{wrong_secret_b64}");
        assert_eq!(
            store.verify(&unknown, "read", 1000),
            Err(ApiKeyError::InvalidKey)
        );

        // 2) تبديل env_prefix مع نفس السر الحقيقي -> InvalidKey (مربوط تشفيريًا عبر PAE)
        let swapped_prefix = active_key.expose_once().replacen("sk_live_", "sk_test_", 1);
        assert_eq!(
            store.verify(&swapped_prefix, "read", 1000),
            Err(ApiKeyError::InvalidKey)
        );

        // 3) سر خاطئ على مفتاح مُلغًى -> InvalidKey (وليس Revoked!)
        let forged_revoked = format!("sk_live_k-revoked_{wrong_secret_b64}");
        assert_eq!(
            store.verify(&forged_revoked, "read", 1000),
            Err(ApiKeyError::InvalidKey)
        );

        // 4) سر خاطئ على مفتاح منتهي الصلاحية -> InvalidKey (وليس Expired!)
        let forged_expired = format!("sk_live_k-expired_{wrong_secret_b64}");
        assert_eq!(
            store.verify(&forged_expired, "read", 1000),
            Err(ApiKeyError::InvalidKey)
        );

        // 5) بعد إثبات السر الحقيقي عبر MAC: تُعاد أخطاء الحالة الدقيقة
        assert_eq!(
            store.verify(revoked_key.expose_once(), "read", 1000),
            Err(ApiKeyError::Revoked)
        );
        assert_eq!(
            store.verify(expired_key.expose_once(), "read", 1000),
            Err(ApiKeyError::Expired)
        );
        assert_eq!(
            store.verify(active_key.expose_once(), "write", 1000),
            Err(ApiKeyError::MissingScope)
        );
    }

    #[test]
    fn mac_binds_env_prefix_and_prevents_pae_concatenation_ambiguity() {
        let pepper = ApiKeyPepper::new([0x42; 32]);
        let secret = base64url_encode(&[0x77; 32]);

        let live_mac = compute_api_key_mac(&pepper, "sk_live", "k01", &secret);
        let test_mac = compute_api_key_mac(&pepper, "sk_test", "k01", &secret);
        assert_ne!(live_mac, test_mac);

        assert_ne!(
            compute_api_key_mac(&pepper, "sk_live", "ab", "c"),
            compute_api_key_mac(&pepper, "sk_live", "a", "bc")
        );
    }

    #[test]
    fn parse_validates_key_id_charset_owner_id_and_base64url_secret_entropy() {
        let valid_secret = base64url_encode(&[0xAB; MIN_API_KEY_SECRET_BYTES]);

        // معرّفات تحتوي على أحرف ASCII أبجدية رقمية و '-' مقبولة
        let raw_valid = format!("sk_live_k-01-Prod_{valid_secret}");
        let parsed = ParsedApiKey::parse(&raw_valid).unwrap();
        assert_eq!(parsed.env_prefix(), ApiKeyEnv::Live);
        assert_eq!(parsed.env_prefix().as_str(), "sk_live");
        assert_eq!(std::mem::size_of::<ApiKeyEnv>(), 1);
        assert_eq!(parsed.key_id(), "k-01-Prod");
        assert_eq!(parsed.secret(), valid_secret);

        // ApiKeyId و OwnerId يرفضان القيم الفارغة أو غير الصالحة عند البناء
        for bad_id in ["", "k:01", "k/01", "k 01", "k.01", "k_01", "مفتاح"] {
            assert_eq!(
                ApiKeyId::parse(bad_id).unwrap_err(),
                ApiKeyError::MalformedFormat
            );
            assert_eq!(
                ParsedApiKey::parse(&format!("sk_live_{bad_id}_{valid_secret}")).unwrap_err(),
                ApiKeyError::MalformedFormat
            );
        }
        for bad_owner in ["", "   ", "owner a", "owner\nb", "owner\0c"] {
            assert_eq!(
                OwnerId::parse(bad_owner).unwrap_err(),
                ApiKeyError::MalformedFormat
            );
        }

        // سرّ غير صالح بترميز Base64url (حشو '=' أو محارف '+'/'/'/'!')
        let padded_secret = format!("{valid_secret}=");
        assert_eq!(
            ParsedApiKey::parse(&format!("sk_live_k01_{padded_secret}")).unwrap_err(),
            ApiKeyError::MalformedFormat
        );
        let non_b64url = format!("{}!", &valid_secret[..42]);
        assert_eq!(
            ParsedApiKey::parse(&format!("sk_live_k01_{non_b64url}")).unwrap_err(),
            ApiKeyError::MalformedFormat
        );
        let std_b64_chars = format!("{}+/", &valid_secret[..41]);
        assert_eq!(
            ParsedApiKey::parse(&format!("sk_live_k01_{std_b64_chars}")).unwrap_err(),
            ApiKeyError::MalformedFormat
        );

        // سرّ بترميز Base64url صالح لكنه أقل من 32 بايت (31 بايت)
        let short_secret = base64url_encode(&[0xAB; MIN_API_KEY_SECRET_BYTES - 1]);
        assert_eq!(
            ParsedApiKey::parse(&format!("sk_live_k01_{short_secret}")).unwrap_err(),
            ApiKeyError::WeakSecret
        );
    }

    #[test]
    fn issue_rejects_duplicate_key_id_and_enforces_capacity_and_ttl_pruning() {
        let mut store = ApiKeyStore::try_with_capacity(ApiKeyPepper::new([0x5A; 32]), 2).unwrap();
        assert_eq!(store.max_entries(), 2);
        assert!(store.is_empty());

        let key_v1 = store
            .issue(
                EnvPrefix::Live,
                &kid("k-01"),
                &owner("owner-a"),
                &[0x10; 32],
                &["read"],
                Some(1_000),
            )
            .unwrap();

        // رفض تكرار key_id دون استبدال السجل الأصلي
        assert_eq!(
            store
                .issue(
                    EnvPrefix::Live,
                    &kid("k-01"),
                    &owner("owner-b"),
                    &[0x20; 32],
                    &["admin"],
                    None,
                )
                .unwrap_err(),
            ApiKeyError::DuplicateKeyId
        );
        let verified = store.verify(key_v1.expose_once(), "read", 100).unwrap();
        assert_eq!(verified.owner_id(), "owner-a");

        // إدراج مفتاح ثانٍ دائم يملأ السعة (2/2)
        let key_perm = store
            .issue(
                EnvPrefix::Live,
                &kid("k-02"),
                &owner("owner-b"),
                &[0x22; 32],
                &["read"],
                None,
            )
            .unwrap();
        assert_eq!(store.len(), 2);

        // رفض المفتاح الثالث تحت سياسة RejectOnFull
        assert_eq!(
            store
                .issue(
                    EnvPrefix::Live,
                    &kid("k-03"),
                    &owner("owner-c"),
                    &[0x33; 32],
                    &["read"],
                    Some(2_000),
                )
                .unwrap_err(),
            ApiKeyError::CapacityExceeded
        );

        // بعد تقليم المنتهي عند now=1000 يُزال k-01 فقط ويبقى الدائم k-02 ويُقبل k-03
        assert_eq!(store.prune_expired(1_000), 1);
        assert_eq!(store.len(), 1);
        assert!(store.verify(key_perm.expose_once(), "read", 1_000).is_ok());

        let key_v3 = store
            .issue(
                EnvPrefix::Live,
                &kid("k-03"),
                &owner("owner-c"),
                &[0x33; 32],
                &["read"],
                Some(2_000),
            )
            .unwrap();
        assert!(store.verify(key_v3.expose_once(), "read", 1_500).is_ok());
    }

    #[test]
    fn rotate_with_grace_guards_revoked_expired_duplicate_and_invalid_ids_without_mutation() {
        let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0x33; 32])).unwrap();
        let svc = owner("svc");

        store
            .issue(
                EnvPrefix::Live,
                &kid("k-rev"),
                &svc,
                &[0x01; 32],
                &["read"],
                Some(5000),
            )
            .unwrap();
        store.revoke("k-rev").unwrap();

        store
            .issue(
                EnvPrefix::Live,
                &kid("k-exp"),
                &svc,
                &[0x02; 32],
                &["read"],
                Some(1000),
            )
            .unwrap();

        store
            .issue(
                EnvPrefix::Live,
                &kid("k-ok"),
                &svc,
                &[0x03; 32],
                &["read"],
                Some(5000),
            )
            .unwrap();

        // 1) تدوير مفتاح مُلغًى مرفوض ولا يُنشئ المفتاح الجديد ولا يعدّل القديم
        assert_eq!(
            store
                .rotate_with_grace("k-rev", "k-rev-2", &[0x11; 32], 1200, 300, Some(9000))
                .unwrap_err(),
            ApiKeyError::Revoked
        );
        assert!(!store.records.contains_key("k-rev-2"));
        assert_eq!(
            store.records.get("k-rev").unwrap().status(),
            ApiKeyStatus::Revoked
        );

        // 2) تدوير مفتاح منتهي الصلاحية مرفوض ولا يُنشئ المفتاح الجديد ولا يعدّل القديم
        assert_eq!(
            store
                .rotate_with_grace("k-exp", "k-exp-2", &[0x12; 32], 1000, 300, Some(9000))
                .unwrap_err(),
            ApiKeyError::Expired
        );
        assert!(!store.records.contains_key("k-exp-2"));
        assert_eq!(
            store.records.get("k-exp").unwrap().status(),
            ApiKeyStatus::Active {
                expires_at_unix: Some(1000)
            }
        );

        // 3) تدوير إلى new_key_id مكرّر مرفوض دون تعديل حالة القديم
        assert_eq!(
            store
                .rotate_with_grace("k-ok", "k-exp", &[0x13; 32], 1200, 300, Some(9000))
                .unwrap_err(),
            ApiKeyError::DuplicateKeyId
        );
        assert_eq!(
            store.records.get("k-ok").unwrap().status(),
            ApiKeyStatus::Active {
                expires_at_unix: Some(5000)
            }
        );

        // 4) تدوير إلى new_key_id غير صالح مرفوض دون تعديل حالة القديم
        assert_eq!(
            store
                .rotate_with_grace("k-ok", "bad:id", &[0x14; 32], 1200, 300, Some(9000))
                .unwrap_err(),
            ApiKeyError::MalformedFormat
        );
        assert_eq!(
            store.records.get("k-ok").unwrap().status(),
            ApiKeyStatus::Active {
                expires_at_unix: Some(5000)
            }
        );

        // 5) التدوير الصالح يطبّق new_expires_at_unix الصريح ويُقلّص صلاحية القديم بنافذة السماح
        let rotated = store
            .rotate_with_grace("k-ok", "k-ok-2", &[0x15; 32], 1200, 300, Some(8000))
            .unwrap();
        assert_eq!(
            store.records.get("k-ok").unwrap().status(),
            ApiKeyStatus::Active {
                expires_at_unix: Some(1500)
            }
        );
        assert_eq!(
            store.records.get("k-ok-2").unwrap().status(),
            ApiKeyStatus::Active {
                expires_at_unix: Some(8000)
            }
        );
        assert!(store.verify(rotated.expose_once(), "read", 7999).is_ok());
        assert_eq!(
            store.verify(rotated.expose_once(), "read", 8000),
            Err(ApiKeyError::Expired)
        );
    }

    #[test]
    fn debug_output_redacts_secrets_and_pepper_and_types_zeroize() {
        use rl_test_utils::assert_zeroize_on_drop;
        assert_zeroize_on_drop::<ApiKeyPepper>();
        assert_zeroize_on_drop::<IssuedApiKey>();
        assert_zeroize_on_drop::<CtDigest32>();
        assert_zeroize_on_drop::<ApiKeyRecord>();
        assert_zeroize_on_drop::<ApiKeyStore>();

        let mut pepper = ApiKeyPepper::new([0x99; 32]);
        assert_eq!(format!("{pepper:?}"), "ApiKeyPepper([REDACTED])");
        pepper.zeroize();
        assert_eq!(pepper.as_bytes(), &[0u8; 32]);

        let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0x99; 32])).unwrap();
        let mut key = store
            .issue(
                EnvPrefix::Test,
                &kid("t1"),
                &owner("ci-bot"),
                &[0x55; 32],
                &["read"],
                None,
            )
            .unwrap();
        assert_eq!(format!("{key:?}"), "IssuedApiKey([REDACTED])");

        let parsed = ParsedApiKey::parse(key.expose_once()).unwrap();
        let parsed_dbg = format!("{parsed:?}");
        assert!(parsed_dbg.contains("sk_test"));
        assert!(parsed_dbg.contains("t1"));
        assert!(parsed_dbg.contains("[REDACTED]"));
        assert!(!parsed_dbg.contains(parsed.secret()));
        assert!(!parsed_dbg.contains(key.expose_once()));

        let record = store.records.get("t1").unwrap();
        assert_eq!(record.key_id(), "t1");
        assert_eq!(record.owner_id(), "ci-bot");
        assert_eq!(record.env_prefix(), EnvPrefix::Test);
        assert!(record.scopes().contains("read"));
        let record_dbg = format!("{record:?}");
        assert!(record_dbg.contains("digest: CtDigest32([REDACTED])"));
        assert!(record_dbg.contains("t1"));
        assert!(record_dbg.contains("ci-bot"));
        assert!(record_dbg.contains("sk_test"));
        let raw_decimal = format!("{:?}", record.digest.as_bytes());
        assert!(!record_dbg.contains(&raw_decimal));
        let raw_hex_lower: String = record
            .digest
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let raw_hex_upper = raw_hex_lower.to_ascii_uppercase();
        assert!(!record_dbg.contains(&raw_hex_lower));
        assert!(!record_dbg.contains(&raw_hex_upper));
        for chunk in record.digest.as_bytes().as_chunks::<4>().0 {
            let chunk_hex_lower = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                chunk[0], chunk[1], chunk[2], chunk[3]
            );
            let chunk_hex_upper = chunk_hex_lower.to_ascii_uppercase();
            assert!(!record_dbg.contains(&chunk_hex_lower));
            assert!(!record_dbg.contains(&chunk_hex_upper));
            let chunk_decimal = format!("{}, {}, {}, {}", chunk[0], chunk[1], chunk[2], chunk[3]);
            assert!(!record_dbg.contains(&chunk_decimal));
        }

        let store_dbg = format!("{store:?}");
        assert!(store_dbg.contains("[REDACTED]"));
        assert!(store_dbg.contains("record_count: 1"));
        assert!(!store_dbg.contains("153"));
        assert!(!store_dbg.contains(parsed.secret()));

        key.zeroize();
        assert!(key.expose_once().is_empty());
    }

    #[test]
    fn issue_and_rotate_with_grace_share_arc_metadata_without_reallocation() {
        let mut store = ApiKeyStore::try_new(ApiKeyPepper::new([0x7E; 32])).unwrap();
        let _k1 = store
            .issue(
                EnvPrefix::Live,
                &kid("k-rot-1"),
                &owner("svc-payments"),
                &[0x11; 32],
                &["payments:read", "payments:write"],
                Some(4000),
            )
            .unwrap();
        let _k2 = store
            .rotate_with_grace("k-rot-1", "k-rot-2", &[0x22; 32], 1000, 300, Some(8000))
            .unwrap();

        let rec1 = store.records.get("k-rot-1").unwrap();
        let rec2 = store.records.get("k-rot-2").unwrap();

        // التدوير يتشارك owner_id و scopes عبر Arc::clone دون إعادة تخصيص
        assert_eq!(rec1.env_prefix(), EnvPrefix::Live);
        assert_eq!(rec2.env_prefix(), EnvPrefix::Live);
        assert!(Arc::ptr_eq(&rec1.owner_id, &rec2.owner_id));
        assert!(Arc::ptr_eq(&rec1.scopes, &rec2.scopes));
    }
}
