use std::borrow::Borrow;
use std::fmt;
use std::sync::Arc;

use secret_primitives::SecretString;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// يتحقق من أن `key_id` غير فارغ ويحتوي فقط على أحرف ASCII أبجدية رقمية أو `-`.
pub(super) fn is_valid_key_id(key_id: &str) -> bool {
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

/// أخطاء تحليل والتحقق وإدارة مفاتيح API بصفر تخصيص كومة.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
#[non_exhaustive]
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
    #[error("clock timestamp or grace-window deadline overflowed u64::MAX")]
    ClockOverflow,
}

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

    pub(super) fn as_arc(&self) -> Arc<str> {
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

    pub(super) fn as_arc(&self) -> Arc<str> {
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
/// use std::sync::Arc;
/// use level_05_web_db::api_keys::ApiKeyScope;
///
/// // ❌ خطأ ترجمة E0423: الحقل الداخلي خاص ولا يمكن تجاوز ApiKeyScope::parse
/// let _forged = ApiKeyScope(Arc::from(""));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApiKeyScope(Arc<str>);

impl ApiKeyScope {
    /// يحلّل ويتحقق من صحة نطاق الصلاحية (`scope`).
    pub fn parse(raw: &str) -> Result<Self, ApiKeyError> {
        if !is_valid_scope(raw) {
            return Err(ApiKeyError::MalformedFormat);
        }
        Ok(Self(Arc::from(raw)))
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

/// مفتاح API خام يُسلَّم للمستخدم مرة واحدة فقط عند الإنشاء ولا يُخزَّن أبدًا في قاعدة البيانات.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IssuedApiKey(SecretString);

impl IssuedApiKey {
    pub(super) fn from_secret(secret: SecretString) -> Self {
        Self(secret)
    }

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
