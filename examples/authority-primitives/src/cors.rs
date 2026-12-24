use std::fmt;

use crate::authority::ValidatedAuthority;
use crate::host::AuthorityError;
use crate::owned::OwnedAuthority;
use crate::policy::HttpOrigin;

/// سياسة السماح ببيانات الاعتماد (`Access-Control-Allow-Credentials`) عند فحص أصل `CORS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CorsCredentialsMode {
    /// تعطيل بيانات الاعتماد (`Access-Control-Allow-Credentials` غير مفعَّل): يسمح بالبدل `*` أو أصل محدد.
    DisallowCredentials,
    /// تفعيل بيانات الاعتماد (`Access-Control-Allow-Credentials: true`): يرفض البدل `*` ويلزم أصلًا محددًا.
    AllowCredentials,
}

/// قيمة محقَّقة لترويسة `Access-Control-Allow-Origin`: إما البدل `*` أو أصل HTTP/HTTPS مجرد محقَّق.
///
/// يمنع البناء الخارجي لقيمة `Exact` بأصل غير محقَّق لأن [`OwnedAuthority<HttpOrigin>`] مختوم بحقول خاصة:
///
/// ```compile_fail,E0451
/// use authority_primitives::{CorsAllowOrigin, HttpOrigin, OwnedAuthority};
///
/// // ❌ خطأ ترجمة E0451: لا يمكن تزوير OwnedAuthority<HttpOrigin> داخل CorsAllowOrigin::Exact
/// let _forged = CorsAllowOrigin::Exact(OwnedAuthority::<HttpOrigin> {
///     scheme: None,
///     host: todo!(),
///     explicit_port: None,
///     effective_port: None,
///     _policy: core::marker::PhantomData,
/// });
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CorsAllowOrigin {
    /// البدل العام `*` (مسموح به فقط مع [`CorsCredentialsMode::DisallowCredentials`]).
    Wildcard,
    /// أصل HTTP/HTTPS مجرد ومحقَّق (`http://host[:port]` أو `https://host[:port]`).
    Exact(OwnedAuthority<HttpOrigin>),
}

impl CorsAllowOrigin {
    /// يتحقق من قيمة `Access-Control-Allow-Origin` بصفر تخصيص على الكومة:
    /// يعيد `Ok(None)` للبدل `*` (مع [`CorsCredentialsMode::DisallowCredentials`]) أو
    /// `Ok(Some(ValidatedAuthority<HttpOrigin>))` لأصل HTTP/HTTPS مجرد وصالح، ويرفض البدل `*`
    /// مع [`CorsCredentialsMode::AllowCredentials`] والسلاسل الفارغة و`"null"`
    /// و`javascript:` ومحارف التحكم والمسافات والمسارات والقوائم متعددة الأصول.
    pub fn validate_with_credentials(
        raw: &str,
        credentials_mode: CorsCredentialsMode,
    ) -> Result<Option<ValidatedAuthority<'_, HttpOrigin>>, AuthorityError> {
        if raw.chars().any(char::is_control) {
            return Err(AuthorityError::InvalidCharacters);
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AuthorityError::EmptyInput);
        }
        if credentials_mode == CorsCredentialsMode::AllowCredentials && trimmed == "*" {
            return Err(AuthorityError::WildcardWithCredentials);
        }
        if raw.chars().any(char::is_whitespace) {
            return Err(AuthorityError::InvalidCharacters);
        }
        if raw == "*" {
            return Ok(None);
        }
        if raw.eq_ignore_ascii_case("null") {
            return Err(AuthorityError::InvalidScheme);
        }
        ValidatedAuthority::<HttpOrigin>::parse_origin(raw).map(Some)
    }

    /// يحلّل قيمة `Access-Control-Allow-Origin` مع رفض السلاسل الفارغة، `"null"`،
    /// محارف التحكم، المسافات، المسارات، مخطط `javascript:`، والقوائم متعددة الأصول.
    pub fn parse(raw: &str) -> Result<Self, AuthorityError> {
        Self::parse_with_credentials(raw, CorsCredentialsMode::DisallowCredentials)
    }

    /// يحلّل قيمة `Access-Control-Allow-Origin` مع فرض منع البدل `*` عند [`CorsCredentialsMode::AllowCredentials`].
    pub fn parse_with_credentials(
        raw: &str,
        credentials_mode: CorsCredentialsMode,
    ) -> Result<Self, AuthorityError> {
        match Self::validate_with_credentials(raw, credentials_mode)? {
            None => Ok(Self::Wildcard),
            Some(origin) => Ok(Self::Exact(origin.to_owned_authority())),
        }
    }

    /// يعيد `true` إذا كانت القيمة هي البدل العام `*`.
    pub const fn is_wildcard(&self) -> bool {
        matches!(self, Self::Wildcard)
    }

    /// يعيد الأصل المحدَّد إن لم تكن القيمة بدلًا عامًا.
    pub const fn as_exact(&self) -> Option<&OwnedAuthority<HttpOrigin>> {
        match self {
            Self::Wildcard => None,
            Self::Exact(origin) => Some(origin),
        }
    }
}

impl fmt::Display for CorsAllowOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wildcard => f.write_str("*"),
            Self::Exact(origin) => fmt::Display::fmt(origin, f),
        }
    }
}
