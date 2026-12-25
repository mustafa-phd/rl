use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;

use crate::host::{AuthorityError, AuthorityHost, AuthorityScheme, parse_authority_host_and_port};
use crate::owned::OwnedAuthority;
use crate::policy::{AuthorityPolicy, HostHeader, HttpOrigin, HttpsUrl};

/// سلطة محقَّقة بصفر نسخ ومقيَّدة بسياسة مختومة `P: AuthorityPolicy`.
///
/// يستحيل تزوير قيمة [`ValidatedAuthority`] مباشرة من خارج الحزمة عبر البناء الهيكلي:
///
/// ```compile_fail,E0451
/// use authority_primitives::{AuthorityHost, HostHeader, ValidatedAuthority};
///
/// // ❌ خطأ ترجمة E0451: الحقول خاصة ولا يمكن إنشاء ValidatedAuthority إلا عبر بوابات التحليل
/// let _forged: ValidatedAuthority<'_, HostHeader> = ValidatedAuthority {
///     scheme: None,
///     host: AuthorityHost::parse_bare("evil.example").unwrap(),
///     explicit_port: None,
///     effective_port: None,
///     _policy: core::marker::PhantomData,
/// };
/// ```
///
/// كما يمنع معامل النوع الوهمي خلط سلطات حُلّلت بسياسات مختلفة وقت الترجمة:
///
/// ```compile_fail,E0308
/// use authority_primitives::{HostHeader, HttpsUrl, ValidatedAuthority};
///
/// fn require_https_url(_auth: ValidatedAuthority<'_, HttpsUrl>) {}
///
/// let host = ValidatedAuthority::<HostHeader>::parse("app.example.com:443").unwrap();
/// // ❌ خطأ ترجمة E0308: لا يمكن تمرير HostHeader حيث يُتوقّع HttpsUrl
/// require_https_url(host);
/// ```
pub struct ValidatedAuthority<'a, P: AuthorityPolicy> {
    scheme: Option<AuthorityScheme>,
    host: AuthorityHost<'a>,
    explicit_port: Option<u16>,
    effective_port: Option<u16>,
    _policy: PhantomData<fn() -> P>,
}

impl<P: AuthorityPolicy> Clone for ValidatedAuthority<'_, P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: AuthorityPolicy> Copy for ValidatedAuthority<'_, P> {}

impl<P: AuthorityPolicy> PartialEq for ValidatedAuthority<'_, P> {
    fn eq(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.host == other.host
            && self.effective_port == other.effective_port
    }
}

impl<P: AuthorityPolicy> Eq for ValidatedAuthority<'_, P> {}

impl<P: AuthorityPolicy> Hash for ValidatedAuthority<'_, P> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.scheme.hash(state);
        self.host.hash(state);
        self.effective_port.hash(state);
    }
}

impl<P: AuthorityPolicy> fmt::Debug for ValidatedAuthority<'_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedAuthority")
            .field("policy", &P::POLICY_NAME)
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("explicit_port", &self.explicit_port)
            .field("effective_port", &self.effective_port)
            .finish()
    }
}

impl<'a, P: AuthorityPolicy> ValidatedAuthority<'a, P> {
    pub(crate) const fn from_parts(
        scheme: Option<AuthorityScheme>,
        host: AuthorityHost<'a>,
        explicit_port: Option<u16>,
        effective_port: Option<u16>,
    ) -> Self {
        Self {
            scheme,
            host,
            explicit_port,
            effective_port,
            _policy: PhantomData,
        }
    }

    /// يعيد مخطط البروتوكول إن وُجد في هذه السياسة.
    pub const fn scheme(&self) -> Option<AuthorityScheme> {
        self.scheme
    }

    /// يعيد المضيف المحقَّق (`DnsName` أو `Ipv6`).
    pub const fn host(&self) -> AuthorityHost<'a> {
        self.host
    }

    /// يعيد رقم المنفذ الصريح إن ذُكر في المدخل.
    pub const fn explicit_port(&self) -> Option<u16> {
        self.explicit_port
    }

    /// يعيد رقم المنفذ الفعلي (الصريح أو الافتراضي حسب المخطط والسياسة).
    pub const fn effective_port(&self) -> Option<u16> {
        self.effective_port
    }

    /// يحوّل السلطة المستعارة إلى نسخة مملوكة [`OwnedAuthority<P>`] مع تطبيع اسم النطاق إلى أحرف صغيرة.
    pub fn to_owned_authority(&self) -> OwnedAuthority<P> {
        OwnedAuthority::from_validated(*self)
    }
}

impl<'a> ValidatedAuthority<'a, HostHeader> {
    /// يحلّل قيمة ترويسة `Host` في HTTP/1.1 أو HTTP/2 وفق صيغة `uri-host [ ":" port ]`.
    pub fn parse(header_value: &'a str) -> Result<Self, AuthorityError> {
        let (host, explicit_port) = parse_authority_host_and_port(header_value, true)?;
        Ok(Self::from_parts(None, host, explicit_port, explicit_port))
    }
}

impl<'a> ValidatedAuthority<'a, HttpsUrl> {
    /// يحلّل رابط `https://` كاملًا (بمطابقة مخطط غير حساسة لحالة الأحرف وفق RFC 3986 §3.1)
    /// ويستخلص منه المضيف والمنفذ الفعلي (`443` افتراضيًا).
    ///
    /// يرفض محارف التحكم والمسافات و `\` في أي موضع من الرابط، ويرفض `@` داخل السلطة فقط
    /// بينما يسمح بها في المسار أو الاستعلام أو الجزء.
    pub fn parse_url(url: &'a str) -> Result<Self, AuthorityError> {
        if url.is_empty() {
            return Err(AuthorityError::EmptyInput);
        }
        if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(AuthorityError::InvalidCharacters);
        }
        let Some((scheme_str, rest)) = url.split_once("://") else {
            return Err(AuthorityError::InvalidScheme);
        };
        if !scheme_str.eq_ignore_ascii_case("https") {
            return Err(AuthorityError::InvalidScheme);
        }
        if rest.is_empty() {
            return Err(AuthorityError::InvalidHost);
        }
        if rest.contains('\\') {
            return Err(AuthorityError::InvalidCharacters);
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        Self::parse_authority(authority)
    }

    /// يحلّل قيد سلطة لقائمة سماح `HTTPS` بصيغة `host` (منفذ فعلي `443`) أو `host:port`.
    pub fn parse_authority(authority: &'a str) -> Result<Self, AuthorityError> {
        let (host, explicit_port) = parse_authority_host_and_port(authority, false)?;
        let effective = explicit_port.unwrap_or(AuthorityScheme::Https.default_port());
        Ok(Self::from_parts(
            Some(AuthorityScheme::Https),
            host,
            explicit_port,
            Some(effective),
        ))
    }

    /// يعيد المنفذ الفعلي (`1..=65535`، والافتراضي `443`).
    pub const fn port(&self) -> u16 {
        match self.effective_port {
            Some(p) => p,
            None => AuthorityScheme::Https.default_port(),
        }
    }
}

impl<'a> ValidatedAuthority<'a, HttpOrigin> {
    /// يحلّل أصل HTTP/HTTPS مجردًا (`http://host[:port]` أو `https://host[:port]`) دون مسار أو استعلام أو جزء.
    pub fn parse_origin(origin: &'a str) -> Result<Self, AuthorityError> {
        let (parsed, rest_after_authority) = Self::parse_with_remainder(origin)?;
        if !rest_after_authority.is_empty() {
            return Err(AuthorityError::UnexpectedSuffix);
        }
        Ok(parsed)
    }

    /// يحلّل رابط `Referer` كاملًا (`http://...` أو `https://...`) ويستخلص منه الأصل القياسي.
    pub fn parse_referer(url: &'a str) -> Result<Self, AuthorityError> {
        let (parsed, _) = Self::parse_with_remainder(url)?;
        Ok(parsed)
    }

    /// يعيد المخطط المحقَّق (`Http` أو `Https`).
    pub const fn origin_scheme(&self) -> AuthorityScheme {
        match self.scheme {
            Some(s) => s,
            None => AuthorityScheme::Https,
        }
    }

    /// يعيد المنفذ الفعلي (`80` لـ `http` و `443` لـ `https` عند غياب المنفذ الصريح).
    pub const fn port(&self) -> u16 {
        match self.effective_port {
            Some(p) => p,
            None => self.origin_scheme().default_port(),
        }
    }

    fn parse_with_remainder(url: &'a str) -> Result<(Self, &'a str), AuthorityError> {
        if url.is_empty() {
            return Err(AuthorityError::EmptyInput);
        }
        if url.chars().any(|c| c.is_control() || c.is_whitespace()) || url.contains('\\') {
            return Err(AuthorityError::InvalidCharacters);
        }
        let Some((scheme_str, rest)) = url.split_once("://") else {
            return Err(AuthorityError::InvalidScheme);
        };
        let scheme = if scheme_str.eq_ignore_ascii_case("https") {
            AuthorityScheme::Https
        } else if scheme_str.eq_ignore_ascii_case("http") {
            AuthorityScheme::Http
        } else {
            return Err(AuthorityError::InvalidScheme);
        };
        if rest.is_empty() {
            return Err(AuthorityError::InvalidHost);
        }
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let remainder = &rest[authority_end..];
        let (host, explicit_port) = parse_authority_host_and_port(authority, false)?;
        let effective = explicit_port.unwrap_or(scheme.default_port());
        Ok((
            Self::from_parts(Some(scheme), host, explicit_port, Some(effective)),
            remainder,
        ))
    }
}
