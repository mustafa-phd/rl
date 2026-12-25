use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::authority::ValidatedAuthority;
use crate::host::{AuthorityError, AuthorityHost, AuthorityScheme, ValidatedDnsName};
use crate::policy::{AuthorityPolicy, HostHeader, HttpOrigin, HttpsUrl};

#[derive(Debug, Clone, Eq)]
enum OwnedAuthorityHost {
    DnsName(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl OwnedAuthorityHost {
    fn as_borrowed(&self) -> AuthorityHost<'_> {
        match self {
            Self::DnsName(name) => {
                AuthorityHost::DnsName(ValidatedDnsName::new_unchecked(name.as_str()))
            }
            Self::Ipv4(addr) => AuthorityHost::Ipv4(*addr),
            Self::Ipv6(addr) => AuthorityHost::Ipv6(*addr),
        }
    }
}

impl PartialEq for OwnedAuthorityHost {
    fn eq(&self, other: &Self) -> bool {
        self.as_borrowed() == other.as_borrowed()
    }
}

impl Hash for OwnedAuthorityHost {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_borrowed().hash(state);
    }
}

/// سلطة مملوكة ومحقَّقة ومقيَّدة بسياسة مختومة `P: AuthorityPolicy` للتخزين طويل الأمد.
///
/// يستحيل تزوير قيمة [`OwnedAuthority`] مباشرة من خارج الحزمة عبر البناء الهيكلي:
///
/// ```compile_fail,E0451
/// use authority_primitives::{HttpOrigin, OwnedAuthority};
///
/// // ❌ خطأ ترجمة E0451: الحقول خاصة ولا يمكن إنشاء OwnedAuthority إلا عبر بوابات التحليل
/// let _forged: OwnedAuthority<HttpOrigin> = OwnedAuthority {
///     scheme: None,
///     host: todo!(),
///     explicit_port: None,
///     effective_port: None,
///     _policy: core::marker::PhantomData,
/// };
/// ```
///
/// كما يمنع معامل النوع الوهمي خلط سلطات مملوكة بسياسات مختلفة وقت الترجمة:
///
/// ```compile_fail,E0308
/// use authority_primitives::{HostHeader, HttpOrigin, OwnedAuthority};
///
/// fn require_origin(_origin: OwnedAuthority<HttpOrigin>) {}
///
/// let host = OwnedAuthority::<HostHeader>::parse("app.example.com:443").unwrap();
/// // ❌ خطأ ترجمة E0308: لا يمكن تمرير OwnedAuthority<HostHeader> حيث يُتوقّع OwnedAuthority<HttpOrigin>
/// require_origin(host);
/// ```
pub struct OwnedAuthority<P: AuthorityPolicy> {
    scheme: Option<AuthorityScheme>,
    host: OwnedAuthorityHost,
    explicit_port: Option<u16>,
    effective_port: Option<u16>,
    _policy: PhantomData<fn() -> P>,
}

impl<P: AuthorityPolicy> Clone for OwnedAuthority<P> {
    fn clone(&self) -> Self {
        Self {
            scheme: self.scheme,
            host: self.host.clone(),
            explicit_port: self.explicit_port,
            effective_port: self.effective_port,
            _policy: PhantomData,
        }
    }
}

impl<P: AuthorityPolicy> PartialEq for OwnedAuthority<P> {
    fn eq(&self, other: &Self) -> bool {
        self.as_validated() == other.as_validated()
    }
}

impl<P: AuthorityPolicy> Eq for OwnedAuthority<P> {}

impl<P: AuthorityPolicy> PartialEq<ValidatedAuthority<'_, P>> for OwnedAuthority<P> {
    fn eq(&self, other: &ValidatedAuthority<'_, P>) -> bool {
        self.as_validated() == *other
    }
}

impl<P: AuthorityPolicy> PartialEq<OwnedAuthority<P>> for ValidatedAuthority<'_, P> {
    fn eq(&self, other: &OwnedAuthority<P>) -> bool {
        *self == other.as_validated()
    }
}

impl<P: AuthorityPolicy> Hash for OwnedAuthority<P> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_validated().hash(state);
    }
}

impl<P: AuthorityPolicy> fmt::Debug for OwnedAuthority<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedAuthority")
            .field("policy", &P::POLICY_NAME)
            .field("scheme", &self.scheme)
            .field("host", &self.host.as_borrowed())
            .field("explicit_port", &self.explicit_port)
            .field("effective_port", &self.effective_port)
            .finish()
    }
}

impl<P: AuthorityPolicy> fmt::Display for OwnedAuthority<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(scheme) = self.scheme {
            write!(f, "{scheme}://")?;
        }
        write!(f, "{}", self.host.as_borrowed())?;
        if let Some(port) = self.explicit_port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

impl<P: AuthorityPolicy> From<ValidatedAuthority<'_, P>> for OwnedAuthority<P> {
    fn from(value: ValidatedAuthority<'_, P>) -> Self {
        Self::from_validated(value)
    }
}

impl<P: AuthorityPolicy> OwnedAuthority<P> {
    pub(crate) fn from_validated(value: ValidatedAuthority<'_, P>) -> Self {
        let host = match value.host() {
            AuthorityHost::DnsName(name) => {
                OwnedAuthorityHost::DnsName(name.as_str().to_ascii_lowercase())
            }
            AuthorityHost::Ipv4(addr) => OwnedAuthorityHost::Ipv4(addr),
            AuthorityHost::Ipv6(addr) => OwnedAuthorityHost::Ipv6(addr),
        };
        Self {
            scheme: value.scheme(),
            host,
            explicit_port: value.explicit_port(),
            effective_port: value.effective_port(),
            _policy: PhantomData,
        }
    }

    /// يعيد عرضًا صفري النسخ [`ValidatedAuthority<'_, P>`] للمقارنة السريعة دون تخصيص.
    pub fn as_validated(&self) -> ValidatedAuthority<'_, P> {
        ValidatedAuthority::from_parts(
            self.scheme,
            self.host.as_borrowed(),
            self.explicit_port,
            self.effective_port,
        )
    }

    /// يعيد مخطط البروتوكول إن وُجد في هذه السياسة.
    pub const fn scheme(&self) -> Option<AuthorityScheme> {
        self.scheme
    }

    /// يعيد المضيف المحقَّق (`DnsName` أو `Ipv4` أو `Ipv6`).
    pub fn host(&self) -> AuthorityHost<'_> {
        self.host.as_borrowed()
    }

    /// يعيد رقم المنفذ الصريح إن ذُكر في المدخل.
    pub const fn explicit_port(&self) -> Option<u16> {
        self.explicit_port
    }

    /// يعيد رقم المنفذ الفعلي (الصريح أو الافتراضي حسب المخطط والسياسة).
    pub const fn effective_port(&self) -> Option<u16> {
        self.effective_port
    }
}

impl OwnedAuthority<HostHeader> {
    /// يحلّل ويملك قيمة ترويسة `Host` في HTTP/1.1 أو HTTP/2.
    pub fn parse(header_value: &str) -> Result<Self, AuthorityError> {
        ValidatedAuthority::<HostHeader>::parse(header_value).map(Self::from_validated)
    }
}

impl OwnedAuthority<HttpsUrl> {
    /// يحلّل ويملك سلطة رابط `https://` كاملًا.
    pub fn parse_url(url: &str) -> Result<Self, AuthorityError> {
        ValidatedAuthority::<HttpsUrl>::parse_url(url).map(Self::from_validated)
    }

    /// يحلّل ويملك قيد سلطة لقائمة سماح `HTTPS`.
    pub fn parse_authority(authority: &str) -> Result<Self, AuthorityError> {
        ValidatedAuthority::<HttpsUrl>::parse_authority(authority).map(Self::from_validated)
    }

    /// يعيد المنفذ الفعلي (`1..=65535`، والافتراضي `443`).
    pub const fn port(&self) -> u16 {
        match self.effective_port {
            Some(p) => p,
            None => AuthorityScheme::Https.default_port(),
        }
    }
}

impl OwnedAuthority<HttpOrigin> {
    /// يحلّل ويملك أصل HTTP/HTTPS مجردًا (`http://host[:port]` أو `https://host[:port]`).
    pub fn parse_origin(origin: &str) -> Result<Self, AuthorityError> {
        ValidatedAuthority::<HttpOrigin>::parse_origin(origin).map(Self::from_validated)
    }

    /// يحلّل ويملك الأصل القياسي المستخلَص من رابط `Referer`.
    pub fn parse_referer(url: &str) -> Result<Self, AuthorityError> {
        ValidatedAuthority::<HttpOrigin>::parse_referer(url).map(Self::from_validated)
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
}
