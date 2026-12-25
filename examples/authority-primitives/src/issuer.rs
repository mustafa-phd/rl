use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::Ipv6Addr;

use crate::authority::ValidatedAuthority;
use crate::host::{AuthorityError, AuthorityHost, AuthorityScheme, ValidatedDnsName};
use crate::policy::HttpsUrl;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CachedHttpsHost {
    /// نطاق بايتات `[start..end]` داخل `raw` لاسم نطاق RFC 1035 محقَّق.
    DnsRange { start: usize, end: usize },
    /// عنوان IPv6 قياسي محلَّل مسبقًا.
    Ipv6(Ipv6Addr),
}

struct ParsedHttpsIssuerMeta {
    host: CachedHttpsHost,
    explicit_port: Option<u16>,
    effective_port: u16,
    path_start: usize,
}

fn validate_https_issuer_parts(raw: &str) -> Result<ParsedHttpsIssuerMeta, AuthorityError> {
    if raw.is_empty() {
        return Err(AuthorityError::EmptyInput);
    }
    if !raw.is_ascii()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return Err(AuthorityError::InvalidCharacters);
    }
    let Some((scheme_str, rest)) = raw.split_once("://") else {
        return Err(AuthorityError::InvalidScheme);
    };
    if !scheme_str.eq_ignore_ascii_case("https") {
        return Err(AuthorityError::InvalidScheme);
    }
    if rest.is_empty() {
        return Err(AuthorityError::InvalidHost);
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(AuthorityError::UnexpectedSuffix);
    }
    let authority_start = scheme_str.len() + "://".len();
    let (authority, path_start) = match rest.find('/') {
        Some(idx) => (&rest[..idx], authority_start + idx),
        None => (rest, raw.len()),
    };
    let validated = ValidatedAuthority::<HttpsUrl>::parse_authority(authority)?;
    let host = match validated.host() {
        AuthorityHost::DnsName(dns) => CachedHttpsHost::DnsRange {
            start: authority_start,
            end: authority_start + dns.len(),
        },
        AuthorityHost::Ipv4(_) => return Err(AuthorityError::InvalidHost),
        AuthorityHost::Ipv6(addr) => CachedHttpsHost::Ipv6(addr),
    };
    Ok(ParsedHttpsIssuerMeta {
        host,
        explicit_port: validated.explicit_port(),
        effective_port: validated.port(),
        path_start,
    })
}

/// معرّف مُصدِر `OAuth 2.0` / `OIDC` مختوم ومحقَّق وفق `RFC 8414` و `RFC 9207`.
///
/// يفرض:
/// - مخطط `https://` فقط (يرفض `http://` والمخططات الأخرى).
/// - مضيف RFC 1035 DNS أو عنوان IPv6 صالح مع منفذ صارم اختياري (`1..=65535`).
/// - مسار اختياري مع رفض `userinfo` (`@`)، والاستعلام (`?`)، والجزء (`#`)، والشرطة العكسية (`\`)،
///   والمسافات، والمحارف غير ASCII أو محارف التحكم.
///
/// يخزّن حدود المضيف والمنفذ والمسار المحقَّقة عند الإنشاء لتوفير [`Self::authority`]
/// و[`Self::path`] بزمن `O(1)` دون إعادة تحليل أو احتمالية هلع.
///
/// يستحيل تزوير [`HttpsIssuer`] مباشرة من خارج الحزمة لأن حقوله خاصة:
///
/// ```compile_fail,E0451
/// use authority_primitives::HttpsIssuer;
///
/// // ❌ خطأ ترجمة E0451: الحقول خاصة ولا يمكن إنشاء HttpsIssuer إلا عبر parse أو from_string
/// let _forged = HttpsIssuer {
///     raw: String::from("http://evil.example"),
///     host: todo!(),
///     explicit_port: None,
///     effective_port: 443,
///     path_start: 0,
/// };
/// ```
#[derive(Debug, Clone)]
pub struct HttpsIssuer {
    raw: String,
    host: CachedHttpsHost,
    explicit_port: Option<u16>,
    effective_port: u16,
    path_start: usize,
}

impl PartialEq for HttpsIssuer {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for HttpsIssuer {}

impl Hash for HttpsIssuer {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl HttpsIssuer {
    /// يتحقق من صلاحية سلسلة كمُصدِر `RFC 8414` / `RFC 9207` دون أي تخصيص على الكومة.
    pub fn validate_str(raw: &str) -> Result<(), AuthorityError> {
        validate_https_issuer_parts(raw).map(|_| ())
    }

    /// يحلّل معرّف مُصدِر `https://` وفق `RFC 8414` و `RFC 9207` ويملكه مع تخزين حدود السلطة والمسار.
    pub fn parse(raw: &str) -> Result<Self, AuthorityError> {
        let meta = validate_https_issuer_parts(raw)?;
        Ok(Self {
            raw: raw.to_owned(),
            host: meta.host,
            explicit_port: meta.explicit_port,
            effective_port: meta.effective_port,
            path_start: meta.path_start,
        })
    }

    /// يتحقق من `String` مملوكة ويغلّفها في [`HttpsIssuer`] دون تخصيص إضافي.
    pub fn from_string(raw: String) -> Result<Self, AuthorityError> {
        let meta = validate_https_issuer_parts(&raw)?;
        Ok(Self {
            raw,
            host: meta.host,
            explicit_port: meta.explicit_port,
            effective_port: meta.effective_port,
            path_start: meta.path_start,
        })
    }

    /// يعيد التمثيل النصي الحرفي للمصدِر.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// يستهلك [`HttpsIssuer`] ويعيد السلسلة المملوكة دون تخصيص إضافي.
    pub fn into_string(self) -> String {
        self.raw
    }

    /// يعيد السلطة المحقَّقة (`host` والمنفذ الفعلي) بصفر نسخ وبزمن `O(1)` من الحدود المخزَّنة مسبقًا.
    pub fn authority(&self) -> ValidatedAuthority<'_, HttpsUrl> {
        let host = match self.host {
            CachedHttpsHost::DnsRange { start, end } => {
                AuthorityHost::DnsName(ValidatedDnsName::new_unchecked(&self.raw[start..end]))
            }
            CachedHttpsHost::Ipv6(addr) => AuthorityHost::Ipv6(addr),
        };
        ValidatedAuthority::from_parts(
            Some(AuthorityScheme::Https),
            host,
            self.explicit_port,
            Some(self.effective_port),
        )
    }

    /// يعيد المسار الاختياري (أو `""` إن لم يوجد مسار) بزمن `O(1)`.
    pub fn path(&self) -> &str {
        &self.raw[self.path_start..]
    }

    /// يتحقق من صلاحية المرشَّح وفق `RFC 8414` دون تخصيص ثم يطابقه حرفيًا وفق `RFC 9207`.
    pub fn matches_str(&self, candidate: &str) -> Result<bool, AuthorityError> {
        Self::validate_str(candidate)?;
        Ok(self.raw == candidate)
    }
}

impl fmt::Display for HttpsIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}
