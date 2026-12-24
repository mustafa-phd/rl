#![forbid(unsafe_code)]

//! بدائيات التحقق الصفري النسخ من المضيفين والسلطات (`Authority`) عبر سياسات مختومة (`Sealed Policies`).
//!
//! تجمع هذه الحزمة الخالية من التبعيات الخارجية (`#![forbid(unsafe_code)]`، Rust 2024)
//! المحلّل القياسي الوحيد لعناوين المضيفين والمنافذ ومخططات HTTP/HTTPS عبر حدود الأمان:
//! - [`AuthorityHost`]: تمثيل صفري النسخ لاسم نطاق RFC 1035 (`DnsName`) أو عنوان `IPv6` قياسي (`Ipv6`)
//!   مع مساواة قياسية (`PartialEq`: غير حساسة لحالة أحرف ASCII لأسماء النطاقات، ومساواة `Ipv6Addr` القياسية لـ IPv6).
//! - [`AuthorityPolicy`]: سمة سياسة مختومة (`Sealed Trait`) للسياسات الثلاث:
//!   [`HostHeader`] (ترويسة `Host` في HTTP/1.1 و HTTP/2)، [`HttpsUrl`] (روابط `https://` لـ JWT `jku`/`x5u`
//!   وإعادة التوجيه الآمنة)، و [`HttpOrigin`] (ترويسات `Origin` و `Referer` و `CORS`).
//! - [`ValidatedAuthority`]: سلطة محقَّقة ومقيَّدة بالسياسة مع فحص صارم للمنافذ (`1..=65535`)
//!   ومنافذ افتراضية فعلية (`443` لـ `https` و `80` لـ `http`) دون أي تخصيص على الكومة.
//! - [`OwnedAuthority`]: النسخة المملوكة المختومة من [`ValidatedAuthority`] للتخزين الآمن طويل الأمد داخل
//!   مدقّقات مثل `WebAuthnVerifier` وسياسات `CORS`.
//! - [`CorsAllowOrigin`]: تمثيل محقَّق لقيمة `Access-Control-Allow-Origin` (`Wildcard` أو `Exact(OwnedAuthority<HttpOrigin>)`)
//!   مع منع البدل `*` عند تفعيل بيانات الاعتماد ورفض `"null"` و`javascript:` وحقن CRLF والقوائم متعددة الأصول.
//! - [`HttpsIssuer`]: معرّف مُصدِر `OAuth 2.0`/`OIDC` مختوم ومحقَّق وفق `RFC 8414` و`RFC 9207`
//!   (`https://` مع مضيف RFC 1035 أو IPv6 ومنفذ صارم اختياري ومسار اختياري دون `userinfo` أو استعلام أو جزء).

use std::error::Error;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// الطول الأقصى المسموح به لاسم نطاق RFC 1035 بالبايتات.
pub const MAX_DNS_NAME_LEN: usize = 253;

/// الطول الأقصى المسموح به لكل تسمية (`label`) في اسم نطاق RFC 1035 بالبايتات.
pub const MAX_DNS_LABEL_LEN: usize = 63;

/// أخطاء تحليل والتحقق من المضيفين والسلطات والمنافذ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityError {
    /// المدخل فارغ.
    EmptyInput,
    /// يحتوي المدخل على محارف تحكم أو مسافات أو محارف غير مسموح بها (مثل `@` أو `\`).
    InvalidCharacters,
    /// مخطط الرابط غير مدعوم أو غير صالح للسياسة المطلوبة.
    InvalidScheme,
    /// المضيف مفقود أو غير صالح هيكليًا.
    InvalidHost,
    /// تسمية DNS مخالفة لـ RFC 1035 (فارغة، أطول من 63 بايت، تتجاوز 253 بايت إجمالًا، أو تبدأ/تنتهي بـ `-`).
    InvalidDnsLabel,
    /// عنوان IPv6 داخل الأقواس المربعة غير صالح أو ناقص الإغلاق.
    InvalidIpv6Literal,
    /// وُجد قوس مربع شارد (`[` أو `]`) خارج عنوان IPv6 سليم.
    StrayBracket,
    /// رقم المنفذ خارج النطاق `1..=65535` أو يحتوي على أصفار بادئة أو إشارات أو محارف غير رقمية.
    InvalidPort,
    /// وُجد مسار أو استعلام أو جزء لاحق في سياق يتطلب أصلًا أو ترويسة مجردة.
    UnexpectedSuffix,
    /// استخدام البدل `*` في `Access-Control-Allow-Origin` مع تفعيل بيانات الاعتماد (`allow_credentials == true`).
    WildcardWithCredentials,
}

impl fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => f.write_str("المدخل فارغ"),
            Self::InvalidCharacters => f.write_str("يحتوي المدخل على محارف غير مسموح بها"),
            Self::InvalidScheme => f.write_str("مخطط الرابط غير مسموح به لهذه السياسة"),
            Self::InvalidHost => f.write_str("صيغة المضيف غير صالحة"),
            Self::InvalidDnsLabel => f.write_str("تسمية DNS مخالفة لقواعد RFC 1035"),
            Self::InvalidIpv6Literal => f.write_str("عنوان IPv6 المحصور بأقواس مربعة غير صالح"),
            Self::StrayBracket => f.write_str("وُجد قوس مربع شارد في المضيف أو السلطة"),
            Self::InvalidPort => f.write_str("رقم المنفذ غير صالح أو خارج النطاق 1..=65535"),
            Self::UnexpectedSuffix => f.write_str("وُجد لاحق غير مسموح به بعد السلطة"),
            Self::WildcardWithCredentials => {
                f.write_str("البدل '*' في Access-Control-Allow-Origin ممنوع مع بيانات الاعتماد")
            }
        }
    }
}

impl Error for AuthorityError {}

/// مخطط البروتوكول المقبول في سياسات الأصول والروابط.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorityScheme {
    /// مخطط `http://` بالمنفذ الافتراضي `80`.
    Http,
    /// مخطط `https://` بالمنفذ الافتراضي `443`.
    Https,
}

impl AuthorityScheme {
    /// يعيد المنفذ الافتراضي القياسي للمخطط (`80` لـ `http` و `443` لـ `https`).
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }

    /// يعيد اسم المخطط بأحرف صغيرة (`"http"` أو `"https"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

impl fmt::Display for AuthorityScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// مضيف محقَّق بصفر نسخ: إما اسم نطاق RFC 1035 أو عنوان `IPv6` قياسي.
///
/// تطبق [`PartialEq`] مقارنة قياسية:
/// - أسماء النطاقات (`DnsName`) تُقارن دون حساسية لحالة أحرف ASCII.
/// - عناوين `IPv6` تُقارن بقيمتها القياسية (`Ipv6Addr`)، بحيث يطابق `[2001:db8::01]` عنوان `[2001:db8::1]`.
#[derive(Debug, Clone, Copy, Eq)]
pub enum AuthorityHost<'a> {
    /// اسم نطاق محقَّق وفق قواعد RFC 1035/1123 (مع رفض صيغ IPv4 الرقمية في التسمية اليمنى).
    DnsName(&'a str),
    /// عنوان IPv6 قياسي محلَّل من صيغة RFC 3986 المحصورة بأقواس مربعة.
    Ipv6(Ipv6Addr),
}

impl PartialEq for AuthorityHost<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::DnsName(a), Self::DnsName(b)) => a.eq_ignore_ascii_case(b),
            (Self::Ipv6(a), Self::Ipv6(b)) => a == b,
            _ => false,
        }
    }
}

impl Hash for AuthorityHost<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::DnsName(name) => {
                0u8.hash(state);
                for b in name.bytes() {
                    b.to_ascii_lowercase().hash(state);
                }
            }
            Self::Ipv6(addr) => {
                1u8.hash(state);
                addr.hash(state);
            }
        }
    }
}

impl fmt::Display for AuthorityHost<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DnsName(name) => f.write_str(name),
            Self::Ipv6(addr) => write!(f, "[{addr}]"),
        }
    }
}

impl<'a> AuthorityHost<'a> {
    /// يحلّل مضيفًا مجردًا دون منفذ (`"auth.example.com"` أو `"[2001:db8::1]"`).
    ///
    /// يرفض المنافذ المضمّنة، و `@`، والأقواس المربعة الشاردة، وأسماء النطاقات المخالفة لـ RFC 1035.
    pub fn parse_bare(input: &'a str) -> Result<Self, AuthorityError> {
        if input.is_empty() {
            return Err(AuthorityError::EmptyInput);
        }
        if !input.is_ascii()
            || input.bytes().any(|b| {
                b.is_ascii_control()
                    || b.is_ascii_whitespace()
                    || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
            })
        {
            return Err(AuthorityError::InvalidCharacters);
        }
        if let Some(after_open) = input.strip_prefix('[') {
            let Some((addr_str, rest)) = after_open.split_once(']') else {
                return Err(AuthorityError::InvalidIpv6Literal);
            };
            if !rest.is_empty() {
                return Err(if rest.starts_with(':') {
                    AuthorityError::UnexpectedSuffix
                } else if rest.contains('[') || rest.contains(']') {
                    AuthorityError::StrayBracket
                } else {
                    AuthorityError::InvalidIpv6Literal
                });
            }
            let ipv6 =
                Ipv6Addr::from_str(addr_str).map_err(|_| AuthorityError::InvalidIpv6Literal)?;
            return Ok(Self::Ipv6(ipv6));
        }
        if input.contains('[') || input.contains(']') {
            return Err(AuthorityError::StrayBracket);
        }
        if input.contains(':') {
            return Err(AuthorityError::UnexpectedSuffix);
        }
        validate_dns_name(input)?;
        Ok(Self::DnsName(input))
    }
}

/// يحلّل رقم منفذ TCP/HTTP صارم (`1..=65535`) دون أصفار بادئة أو إشارات أو محارف غير رقمية.
pub fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    (port > 0).then_some(port)
}

/// يتحقق من صلاحية اسم نطاق وفق قواعد RFC 1035:
/// - طول إجمالي بين `1` و `253` بايت.
/// - كل تسمية بين `1` و `63` بايت من أحرف ASCII الأبجدية الرقمية أو `-` دون بدء أو انتهاء بـ `-`.
/// - لا توجد تسميات فارغة (لا `.` بادئة أو لاحقة ولا `..`) ولا أقواس مربعة شاردة.
pub fn is_valid_dns_name(host: &str) -> bool {
    validate_dns_name(host).is_ok()
}

fn validate_dns_name(host: &str) -> Result<(), AuthorityError> {
    if host.is_empty() {
        return Err(AuthorityError::InvalidHost);
    }
    if host.contains('[') || host.contains(']') {
        return Err(AuthorityError::StrayBracket);
    }
    if host.len() > MAX_DNS_NAME_LEN
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(AuthorityError::InvalidDnsLabel);
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > MAX_DNS_LABEL_LEN
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(AuthorityError::InvalidDnsLabel);
        }
        last_label = label;
    }
    let is_all_digits = last_label.bytes().all(|b| b.is_ascii_digit());
    let is_hex_literal = last_label
        .strip_prefix("0x")
        .or_else(|| last_label.strip_prefix("0X"))
        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if is_all_digits || is_hex_literal {
        return Err(AuthorityError::InvalidDnsLabel);
    }
    Ok(())
}

fn parse_authority_host_and_port(
    authority: &str,
    allow_canonical_ipv4: bool,
) -> Result<(AuthorityHost<'_>, Option<u16>), AuthorityError> {
    if authority.is_empty() {
        return Err(AuthorityError::EmptyInput);
    }
    if !authority.is_ascii()
        || authority.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
        })
    {
        return Err(AuthorityError::InvalidCharacters);
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((addr_str, rest)) = after_open.split_once(']') else {
            return Err(AuthorityError::InvalidIpv6Literal);
        };
        let ipv6 = Ipv6Addr::from_str(addr_str).map_err(|_| AuthorityError::InvalidIpv6Literal)?;
        if rest.is_empty() {
            return Ok((AuthorityHost::Ipv6(ipv6), None));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(if rest.contains('[') || rest.contains(']') {
                AuthorityError::StrayBracket
            } else {
                AuthorityError::InvalidIpv6Literal
            });
        };
        if port_str.contains('[') || port_str.contains(']') {
            return Err(AuthorityError::StrayBracket);
        }
        let port = parse_strict_port(port_str).ok_or(AuthorityError::InvalidPort)?;
        return Ok((AuthorityHost::Ipv6(ipv6), Some(port)));
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(AuthorityError::StrayBracket);
    }

    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() {
            return Err(AuthorityError::InvalidHost);
        }
        let port = parse_strict_port(port_str).ok_or(AuthorityError::InvalidPort)?;
        if !(allow_canonical_ipv4 && Ipv4Addr::from_str(host).is_ok()) {
            validate_dns_name(host)?;
        }
        Ok((AuthorityHost::DnsName(host), Some(port)))
    } else {
        if !(allow_canonical_ipv4 && Ipv4Addr::from_str(authority).is_ok()) {
            validate_dns_name(authority)?;
        }
        Ok((AuthorityHost::DnsName(authority), None))
    }
}

mod sealed {
    pub trait Sealed {}
}

/// سمة سياسة مختومة (`Sealed Trait`) تحدّد السياق الأمني الذي حُلّلت ضمنه [`ValidatedAuthority`].
///
/// لا يمكن تنفيذ هذه السمة خارج حزمة `authority-primitives`:
///
/// ```compile_fail,E0277
/// use authority_primitives::AuthorityPolicy;
///
/// struct CustomPolicy;
/// // ❌ خطأ ترجمة E0277: AuthorityPolicy سمة مختومة لا يمكن تنفيذها خارج الحزمة
/// impl AuthorityPolicy for CustomPolicy {
///     const POLICY_NAME: &'static str = "custom";
/// }
/// ```
pub trait AuthorityPolicy: sealed::Sealed {
    /// اسم وصفي للسياسة للاستخدام في التشخيص و `Debug`.
    const POLICY_NAME: &'static str;
}

/// سياسة ترويسة `Host` في HTTP/1.1 و HTTP/2 (`RFC 9110` `uri-host [ ":" port ]`).
///
/// ```compile_fail,E0423
/// use authority_primitives::HostHeader;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه خارجيًا
/// let _forged = HostHeader(());
/// ```
pub struct HostHeader(());

impl sealed::Sealed for HostHeader {}
impl AuthorityPolicy for HostHeader {
    const POLICY_NAME: &'static str = "HostHeader";
}

/// سياسة روابط `https://` وسلطات قوائم السماح الآمنة (المنفذ الفعلي الافتراضي `443`).
///
/// ```compile_fail,E0423
/// use authority_primitives::HttpsUrl;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه خارجيًا
/// let _forged = HttpsUrl(());
/// ```
pub struct HttpsUrl(());

impl sealed::Sealed for HttpsUrl {}
impl AuthorityPolicy for HttpsUrl {
    const POLICY_NAME: &'static str = "HttpsUrl";
}

/// سياسة أصول HTTP/HTTPS لترويسات `Origin` و `Referer` و `CORS` (المنفذ الافتراضي `443` لـ `https` و `80` لـ `http`).
///
/// ```compile_fail,E0423
/// use authority_primitives::HttpOrigin;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه خارجيًا
/// let _forged = HttpOrigin(());
/// ```
pub struct HttpOrigin(());

impl sealed::Sealed for HttpOrigin {}
impl AuthorityPolicy for HttpOrigin {
    const POLICY_NAME: &'static str = "HttpOrigin";
}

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
///     host: AuthorityHost::DnsName("evil.example"),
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
        Ok(Self {
            scheme: None,
            host,
            explicit_port,
            effective_port: explicit_port,
            _policy: PhantomData,
        })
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
        Ok(Self {
            scheme: Some(AuthorityScheme::Https),
            host,
            explicit_port,
            effective_port: Some(effective),
            _policy: PhantomData,
        })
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
            Self {
                scheme: Some(scheme),
                host,
                explicit_port,
                effective_port: Some(effective),
                _policy: PhantomData,
            },
            remainder,
        ))
    }
}

#[derive(Debug, Clone, Eq)]
enum OwnedAuthorityHost {
    DnsName(String),
    Ipv6(Ipv6Addr),
}

impl OwnedAuthorityHost {
    fn as_borrowed(&self) -> AuthorityHost<'_> {
        match self {
            Self::DnsName(name) => AuthorityHost::DnsName(name.as_str()),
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
    fn from_validated(value: ValidatedAuthority<'_, P>) -> Self {
        let host = match value.host {
            AuthorityHost::DnsName(name) => OwnedAuthorityHost::DnsName(name.to_ascii_lowercase()),
            AuthorityHost::Ipv6(addr) => OwnedAuthorityHost::Ipv6(addr),
        };
        Self {
            scheme: value.scheme,
            host,
            explicit_port: value.explicit_port,
            effective_port: value.effective_port,
            _policy: PhantomData,
        }
    }

    /// يعيد عرضًا صفري النسخ [`ValidatedAuthority<'_, P>`] للمقارنة السريعة دون تخصيص.
    pub fn as_validated(&self) -> ValidatedAuthority<'_, P> {
        ValidatedAuthority {
            scheme: self.scheme,
            host: self.host.as_borrowed(),
            explicit_port: self.explicit_port,
            effective_port: self.effective_port,
            _policy: PhantomData,
        }
    }

    /// يعيد مخطط البروتوكول إن وُجد في هذه السياسة.
    pub const fn scheme(&self) -> Option<AuthorityScheme> {
        self.scheme
    }

    /// يعيد المضيف المحقَّق (`DnsName` أو `Ipv6`).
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
    /// البدل العام `*` (مسموح به فقط عند تعطيل `allow_credentials`).
    Wildcard,
    /// أصل HTTP/HTTPS مجرد ومحقَّق (`http://host[:port]` أو `https://host[:port]`).
    Exact(OwnedAuthority<HttpOrigin>),
}

impl CorsAllowOrigin {
    /// يتحقق من قيمة `Access-Control-Allow-Origin` بصفر تخصيص على الكومة:
    /// يعيد `Ok(None)` للبدل `*` (عند `allow_credentials == false`) أو `Ok(Some(ValidatedAuthority<HttpOrigin>))`
    /// لأصل HTTP/HTTPS مجرد وصالح، ويرفض البدل `*` مع `allow_credentials == true` والسلاسل الفارغة و`"null"`
    /// و`javascript:` ومحارف التحكم والمسافات والمسارات والقوائم متعددة الأصول.
    pub fn validate_with_credentials(
        raw: &str,
        allow_credentials: bool,
    ) -> Result<Option<ValidatedAuthority<'_, HttpOrigin>>, AuthorityError> {
        if raw.chars().any(char::is_control) {
            return Err(AuthorityError::InvalidCharacters);
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AuthorityError::EmptyInput);
        }
        if allow_credentials && trimmed == "*" {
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
        Self::parse_with_credentials(raw, false)
    }

    /// يحلّل قيمة `Access-Control-Allow-Origin` مع فرض منع البدل `*` عند `allow_credentials == true`.
    pub fn parse_with_credentials(
        raw: &str,
        allow_credentials: bool,
    ) -> Result<Self, AuthorityError> {
        match Self::validate_with_credentials(raw, allow_credentials)? {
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

fn validate_https_issuer_parts(raw: &str) -> Result<(&str, &str), AuthorityError> {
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
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    ValidatedAuthority::<HttpsUrl>::parse_authority(authority)?;
    Ok((authority, path))
}

/// معرّف مُصدِر `OAuth 2.0` / `OIDC` مختوم ومحقَّق وفق `RFC 8414` و `RFC 9207`.
///
/// يفرض:
/// - مخطط `https://` فقط (يرفض `http://` والمخططات الأخرى).
/// - مضيف RFC 1035 DNS أو عنوان IPv6 صالح مع منفذ صارم اختياري (`1..=65535`).
/// - مسار اختياري مع رفض `userinfo` (`@`)، والاستعلام (`?`)، والجزء (`#`)، والشرطة العكسية (`\`)،
///   والمسافات، والمحارف غير ASCII أو محارف التحكم.
///
/// يستحيل تزوير [`HttpsIssuer`] مباشرة من خارج الحزمة لأن حقله خاص:
///
/// ```compile_fail,E0451
/// use authority_primitives::HttpsIssuer;
///
/// // ❌ خطأ ترجمة E0451: الحقل raw خاص ولا يمكن إنشاء HttpsIssuer إلا عبر parse أو from_string
/// let _forged = HttpsIssuer {
///     raw: String::from("http://evil.example"),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpsIssuer {
    raw: String,
}

impl HttpsIssuer {
    /// يتحقق من صلاحية سلسلة كمُصدِر `RFC 8414` / `RFC 9207` دون أي تخصيص على الكومة.
    pub fn validate_str(raw: &str) -> Result<(), AuthorityError> {
        validate_https_issuer_parts(raw).map(|_| ())
    }

    /// يحلّل معرّف مُصدِر `https://` وفق `RFC 8414` و `RFC 9207` ويملكه.
    pub fn parse(raw: &str) -> Result<Self, AuthorityError> {
        validate_https_issuer_parts(raw)?;
        Ok(Self {
            raw: raw.to_owned(),
        })
    }

    /// يتحقق من `String` مملوكة ويغلّفها في [`HttpsIssuer`] دون تخصيص إضافي.
    pub fn from_string(raw: String) -> Result<Self, AuthorityError> {
        validate_https_issuer_parts(&raw)?;
        Ok(Self { raw })
    }

    /// يعيد التمثيل النصي الحرفي للمصدِر.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// يستهلك [`HttpsIssuer`] ويعيد السلسلة المملوكة دون تخصيص إضافي.
    pub fn into_string(self) -> String {
        self.raw
    }

    /// يعيد السلطة المحقَّقة (`host` والمنفذ الفعلي) بصفر نسخ.
    pub fn authority(&self) -> ValidatedAuthority<'_, HttpsUrl> {
        let rest = self
            .raw
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(&self.raw);
        let authority = rest.split('/').next().unwrap_or(rest);
        ValidatedAuthority::<HttpsUrl>::parse_authority(authority)
            .expect("HttpsIssuer invariant guarantees a valid HTTPS authority")
    }

    /// يعيد المسار الاختياري (أو `""` إن لم يوجد مسار).
    pub fn path(&self) -> &str {
        let rest = self.raw.split_once("://").map(|(_, r)| r).unwrap_or("");
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "",
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_ipv6_and_case_insensitive_dns_equality() {
        let a = AuthorityHost::parse_bare("[2001:db8::01]").unwrap();
        let b = AuthorityHost::parse_bare("[2001:0DB8:0000:0000:0000:0000:0000:0001]").unwrap();
        let c = AuthorityHost::parse_bare("[2001:db8::1]").unwrap();
        assert_eq!(a, b);
        assert_eq!(b, c);

        let dns_a = AuthorityHost::parse_bare("Auth.Example.COM").unwrap();
        let dns_b = AuthorityHost::parse_bare("auth.example.com").unwrap();
        assert_eq!(dns_a, dns_b);
        assert_ne!(a, dns_a);
    }

    #[test]
    fn rfc1035_dns_label_and_length_boundaries() {
        let label_63 = "a".repeat(63);
        let label_64 = "a".repeat(64);
        assert!(is_valid_dns_name(&label_63));
        assert!(!is_valid_dns_name(&label_64));

        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes (valid)
        let name_253 = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(61));
        assert_eq!(name_253.len(), 253);
        assert!(is_valid_dns_name(&name_253));

        // 254 bytes (invalid)
        let name_254 = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(62));
        assert_eq!(name_254.len(), 254);
        assert!(!is_valid_dns_name(&name_254));

        for invalid in [
            "",
            ".example.com",
            "example.com.",
            "a..example.com",
            "-leading.example.com",
            "trailing-.example.com",
            "bad_char.example.com",
            "bad[1].example.com",
            "bad.example.com]",
            "bad label.example.com",
        ] {
            assert!(
                !is_valid_dns_name(invalid),
                "expected invalid DNS name to fail: {invalid:?}"
            );
        }
    }

    #[test]
    fn strict_port_validation() {
        assert_eq!(parse_strict_port("1"), Some(1));
        assert_eq!(parse_strict_port("80"), Some(80));
        assert_eq!(parse_strict_port("443"), Some(443));
        assert_eq!(parse_strict_port("65535"), Some(65535));

        for invalid in [
            "", "0", "00", "080", "0443", "+443", "-1", "65536", "99999", "443a", " 443",
        ] {
            assert_eq!(parse_strict_port(invalid), None, "port={invalid:?}");
        }
    }

    #[test]
    fn host_header_policy_validates_and_rejects_stray_brackets_and_bad_labels() {
        let ok_dns = ValidatedAuthority::<HostHeader>::parse("App.Example.com:8443").unwrap();
        assert_eq!(ok_dns.host(), AuthorityHost::DnsName("app.example.com"));
        assert_eq!(ok_dns.explicit_port(), Some(8443));
        assert_eq!(ok_dns.effective_port(), Some(8443));
        assert_eq!(ok_dns.scheme(), None);

        let ok_ipv6 = ValidatedAuthority::<HostHeader>::parse("[2001:db8::01]").unwrap();
        let ok_ipv6_canon = ValidatedAuthority::<HostHeader>::parse("[2001:db8::1]").unwrap();
        assert_eq!(ok_ipv6, ok_ipv6_canon);
        assert_eq!(ok_ipv6.effective_port(), None);

        for bad in [
            "",
            "app[1].example.com",
            "app.example.com]",
            "app.example.com:[443]",
            "[2001:db8::1]]",
            "[[2001:db8::1]]",
            "-bad.example.com",
            "bad-.example.com",
            "a..example.com",
            "app.example.com:0443",
            "app.example.com:0",
            "evil@app.example.com",
            "app.example.com/path",
        ] {
            assert!(
                ValidatedAuthority::<HostHeader>::parse(bad).is_err(),
                "expected HostHeader to reject: {bad:?}"
            );
        }
    }

    #[test]
    fn https_url_policy_normalizes_default_port_and_ipv6() {
        let a =
            ValidatedAuthority::<HttpsUrl>::parse_url("https://[2001:db8::01]/jwks.json").unwrap();
        let b = ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]:443").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.port(), 443);

        let c = ValidatedAuthority::<HttpsUrl>::parse_url("https://[2001:db8::1]:8443/jwks.json")
            .unwrap();
        assert_ne!(a, c);
        assert_eq!(c.port(), 8443);

        for bad in [
            "http://example.com/jwks.json",
            "https://-bad.example.com/jwks.json",
            "https://bad-.example.com/jwks.json",
            "https://auth[1].example.com/jwks.json",
            "https://auth.example.com]/jwks.json",
            "https://user@example.com/jwks.json",
            "https://example.com:0443/jwks.json",
        ] {
            assert!(
                ValidatedAuthority::<HttpsUrl>::parse_url(bad).is_err(),
                "expected HttpsUrl to reject: {bad:?}"
            );
        }
    }

    #[test]
    fn http_origin_policy_normalizes_schemes_ports_and_ipv6() {
        let https_a =
            ValidatedAuthority::<HttpOrigin>::parse_origin("https://[2001:db8::01]").unwrap();
        let https_b = ValidatedAuthority::<HttpOrigin>::parse_referer(
            "https://[2001:db8::1]:443/settings?tab=1#top",
        )
        .unwrap();
        assert_eq!(https_a, https_b);
        assert_eq!(https_a.origin_scheme(), AuthorityScheme::Https);
        assert_eq!(https_a.port(), 443);

        let http_a = ValidatedAuthority::<HttpOrigin>::parse_origin("http://[::1]").unwrap();
        let http_b =
            ValidatedAuthority::<HttpOrigin>::parse_origin("http://[0:0:0:0:0:0:0:1]:80").unwrap();
        assert_eq!(http_a, http_b);
        assert_eq!(http_a.origin_scheme(), AuthorityScheme::Http);
        assert_eq!(http_a.port(), 80);

        let https_loopback =
            ValidatedAuthority::<HttpOrigin>::parse_origin("https://[::1]").unwrap();
        assert_ne!(http_a, https_loopback);

        // Bare origin rejects path/query/fragment
        assert_eq!(
            ValidatedAuthority::<HttpOrigin>::parse_origin("https://example.com/"),
            Err(AuthorityError::UnexpectedSuffix)
        );
        // Stray brackets and invalid DNS labels rejected
        for bad in [
            "https://app[1].example.com",
            "https://app.example.com]",
            "https://-bad.example.com",
            "https://bad-.example.com",
            "https://a..example.com",
        ] {
            assert!(
                ValidatedAuthority::<HttpOrigin>::parse_origin(bad).is_err(),
                "expected HttpOrigin::parse_origin to reject: {bad:?}"
            );
            assert!(
                ValidatedAuthority::<HttpOrigin>::parse_referer(bad).is_err(),
                "expected HttpOrigin::parse_referer to reject: {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_numeric_ipv4_dns_forms_and_preserves_numeric_subdomains() {
        // Non-canonical numeric IPv4 forms (decimal, hex, octal, shortened) are rejected everywhere
        for numeric_ipv4 in [
            "2130706433",
            "0x7f000001",
            "0X7F000001",
            "0177.0.0.1",
            "017700000001",
            "127.1",
            "0x7f.0x00.0x00.0x01",
            "127.0.0.01",
        ] {
            assert!(
                !is_valid_dns_name(numeric_ipv4),
                "numeric IPv4 form must not parse as DNS name: {numeric_ipv4:?}"
            );
            assert_eq!(
                ValidatedAuthority::<HostHeader>::parse(numeric_ipv4),
                Err(AuthorityError::InvalidDnsLabel),
                "HostHeader must reject non-canonical numeric IPv4 form: {numeric_ipv4:?}"
            );
            assert_eq!(
                ValidatedAuthority::<HttpsUrl>::parse_url(&format!("https://{numeric_ipv4}/jwks")),
                Err(AuthorityError::InvalidDnsLabel),
                "HttpsUrl must reject numeric IPv4 form: {numeric_ipv4:?}"
            );
        }

        // Canonical dotted-quad IPv4 is not a DNS name (and rejected in HttpsUrl),
        // while still accepted as RFC 9110 Host header (`uri-host`).
        assert!(!is_valid_dns_name("127.0.0.1"));
        assert_eq!(
            ValidatedAuthority::<HttpsUrl>::parse_url("https://127.0.0.1/jwks"),
            Err(AuthorityError::InvalidDnsLabel)
        );
        assert!(ValidatedAuthority::<HostHeader>::parse("127.0.0.1:8080").is_ok());

        // Numeric non-final labels remain valid DNS names
        for valid_dns in ["123.example.com", "10.0.example.com", "0x1.example.com"] {
            assert!(
                is_valid_dns_name(valid_dns),
                "expected valid DNS name with numeric subdomain: {valid_dns:?}"
            );
            assert!(ValidatedAuthority::<HostHeader>::parse(valid_dns).is_ok());
        }
    }

    #[test]
    fn case_insensitive_schemes_and_at_sign_in_non_authority_segments() {
        let lower = ValidatedAuthority::<HttpsUrl>::parse_url("https://example.com/@alice/profile")
            .unwrap();
        let upper = ValidatedAuthority::<HttpsUrl>::parse_url("HTTPS://Example.COM/@alice/profile")
            .unwrap();
        let mixed = ValidatedAuthority::<HttpsUrl>::parse_url(
            "HtTpS://example.com/search?email=a@b.com#@top",
        )
        .unwrap();
        assert_eq!(lower, upper);
        assert_eq!(lower, mixed);
        assert_eq!(upper.port(), 443);

        // `@` inside authority remains rejected as user-info smuggling
        for bad in [
            "HTTPS://user@example.com/profile",
            "https://example.com@evil.com/profile",
        ] {
            assert_eq!(
                ValidatedAuthority::<HttpsUrl>::parse_url(bad),
                Err(AuthorityError::InvalidCharacters),
                "expected @ in authority to be rejected: {bad:?}"
            );
        }

        // Case-insensitive HTTP and HTTPS schemes in HttpOrigin
        let orig_https =
            ValidatedAuthority::<HttpOrigin>::parse_origin("HTTPS://Example.COM").unwrap();
        let ref_https =
            ValidatedAuthority::<HttpOrigin>::parse_referer("HtTpS://example.com:443/@alice?k=v@x")
                .unwrap();
        assert_eq!(orig_https, ref_https);
        assert_eq!(orig_https.origin_scheme(), AuthorityScheme::Https);

        let orig_http =
            ValidatedAuthority::<HttpOrigin>::parse_origin("HTTP://example.com").unwrap();
        let ref_http =
            ValidatedAuthority::<HttpOrigin>::parse_referer("HtTp://EXAMPLE.COM:80/path").unwrap();
        assert_eq!(orig_http, ref_http);
        assert_eq!(orig_http.origin_scheme(), AuthorityScheme::Http);
    }

    #[test]
    fn owned_authority_preserves_canonical_equality_and_policy_semantics() {
        let owned = OwnedAuthority::<HttpOrigin>::parse_origin("HTTPS://Auth.Example.COM").unwrap();
        let borrowed_default_port =
            ValidatedAuthority::<HttpOrigin>::parse_origin("https://auth.example.com:443").unwrap();
        assert_eq!(owned, borrowed_default_port);
        assert_eq!(borrowed_default_port, owned);
        assert_eq!(owned.as_validated(), borrowed_default_port);
        assert_eq!(owned.origin_scheme(), AuthorityScheme::Https);
        assert_eq!(owned.port(), 443);
        assert_eq!(owned.to_string(), "https://auth.example.com");

        let ipv6_a = OwnedAuthority::<HttpOrigin>::parse_origin("https://[2001:db8::01]").unwrap();
        let ipv6_b =
            OwnedAuthority::<HttpOrigin>::parse_origin("https://[2001:db8::1]:443").unwrap();
        assert_eq!(ipv6_a, ipv6_b);

        let diff_port =
            OwnedAuthority::<HttpOrigin>::parse_origin("https://auth.example.com:8443").unwrap();
        assert_ne!(owned, diff_port);
        assert_eq!(diff_port.to_string(), "https://auth.example.com:8443");

        let host = OwnedAuthority::<HostHeader>::parse("App.Example.COM:8080").unwrap();
        assert_eq!(host.scheme(), None);
        assert_eq!(host.explicit_port(), Some(8080));
        assert_eq!(host.to_string(), "app.example.com:8080");

        let https =
            OwnedAuthority::<HttpsUrl>::parse_url("https://jwks.example.com/keys.json").unwrap();
        assert_eq!(https.port(), 443);
        assert_eq!(https.to_string(), "https://jwks.example.com");
    }

    #[test]
    fn cors_allow_origin_enforces_wildcard_credentials_and_origin_syntax() {
        assert_eq!(
            CorsAllowOrigin::parse_with_credentials("*", false),
            Ok(CorsAllowOrigin::Wildcard)
        );
        assert!(CorsAllowOrigin::Wildcard.is_wildcard());
        assert_eq!(CorsAllowOrigin::Wildcard.as_exact(), None);
        assert_eq!(CorsAllowOrigin::Wildcard.to_string(), "*");

        assert_eq!(
            CorsAllowOrigin::parse_with_credentials("*", true),
            Err(AuthorityError::WildcardWithCredentials)
        );
        assert_eq!(
            CorsAllowOrigin::parse_with_credentials(" * ", true),
            Err(AuthorityError::WildcardWithCredentials)
        );
        assert_eq!(
            CorsAllowOrigin::parse_with_credentials(" * ", false),
            Err(AuthorityError::InvalidCharacters)
        );

        let exact =
            CorsAllowOrigin::parse_with_credentials("https://app.example.com:8443", true).unwrap();
        assert!(!exact.is_wildcard());
        assert_eq!(exact.as_exact().unwrap().port(), 8443);
        assert_eq!(exact.to_string(), "https://app.example.com:8443");

        for bad in [
            "",
            "   ",
            "null",
            "NULL",
            "javascript:alert(1)",
            "https://app.example.com\r\nX-Injected: 1",
            "https://app.example.com\nX-Injected: 1",
            "https://app.example.com/",
            "https://app.example.com/path",
            "https://a.example.com, https://b.example.com",
            "https://a.example.com,https://b.example.com",
            "https://user@app.example.com",
            "ftp://app.example.com",
        ] {
            assert!(
                CorsAllowOrigin::parse_with_credentials(bad, false).is_err(),
                "expected CorsAllowOrigin to reject (creds=false): {bad:?}"
            );
            assert!(
                CorsAllowOrigin::parse_with_credentials(bad, true).is_err(),
                "expected CorsAllowOrigin to reject (creds=true): {bad:?}"
            );
        }
    }

    #[test]
    fn https_issuer_enforces_rfc8414_and_rfc9207_rules() {
        let root = HttpsIssuer::parse("https://idp.example.com").unwrap();
        assert_eq!(root.as_str(), "https://idp.example.com");
        assert_eq!(root.path(), "");
        assert_eq!(root.authority().port(), 443);
        assert_eq!(root.matches_str("https://idp.example.com"), Ok(true));
        // RFC 9207 exact string comparison: trailing slash does not match root
        assert_eq!(root.matches_str("https://idp.example.com/"), Ok(false));

        let tenant = HttpsIssuer::parse("https://idp.example.com:8443/realms/prod").unwrap();
        assert_eq!(tenant.path(), "/realms/prod");
        assert_eq!(tenant.authority().port(), 8443);

        let ipv6 = HttpsIssuer::parse("https://[2001:db8::1]/oauth2").unwrap();
        assert_eq!(ipv6.path(), "/oauth2");
        assert_eq!(ipv6.authority().port(), 443);

        for bad in [
            "",
            "   ",
            "http://idp.example.com",
            "ftp://idp.example.com",
            "idp.example.com",
            "https://",
            "https://user@idp.example.com",
            "https://user:pass@idp.example.com/realms/prod",
            "https://idp.example.com?foo=bar",
            "https://idp.example.com/realms/prod?x=1",
            "https://idp.example.com#frag",
            "https://idp.example.com/realms/prod#frag",
            "https://idp.example.com\\evil",
            "https://idp.example.com/path with space",
            "https://idp.example.com\r\nX-Evil: 1",
            "https://idp.example.com/realms/prod\x00",
            "https://-bad.example.com",
            "https://idp.example.com:0443",
            "https://127.0.0.1",
        ] {
            assert!(
                HttpsIssuer::parse(bad).is_err(),
                "expected HttpsIssuer::parse to reject: {bad:?}"
            );
            assert!(
                HttpsIssuer::validate_str(bad).is_err(),
                "expected HttpsIssuer::validate_str to reject: {bad:?}"
            );
        }
    }
}
