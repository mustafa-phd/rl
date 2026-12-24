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
}
