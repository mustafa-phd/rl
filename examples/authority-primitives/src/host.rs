use std::error::Error;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// الطول الأقصى المسموح به لاسم نطاق RFC 1035 بالبايتات.
const MAX_DNS_NAME_LEN: usize = 253;

/// الطول الأقصى المسموح به لكل تسمية (`label`) في اسم نطاق RFC 1035 بالبايتات.
const MAX_DNS_LABEL_LEN: usize = 63;

/// أخطاء تحليل والتحقق من المضيفين والسلطات والمنافذ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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

/// اسم نطاق RFC 1035 محقَّق ومختوم بصفر نسخ.
///
/// حقله الداخلي خاص بحزمة `authority-primitives`، ولا يمكن إنشاؤه من الخارج إلا عبر
/// [`AuthorityHost::parse_bare`] أو بوابات [`crate::ValidatedAuthority`]:
///
/// ```compile_fail,E0423
/// use authority_primitives::{AuthorityHost, ValidatedDnsName};
///
/// // ❌ خطأ ترجمة E0423: الحقل الداخلي لـ ValidatedDnsName خاص ولا يمكن تزويره من &str خام
/// let _forged = AuthorityHost::DnsName(ValidatedDnsName("evil\r\n.example"));
/// ```
///
/// ```compile_fail,E0451
/// use authority_primitives::{AuthorityHost, ValidatedDnsName};
///
/// // ❌ خطأ ترجمة E0451: الحقل 0 خاص ولا يمكن بناؤه هيكليًا من خارج الحزمة
/// let _forged = AuthorityHost::DnsName(ValidatedDnsName { 0: "evil\r\n.example" });
/// ```
#[derive(Debug, Clone, Copy, Eq)]
pub struct ValidatedDnsName<'a>(&'a str);

impl<'a> ValidatedDnsName<'a> {
    pub(crate) const fn new_unchecked(name: &'a str) -> Self {
        Self(name)
    }

    /// يعيد شريحة اسم النطاق المحقَّق بصفر نسخ.
    #[inline]
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

impl std::ops::Deref for ValidatedDnsName<'_> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0
    }
}

impl AsRef<str> for ValidatedDnsName<'_> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.0
    }
}

impl PartialEq for ValidatedDnsName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl PartialEq<str> for ValidatedDnsName<'_> {
    fn eq(&self, other: &str) -> bool {
        self.0.eq_ignore_ascii_case(other)
    }
}

impl PartialEq<&str> for ValidatedDnsName<'_> {
    fn eq(&self, other: &&str) -> bool {
        self.0.eq_ignore_ascii_case(other)
    }
}

impl Hash for ValidatedDnsName<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for b in self.0.bytes() {
            b.to_ascii_lowercase().hash(state);
        }
    }
}

impl fmt::Display for ValidatedDnsName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// مضيف محقَّق بصفر نسخ: إما اسم نطاق RFC 1035 مختوم ([`ValidatedDnsName`]) أو عنوان `IPv4`
/// قياسي (`Ipv4Addr`) أو عنوان `IPv6` قياسي (`Ipv6Addr`).
///
/// تطبق [`PartialEq`] مقارنة قياسية:
/// - أسماء النطاقات (`DnsName`) تُقارن دون حساسية لحالة أحرف ASCII.
/// - عناوين `IPv4` تُقارن بقيمتها القياسية (`Ipv4Addr`).
/// - عناوين `IPv6` تُقارن بقيمتها القياسية (`Ipv6Addr`)، بحيث يطابق `[2001:db8::01]` عنوان `[2001:db8::1]`.
///
/// يستحيل تزوير متغير `AuthorityHost::DnsName` من `&str` خام خارج الحزمة:
///
/// ```compile_fail,E0308
/// use authority_primitives::AuthorityHost;
///
/// // ❌ خطأ ترجمة E0308: يتوقع DnsName نوع ValidatedDnsName المختوم وليس &str خامًا
/// let _forged = AuthorityHost::DnsName("127.0.0.1");
/// ```
#[derive(Debug, Clone, Copy, Eq)]
pub enum AuthorityHost<'a> {
    /// اسم نطاق محقَّق وفق قواعد RFC 1035/1123 (مع رفض صيغ IPv4 الرقمية في التسمية اليمنى).
    DnsName(ValidatedDnsName<'a>),
    /// عنوان IPv4 قياسي رباعي النقاط (`a.b.c.d`) مقبول في سياسة `HostHeader` وفق RFC 9110.
    Ipv4(Ipv4Addr),
    /// عنوان IPv6 قياسي محلَّل من صيغة RFC 3986 المحصورة بأقواس مربعة.
    Ipv6(Ipv6Addr),
}

impl PartialEq for AuthorityHost<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::DnsName(a), Self::DnsName(b)) => a == b,
            (Self::Ipv4(a), Self::Ipv4(b)) => a == b,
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
                name.hash(state);
            }
            Self::Ipv6(addr) => {
                1u8.hash(state);
                addr.hash(state);
            }
            Self::Ipv4(addr) => {
                2u8.hash(state);
                addr.hash(state);
            }
        }
    }
}

impl fmt::Display for AuthorityHost<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DnsName(name) => f.write_str(name.as_str()),
            Self::Ipv4(addr) => write!(f, "{addr}"),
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
        Ok(Self::DnsName(ValidatedDnsName::new_unchecked(input)))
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

pub(crate) fn validate_dns_name(host: &str) -> Result<(), AuthorityError> {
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

pub(crate) fn parse_authority_host_and_port(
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

    let (host_str, port) = if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() {
            return Err(AuthorityError::InvalidHost);
        }
        let port = parse_strict_port(port_str).ok_or(AuthorityError::InvalidPort)?;
        (host, Some(port))
    } else {
        (authority, None)
    };

    if allow_canonical_ipv4 && let Ok(ipv4) = Ipv4Addr::from_str(host_str) {
        return Ok((AuthorityHost::Ipv4(ipv4), port));
    }

    validate_dns_name(host_str)?;
    Ok((
        AuthorityHost::DnsName(ValidatedDnsName::new_unchecked(host_str)),
        port,
    ))
}
