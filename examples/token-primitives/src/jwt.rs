//! التحقق الموحّد من ترويسات `JWT`/`JWS` وسياساتها (RFC 7515 / RFC 8725 / RFC 9068).
//!
//! تملك هذه الوحدة المحلّل والمدقّق القياسي الوحيد لترويسات `JWT` عبر المستويات 5 و 6 و 9:
//! - رفض `crit: null` و `crit: []` وأي قائمة `crit` غير مدعومة بفشل مغلق (`RFC 7515 §4.1.11`)،
//!   ورفض القيمة الصريحة `null` في الحقول النصية الاختيارية (`typ`، `kid`، `jku`، `x5u`).
//! - تثبيت الخوارزمية عبر [`AlgorithmPolicy`] بفشل مغلق (`AllowList` يرفض القائمة الفارغة،
//!   و `DeferredToKeyEntry` للتأجيل الصريح إلى قيد `JWKS`) مع رفض `alg: none` أولًا دائمًا.
//! - رفض الحقول المجهولة عبر `#[serde(deny_unknown_fields)]` وتثبيت منافذ روابط `jku`/`x5u`
//!   (المنفذ `443` افتراضيًا للمضيفين فقط، ورفض الأصفار البادئة مثل `:000443`).
//! - تطبيع ومقارنة `typ` دون حساسية لحالة الأحرف مع إزالة بادئة `application/` الاختيارية
//!   وفق `RFC 7515 §4.1.9` و `RFC 9068 §§2.1/4`.
//! - فحص أمان محارف `kid` (بما في ذلك رفض `"."`) لمنع اجتياز المسار وحقن الأحرف الخاصة.
//! - توحيد السقف الأقصى لهامش الساعة (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`) وإنتروبيا `state`
//!   (`MIN_OAUTH_STATE_ENTROPY_BITS = 256`).

use crate::base64url_decode;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

/// السقف الأقصى الافتراضي الموحّد لهامش انحراف الساعة في التحقق من `JWT`/`OIDC` (30 ثانية).
pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;

/// الحد الأدنى الموحّد لإنتروبيا معامل `state` في `OAuth 2.0`/`OIDC` (256 بت = 32 بايت).
pub const MIN_OAUTH_STATE_ENTROPY_BITS: usize = 256;

/// محلّل `serde` مخصّص لحقل `crit` يرفض القيمة الصريحة `"crit": null` بفشل مغلق،
/// بينما يحافظ على غياب الحقل كـ `None` عبر `#[serde(default)]` (RFC 7515 §4.1.11).
pub fn deserialize_non_null_crit<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer).map(Some)
}

/// محلّل `serde` مخصّص لحقول الترويسة النصية الاختيارية (`typ`، `kid`، `jku`، `x5u`)
/// يرفض القيمة الصريحة `null` بفشل مغلق، بينما يحافظ على غياب الحقل كـ `None` عبر `#[serde(default)]`.
pub fn deserialize_non_null_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// محلّل `serde` مخصّص لحقول الطوابع الزمنية الاختيارية (`nbf`) يرفض القيمة الصريحة `null`
/// بفشل مغلق، بينما يحافظ على غياب الحقل كـ `None` عبر `#[serde(default)]`.
pub fn deserialize_non_null_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    u64::deserialize(deserializer).map(Some)
}

/// ترويسة `JWT`/`JWS` الموحّدة والمحصَّنة ضد `crit: null` والقيم الصريحة `null` والحقول غير المعروفة وروابط `jku`/`x5u`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub typ: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub kid: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub jku: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub x5u: Option<String>,
    /// قائمة معاملات الترويسة الحرجة وفق RFC 7515 §4.1.11 (تُرفض أي قيمة غير مدعومة أو فارغة أو `null`).
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_crit",
        skip_serializing_if = "Option::is_none"
    )]
    pub crit: Option<Vec<String>>,
}

/// أخطاء التحقق الموحّد من ترويسة `JWT` وسياستها.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtError {
    MalformedToken,
    InvalidBase64Url,
    InvalidJson,
    AlgNoneForbidden(String),
    DisallowedAlgorithm(String),
    UnsupportedCriticalHeader(Vec<String>),
    UnsafeKid,
    UntrustedKeyUrl,
    InvalidTokenType {
        expected: String,
        actual: Option<String>,
    },
    ExcessiveLeeway {
        leeway_secs: u64,
        max_leeway_secs: u64,
    },
}

impl fmt::Display for JwtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedToken => f.write_str("malformed JWT structure"),
            Self::InvalidBase64Url => f.write_str("invalid unpadded base64url encoding"),
            Self::InvalidJson => f.write_str("invalid JSON in JWT header"),
            Self::AlgNoneForbidden(alg) => {
                write!(f, "JWT algorithm '{alg}' is explicitly forbidden")
            }
            Self::DisallowedAlgorithm(alg) => {
                write!(f, "JWT algorithm '{alg}' is not in the expected allowlist")
            }
            Self::UnsupportedCriticalHeader(crit) => {
                write!(f, "unsupported JWT critical header(s): {crit:?}")
            }
            Self::UnsafeKid => f.write_str("unsafe JWT kid header value"),
            Self::UntrustedKeyUrl => f.write_str("untrusted JWT jku/x5u URL"),
            Self::InvalidTokenType { expected, actual } => {
                write!(
                    f,
                    "invalid JWT typ header: expected '{expected}', got {actual:?}"
                )
            }
            Self::ExcessiveLeeway {
                leeway_secs,
                max_leeway_secs,
            } => write!(
                f,
                "JWT clock leeway {leeway_secs}s exceeds maximum allowed {max_leeway_secs}s"
            ),
        }
    }
}

impl std::error::Error for JwtError {}

/// سياسة التحقق من خوارزمية التوقيع `alg` في ترويسة `JWT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmPolicy<'a> {
    /// قائمة سماح صارمة بفشل مغلق: ترفض أي خوارزمية غير مدرجة فيها (بما في ذلك القائمة الفارغة).
    AllowList(&'a [&'a str]),
    /// تأجيل تثبيت الخوارزمية إلى قيد المفتاح الموثوق في `JWKS` بعد رفض `alg: none` أولًا.
    DeferredToKeyEntry,
}

/// سياسة التحقق الموحّدة لترويسة `JWT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtHeaderPolicy<'a> {
    /// سياسة تثبيت خوارزمية `alg` (إما قائمة سماح بفشل مغلق أو تأجيل صريح إلى قيد `JWKS`).
    pub algorithm_policy: AlgorithmPolicy<'a>,
    /// قيمة `typ` المتوقّعة (تطبيع `application/` ومقارنة غير حساسة لحالة الأحرف وفق RFC 7515 / RFC 9068).
    pub expected_typ: Option<&'a str>,
    /// قائمة المضيفين (أو `host:port`) المسموح بهم في `jku`/`x5u` (فارغة افتراضيًا لرفض أي رابط خارجي).
    pub allowed_jku_hosts: &'a [String],
    /// هل يُفرض فحص محارف `kid` الآمنة داخل `validate_jwt_header`؟
    pub validate_kid_chars: bool,
}

impl<'a> JwtHeaderPolicy<'a> {
    /// سياسة صارمة بقائمة سماح مغلقة بلا أي روابط `jku`/`x5u` مع فحص `kid`.
    pub const fn strict_single_alg(
        allowed_algorithms: &'a [&'a str],
        expected_typ: Option<&'a str>,
    ) -> Self {
        Self::with_allowlist(allowed_algorithms, expected_typ)
    }

    /// سياسة صارمة بقائمة سماح مغلقة (`AlgorithmPolicy::AllowList`) بلا روابط `jku`/`x5u` مع فحص `kid`.
    pub const fn with_allowlist(
        allowed_algorithms: &'a [&'a str],
        expected_typ: Option<&'a str>,
    ) -> Self {
        Self {
            algorithm_policy: AlgorithmPolicy::AllowList(allowed_algorithms),
            expected_typ,
            allowed_jku_hosts: &[],
            validate_kid_chars: true,
        }
    }

    /// سياسة تؤجّل تثبيت الخوارزمية صراحةً إلى قيد المفتاح الموثوق في `JWKS` مع رفض `alg: none`
    /// وحجب `jku`/`x5u` وفحص `kid`.
    pub const fn deferred_to_key_entry(expected_typ: Option<&'a str>) -> Self {
        Self {
            algorithm_policy: AlgorithmPolicy::DeferredToKeyEntry,
            expected_typ,
            allowed_jku_hosts: &[],
            validate_kid_chars: true,
        }
    }
}

/// يقسّم رمز `JWT` إلى أجزائه الثلاثة `(header_b64, claims_b64, sig_b64)`.
///
/// يرفض أي رمز لا يتكوّن من 3 مقاطع بالضبط أو يحوي مقطع ترويسة أو مطالبات فارغًا.
/// إذا كان `require_non_empty_sig` يساوي `true` يُرفض أيضًا مقطع التوقيع الفارغ.
pub fn split_jwt_parts(
    token: &str,
    require_non_empty_sig: bool,
) -> Result<(&str, &str, &str), JwtError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(claims_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::MalformedToken);
    };

    if header_b64.is_empty()
        || claims_b64.is_empty()
        || (require_non_empty_sig && sig_b64.is_empty())
    {
        return Err(JwtError::MalformedToken);
    }

    Ok((header_b64, claims_b64, sig_b64))
}

/// يفك ترميز مقطع ترويسة `JWT` (`Base64url` غير مبطَّن + JSON صارم يرفض `crit: null` والحقول المجهولة).
pub fn decode_jwt_header(header_b64: &str) -> Result<JwtHeader, JwtError> {
    if header_b64.is_empty() {
        return Err(JwtError::InvalidBase64Url);
    }
    let header_bytes = base64url_decode(header_b64).map_err(|_| JwtError::InvalidBase64Url)?;
    serde_json::from_slice(&header_bytes).map_err(|_| JwtError::InvalidJson)
}

/// يتحقق من أن هامش انحراف الساعة `leeway_secs` لا يتجاوز السقف القياسي (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`).
pub fn validate_jwt_leeway(leeway_secs: u64) -> Result<(), JwtError> {
    if leeway_secs > DEFAULT_JWT_MAX_LEEWAY_SECS {
        return Err(JwtError::ExcessiveLeeway {
            leeway_secs,
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        });
    }
    Ok(())
}

/// يحسب لحظة الاحتفاظ الدنيا لقيد إلغاء `jti` (`token_exp_unix + leeway_secs`) بحساب مشبع،
/// بعد التحقق من أن هامش انحراف الساعة `leeway_secs` لا يتجاوز السقف القياسي (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`).
pub fn revocation_retain_until_unix(
    token_exp_unix: u64,
    leeway_secs: u64,
) -> Result<u64, JwtError> {
    validate_jwt_leeway(leeway_secs)?;
    Ok(token_exp_unix.saturating_add(leeway_secs))
}

/// يتحقق من أمان قيمة `kid` لمنع اجتياز المسار (`..` / `.` / `/` / `\`) وحقن أحرف التحكم.
pub fn validate_safe_kid(kid: &str) -> Result<(), JwtError> {
    if kid.is_empty()
        || kid == "."
        || kid.len() > 128
        || kid.contains("..")
        || kid.contains('/')
        || kid.contains('\\')
        || kid.contains('\0')
        || !kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(JwtError::UnsafeKid);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthorityHost<'a> {
    Name(&'a str),
    Ipv6(Ipv6Addr),
}

impl AuthorityHost<'_> {
    fn matches(self, other: Self) -> bool {
        match (self, other) {
            (Self::Name(a), Self::Name(b)) => a.eq_ignore_ascii_case(b),
            (Self::Ipv6(a), Self::Ipv6(b)) => a == b,
            _ => false,
        }
    }
}

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق أحد المضيفين المصرّح بهم ومنفذه المسموح
/// دون تهريب `authority`:
/// - قيد المضيف فقط (`"auth.example.com"` أو `"[2001:db8::1]"`) يطابق المنفذ `443` فقط (ضمنيًا أو `:443`).
/// - قيد `host:port` الصريح (`"auth.example.com:8443"` أو `"[2001:db8::1]:8443"`) يطابق ذلك المضيف وذلك المنفذ حصرًا.
/// - تُقارن عناوين IPv6 المحصورة بأقواس مربعة (`RFC 3986`) بصورتها القياسية، وتُرفض المنافذ الصفرية أو ذات الأصفار البادئة مثل `:000443`.
pub fn is_allowed_https_url(url: &str, allowed_hosts: &[String]) -> bool {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty() || rest.contains('@') || rest.contains('\\') {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let Some((host, port)) = parse_authority_host(authority) else {
        return false;
    };
    allowed_hosts.iter().any(|entry| {
        parse_authority_host(entry).is_some_and(|(allowed_host, allowed_port)| {
            allowed_host.matches(host) && allowed_port == port
        })
    })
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

fn parse_authority_host(authority: &str) -> Option<(AuthorityHost<'_>, u16)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (addr_str, rest) = after_open.split_once(']')?;
        let ipv6 = Ipv6Addr::from_str(addr_str).ok()?;
        let port = if rest.is_empty() {
            443
        } else {
            let port_str = rest.strip_prefix(':')?;
            parse_strict_port(port_str)?
        };
        return Some((AuthorityHost::Ipv6(ipv6), port));
    }
    if authority.contains('[') || authority.contains(']') {
        return None;
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = parse_strict_port(port_str)?;
        Some((AuthorityHost::Name(host), port))
    } else {
        Some((AuthorityHost::Name(authority), 443))
    }
}

/// يطبّع قيمة `typ` وفق RFC 7515 §4.1.9 و RFC 9068 §§2.1/4 بإزالة بادئة `application/`
/// غير الحساسة لحالة الأحرف عندما لا يحتوي النوع الفرعي المتبقي على `/`.
pub fn normalize_jwt_typ(typ: &str) -> Option<&str> {
    if typ.is_empty() {
        return None;
    }
    if let Some((prefix, subtype)) = typ.split_once('/') {
        if prefix.eq_ignore_ascii_case("application")
            && !subtype.is_empty()
            && !subtype.contains('/')
        {
            Some(subtype)
        } else {
            None
        }
    } else {
        Some(typ)
    }
}

/// يتحقق بصرامة من ترويسة `JWT` وفق `RFC 7515` و `RFC 8725` و `RFC 9068`:
/// 1. يرفض `alg: none` (بأي حالة أحرف) أولًا، ثم يطبّق `policy.algorithm_policy` بفشل مغلق.
/// 2. يرفض أي حقل `crit` (سواء قائمة غير مدعومة أو مصفوفة فارغة `crit: []`).
/// 3. يفحص `kid` الآمن (بما في ذلك رفض `"."`) عند تفعيل `policy.validate_kid_chars`.
/// 4. يرفض روابط `jku`/`x5u` غير المدرجة في `policy.allowed_jku_hosts` مع تثبيت المنفذ.
/// 5. يطبّع `typ` (`application/` اختيارية) ويقارنه دون حساسية لحالة الأحرف.
pub fn validate_jwt_header(
    header: &JwtHeader,
    policy: &JwtHeaderPolicy<'_>,
) -> Result<(), JwtError> {
    if header.alg.trim().eq_ignore_ascii_case("none") {
        return Err(JwtError::AlgNoneForbidden(header.alg.clone()));
    }
    if header.alg.is_empty()
        || header
            .alg
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(JwtError::DisallowedAlgorithm(header.alg.clone()));
    }

    match policy.algorithm_policy {
        AlgorithmPolicy::AllowList(algs) => {
            if algs.is_empty() || !algs.contains(&header.alg.as_str()) {
                return Err(JwtError::DisallowedAlgorithm(header.alg.clone()));
            }
        }
        AlgorithmPolicy::DeferredToKeyEntry => {}
    }

    // RFC 7515 §4.1.11: أي معامل حرج غير مفهوم (أو قائمة crit فارغة) يجب أن يرفض الرمز فورًا
    if let Some(ref crit) = header.crit {
        return Err(JwtError::UnsupportedCriticalHeader(crit.clone()));
    }

    if policy.validate_kid_chars {
        if let Some(ref kid) = header.kid {
            validate_safe_kid(kid)?;
        }
    }

    for url in [&header.jku, &header.x5u].into_iter().flatten() {
        if !is_allowed_https_url(url, policy.allowed_jku_hosts) {
            return Err(JwtError::UntrustedKeyUrl);
        }
    }

    if let Some(expected_typ) = policy.expected_typ {
        let matched = match (header.typ.as_deref(), normalize_jwt_typ(expected_typ)) {
            (Some(actual), Some(norm_expected)) => normalize_jwt_typ(actual)
                .is_some_and(|norm_actual| norm_actual.eq_ignore_ascii_case(norm_expected)),
            _ => false,
        };
        if !matched {
            return Err(JwtError::InvalidTokenType {
                expected: expected_typ.to_string(),
                actual: header.typ.clone(),
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base64url_encode;

    #[test]
    fn constants_match_canonical_security_baseline() {
        assert_eq!(DEFAULT_JWT_MAX_LEEWAY_SECS, 30);
        assert_eq!(MIN_OAUTH_STATE_ENTROPY_BITS, 256);
    }

    #[test]
    fn decode_and_validate_rejects_crit_null_and_empty_crit() {
        // Explicit `crit: null` must fail closed at JSON deserialization (RFC 7515 §4.1.11)
        let null_crit_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","crit":null}"#);
        assert_eq!(
            decode_jwt_header(&null_crit_b64),
            Err(JwtError::InvalidJson)
        );

        // Explicit `crit: []` must fail closed during header validation
        let empty_crit_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","crit":[]}"#);
        let empty_hdr = decode_jwt_header(&empty_crit_b64).unwrap();
        let policy = JwtHeaderPolicy::strict_single_alg(&["HS256"], Some("JWT"));
        assert_eq!(
            validate_jwt_header(&empty_hdr, &policy),
            Err(JwtError::UnsupportedCriticalHeader(vec![]))
        );

        // Unsupported `crit` extension must fail closed
        let b64_crit_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","crit":["b64"]}"#);
        let b64_hdr = decode_jwt_header(&b64_crit_b64).unwrap();
        assert_eq!(
            validate_jwt_header(&b64_hdr, &policy),
            Err(JwtError::UnsupportedCriticalHeader(vec!["b64".to_string()]))
        );

        // Absent `crit` deserializes to None and passes
        let ok_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let ok_hdr = decode_jwt_header(&ok_b64).unwrap();
        assert_eq!(ok_hdr.crit, None);
        assert_eq!(validate_jwt_header(&ok_hdr, &policy), Ok(()));
    }

    #[test]
    fn validate_typ_is_case_insensitive_at_jwt() {
        let policy = JwtHeaderPolicy::strict_single_alg(&["HS256"], Some("at+jwt"));
        for typ in ["at+jwt", "AT+JWT", "At+Jwt"] {
            let hdr_json = format!(r#"{{"alg":"HS256","typ":"{typ}"}}"#);
            let hdr = decode_jwt_header(&base64url_encode(hdr_json.as_bytes())).unwrap();
            assert_eq!(validate_jwt_header(&hdr, &policy), Ok(()));
        }

        let wrong_hdr =
            decode_jwt_header(&base64url_encode(br#"{"alg":"HS256","typ":"id_token"}"#)).unwrap();
        assert_eq!(
            validate_jwt_header(&wrong_hdr, &policy),
            Err(JwtError::InvalidTokenType {
                expected: "at+jwt".to_string(),
                actual: Some("id_token".to_string()),
            })
        );
    }

    #[test]
    fn validate_rejects_jku_x5u_unknown_fields_and_unsafe_kid() {
        let policy = JwtHeaderPolicy::strict_single_alg(&["HS256"], Some("JWT"));

        // jku rejected by default
        let jku_hdr = decode_jwt_header(&base64url_encode(
            br#"{"alg":"HS256","typ":"JWT","jku":"https://evil.example/jwks.json"}"#,
        ))
        .unwrap();
        assert_eq!(
            validate_jwt_header(&jku_hdr, &policy),
            Err(JwtError::UntrustedKeyUrl)
        );

        // x5u rejected by default
        let x5u_hdr = decode_jwt_header(&base64url_encode(
            br#"{"alg":"HS256","typ":"JWT","x5u":"https://evil.example/cert.pem"}"#,
        ))
        .unwrap();
        assert_eq!(
            validate_jwt_header(&x5u_hdr, &policy),
            Err(JwtError::UntrustedKeyUrl)
        );

        // Unknown header fields (e.g. embedded `jwk`) rejected by deny_unknown_fields
        let jwk_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","jwk":{"kty":"oct"}}"#);
        assert_eq!(decode_jwt_header(&jwk_b64), Err(JwtError::InvalidJson));

        // Unsafe kid path traversal rejected
        let kid_hdr = decode_jwt_header(&base64url_encode(
            br#"{"alg":"HS256","typ":"JWT","kid":"../../etc/passwd"}"#,
        ))
        .unwrap();
        assert_eq!(
            validate_jwt_header(&kid_hdr, &policy),
            Err(JwtError::UnsafeKid)
        );
    }

    #[test]
    fn validate_leeway_enforces_30_second_maximum() {
        assert_eq!(validate_jwt_leeway(0), Ok(()));
        assert_eq!(validate_jwt_leeway(30), Ok(()));
        assert_eq!(
            validate_jwt_leeway(31),
            Err(JwtError::ExcessiveLeeway {
                leeway_secs: 31,
                max_leeway_secs: 30,
            })
        );
        assert_eq!(
            validate_jwt_leeway(60),
            Err(JwtError::ExcessiveLeeway {
                leeway_secs: 60,
                max_leeway_secs: 30,
            })
        );
    }

    #[test]
    fn revocation_retain_until_unix_adds_bounded_leeway_and_saturates() {
        assert_eq!(
            revocation_retain_until_unix(1_700_000_000, 0),
            Ok(1_700_000_000)
        );
        assert_eq!(
            revocation_retain_until_unix(1_700_000_000, DEFAULT_JWT_MAX_LEEWAY_SECS),
            Ok(1_700_000_030)
        );
        assert_eq!(
            revocation_retain_until_unix(u64::MAX - 5, DEFAULT_JWT_MAX_LEEWAY_SECS),
            Ok(u64::MAX)
        );
        assert_eq!(
            revocation_retain_until_unix(1_700_000_000, DEFAULT_JWT_MAX_LEEWAY_SECS + 1),
            Err(JwtError::ExcessiveLeeway {
                leeway_secs: 31,
                max_leeway_secs: 30,
            })
        );
    }

    #[test]
    fn algorithm_policy_empty_allowlist_fails_closed_and_deferred_still_blocks_none() {
        let empty_policy = JwtHeaderPolicy::with_allowlist(&[], Some("JWT"));

        // Empty allowlist must fail closed for all algorithms, with alg: none checked first
        for alg in ["HS256", "RS256", ""] {
            let hdr_json = format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#);
            let hdr = decode_jwt_header(&base64url_encode(hdr_json.as_bytes())).unwrap();
            assert_eq!(
                validate_jwt_header(&hdr, &empty_policy),
                Err(JwtError::DisallowedAlgorithm(alg.to_string()))
            );
        }

        let none_hdr =
            decode_jwt_header(&base64url_encode(br#"{"alg":"none","typ":"JWT"}"#)).unwrap();
        assert_eq!(
            validate_jwt_header(&none_hdr, &empty_policy),
            Err(JwtError::AlgNoneForbidden("none".to_string()))
        );

        // DeferredToKeyEntry still rejects alg: none first while deferring other algs
        let deferred = JwtHeaderPolicy::deferred_to_key_entry(Some("JWT"));
        assert_eq!(
            validate_jwt_header(&none_hdr, &deferred),
            Err(JwtError::AlgNoneForbidden("none".to_string()))
        );
        let eddsa_hdr =
            decode_jwt_header(&base64url_encode(br#"{"alg":"EdDSA","typ":"JWT"}"#)).unwrap();
        assert_eq!(validate_jwt_header(&eddsa_hdr, &deferred), Ok(()));
    }

    #[test]
    fn validate_typ_normalizes_application_media_type_prefix() {
        let policy = JwtHeaderPolicy::with_allowlist(&["HS256"], Some("at+jwt"));
        for typ in [
            "at+jwt",
            "AT+JWT",
            "application/at+jwt",
            "APPLICATION/AT+JWT",
            "Application/At+Jwt",
        ] {
            let hdr_json = format!(r#"{{"alg":"HS256","typ":"{typ}"}}"#);
            let hdr = decode_jwt_header(&base64url_encode(hdr_json.as_bytes())).unwrap();
            assert_eq!(
                validate_jwt_header(&hdr, &policy),
                Ok(()),
                "expected typ '{typ}' to be accepted"
            );
        }

        for bad_typ in [
            "text/at+jwt",
            "application/a/b",
            "application/",
            "id_token",
            "",
        ] {
            let hdr_json = format!(r#"{{"alg":"HS256","typ":"{bad_typ}"}}"#);
            let hdr = decode_jwt_header(&base64url_encode(hdr_json.as_bytes())).unwrap();
            assert_eq!(
                validate_jwt_header(&hdr, &policy),
                Err(JwtError::InvalidTokenType {
                    expected: "at+jwt".to_string(),
                    actual: Some(bad_typ.to_string()),
                }),
                "expected typ '{bad_typ}' to be rejected"
            );
        }
    }

    #[test]
    fn is_allowed_https_url_pins_ports_and_rejects_leading_zeros() {
        let host_only = vec!["auth.example.com".to_string()];
        assert!(is_allowed_https_url(
            "https://auth.example.com/jwks.json",
            &host_only
        ));
        assert!(is_allowed_https_url(
            "https://auth.example.com:443/jwks.json",
            &host_only
        ));
        assert!(is_allowed_https_url(
            "https://AUTH.EXAMPLE.COM:443/jwks.json",
            &host_only
        ));

        for bad in [
            "https://auth.example.com:8443/jwks.json",
            "https://auth.example.com:6379/jwks.json",
            "https://auth.example.com:000443/jwks.json",
            "https://auth.example.com:0443/jwks.json",
            "https://auth.example.com:0/jwks.json",
            "https://auth.example.com:/jwks.json",
        ] {
            assert!(
                !is_allowed_https_url(bad, &host_only),
                "expected host-only allowlist to reject {bad}"
            );
        }

        let explicit_port = vec!["auth.example.com:8443".to_string()];
        assert!(is_allowed_https_url(
            "https://auth.example.com:8443/jwks.json",
            &explicit_port
        ));
        assert!(!is_allowed_https_url(
            "https://auth.example.com/jwks.json",
            &explicit_port
        ));
        assert!(!is_allowed_https_url(
            "https://auth.example.com:443/jwks.json",
            &explicit_port
        ));
        assert!(!is_allowed_https_url(
            "https://auth.example.com:08443/jwks.json",
            &explicit_port
        ));
    }

    #[test]
    fn parse_strict_port_enforces_canonical_range_and_format() {
        assert_eq!(parse_strict_port("1"), Some(1));
        assert_eq!(parse_strict_port("80"), Some(80));
        assert_eq!(parse_strict_port("443"), Some(443));
        assert_eq!(parse_strict_port("65535"), Some(65535));

        for invalid in [
            "", "0", "00", "0443", "00080", "+443", "-443", "65536", "99999", "443a", " 443",
            "443 ", "٤٤٣",
        ] {
            assert_eq!(
                parse_strict_port(invalid),
                None,
                "expected invalid port '{invalid}' to return None"
            );
        }
    }

    #[test]
    fn validate_safe_kid_rejects_single_dot() {
        assert_eq!(validate_safe_kid("."), Err(JwtError::UnsafeKid));
        assert_eq!(validate_safe_kid(".."), Err(JwtError::UnsafeKid));
        assert_eq!(validate_safe_kid("key-2026.01"), Ok(()));
    }

    #[test]
    fn decode_jwt_header_rejects_explicit_null_string_fields() {
        for raw in [
            br#"{"alg":"HS256","typ":null}"#.as_slice(),
            br#"{"alg":"HS256","kid":null}"#.as_slice(),
            br#"{"alg":"HS256","jku":null}"#.as_slice(),
            br#"{"alg":"HS256","x5u":null}"#.as_slice(),
        ] {
            let b64 = base64url_encode(raw);
            assert_eq!(
                decode_jwt_header(&b64),
                Err(JwtError::InvalidJson),
                "expected explicit null header to fail: {}",
                String::from_utf8_lossy(raw)
            );
        }

        // Omitted optional string fields still deserialize to None
        let minimal = decode_jwt_header(&base64url_encode(br#"{"alg":"HS256"}"#)).unwrap();
        assert_eq!(minimal.typ, None);
        assert_eq!(minimal.kid, None);
        assert_eq!(minimal.jku, None);
        assert_eq!(minimal.x5u, None);
        assert_eq!(minimal.crit, None);
    }

    #[test]
    fn normalize_jwt_typ_strips_application_prefix_and_rejects_malformed_values() {
        assert_eq!(normalize_jwt_typ("at+jwt"), Some("at+jwt"));
        assert_eq!(normalize_jwt_typ("AT+JWT"), Some("AT+JWT"));
        assert_eq!(normalize_jwt_typ("application/at+jwt"), Some("at+jwt"));
        assert_eq!(normalize_jwt_typ("APPLICATION/AT+JWT"), Some("AT+JWT"));
        assert_eq!(normalize_jwt_typ("Application/jwt"), Some("jwt"));

        for invalid in [
            "",
            "application/",
            "APPLICATION/",
            "application/a/b",
            "text/at+jwt",
            "/at+jwt",
            "/",
        ] {
            assert_eq!(
                normalize_jwt_typ(invalid),
                None,
                "expected malformed typ '{invalid}' to return None"
            );
        }
    }

    #[test]
    fn is_allowed_https_url_supports_canonical_ipv6_literals_and_rejects_malformed_brackets() {
        let ipv6_default = vec!["[2001:0db8:0000:0000:0000:0000:0000:0001]".to_string()];
        assert!(is_allowed_https_url(
            "https://[2001:db8::1]/jwks.json",
            &ipv6_default
        ));
        assert!(is_allowed_https_url(
            "https://[2001:DB8::1]:443/jwks.json",
            &ipv6_default
        ));
        assert!(!is_allowed_https_url(
            "https://[2001:db8::1]:8443/jwks.json",
            &ipv6_default
        ));

        let ipv6_explicit_port = vec!["[2001:db8::1]:8443".to_string()];
        assert!(is_allowed_https_url(
            "https://[2001:0db8::1]:8443/jwks.json",
            &ipv6_explicit_port
        ));
        assert!(!is_allowed_https_url(
            "https://[2001:db8::1]/jwks.json",
            &ipv6_explicit_port
        ));
        assert!(!is_allowed_https_url(
            "https://[2001:db8::1]:443/jwks.json",
            &ipv6_explicit_port
        ));

        let loopback_allowed = vec!["[0:0:0:0:0:0:0:1]".to_string()];
        assert!(is_allowed_https_url(
            "https://[::1]/jwks.json",
            &loopback_allowed
        ));

        for malformed in [
            "https://[2001:db8::1/jwks.json",
            "https://[]/jwks.json",
            "https://[fe80::1%eth0]/jwks.json",
            "https://[fe80::1%25eth0]/jwks.json",
            "https://[2001:db8::1]::443/jwks.json",
            "https://[2001:db8::1]:443:8443/jwks.json",
            "https://[2001:db8::1]:/jwks.json",
            "https://[2001:db8::1]:0443/jwks.json",
            "https://[2001:db8::1]extra/jwks.json",
            "https://[[2001:db8::1]]/jwks.json",
            "https://[2001:db8::1]]/jwks.json",
            "https://2001:db8::1/jwks.json",
            "https://auth[1].example.com/jwks.json",
            "https://auth.example.com]/jwks.json",
        ] {
            assert!(
                !is_allowed_https_url(malformed, &ipv6_default),
                "expected malformed IPv6/bracket URL to be rejected: {malformed}"
            );
        }

        // Malformed allowlist entries with brackets in non-IPv6 hosts must not match
        let bad_allowed = vec![
            "auth[1].example.com".to_string(),
            "auth.example.com]".to_string(),
            "[2001:db8::1".to_string(),
            "[fe80::1%eth0]".to_string(),
        ];
        assert!(!is_allowed_https_url(
            "https://auth[1].example.com/jwks.json",
            &bad_allowed
        ));
        assert!(!is_allowed_https_url(
            "https://auth.example.com]/jwks.json",
            &bad_allowed
        ));
    }

    #[test]
    fn validate_jwt_header_rejects_trimmed_none_empty_whitespace_and_control_alg_under_deferred() {
        let deferred = JwtHeaderPolicy::deferred_to_key_entry(Some("JWT"));
        let allowlist = JwtHeaderPolicy::with_allowlist(&["HS256"], Some("JWT"));

        for none_variant in ["none", "None", " none ", "\tnone\n", " NONE\r"] {
            let hdr = JwtHeader {
                alg: none_variant.to_string(),
                typ: Some("JWT".to_string()),
                kid: None,
                jku: None,
                x5u: None,
                crit: None,
            };
            assert_eq!(
                validate_jwt_header(&hdr, &deferred),
                Err(JwtError::AlgNoneForbidden(none_variant.to_string())),
                "expected DeferredToKeyEntry to reject '{none_variant:?}' as AlgNoneForbidden"
            );
            assert_eq!(
                validate_jwt_header(&hdr, &allowlist),
                Err(JwtError::AlgNoneForbidden(none_variant.to_string())),
                "expected AllowList to reject '{none_variant:?}' as AlgNoneForbidden"
            );
        }

        for bad_alg in [
            "",
            " ",
            "\t\n",
            " HS256",
            "HS256 ",
            "HS 256",
            "HS256\n",
            "HS256\0",
            "\x1bEdDSA",
            "\0none",
        ] {
            let hdr = JwtHeader {
                alg: bad_alg.to_string(),
                typ: Some("JWT".to_string()),
                kid: None,
                jku: None,
                x5u: None,
                crit: None,
            };
            assert_eq!(
                validate_jwt_header(&hdr, &deferred),
                Err(JwtError::DisallowedAlgorithm(bad_alg.to_string())),
                "expected DeferredToKeyEntry to reject malformed alg '{bad_alg:?}'"
            );
            assert_eq!(
                validate_jwt_header(&hdr, &allowlist),
                Err(JwtError::DisallowedAlgorithm(bad_alg.to_string())),
                "expected AllowList to reject malformed alg '{bad_alg:?}'"
            );
        }
    }

    #[test]
    fn deserialize_non_null_u64_rejects_null_and_preserves_absent() {
        #[derive(Debug, PartialEq, Eq, Deserialize)]
        struct Sample {
            #[serde(default, deserialize_with = "deserialize_non_null_u64")]
            nbf: Option<u64>,
        }

        assert_eq!(
            serde_json::from_str::<Sample>(r#"{}"#).unwrap(),
            Sample { nbf: None }
        );
        assert_eq!(
            serde_json::from_str::<Sample>(r#"{"nbf":1750000000}"#).unwrap(),
            Sample {
                nbf: Some(1_750_000_000)
            }
        );
        assert!(serde_json::from_str::<Sample>(r#"{"nbf":null}"#).is_err());
    }
}
