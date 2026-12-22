//! التحقق الموحّد من ترويسات `JWT`/`JWS` وسياساتها (RFC 7515 / RFC 8725 / RFC 9068).
//!
//! تملك هذه الوحدة المحلّل والمدقّق القياسي الوحيد لترويسات `JWT` عبر المستويات 5 و 6 و 9:
//! - رفض `crit: null` و `crit: []` وأي قائمة `crit` غير مدعومة بفشل مغلق (`RFC 7515 §4.1.11`).
//! - رفض الحقول المجهولة عبر `#[serde(deny_unknown_fields)]` ورفض روابط `jku`/`x5u` غير الموثوقة.
//! - مقارنة `typ` دون حساسية لحالة الأحرف (`eq_ignore_ascii_case`) وفق `RFC 7515 §4.1.9` و `RFC 9068`.
//! - فحص أمان محارف `kid` لمنع اجتياز المسار (`Path Traversal`) وحقن الأحرف الخاصة.
//! - توحيد السقف الأقصى لهامش الساعة (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`) وإنتروبيا `state`
//!   (`MIN_OAUTH_STATE_ENTROPY_BITS = 256`).

use crate::base64url_decode;
use serde::{Deserialize, Serialize};
use std::fmt;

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

/// ترويسة `JWT`/`JWS` الموحّدة والمحصَّنة ضد `crit: null` والحقول غير المعروفة وروابط `jku`/`x5u`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jku: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

/// سياسة التحقق الموحّدة لترويسة `JWT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtHeaderPolicy<'a> {
    /// الخوارزميات المسموح بها صراحةً؛ إن كانت فارغة يُكتفى برفض `alg: none` ويترك التحقق الدقيق للمستدعي.
    pub allowed_algorithms: &'a [&'a str],
    /// قيمة `typ` المتوقّعة (مقارنة غير حساسة لحالة الأحرف وفق RFC 7515 / RFC 9068).
    pub expected_typ: Option<&'a str>,
    /// قائمة المضيفين المسموح بهم في `jku`/`x5u` (فارغة افتراضيًا لرفض أي رابط خارجي).
    pub allowed_jku_hosts: &'a [String],
    /// هل يُفرض فحص محارف `kid` الآمنة داخل `validate_jwt_header`؟
    pub validate_kid_chars: bool,
}

impl<'a> JwtHeaderPolicy<'a> {
    /// سياسة صارمة لخوارزمية واحدة مثبّتة بلا أي روابط `jku`/`x5u` مع فحص `kid`.
    pub const fn strict_single_alg(alg: &'a [&'a str], expected_typ: Option<&'a str>) -> Self {
        Self {
            allowed_algorithms: alg,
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

/// يتحقق من أمان قيمة `kid` لمنع اجتياز المسار (`..` / `/` / `\`) وحقن أحرف التحكم.
pub fn validate_safe_kid(kid: &str) -> Result<(), JwtError> {
    if kid.is_empty()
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

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق أحد المضيفين المصرّح بهم دون تهريب `authority`.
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
    let Some(host) = parse_authority_host(authority) else {
        return false;
    };
    allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
}

fn parse_authority_host(authority: &str) -> Option<&str> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some(host)
    } else {
        Some(authority)
    }
}

/// يتحقق بصرامة من ترويسة `JWT` وفق `RFC 7515` و `RFC 8725` و `RFC 9068`:
/// 1. يرفض `alg: none` (بأي حالة أحرف) ويثبّت الخوارزمية ضد `policy.allowed_algorithms`.
/// 2. يرفض أي حقل `crit` (سواء قائمة غير مدعومة أو مصفوفة فارغة `crit: []`).
/// 3. يفحص `kid` الآمن عند تفعيل `policy.validate_kid_chars`.
/// 4. يرفض روابط `jku`/`x5u` غير المدرجة في `policy.allowed_jku_hosts`.
/// 5. يقارن `typ` دون حساسية لحالة الأحرف (`AT+JWT` يطابق `at+jwt`).
pub fn validate_jwt_header(
    header: &JwtHeader,
    policy: &JwtHeaderPolicy<'_>,
) -> Result<(), JwtError> {
    if header.alg.eq_ignore_ascii_case("none") {
        return Err(JwtError::AlgNoneForbidden(header.alg.clone()));
    }

    if !policy.allowed_algorithms.is_empty()
        && !policy
            .allowed_algorithms
            .iter()
            .any(|&alg| alg == header.alg)
    {
        return Err(JwtError::DisallowedAlgorithm(header.alg.clone()));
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
        match header.typ.as_deref() {
            Some(actual) if actual.eq_ignore_ascii_case(expected_typ) => {}
            actual => {
                return Err(JwtError::InvalidTokenType {
                    expected: expected_typ.to_string(),
                    actual: actual.map(str::to_string),
                });
            }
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
}
