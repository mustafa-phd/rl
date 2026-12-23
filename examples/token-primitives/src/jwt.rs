//! التحقق الموحّد من ترويسات `JWT`/`JWS` وسياساتها (RFC 7515 / RFC 8725 / RFC 9068).
//!
//! تملك هذه الوحدة المحلّل والمدقّق القياسي الوحيد لترويسات `JWT` عبر المستويات 5 و 6 و 9:
//! - رفض `crit: null` و `crit: []` وأي قائمة `crit` غير مدعومة بفشل مغلق (`RFC 7515 §4.1.11`)،
//!   ورفض القيمة الصريحة `null` في الحقول النصية الاختيارية (`typ`، `kid`، `jku`، `x5u`).
//! - تثبيت الخوارزمية عبر [`AlgorithmPolicy::AllowList`] بفشل مغلق (ترفض القائمة الفارغة)
//!   مع رفض `alg: none` أولًا دائمًا.
//! - تمثيل مطالبة الجمهور [`JwtAudience`] وفق RFC 7519 §4.1.3 (نص مفرد أو مصفوفة نصوص).
//! - رفض الحقول المجهولة عبر `#[serde(deny_unknown_fields)]` وتثبيت منافذ روابط `jku`/`x5u`
//!   (المنفذ `443` افتراضيًا للمضيفين فقط، ورفض الأصفار البادئة مثل `:000443`).
//! - تطبيع ومقارنة `typ` دون حساسية لحالة الأحرف مع إزالة بادئة `application/` الاختيارية
//!   وفق `RFC 7515 §4.1.9` و `RFC 9068 §§2.1/4`.
//! - فحص أمان محارف `kid` (بما في ذلك رفض `"."`) لمنع اجتياز المسار وحقن الأحرف الخاصة.
//! - توحيد السقف الأقصى لهامش الساعة (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`)، والسقف الأقصى
//!   الافتراضي لعمر الرمز (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`)، وإنتروبيا `state`
//!   (`MIN_OAUTH_STATE_ENTROPY_BITS = 256`).
//! - التحقق الزمني الموحّد بفشل مغلق عبر [`validate_jwt_temporal_claims`] (`nbf < exp`، `iat < exp`،
//!   `iat <= now + iat_leeway`، `exp`، `nbf`، وسقف عمر الرمز `max_token_age_secs` بحسابات مشبعة وهامش `<= 30s`).

use crate::base64url_decode;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

/// السقف الأقصى الافتراضي الموحّد لهامش انحراف الساعة في التحقق من `JWT`/`OIDC` (30 ثانية).
pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;

/// السقف الأقصى الافتراضي الموحّد لعمر رمز `JWT` بالثواني (3600 ثانية = ساعة واحدة).
pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;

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
    InvalidTimeWindow {
        nbf: u64,
        exp: u64,
    },
    InvalidIssuedAt {
        iat: u64,
        exp: u64,
        now: u64,
    },
    TokenExpired {
        exp: u64,
        now: u64,
    },
    TokenNotYetValid {
        nbf: u64,
        now: u64,
    },
    TokenLifetimeExceeded {
        lifetime_secs: u64,
        max_token_age_secs: u64,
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
            Self::InvalidTimeWindow { nbf, exp } => write!(
                f,
                "invalid JWT temporal window: nbf ({nbf}) must be strictly less than exp ({exp})"
            ),
            Self::InvalidIssuedAt { iat, exp, now } => {
                write!(f, "invalid JWT iat ({iat}) for exp ({exp}) at now ({now})")
            }
            Self::TokenExpired { exp, now } => write!(f, "JWT expired at {exp} (now={now})"),
            Self::TokenNotYetValid { nbf, now } => {
                write!(f, "JWT not valid before {nbf} (now={now})")
            }
            Self::TokenLifetimeExceeded {
                lifetime_secs,
                max_token_age_secs,
            } => write!(
                f,
                "JWT lifetime {lifetime_secs}s exceeds maximum allowed {max_token_age_secs}s"
            ),
        }
    }
}

impl std::error::Error for JwtError {}

/// مطالبة الجمهور (`aud`) وفق RFC 7519 §4.1.3: تدعم نصًا واحدًا أو مصفوفة نصوص (`["api-a", "api-b"]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JwtAudience {
    Single(String),
    Multiple(Vec<String>),
}

impl JwtAudience {
    /// يعيد `true` إذا كان `expected` مطابقًا للجمهور المفرد أو أحد عناصر مصفوفة الجمهور.
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(aud) => aud == expected,
            Self::Multiple(auds) => auds.iter().any(|aud| aud == expected),
        }
    }

    /// عدد الجماهير المُعلَنة في المطالبة.
    pub fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(auds) => auds.len(),
        }
    }

    /// يعيد `true` إذا كانت مطالبة الجمهور فارغة.
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Single(aud) => aud.is_empty(),
            Self::Multiple(auds) => auds.is_empty(),
        }
    }

    /// تمثيل نصي موحّد للعرض في الاستجابات ورسائل الخطأ.
    pub fn as_display_string(&self) -> String {
        match self {
            Self::Single(aud) => aud.clone(),
            Self::Multiple(auds) => auds.join(","),
        }
    }
}

impl From<String> for JwtAudience {
    fn from(value: String) -> Self {
        Self::Single(value)
    }
}

impl From<&str> for JwtAudience {
    fn from(value: &str) -> Self {
        Self::Single(value.to_string())
    }
}

impl From<Vec<String>> for JwtAudience {
    fn from(value: Vec<String>) -> Self {
        Self::Multiple(value)
    }
}

/// سياسة التحقق من خوارزمية التوقيع `alg` في ترويسة `JWT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmPolicy<'a> {
    /// قائمة سماح صارمة بفشل مغلق: ترفض أي خوارزمية غير مدرجة فيها (بما في ذلك القائمة الفارغة).
    AllowList(&'a [&'a str]),
}

/// سياسة التحقق الموحّدة لترويسة `JWT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtHeaderPolicy<'a> {
    /// سياسة تثبيت خوارزمية `alg` عبر قائمة سماح بفشل مغلق.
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

/// المطالبات الزمنية القياسية لرمز `JWT` (`iat`، `nbf`، `exp`) وفق RFC 7519 §§4.1.4-4.1.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtTemporalClaims {
    pub iat: Option<u64>,
    pub nbf: Option<u64>,
    pub exp: u64,
}

/// سياسة التحقق الزمني الموحّدة لرمز `JWT` بحسابات مشبعة وهوامش ساعة محصورة (`<= 30s`)
/// وسقف أقصى لعمر الرمز (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600` افتراضيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtTemporalPolicy {
    pub now_unix: u64,
    pub exp_nbf_leeway_secs: u64,
    pub iat_leeway_secs: u64,
    /// السقف الأقصى لعمر الرمز بالثواني (`exp - iat` و`now - iat` عند وجود `iat`، أو `exp - now` عند غيابه).
    pub max_token_age_secs: Option<u64>,
}

impl JwtTemporalPolicy {
    /// سياسة زمنية بهامش انحراف ساعة موحّد لكل من `exp`/`nbf` و`iat` مع سقف عمر افتراضي (`3_600s`).
    pub const fn with_uniform_leeway(now_unix: u64, leeway_secs: u64) -> Self {
        Self {
            now_unix,
            exp_nbf_leeway_secs: leeway_secs,
            iat_leeway_secs: leeway_secs,
            max_token_age_secs: Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        }
    }

    /// سياسة زمنية صارمة بهامش صفري لـ `exp`/`nbf` وهامش مخصّص لـ `iat` فقط مع سقف عمر افتراضي (`3_600s`).
    pub const fn strict_exp_nbf(now_unix: u64, iat_leeway_secs: u64) -> Self {
        Self {
            now_unix,
            exp_nbf_leeway_secs: 0,
            iat_leeway_secs,
            max_token_age_secs: Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        }
    }

    /// يضبط السقف الأقصى لعمر الرمز (`max_token_age_secs`) على سياسة التحقق الزمني.
    pub const fn with_max_token_age(mut self, max_token_age_secs: Option<u64>) -> Self {
        self.max_token_age_secs = max_token_age_secs;
        self
    }
}

/// يتحقق بفشل مغلق من جميع الثوابت الزمنية لرمز `JWT` (`exp`، `nbf`، `iat`) بحسابات مشبعة:
/// 1. يفرض سقف الهامش القياسي (`<= DEFAULT_JWT_MAX_LEEWAY_SECS = 30`) على `exp_nbf_leeway_secs` و`iat_leeway_secs`.
/// 2. يفرض `nbf < exp` عند وجود `nbf` لمنع النوافذ الفارغة أو المعكوسة `[nbf, exp)` تحت هامش `2 * leeway`.
/// 3. يفرض `iat < exp` و`iat <= now_unix.saturating_add(iat_leeway_secs)` عند وجود `iat`.
/// 4. يفرض `now_unix < exp.saturating_add(exp_nbf_leeway_secs)` (RFC 7519 §4.1.4).
/// 5. يفرض `now_unix.saturating_add(exp_nbf_leeway_secs) >= nbf` عند وجود `nbf` (RFC 7519 §4.1.5).
/// 6. يفرض سقف العمر الأقصى `max_token_age_secs` عند تفعيله (`exp.saturating_sub(iat) <= max_age`
///    و`now_unix.saturating_sub(iat) <= max_age` عند وجود `iat`، أو `exp.saturating_sub(now_unix) <= max_age` عند غيابه).
pub fn validate_jwt_temporal_claims(
    claims: &JwtTemporalClaims,
    policy: &JwtTemporalPolicy,
) -> Result<(), JwtError> {
    validate_jwt_leeway(policy.exp_nbf_leeway_secs)?;
    validate_jwt_leeway(policy.iat_leeway_secs)?;

    if let Some(nbf) = claims.nbf {
        if nbf >= claims.exp {
            return Err(JwtError::InvalidTimeWindow {
                nbf,
                exp: claims.exp,
            });
        }
    }

    if let Some(iat) = claims.iat {
        if iat >= claims.exp || iat > policy.now_unix.saturating_add(policy.iat_leeway_secs) {
            return Err(JwtError::InvalidIssuedAt {
                iat,
                exp: claims.exp,
                now: policy.now_unix,
            });
        }
    }

    if policy.now_unix >= claims.exp.saturating_add(policy.exp_nbf_leeway_secs) {
        return Err(JwtError::TokenExpired {
            exp: claims.exp,
            now: policy.now_unix,
        });
    }

    if let Some(nbf) = claims.nbf {
        if policy.now_unix.saturating_add(policy.exp_nbf_leeway_secs) < nbf {
            return Err(JwtError::TokenNotYetValid {
                nbf,
                now: policy.now_unix,
            });
        }
    }

    if let Some(max_age) = policy.max_token_age_secs {
        if let Some(iat) = claims.iat {
            let ttl_secs = claims.exp.saturating_sub(iat);
            if ttl_secs > max_age {
                return Err(JwtError::TokenLifetimeExceeded {
                    lifetime_secs: ttl_secs,
                    max_token_age_secs: max_age,
                });
            }
            let age_secs = policy.now_unix.saturating_sub(iat);
            if age_secs > max_age {
                return Err(JwtError::TokenLifetimeExceeded {
                    lifetime_secs: age_secs,
                    max_token_age_secs: max_age,
                });
            }
        } else {
            let remaining_secs = claims.exp.saturating_sub(policy.now_unix);
            if remaining_secs > max_age {
                return Err(JwtError::TokenLifetimeExceeded {
                    lifetime_secs: remaining_secs,
                    max_token_age_secs: max_age,
                });
            }
        }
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

    let AlgorithmPolicy::AllowList(algs) = policy.algorithm_policy;
    if algs.is_empty() || !algs.contains(&header.alg.as_str()) {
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
        assert_eq!(DEFAULT_JWT_MAX_TOKEN_AGE_SECS, 3_600);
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
    fn algorithm_policy_empty_allowlist_fails_closed_and_blocks_none_first() {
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
    fn validate_jwt_header_rejects_trimmed_none_empty_whitespace_and_control_alg() {
        let empty_allowlist = JwtHeaderPolicy::with_allowlist(&[], Some("JWT"));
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
                validate_jwt_header(&hdr, &empty_allowlist),
                Err(JwtError::AlgNoneForbidden(none_variant.to_string())),
                "expected empty AllowList to reject '{none_variant:?}' as AlgNoneForbidden"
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
                validate_jwt_header(&hdr, &empty_allowlist),
                Err(JwtError::DisallowedAlgorithm(bad_alg.to_string())),
                "expected empty AllowList to reject malformed alg '{bad_alg:?}'"
            );
            assert_eq!(
                validate_jwt_header(&hdr, &allowlist),
                Err(JwtError::DisallowedAlgorithm(bad_alg.to_string())),
                "expected AllowList to reject malformed alg '{bad_alg:?}'"
            );
        }
    }

    #[test]
    fn jwt_audience_supports_single_multiple_empty_and_serde_roundtrip() {
        let single_from_str: JwtAudience = "billing-api".into();
        let single_from_string: JwtAudience = String::from("billing-api").into();
        assert_eq!(single_from_str, single_from_string);
        assert!(single_from_str.contains("billing-api"));
        assert!(!single_from_str.contains("admin-api"));
        assert_eq!(single_from_str.len(), 1);
        assert!(!single_from_str.is_empty());
        assert_eq!(single_from_str.as_display_string(), "billing-api");

        let multi: JwtAudience = vec!["api-a".to_string(), "api-b".to_string()].into();
        assert!(multi.contains("api-a"));
        assert!(multi.contains("api-b"));
        assert!(!multi.contains("api-c"));
        assert_eq!(multi.len(), 2);
        assert!(!multi.is_empty());
        assert_eq!(multi.as_display_string(), "api-a,api-b");

        let empty_single = JwtAudience::from("");
        assert!(empty_single.is_empty());
        assert_eq!(empty_single.len(), 1);
        assert!(!empty_single.contains("billing-api"));

        let empty_multi = JwtAudience::from(Vec::<String>::new());
        assert!(empty_multi.is_empty());
        assert_eq!(empty_multi.len(), 0);
        assert!(!empty_multi.contains("billing-api"));
        assert_eq!(empty_multi.as_display_string(), "");

        // RFC 7519 untagged JSON serialization/deserialization
        assert_eq!(
            serde_json::from_str::<JwtAudience>(r#""billing-api""#).unwrap(),
            single_from_str
        );
        assert_eq!(
            serde_json::from_str::<JwtAudience>(r#"["api-a","api-b"]"#).unwrap(),
            multi
        );
        assert_eq!(
            serde_json::from_str::<JwtAudience>(r#"[]"#).unwrap(),
            empty_multi
        );
        assert_eq!(
            serde_json::to_string(&single_from_str).unwrap(),
            r#""billing-api""#
        );
        assert_eq!(
            serde_json::to_string(&multi).unwrap(),
            r#"["api-a","api-b"]"#
        );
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

    #[test]
    fn validate_jwt_temporal_claims_rejects_inverted_windows_invalid_iat_and_excessive_leeway() {
        let now = 1_750_000_100;
        let policy = JwtTemporalPolicy::with_uniform_leeway(now, DEFAULT_JWT_MAX_LEEWAY_SECS);

        // Valid window passes
        let valid = JwtTemporalClaims {
            iat: Some(1_750_000_000),
            nbf: Some(1_750_000_000),
            exp: 1_750_000_600,
        };
        assert_eq!(validate_jwt_temporal_claims(&valid, &policy), Ok(()));

        // nbf == exp (empty [nbf, exp) window) must fail closed even within leeway
        let empty_window = JwtTemporalClaims {
            iat: Some(1_750_000_000),
            nbf: Some(1_750_000_100),
            exp: 1_750_000_100,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&empty_window, &policy),
            Err(JwtError::InvalidTimeWindow {
                nbf: 1_750_000_100,
                exp: 1_750_000_100,
            })
        );

        // nbf > exp within 2 * leeway_secs must fail closed instead of being accepted
        let inverted_window = JwtTemporalClaims {
            iat: Some(1_750_000_000),
            nbf: Some(1_750_000_120),
            exp: 1_750_000_080,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&inverted_window, &policy),
            Err(JwtError::InvalidTimeWindow {
                nbf: 1_750_000_120,
                exp: 1_750_000_080,
            })
        );

        // iat == exp must fail closed
        let iat_eq_exp = JwtTemporalClaims {
            iat: Some(1_750_000_110),
            nbf: None,
            exp: 1_750_000_110,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&iat_eq_exp, &policy),
            Err(JwtError::InvalidIssuedAt {
                iat: 1_750_000_110,
                exp: 1_750_000_110,
                now,
            })
        );

        // iat > exp must fail closed
        let iat_gt_exp = JwtTemporalClaims {
            iat: Some(1_750_000_120),
            nbf: None,
            exp: 1_750_000_110,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&iat_gt_exp, &policy),
            Err(JwtError::InvalidIssuedAt {
                iat: 1_750_000_120,
                exp: 1_750_000_110,
                now,
            })
        );

        // iat > now + leeway_secs must fail closed (boundary +0 passes, +1 fails)
        let iat_at_boundary = JwtTemporalClaims {
            iat: Some(now + DEFAULT_JWT_MAX_LEEWAY_SECS),
            nbf: None,
            exp: now + DEFAULT_JWT_MAX_LEEWAY_SECS + 60,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&iat_at_boundary, &policy),
            Ok(())
        );

        let iat_past_boundary = JwtTemporalClaims {
            iat: Some(now + DEFAULT_JWT_MAX_LEEWAY_SECS + 1),
            nbf: None,
            exp: now + DEFAULT_JWT_MAX_LEEWAY_SECS + 61,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&iat_past_boundary, &policy),
            Err(JwtError::InvalidIssuedAt {
                iat: now + DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
                exp: now + DEFAULT_JWT_MAX_LEEWAY_SECS + 61,
                now,
            })
        );

        // Excessive leeway on either exp_nbf_leeway_secs or iat_leeway_secs must fail closed
        let bad_exp_nbf_leeway = JwtTemporalPolicy {
            now_unix: now,
            exp_nbf_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            iat_leeway_secs: 0,
            max_token_age_secs: Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        };
        assert_eq!(
            validate_jwt_temporal_claims(&valid, &bad_exp_nbf_leeway),
            Err(JwtError::ExcessiveLeeway {
                leeway_secs: 31,
                max_leeway_secs: 30,
            })
        );

        let bad_iat_leeway = JwtTemporalPolicy {
            now_unix: now,
            exp_nbf_leeway_secs: 0,
            iat_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            max_token_age_secs: Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        };
        assert_eq!(
            validate_jwt_temporal_claims(&valid, &bad_iat_leeway),
            Err(JwtError::ExcessiveLeeway {
                leeway_secs: 31,
                max_leeway_secs: 30,
            })
        );
    }

    #[test]
    fn validate_jwt_temporal_claims_handles_u64_max_saturation_and_strict_exp_nbf() {
        // u64::MAX saturation: now = u64::MAX - 5, leeway = 30, iat = u64::MAX - 1, exp = u64::MAX
        let max_policy = JwtTemporalPolicy::with_uniform_leeway(u64::MAX - 5, 30);
        let max_valid = JwtTemporalClaims {
            iat: Some(u64::MAX - 1),
            nbf: Some(u64::MAX - 1),
            exp: u64::MAX,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&max_valid, &max_policy),
            Ok(())
        );

        // iat = u64::MAX with exp = u64::MAX fails closed (iat >= exp)
        let max_iat = JwtTemporalClaims {
            iat: Some(u64::MAX),
            nbf: None,
            exp: u64::MAX,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&max_iat, &max_policy),
            Err(JwtError::InvalidIssuedAt {
                iat: u64::MAX,
                exp: u64::MAX,
                now: u64::MAX - 5,
            })
        );

        // now = u64::MAX with exp = u64::MAX fails closed as TokenExpired (saturating_add)
        let at_max_policy = JwtTemporalPolicy::with_uniform_leeway(u64::MAX, 30);
        assert_eq!(
            validate_jwt_temporal_claims(&max_valid, &at_max_policy),
            Err(JwtError::TokenExpired {
                exp: u64::MAX,
                now: u64::MAX,
            })
        );

        // strict_exp_nbf enforces zero leeway for exp/nbf while allowing bounded skew for iat
        let strict = JwtTemporalPolicy::strict_exp_nbf(1_500, 30);
        let strict_ok = JwtTemporalClaims {
            iat: Some(1_530),
            nbf: Some(1_500),
            exp: 1_531,
        };
        assert_eq!(validate_jwt_temporal_claims(&strict_ok, &strict), Ok(()));

        let strict_nbf_fail = JwtTemporalClaims {
            iat: Some(1_500),
            nbf: Some(1_501),
            exp: 2_000,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&strict_nbf_fail, &strict),
            Err(JwtError::TokenNotYetValid {
                nbf: 1_501,
                now: 1_500,
            })
        );

        let strict_exp_fail = JwtTemporalClaims {
            iat: Some(1_400),
            nbf: Some(1_400),
            exp: 1_500,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&strict_exp_fail, &strict),
            Err(JwtError::TokenExpired {
                exp: 1_500,
                now: 1_500,
            })
        );
    }

    #[test]
    fn validate_jwt_temporal_claims_enforces_max_token_age_bounds_and_saturation() {
        let now = 1_750_000_100;
        let default_policy = JwtTemporalPolicy::with_uniform_leeway(now, 30);
        assert_eq!(
            default_policy.max_token_age_secs,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS)
        );
        assert_eq!(
            JwtTemporalPolicy::strict_exp_nbf(now, 30).max_token_age_secs,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS)
        );

        // 1) Exact boundary with iat (exp - iat == max_age) passes; +1s fails
        let policy = JwtTemporalPolicy::with_uniform_leeway(now, 30).with_max_token_age(Some(900));
        let boundary_with_iat = JwtTemporalClaims {
            iat: Some(1_750_000_000),
            nbf: None,
            exp: 1_750_000_900,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&boundary_with_iat, &policy),
            Ok(())
        );

        let oversized_ttl = JwtTemporalClaims {
            iat: Some(1_750_000_000),
            nbf: None,
            exp: 1_750_000_901,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&oversized_ttl, &policy),
            Err(JwtError::TokenLifetimeExceeded {
                lifetime_secs: 901,
                max_token_age_secs: 900,
            })
        );

        // 2) Age check with iat (now - iat > max_age even when exp - iat <= max_age under leeway)
        let leeway_age_policy =
            JwtTemporalPolicy::with_uniform_leeway(1_750_000_910, 30).with_max_token_age(Some(900));
        assert_eq!(
            validate_jwt_temporal_claims(&boundary_with_iat, &leeway_age_policy),
            Err(JwtError::TokenLifetimeExceeded {
                lifetime_secs: 910,
                max_token_age_secs: 900,
            })
        );

        // 3) Missing iat: exp - now == max_age passes; +1s fails
        let no_iat_boundary = JwtTemporalClaims {
            iat: None,
            nbf: None,
            exp: now + 900,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&no_iat_boundary, &policy),
            Ok(())
        );

        let no_iat_oversized = JwtTemporalClaims {
            iat: None,
            nbf: None,
            exp: now + 901,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&no_iat_oversized, &policy),
            Err(JwtError::TokenLifetimeExceeded {
                lifetime_secs: 901,
                max_token_age_secs: 900,
            })
        );

        // 4) Explicitly disabling the cap via None allows long-lived tokens
        let uncapped = policy.with_max_token_age(None);
        assert_eq!(
            validate_jwt_temporal_claims(&oversized_ttl, &uncapped),
            Ok(())
        );
        assert_eq!(
            validate_jwt_temporal_claims(&no_iat_oversized, &uncapped),
            Ok(())
        );

        // 5) u64::MAX saturation without panic (with and without iat)
        let zero_now_policy = JwtTemporalPolicy::with_uniform_leeway(0, 30);
        let max_ttl_with_iat = JwtTemporalClaims {
            iat: Some(0),
            nbf: None,
            exp: u64::MAX,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&max_ttl_with_iat, &zero_now_policy),
            Err(JwtError::TokenLifetimeExceeded {
                lifetime_secs: u64::MAX,
                max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            })
        );

        let max_ttl_no_iat = JwtTemporalClaims {
            iat: None,
            nbf: None,
            exp: u64::MAX,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&max_ttl_no_iat, &zero_now_policy),
            Err(JwtError::TokenLifetimeExceeded {
                lifetime_secs: u64::MAX,
                max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            })
        );

        // Near u64::MAX within cap passes cleanly
        let near_max_policy =
            JwtTemporalPolicy::with_uniform_leeway(u64::MAX - 5, 30).with_max_token_age(Some(10));
        let near_max_claims = JwtTemporalClaims {
            iat: Some(u64::MAX - 10),
            nbf: None,
            exp: u64::MAX,
        };
        assert_eq!(
            validate_jwt_temporal_claims(&near_max_claims, &near_max_policy),
            Ok(())
        );
    }
}
