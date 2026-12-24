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

use crate::{
    CtDigest32, Hs256Key, PrimitiveError, SecretString, base64url_decode, base64url_decode_fixed,
    base64url_decode_into, base64url_encode_into, base64url_encoded_len, compute_hs256_mac,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;
use zeroize::Zeroizing;

/// السقف الأقصى الافتراضي الموحّد لهامش انحراف الساعة في التحقق من `JWT`/`OIDC` (30 ثانية).
pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;

/// السقف الأقصى الافتراضي الموحّد لعمر رمز `JWT` بالثواني (3600 ثانية = ساعة واحدة).
pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;

/// الحد الأدنى الموحّد لإنتروبيا معامل `state` في `OAuth 2.0`/`OIDC` (256 بت = 32 بايت).
pub const MIN_OAUTH_STATE_ENTROPY_BITS: usize = 256;

/// السقف الأقصى الافتراضي لطول ترويسة `JWT` المرمَّزة بـ `Base64url` قبل فك الترميز (4 KiB).
pub const DEFAULT_MAX_JWT_HEADER_BYTES: usize = 4 * 1024;

/// السقف الأقصى بالبايتات لترويسة `JWT` بعد فك ترميز `Base64url` (مخزن مكدسي ثابت بطول 3 KiB).
pub const MAX_DECODED_JWT_HEADER_BYTES: usize = (DEFAULT_MAX_JWT_HEADER_BYTES / 4) * 3;

/// السقف الأقصى الافتراضي لطول مطالبات `JWT` المرمَّزة بـ `Base64url` قبل فك الترميز (16 KiB).
pub const DEFAULT_MAX_JWT_CLAIMS_BYTES: usize = 16 * 1024;

/// السقف الأقصى الافتراضي لطول توقيع `JWT HS256` المرمَّز بـ `Base64url` (32 بايت = 43 حرفًا).
pub const DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES: usize = base64url_encoded_len(32);

/// مرادف مختصر لـ [`DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES`] (43 بايتًا).
pub const DEFAULT_MAX_JWT_HS256_SIG_BYTES: usize = DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES;

/// السقف الأقصى الافتراضي لطول رمز `JWT HS256` كاملًا قبل التقسيم (`header.claims.sig`).
pub const DEFAULT_MAX_JWT_HS256_TOKEN_BYTES: usize = DEFAULT_MAX_JWT_HEADER_BYTES
    + 1
    + DEFAULT_MAX_JWT_CLAIMS_BYTES
    + 1
    + DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES;

/// السقف الأقصى العام الافتراضي لطول مقطع التوقيع المرمَّز بـ `Base64url` عبر خوارزميات `JWS`
/// (يستوعب `HS256` و`EdDSA` و`ES512` و`RS/PS4096` مع منع مسح `rsplit_once('.')` غير المحدود).
pub const DEFAULT_MAX_JWT_SIGNATURE_BYTES: usize = 1024;

/// السقف الأقصى العام الافتراضي لطول رمز `JWT` كاملًا قبل التقسيم في [`split_jwt_parts`].
pub const DEFAULT_MAX_JWT_TOKEN_BYTES: usize = DEFAULT_MAX_JWT_HEADER_BYTES
    + 1
    + DEFAULT_MAX_JWT_CLAIMS_BYTES
    + 1
    + DEFAULT_MAX_JWT_SIGNATURE_BYTES;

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

/// ترويسة `JWT`/`JWS` مستعارة تُفك على المكدس دون تخصيص كومة على الترويسات الصالحة غير المهروبة.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtHeaderRef<'a> {
    #[serde(borrow, deserialize_with = "deserialize_borrowed_str")]
    pub alg: Cow<'a, str>,
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_str",
        skip_serializing_if = "Option::is_none"
    )]
    pub typ: Option<Cow<'a, str>>,
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_str",
        skip_serializing_if = "Option::is_none"
    )]
    pub kid: Option<Cow<'a, str>>,
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_str",
        skip_serializing_if = "Option::is_none"
    )]
    pub jku: Option<Cow<'a, str>>,
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_str",
        skip_serializing_if = "Option::is_none"
    )]
    pub x5u: Option<Cow<'a, str>>,
    /// قائمة معاملات الترويسة الحرجة وفق RFC 7515 §4.1.11 (تُرفض أي قيمة غير مدعومة أو فارغة أو `null`).
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_crit",
        skip_serializing_if = "Option::is_none"
    )]
    pub crit: Option<Vec<Cow<'a, str>>>,
}

impl<'a> JwtHeaderRef<'a> {
    /// يعير حقل `alg`.
    pub fn alg(&self) -> &str {
        self.alg.as_ref()
    }

    /// يعير حقل `typ` إن وُجد.
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    /// يعير حقل `kid` إن وُجد.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// يعير حقل `jku` إن وُجد.
    pub fn jku(&self) -> Option<&str> {
        self.jku.as_deref()
    }

    /// يعير حقل `x5u` إن وُجد.
    pub fn x5u(&self) -> Option<&str> {
        self.x5u.as_deref()
    }
}

struct BorrowedCowStrVisitor;

impl<'de> serde::de::Visitor<'de> for BorrowedCowStrVisitor {
    type Value = Cow<'de, str>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON string")
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Cow::Borrowed(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Cow::Owned(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Cow::Owned(v))
    }
}

fn deserialize_borrowed_str<'de, D>(deserializer: D) -> Result<Cow<'de, str>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer.deserialize_str(BorrowedCowStrVisitor)
}

fn deserialize_non_null_borrowed_str<'de, D>(
    deserializer: D,
) -> Result<Option<Cow<'de, str>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer
        .deserialize_str(BorrowedCowStrVisitor)
        .map(Some)
}

struct BorrowedCritVisitor;

impl<'de> serde::de::Visitor<'de> for BorrowedCritVisitor {
    type Value = Vec<Cow<'de, str>>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON array of strings")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        #[derive(Deserialize)]
        #[serde(transparent)]
        struct BorrowedElem<'a>(
            #[serde(borrow, deserialize_with = "deserialize_borrowed_str")] Cow<'a, str>,
        );

        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(elem) = seq.next_element::<BorrowedElem<'de>>()? {
            out.push(elem.0);
        }
        Ok(out)
    }
}

fn deserialize_non_null_borrowed_crit<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<Cow<'de, str>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer.deserialize_seq(BorrowedCritVisitor).map(Some)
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

/// ترويسة `JWT HS256` مُتحقَّق منها وقت البناء تثبّت `alg = "HS256"` وتفحص `kid` عبر
/// [`validate_safe_kid`] وتمنع حقول `jku` و`x5u` و`crit` في إصدارات الإنتاج.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SafeJwtHeader {
    alg: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
}

impl SafeJwtHeader {
    /// ينشئ ترويسة `JWT` آمنة بخوارزمية مثبّتة `"HS256"` دون `jku`/`x5u`/`crit`.
    pub const fn hs256() -> Self {
        Self {
            alg: "HS256",
            typ: None,
            kid: None,
        }
    }

    /// يضبط حقل `typ` (مثل `"JWT"` أو `"at+jwt"`).
    pub fn with_typ(mut self, typ: impl Into<String>) -> Self {
        self.typ = Some(typ.into());
        self
    }

    /// يضبط حقل `kid` بعد التحقق الصارم منه عبر [`validate_safe_kid`].
    pub fn with_kid(mut self, kid: impl Into<String>) -> Result<Self, JwtError> {
        let kid = kid.into();
        validate_safe_kid(&kid)?;
        self.kid = Some(kid);
        Ok(self)
    }

    /// يحوّل [`JwtHeader`] عامًا إلى [`SafeJwtHeader`] بعد التحقق من تثبيت `alg == "HS256"`
    /// ورفض `jku` و`x5u` و`crit` وفحص أمان `kid`.
    pub fn try_from_header(header: &JwtHeader) -> Result<Self, JwtError> {
        let policy = JwtHeaderPolicy::with_allowlist(&["HS256"], None);
        validate_jwt_header(header, &policy)?;
        Ok(Self {
            alg: "HS256",
            typ: header.typ.clone(),
            kid: header.kid.clone(),
        })
    }

    /// يعيد الخوارزمية المثبّتة (`"HS256"` دائمًا).
    pub const fn alg(&self) -> &'static str {
        self.alg
    }

    /// يعير حقل `typ` إن وُجد.
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    /// يعير معرّف المفتاح الآمن `kid` إن وُجد.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }
}

impl TryFrom<&JwtHeader> for SafeJwtHeader {
    type Error = JwtError;

    fn try_from(header: &JwtHeader) -> Result<Self, Self::Error> {
        Self::try_from_header(header)
    }
}

impl TryFrom<JwtHeader> for SafeJwtHeader {
    type Error = JwtError;

    fn try_from(header: JwtHeader) -> Result<Self, Self::Error> {
        Self::try_from_header(&header)
    }
}

/// أخطاء التحقق الموحّد من ترويسة `JWT` وسياستها.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    #[error("malformed JWT structure")]
    MalformedToken,
    #[error("encoded JWT segment length {actual} exceeds maximum allowed {max} bytes")]
    TokenTooLarge { actual: usize, max: usize },
    #[error("invalid unpadded base64url encoding")]
    InvalidBase64Url,
    #[error("invalid JSON in JWT header")]
    InvalidJson,
    #[error("JWT algorithm '{0}' is explicitly forbidden")]
    AlgNoneForbidden(String),
    #[error("JWT algorithm '{0}' is not in the expected allowlist")]
    DisallowedAlgorithm(String),
    #[error("unsupported JWT critical header(s): {0:?}")]
    UnsupportedCriticalHeader(Vec<String>),
    #[error("unsafe JWT kid header value")]
    UnsafeKid,
    #[error("untrusted JWT jku/x5u URL")]
    UntrustedKeyUrl,
    #[error("JWT header is missing required 'kid'")]
    MissingKeyId,
    #[error("unpinned JWT kid '{actual}' (expected '{expected}')")]
    UnpinnedKeyId { expected: String, actual: String },
    #[error("JWT signature verification failed")]
    InvalidSignature,
    #[error("JWT issuer mismatch: expected '{expected}', got '{actual}'")]
    InvalidIssuer { expected: String, actual: String },
    #[error("JWT audience mismatch: expected '{expected}', got '{actual}'")]
    InvalidAudience { expected: String, actual: String },
    #[error("invalid JWT typ header: expected '{expected}', got {actual:?}")]
    InvalidTokenType {
        expected: String,
        actual: Option<String>,
    },
    #[error("JWT clock leeway {leeway_secs}s exceeds maximum allowed {max_leeway_secs}s")]
    ExcessiveLeeway {
        leeway_secs: u64,
        max_leeway_secs: u64,
    },
    #[error("invalid JWT temporal window: nbf ({nbf}) must be strictly less than exp ({exp})")]
    InvalidTimeWindow { nbf: u64, exp: u64 },
    #[error("invalid JWT iat ({iat}) for exp ({exp}) at now ({now})")]
    InvalidIssuedAt { iat: u64, exp: u64, now: u64 },
    #[error("JWT expired at {exp} (now={now})")]
    TokenExpired { exp: u64, now: u64 },
    #[error("JWT not valid before {nbf} (now={now})")]
    TokenNotYetValid { nbf: u64, now: u64 },
    #[error("JWT lifetime {lifetime_secs}s exceeds maximum allowed {max_token_age_secs}s")]
    TokenLifetimeExceeded {
        lifetime_secs: u64,
        max_token_age_secs: u64,
    },
}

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

/// الأجزاء المستعارة لرمز `JWT` مقسَّم دون أي تخصيص (`header.claims.sig`) مع شريحة مدخل التوقيع المتجاورة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitJwtParts<'a> {
    pub header_b64: &'a str,
    pub claims_b64: &'a str,
    pub sig_b64: &'a str,
    pub signing_input: &'a str,
}

/// يقسّم رمز `JWT` إلى أجزائه الثلاثة مع شريحة `signing_input` المستعارة مباشرةً عبر `rsplit_once('.')`.
///
/// يرفض أي رمز لا يتكوّن من 3 مقاطع بالضبط أو يحوي مقطع ترويسة أو مطالبات فارغًا.
/// إذا كان `require_non_empty_sig` يساوي `true` يُرفض أيضًا مقطع التوقيع الفارغ.
pub fn split_jwt_parts(
    token: &str,
    require_non_empty_sig: bool,
) -> Result<SplitJwtParts<'_>, JwtError> {
    if token.len() > DEFAULT_MAX_JWT_TOKEN_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: token.len(),
            max: DEFAULT_MAX_JWT_TOKEN_BYTES,
        });
    }

    let (signing_input, sig_b64) = token.rsplit_once('.').ok_or(JwtError::MalformedToken)?;
    let (header_b64, claims_b64) = signing_input
        .split_once('.')
        .ok_or(JwtError::MalformedToken)?;

    if claims_b64.contains('.')
        || header_b64.is_empty()
        || claims_b64.is_empty()
        || (require_non_empty_sig && sig_b64.is_empty())
    {
        return Err(JwtError::MalformedToken);
    }

    Ok(SplitJwtParts {
        header_b64,
        claims_b64,
        sig_b64,
        signing_input,
    })
}

/// مطالبات `JWT` القياسية الموحّدة (RFC 7519) مع دعم `aud` كنص مفرد أو مصفوفة،
/// ورفض القيم الصريحة `null` في الحقول الاختيارية (`jti`، `iat`، `nbf`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: JwtAudience,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub jti: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub iat: Option<u64>,
    pub exp: u64,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub nbf: Option<u64>,
}

/// سياسة التحقق الموحّدة المستعارة لرموز `JWT` دون أي تخصيصات كومة في المسار الساخن.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtValidationPolicy<'a> {
    pub expected_iss: &'a str,
    pub expected_aud: &'a str,
    /// نوع الرمز المتوقّع في `header.typ` (مثل `Some("JWT")` أو `Some("at+jwt")`).
    pub expected_typ: Option<&'a str>,
    /// معرّف المفتاح المثبّت (`kid`) إن كانت السياسة تفرض تثبيت `kid` معيّن.
    pub pinned_kid: Option<&'a str>,
    /// قائمة المضيفين (أو `host:port`) المسموح بهم في `jku`/`x5u` (فارغة افتراضيًا).
    pub allowed_jku_hosts: &'a [String],
    pub now_unix: u64,
    pub exp_nbf_leeway_secs: u64,
    pub iat_leeway_secs: u64,
    /// السقف الأقصى لعمر الرمز بالثواني (`None` لتعطيل السقف صراحةً).
    pub max_token_age_secs: Option<u64>,
}

impl<'a> JwtValidationPolicy<'a> {
    /// سياسة صارمة بهامش ساعة موحّد (`leeway_secs`) لـ `exp`/`nbf`/`iat` بلا روابط `jku`/`x5u`.
    pub const fn strict(
        expected_iss: &'a str,
        expected_aud: &'a str,
        expected_typ: Option<&'a str>,
        now_unix: u64,
        leeway_secs: u64,
        max_token_age_secs: Option<u64>,
    ) -> Self {
        Self {
            expected_iss,
            expected_aud,
            expected_typ,
            pinned_kid: None,
            allowed_jku_hosts: &[],
            now_unix,
            exp_nbf_leeway_secs: leeway_secs,
            iat_leeway_secs: leeway_secs,
            max_token_age_secs,
        }
    }

    /// يثبّت معرّف المفتاح المتوقّع (`kid`) على سياسة التحقق.
    pub const fn with_pinned_kid(mut self, pinned_kid: &'a str) -> Self {
        self.pinned_kid = Some(pinned_kid);
        self
    }

    /// يضبط قائمة مضيفي `jku`/`x5u` المسموح بهم على سياسة التحقق.
    pub const fn with_allowed_jku_hosts(mut self, allowed_jku_hosts: &'a [String]) -> Self {
        self.allowed_jku_hosts = allowed_jku_hosts;
        self
    }

    /// يضبط هامشي انحراف ساعة منفصلَين لـ `exp`/`nbf` و `iat`.
    pub const fn with_separate_leeways(
        mut self,
        exp_nbf_leeway_secs: u64,
        iat_leeway_secs: u64,
    ) -> Self {
        self.exp_nbf_leeway_secs = exp_nbf_leeway_secs;
        self.iat_leeway_secs = iat_leeway_secs;
        self
    }
}

#[derive(Serialize)]
struct BorrowedJwtHeader<'a> {
    alg: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
}

/// يرمّز ترويسة ومطالبات `JWS`/`JWT` بتنسيق مدمج (`header.claims.sig`) بتوقيع ثابت الطول `SIG_LEN`
/// ويعيد الرمز داخل [`SecretString`]، مع حجز مخزن الإخراج بدقة مسبقة وتصفير مخزن JSON الوسيط (`Zeroizing<Vec<u8>>`)
/// دون تخصيص إضافي لمدخل التوقيع.
pub fn sign_jws_compact<const SIG_LEN: usize, H: Serialize, C: Serialize>(
    header: &H,
    claims: &C,
    sign: impl FnOnce(&[u8]) -> [u8; SIG_LEN],
) -> Result<SecretString, JwtError> {
    let mut json_buf = Zeroizing::new(Vec::with_capacity(512));
    serde_json::to_writer(&mut *json_buf, header).map_err(|_| JwtError::InvalidJson)?;
    let header_json_end = json_buf.len();
    serde_json::to_writer(&mut *json_buf, claims).map_err(|_| JwtError::InvalidJson)?;

    let header_json = &json_buf[..header_json_end];
    let claims_json = &json_buf[header_json_end..];
    let header_b64_len = base64url_encoded_len(header_json.len());
    let claims_b64_len = base64url_encoded_len(claims_json.len());
    let sig_b64_len = base64url_encoded_len(SIG_LEN);

    let signing_input_len = header_b64_len + 1 + claims_b64_len;
    let total_len = signing_input_len + 1 + sig_b64_len;
    let mut out = vec![0u8; total_len];

    base64url_encode_into(header_json, &mut out[..header_b64_len])
        .map_err(|_| JwtError::InvalidBase64Url)?;
    out[header_b64_len] = b'.';
    base64url_encode_into(claims_json, &mut out[header_b64_len + 1..signing_input_len])
        .map_err(|_| JwtError::InvalidBase64Url)?;

    let sig_bytes = Zeroizing::new(sign(&out[..signing_input_len]));
    out[signing_input_len] = b'.';
    base64url_encode_into(sig_bytes.as_slice(), &mut out[signing_input_len + 1..])
        .map_err(|_| JwtError::InvalidBase64Url)?;

    String::from_utf8(out)
        .map(SecretString::new)
        .map_err(|_| JwtError::InvalidBase64Url)
}

fn sign_jwt_hs256_serializable_header<H: Serialize>(
    key: &Hs256Key,
    header: &H,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    sign_jws_compact::<32, _, _>(header, claims, |signing_input| {
        let tag = compute_hs256_mac(key, signing_input);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(tag.as_slice());
        bytes
    })
}

/// يوقّع ترويسة [`SafeJwtHeader`] ومطالبات `JWT` بخوارزمية `HS256` مثبّتة باستخدام مفتاح [`Hs256Key`]
/// محمي بـ `ZeroizeOnDrop` ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_hs256_with_header(
    key: &Hs256Key,
    header: &SafeJwtHeader,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    sign_jwt_hs256_serializable_header(key, header, claims)
}

/// دالة اختبارية فقط لتوقيع ترويسة [`JwtHeader`] غير مفحوصة لاختبار مسارات الرفض؛
/// غير متاحة في إصدارات الإنتاج إلا عند تفعيل الميزة الصريحة `test-forged-headers`.
#[cfg(any(test, feature = "test-forged-headers"))]
pub fn sign_jwt_hs256_with_unvalidated_header(
    key: &Hs256Key,
    header: &JwtHeader,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    sign_jwt_hs256_serializable_header(key, header, claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `HS256` مثبّتة مع معرّف مفتاح اختياري `kid` (مفحوص الأمان) ونوع رمز اختياري `typ`
/// ويعيد الرمز داخل [`SecretString`].
pub fn sign_jwt_hs256(
    key: &Hs256Key,
    kid: Option<&str>,
    typ: Option<&str>,
    claims: &JwtClaims,
) -> Result<SecretString, JwtError> {
    if let Some(kid) = kid {
        validate_safe_kid(kid)?;
    }
    let header = BorrowedJwtHeader {
        alg: "HS256",
        typ,
        kid,
    };
    sign_jwt_hs256_serializable_header(key, &header, claims)
}

/// يفك ترميز مطالبات `JWT` ويتحقق من `iss` و `aud` والثوابت الزمنية وفق [`JwtValidationPolicy`].
pub fn decode_and_validate_jwt_claims(
    claims_b64: &str,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    if claims_b64.len() > DEFAULT_MAX_JWT_CLAIMS_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: claims_b64.len(),
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        });
    }
    let claims_bytes = base64url_decode(claims_b64).map_err(|_| JwtError::InvalidBase64Url)?;
    let claims: JwtClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| JwtError::InvalidJson)?;

    if claims.iss != policy.expected_iss {
        return Err(JwtError::InvalidIssuer {
            expected: policy.expected_iss.to_string(),
            actual: claims.iss,
        });
    }

    if !claims.aud.contains(policy.expected_aud) {
        return Err(JwtError::InvalidAudience {
            expected: policy.expected_aud.to_string(),
            actual: claims.aud.as_display_string(),
        });
    }

    validate_jwt_temporal_claims(
        &JwtTemporalClaims {
            iat: claims.iat,
            nbf: claims.nbf,
            exp: claims.exp,
        },
        &JwtTemporalPolicy {
            now_unix: policy.now_unix,
            exp_nbf_leeway_secs: policy.exp_nbf_leeway_secs,
            iat_leeway_secs: policy.iat_leeway_secs,
            max_token_age_secs: policy.max_token_age_secs,
        },
    )?;

    Ok(claims)
}

/// يتحقق بصرامة ومن دون نسخ لمدخل التوقيع من رمز `JWT HS256` بأولوية المصادقة (`MAC-First`):
/// 1. يفحص حدود هامش الساعة (`<= 30s`).
/// 2. يقسّم الرمز عبر [`split_jwt_parts`] (رافضًا التوقيع الفارغ) ويفحص حدود طول المقاطع دون تخصيص.
/// 3. يفك ترميز الوسم (32 بايت) على المكدس ويتحقق من وسم `HMAC-SHA256` بزمن ثابت **قبل** تحليل الترويسة.
/// 4. يفك ترميز الترويسة المصادَق عليها على المكدس عبر [`decode_jwt_header_into`] ويفحصها عبر
///    [`validate_jwt_header_ref`] (`alg == "HS256"`، رفض `alg: none` و`crit`، فحص `kid` و`jku`/`x5u` و`typ`).
/// 5. يفحص `iss` و `aud` والثوابت الزمنية عبر [`decode_and_validate_jwt_claims`].
pub fn verify_jwt_hs256(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy<'_>,
) -> Result<JwtClaims, JwtError> {
    validate_jwt_leeway(policy.exp_nbf_leeway_secs)?;
    validate_jwt_leeway(policy.iat_leeway_secs)?;

    if token.len() > DEFAULT_MAX_JWT_HS256_TOKEN_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: token.len(),
            max: DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
        });
    }

    let parts = split_jwt_parts(token, true)?;
    if parts.header_b64.len() > DEFAULT_MAX_JWT_HEADER_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.header_b64.len(),
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        });
    }
    if parts.claims_b64.len() > DEFAULT_MAX_JWT_CLAIMS_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.claims_b64.len(),
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        });
    }
    if parts.sig_b64.len() > DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: parts.sig_b64.len(),
            max: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES,
        });
    }

    let sig_bytes = match base64url_decode_fixed::<32>(parts.sig_b64) {
        Ok(bytes) => bytes,
        Err(PrimitiveError::InvalidBase64Url) => return Err(JwtError::InvalidBase64Url),
        Err(_) => return Err(JwtError::InvalidSignature),
    };
    let expected_mac = compute_hs256_mac(key, parts.signing_input.as_bytes());
    if expected_mac != CtDigest32::new(sig_bytes) {
        return Err(JwtError::InvalidSignature);
    }

    let mut header_buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];
    let header = decode_jwt_header_into(parts.header_b64, &mut header_buf)?;

    let header_policy = JwtHeaderPolicy {
        algorithm_policy: AlgorithmPolicy::AllowList(&["HS256"]),
        expected_typ: policy.expected_typ,
        allowed_jku_hosts: policy.allowed_jku_hosts,
        validate_kid_chars: policy.pinned_kid.is_none(),
    };
    validate_jwt_header_ref(&header, &header_policy)?;

    if let Some(pinned_kid) = policy.pinned_kid {
        let actual_kid = header.kid().ok_or(JwtError::MissingKeyId)?;
        if actual_kid != pinned_kid {
            return Err(JwtError::UnpinnedKeyId {
                expected: pinned_kid.to_string(),
                actual: actual_kid.to_string(),
            });
        }
        validate_safe_kid(actual_kid)?;
    }

    decode_and_validate_jwt_claims(parts.claims_b64, policy)
}

/// يفك ترميز مقطع ترويسة `JWT` إلى مخزن `buf` مستعار (على المكدس عادةً) دون أي تخصيص `Vec<u8>`
/// أو تخصيص سلاسل كومة للترويسات الصالحة غير المهروبة.
pub fn decode_jwt_header_into<'a>(
    header_b64: &str,
    buf: &'a mut [u8],
) -> Result<JwtHeaderRef<'a>, JwtError> {
    if header_b64.is_empty() {
        return Err(JwtError::InvalidBase64Url);
    }
    if header_b64.len() > DEFAULT_MAX_JWT_HEADER_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: header_b64.len(),
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        });
    }
    let header_bytes =
        base64url_decode_into(header_b64, buf).map_err(|_| JwtError::InvalidBase64Url)?;
    serde_json::from_slice(header_bytes).map_err(|_| JwtError::InvalidJson)
}

/// يفك ترميز مقطع ترويسة `JWT` (`Base64url` غير مبطَّن + JSON صارم يرفض `crit: null` والحقول المجهولة).
pub fn decode_jwt_header(header_b64: &str) -> Result<JwtHeader, JwtError> {
    if header_b64.is_empty() {
        return Err(JwtError::InvalidBase64Url);
    }
    if header_b64.len() > DEFAULT_MAX_JWT_HEADER_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: header_b64.len(),
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        });
    }
    let mut header_buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];
    let header_bytes = base64url_decode_into(header_b64, &mut header_buf)
        .map_err(|_| JwtError::InvalidBase64Url)?;
    serde_json::from_slice(header_bytes).map_err(|_| JwtError::InvalidJson)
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

    if let Some(nbf) = claims.nbf
        && nbf >= claims.exp
    {
        return Err(JwtError::InvalidTimeWindow {
            nbf,
            exp: claims.exp,
        });
    }

    if let Some(iat) = claims.iat
        && (iat >= claims.exp || iat > policy.now_unix.saturating_add(policy.iat_leeway_secs))
    {
        return Err(JwtError::InvalidIssuedAt {
            iat,
            exp: claims.exp,
            now: policy.now_unix,
        });
    }

    if policy.now_unix >= claims.exp.saturating_add(policy.exp_nbf_leeway_secs) {
        return Err(JwtError::TokenExpired {
            exp: claims.exp,
            now: policy.now_unix,
        });
    }

    if let Some(nbf) = claims.nbf
        && policy.now_unix.saturating_add(policy.exp_nbf_leeway_secs) < nbf
    {
        return Err(JwtError::TokenNotYetValid {
            nbf,
            now: policy.now_unix,
        });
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

fn parse_https_url_authority(url: &str) -> Option<(AuthorityHost<'_>, u16)> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    if rest.is_empty() || rest.contains('@') || rest.contains('\\') {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    parse_authority_host(authority)
}

fn parse_bare_allowlist_host(host: &str) -> Option<AuthorityHost<'_>> {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Ipv6Addr::from_str(inner).ok().map(AuthorityHost::Ipv6);
    }
    if host.is_empty() || host.contains([':', '[', ']', '@']) {
        return None;
    }
    Some(AuthorityHost::Name(host))
}

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق أحد المضيفين المصرّح بهم ومنفذه المسموح
/// دون تهريب `authority`:
/// - قيد المضيف فقط (`"auth.example.com"` أو `"[2001:db8::1]"`) يطابق المنفذ `443` فقط (ضمنيًا أو `:443`).
/// - قيد `host:port` الصريح (`"auth.example.com:8443"` أو `"[2001:db8::1]:8443"`) يطابق ذلك المضيف وذلك المنفذ حصرًا.
/// - تُقارن عناوين IPv6 المحصورة بأقواس مربعة (`RFC 3986`) بصورتها القياسية، وتُرفض المنافذ الصفرية أو ذات الأصفار البادئة مثل `:000443`.
pub fn is_allowed_https_url(url: &str, allowed_hosts: &[impl AsRef<str>]) -> bool {
    let Some((host, port)) = parse_https_url_authority(url) else {
        return false;
    };
    allowed_hosts.iter().any(|entry| {
        parse_authority_host(entry.as_ref()).is_some_and(|(allowed_host, allowed_port)| {
            allowed_host.matches(host) && allowed_port == port
        })
    })
}

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق أحد المضيفين المجردين (دون منفذ مضمّن)
/// وأحد المنافذ غير الصفرية المصرّح بها دون أي تخصيص كومة.
pub fn is_allowed_https_url_with_ports(
    url: &str,
    allowed_hosts: &[impl AsRef<str>],
    allowed_ports: &[u16],
) -> bool {
    let Some((host, port)) = parse_https_url_authority(url) else {
        return false;
    };
    if !allowed_ports.iter().any(|&p| p != 0 && p == port) {
        return false;
    }
    allowed_hosts.iter().any(|entry| {
        parse_bare_allowlist_host(entry.as_ref())
            .is_some_and(|allowed_host| allowed_host.matches(host))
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

#[cold]
fn alg_none_error(alg: &str) -> JwtError {
    JwtError::AlgNoneForbidden(alg.to_owned())
}

#[cold]
fn disallowed_alg_error(alg: &str) -> JwtError {
    JwtError::DisallowedAlgorithm(alg.to_owned())
}

#[cold]
fn unsupported_crit_error(crit: &[impl AsRef<str>]) -> JwtError {
    JwtError::UnsupportedCriticalHeader(crit.iter().map(|s| s.as_ref().to_owned()).collect())
}

#[cold]
fn invalid_typ_error(expected: &str, actual: Option<&str>) -> JwtError {
    JwtError::InvalidTokenType {
        expected: expected.to_owned(),
        actual: actual.map(str::to_owned),
    }
}

fn validate_jwt_header_fields(
    alg: &str,
    typ: Option<&str>,
    kid: Option<&str>,
    jku: Option<&str>,
    x5u: Option<&str>,
    crit: Option<&[impl AsRef<str>]>,
    policy: &JwtHeaderPolicy<'_>,
) -> Result<(), JwtError> {
    if alg.trim().eq_ignore_ascii_case("none") {
        return Err(alg_none_error(alg));
    }
    if alg.is_empty() || alg.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(disallowed_alg_error(alg));
    }

    let AlgorithmPolicy::AllowList(algs) = policy.algorithm_policy;
    if algs.is_empty() || !algs.contains(&alg) {
        return Err(disallowed_alg_error(alg));
    }

    // RFC 7515 §4.1.11: أي معامل حرج غير مفهوم (أو قائمة crit فارغة) يجب أن يرفض الرمز فورًا
    if let Some(crit) = crit {
        return Err(unsupported_crit_error(crit));
    }

    if policy.validate_kid_chars
        && let Some(kid) = kid
    {
        validate_safe_kid(kid)?;
    }

    for url in [jku, x5u].into_iter().flatten() {
        if !is_allowed_https_url(url, policy.allowed_jku_hosts) {
            return Err(JwtError::UntrustedKeyUrl);
        }
    }

    if let Some(expected_typ) = policy.expected_typ {
        let matched = match (typ, normalize_jwt_typ(expected_typ)) {
            (Some(actual), Some(norm_expected)) => normalize_jwt_typ(actual)
                .is_some_and(|norm_actual| norm_actual.eq_ignore_ascii_case(norm_expected)),
            _ => false,
        };
        if !matched {
            return Err(invalid_typ_error(expected_typ, typ));
        }
    }

    Ok(())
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
    validate_jwt_header_fields(
        &header.alg,
        header.typ.as_deref(),
        header.kid.as_deref(),
        header.jku.as_deref(),
        header.x5u.as_deref(),
        header.crit.as_deref(),
        policy,
    )
}

/// يتحقق بصرامة من ترويسة `JWT` مستعارة ([`JwtHeaderRef`]) دون أي تخصيص كومة على الترويسات الصالحة.
pub fn validate_jwt_header_ref(
    header: &JwtHeaderRef<'_>,
    policy: &JwtHeaderPolicy<'_>,
) -> Result<(), JwtError> {
    validate_jwt_header_fields(
        header.alg(),
        header.typ(),
        header.kid(),
        header.jku(),
        header.x5u(),
        header.crit.as_deref(),
        policy,
    )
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

    fn sample_hs256_claims() -> JwtClaims {
        JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.test".to_string(),
            aud: JwtAudience::from("api.example.test"),
            jti: Some("jti-001".to_string()),
            iat: Some(1_700_000_000),
            exp: 1_700_000_900,
            nbf: Some(1_700_000_000),
        }
    }

    #[test]
    fn split_jwt_parts_borrows_contiguous_signing_input_without_allocation() {
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig123";
        let parts = split_jwt_parts(token, true).unwrap();
        assert_eq!(parts.header_b64, "eyJhbGciOiJIUzI1NiJ9");
        assert_eq!(parts.claims_b64, "eyJzdWIiOiJ1MSJ9");
        assert_eq!(parts.sig_b64, "sig123");
        assert_eq!(parts.signing_input, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9");
        assert_eq!(parts.signing_input.as_ptr(), token.as_ptr());

        // Empty signature allowed only when require_non_empty_sig == false
        assert_eq!(split_jwt_parts("a.b.", true), Err(JwtError::MalformedToken));
        let empty_sig = split_jwt_parts("a.b.", false).unwrap();
        assert_eq!(empty_sig.sig_b64, "");
        assert_eq!(empty_sig.signing_input, "a.b");

        // Reject malformed segment counts or empty header/claims
        for bad in ["", "a", "a.b", "a.b.c.d", ".b.c", "a..c", ".."] {
            assert_eq!(split_jwt_parts(bad, false), Err(JwtError::MalformedToken));
        }
    }

    #[test]
    fn hs256_sign_and_verify_roundtrip_and_tamper_rejection() {
        let key = Hs256Key::new([0x5Au8; 32]);
        let wrong_key = Hs256Key::new([0x5Bu8; 32]);
        let claims = sample_hs256_claims();
        let policy = JwtValidationPolicy::strict(
            "https://auth.example.test",
            "api.example.test",
            Some("JWT"),
            1_700_000_100,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        )
        .with_pinned_kid("k-2026-01");

        let token = sign_jwt_hs256(&key, Some("k-2026-01"), Some("JWT"), &claims).unwrap();
        assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
        assert_eq!(
            verify_jwt_hs256(token.as_str(), &key, &policy),
            Ok(claims.clone())
        );

        // Wrong key
        assert_eq!(
            verify_jwt_hs256(token.as_str(), &wrong_key, &policy),
            Err(JwtError::InvalidSignature)
        );

        // Tampered signature byte
        let parts = split_jwt_parts(token.as_str(), true).unwrap();
        let mut sig = base64url_decode(parts.sig_b64).unwrap();
        sig[0] ^= 0x01;
        let tampered_sig = format!("{}.{}", parts.signing_input, base64url_encode(&sig));
        assert_eq!(
            verify_jwt_hs256(&tampered_sig, &key, &policy),
            Err(JwtError::InvalidSignature)
        );

        // Tampered payload
        let mut escalated = claims;
        escalated.sub = "admin".to_string();
        let escalated_b64 = base64url_encode(&serde_json::to_vec(&escalated).unwrap());
        let tampered_payload = format!("{}.{}.{}", parts.header_b64, escalated_b64, parts.sig_b64);
        assert_eq!(
            verify_jwt_hs256(&tampered_payload, &key, &policy),
            Err(JwtError::InvalidSignature)
        );
    }

    #[test]
    fn verify_jwt_hs256_rejects_alg_none_wrong_alg_and_bad_pinned_kid() {
        let key = Hs256Key::new([0x5Au8; 32]);
        let claims = sample_hs256_claims();
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let policy = JwtValidationPolicy::strict(
            "https://auth.example.test",
            "api.example.test",
            Some("JWT"),
            1_700_000_100,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        )
        .with_pinned_kid("k-2026-01");

        // MAC-first: unsigned or forged alg: none is rejected before header decoding
        let dummy_sig = base64url_encode(b"forged-signature");
        for none_alg in ["none", "None", "NONE"] {
            let hdr = JwtHeader {
                alg: none_alg.to_string(),
                typ: Some("JWT".to_string()),
                kid: Some("k-2026-01".to_string()),
                jku: None,
                x5u: None,
                crit: None,
            };
            let hdr_b64 = base64url_encode(&serde_json::to_vec(&hdr).unwrap());
            let unsigned = format!("{hdr_b64}.{claims_b64}.");
            assert_eq!(
                verify_jwt_hs256(&unsigned, &key, &policy),
                Err(JwtError::MalformedToken)
            );
            let forged_sig = format!("{hdr_b64}.{claims_b64}.{dummy_sig}");
            assert_eq!(
                verify_jwt_hs256(&forged_sig, &key, &policy),
                Err(JwtError::InvalidSignature)
            );
            // Validly HMAC-signed alg: none still fails closed at header validation
            let signed_none = sign_jwt_hs256_with_unvalidated_header(&key, &hdr, &claims).unwrap();
            assert_eq!(
                verify_jwt_hs256(signed_none.as_str(), &key, &policy),
                Err(JwtError::AlgNoneForbidden(none_alg.to_string()))
            );
        }

        // Wrong algorithm (RS256 / HS512 / EdDSA)
        for bad_alg in ["RS256", "HS512", "EdDSA"] {
            let hdr = JwtHeader {
                alg: bad_alg.to_string(),
                typ: Some("JWT".to_string()),
                kid: Some("k-2026-01".to_string()),
                jku: None,
                x5u: None,
                crit: None,
            };
            let forged = sign_jwt_hs256_with_unvalidated_header(&key, &hdr, &claims).unwrap();
            assert_eq!(
                verify_jwt_hs256(forged.as_str(), &key, &policy),
                Err(JwtError::DisallowedAlgorithm(bad_alg.to_string()))
            );
        }

        // Unpinned kid and missing kid
        let wrong_kid_tok = sign_jwt_hs256(&key, Some("k-other"), Some("JWT"), &claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(wrong_kid_tok.as_str(), &key, &policy),
            Err(JwtError::UnpinnedKeyId {
                expected: "k-2026-01".to_string(),
                actual: "k-other".to_string(),
            })
        );
        let no_kid_tok = sign_jwt_hs256(&key, None, Some("JWT"), &claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(no_kid_tok.as_str(), &key, &policy),
            Err(JwtError::MissingKeyId)
        );
    }

    #[test]
    fn verify_jwt_hs256_rejects_duplicate_json_keys_explicit_nulls_and_claim_mismatches() {
        let key = Hs256Key::new([0x5Au8; 32]);
        let claims = sample_hs256_claims();
        let policy = JwtValidationPolicy::strict(
            "https://auth.example.test",
            "api.example.test",
            Some("JWT"),
            1_700_000_100,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        );

        // Duplicate JSON keys in header
        let dup_hdr_b64 = base64url_encode(br#"{"alg":"HS256","alg":"none","typ":"JWT"}"#);
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let dup_hdr_input = format!("{dup_hdr_b64}.{claims_b64}");
        let dup_hdr_sig =
            base64url_encode(compute_hs256_mac(&key, dup_hdr_input.as_bytes()).as_slice());
        assert_eq!(
            verify_jwt_hs256(&format!("{dup_hdr_input}.{dup_hdr_sig}"), &key, &policy),
            Err(JwtError::InvalidJson)
        );

        // Explicit null for nbf / iat / jti in claims
        let hdr_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        for bad_claims_json in [
            r#"{"sub":"u","iss":"https://auth.example.test","aud":"api.example.test","exp":1700000900,"nbf":null}"#,
            r#"{"sub":"u","iss":"https://auth.example.test","aud":"api.example.test","exp":1700000900,"iat":null}"#,
            r#"{"sub":"u","iss":"https://auth.example.test","aud":"api.example.test","exp":1700000900,"jti":null}"#,
            r#"{"sub":"u","sub":"admin","iss":"https://auth.example.test","aud":"api.example.test","exp":1700000900}"#,
        ] {
            let bad_b64 = base64url_encode(bad_claims_json.as_bytes());
            let input = format!("{hdr_b64}.{bad_b64}");
            let sig = base64url_encode(compute_hs256_mac(&key, input.as_bytes()).as_slice());
            assert_eq!(
                verify_jwt_hs256(&format!("{input}.{sig}"), &key, &policy),
                Err(JwtError::InvalidJson)
            );
        }

        // Issuer and audience mismatch
        let mut bad_iss = claims.clone();
        bad_iss.iss = "https://evil.example".to_string();
        let bad_iss_tok = sign_jwt_hs256(&key, None, Some("JWT"), &bad_iss).unwrap();
        assert_eq!(
            verify_jwt_hs256(bad_iss_tok.as_str(), &key, &policy),
            Err(JwtError::InvalidIssuer {
                expected: "https://auth.example.test".to_string(),
                actual: "https://evil.example".to_string(),
            })
        );

        let mut bad_aud = claims.clone();
        bad_aud.aud = JwtAudience::from("other-api");
        let bad_aud_tok = sign_jwt_hs256(&key, None, Some("JWT"), &bad_aud).unwrap();
        assert_eq!(
            verify_jwt_hs256(bad_aud_tok.as_str(), &key, &policy),
            Err(JwtError::InvalidAudience {
                expected: "api.example.test".to_string(),
                actual: "other-api".to_string(),
            })
        );

        // Multi-audience accepted when expected_aud is included
        let mut multi_aud = claims;
        multi_aud.aud = JwtAudience::Multiple(vec![
            "other-service".to_string(),
            "api.example.test".to_string(),
        ]);
        let multi_aud_tok = sign_jwt_hs256(&key, None, Some("JWT"), &multi_aud).unwrap();
        assert_eq!(
            verify_jwt_hs256(multi_aud_tok.as_str(), &key, &policy),
            Ok(multi_aud)
        );
    }

    #[test]
    fn sign_jwt_hs256_rejects_unsafe_kid() {
        let key = Hs256Key::new([0x5Au8; 32]);
        let claims = sample_hs256_claims();
        for bad_kid in ["", ".", "..", "../secret", "a/b", "a\\b", "k\0id"] {
            assert_eq!(
                sign_jwt_hs256(&key, Some(bad_kid), Some("JWT"), &claims).unwrap_err(),
                JwtError::UnsafeKid
            );
        }
    }

    #[test]
    fn safe_jwt_header_pins_hs256_and_rejects_unsafe_fields() {
        let safe = SafeJwtHeader::hs256()
            .with_typ("JWT")
            .with_kid("k-2026-01")
            .unwrap();
        assert_eq!(safe.alg(), "HS256");
        assert_eq!(safe.typ(), Some("JWT"));
        assert_eq!(safe.kid(), Some("k-2026-01"));

        let key = Hs256Key::new([0x5Au8; 32]);
        let claims = sample_hs256_claims();
        let policy = JwtValidationPolicy::strict(
            "https://auth.example.test",
            "api.example.test",
            Some("JWT"),
            1_700_000_100,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        )
        .with_pinned_kid("k-2026-01");
        let signed = sign_jwt_hs256_with_header(&key, &safe, &claims).unwrap();
        assert_eq!(format!("{signed:?}"), "SecretString([REDACTED])");
        assert_eq!(verify_jwt_hs256(signed.as_str(), &key, &policy), Ok(claims));

        // Unsafe kid via builder
        assert_eq!(
            SafeJwtHeader::hs256().with_kid("../etc/passwd"),
            Err(JwtError::UnsafeKid)
        );

        // Non-HS256 algorithm via try_from_header
        let alg_none = JwtHeader {
            alg: "none".to_string(),
            typ: Some("JWT".to_string()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };
        assert_eq!(
            SafeJwtHeader::try_from_header(&alg_none),
            Err(JwtError::AlgNoneForbidden("none".to_string()))
        );

        let rs256 = JwtHeader {
            alg: "RS256".to_string(),
            typ: Some("JWT".to_string()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };
        assert_eq!(
            SafeJwtHeader::try_from_header(&rs256),
            Err(JwtError::DisallowedAlgorithm("RS256".to_string()))
        );

        // jku / x5u / crit rejected
        let with_jku = JwtHeader {
            alg: "HS256".to_string(),
            typ: None,
            kid: None,
            jku: Some("https://auth.example.test/jwks.json".to_string()),
            x5u: None,
            crit: None,
        };
        assert_eq!(
            SafeJwtHeader::try_from_header(&with_jku),
            Err(JwtError::UntrustedKeyUrl)
        );

        let with_x5u = JwtHeader {
            alg: "HS256".to_string(),
            typ: None,
            kid: None,
            jku: None,
            x5u: Some("https://auth.example.test/cert.pem".to_string()),
            crit: None,
        };
        assert_eq!(
            SafeJwtHeader::try_from_header(&with_x5u),
            Err(JwtError::UntrustedKeyUrl)
        );

        let with_crit = JwtHeader {
            alg: "HS256".to_string(),
            typ: None,
            kid: None,
            jku: None,
            x5u: None,
            crit: Some(vec!["b64".to_string()]),
        };
        assert_eq!(
            SafeJwtHeader::try_from_header(&with_crit),
            Err(JwtError::UnsupportedCriticalHeader(vec!["b64".to_string()]))
        );

        let with_bad_kid = JwtHeader {
            alg: "HS256".to_string(),
            typ: None,
            kid: Some("a/b".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        };
        assert_eq!(
            SafeJwtHeader::try_from_header(&with_bad_kid),
            Err(JwtError::UnsafeKid)
        );
    }

    #[test]
    fn jwt_decoders_and_verifier_reject_oversized_segments_before_decode() {
        let key = Hs256Key::new([0x5Au8; 32]);
        let policy = JwtValidationPolicy::strict(
            "https://auth.example.test",
            "api.example.test",
            Some("JWT"),
            1_700_000_100,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        );

        let oversized_hdr = "A".repeat(DEFAULT_MAX_JWT_HEADER_BYTES + 1);
        assert_eq!(
            decode_jwt_header(&oversized_hdr),
            Err(JwtError::TokenTooLarge {
                actual: DEFAULT_MAX_JWT_HEADER_BYTES + 1,
                max: DEFAULT_MAX_JWT_HEADER_BYTES,
            })
        );
        let oversized_hdr_tok = format!("{oversized_hdr}.AAAA.BBBB");
        assert_eq!(
            verify_jwt_hs256(&oversized_hdr_tok, &key, &policy),
            Err(JwtError::TokenTooLarge {
                actual: DEFAULT_MAX_JWT_HEADER_BYTES + 1,
                max: DEFAULT_MAX_JWT_HEADER_BYTES,
            })
        );

        let oversized_claims = "A".repeat(DEFAULT_MAX_JWT_CLAIMS_BYTES + 1);
        assert_eq!(
            decode_and_validate_jwt_claims(&oversized_claims, &policy),
            Err(JwtError::TokenTooLarge {
                actual: DEFAULT_MAX_JWT_CLAIMS_BYTES + 1,
                max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
            })
        );
        let valid_hdr = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let oversized_claims_tok = format!("{valid_hdr}.{oversized_claims}.BBBB");
        assert_eq!(
            verify_jwt_hs256(&oversized_claims_tok, &key, &policy),
            Err(JwtError::TokenTooLarge {
                actual: DEFAULT_MAX_JWT_CLAIMS_BYTES + 1,
                max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
            })
        );
    }

    #[test]
    fn decode_jwt_header_into_borrows_unescaped_handles_escapes_and_rejects_nulls() {
        let mut buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];

        // Unescaped JSON borrows directly from the stack buffer
        let plain_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
        let plain = decode_jwt_header_into(&plain_b64, &mut buf).unwrap();
        assert!(matches!(plain.alg, Cow::Borrowed("HS256")));
        assert!(matches!(plain.typ, Some(Cow::Borrowed("JWT"))));
        assert!(matches!(plain.kid, Some(Cow::Borrowed("k1"))));

        // Escaped JSON strings still deserialize cleanly
        let escaped_b64 = base64url_encode(br#"{"alg":"HS256","typ":"\u004aWT"}"#);
        let escaped = decode_jwt_header_into(&escaped_b64, &mut buf).unwrap();
        assert_eq!(escaped.alg(), "HS256");
        assert_eq!(escaped.typ(), Some("JWT"));

        // Explicit nulls and unknown fields fail closed
        for bad in [
            br#"{"alg":"HS256","crit":null}"#.as_slice(),
            br#"{"alg":"HS256","typ":null}"#.as_slice(),
            br#"{"alg":"HS256","unknown":"x"}"#.as_slice(),
        ] {
            let b64 = base64url_encode(bad);
            assert_eq!(
                decode_jwt_header_into(&b64, &mut buf),
                Err(JwtError::InvalidJson)
            );
        }
    }

    #[test]
    fn is_allowed_https_url_with_ports_matches_bare_hosts_and_rejects_invalid_entries() {
        assert!(is_allowed_https_url_with_ports(
            "https://auth.example.com:8443/jwks.json",
            &["auth.example.com"],
            &[443, 8443]
        ));
        assert!(is_allowed_https_url_with_ports(
            "https://auth.example.com/jwks.json",
            &["auth.example.com"],
            &[443]
        ));
        assert!(is_allowed_https_url_with_ports(
            "https://[2001:db8::1]:8443/jwks.json",
            &["[2001:0db8::1]"],
            &[8443]
        ));
        // Port 0 in allowlist must be ignored
        assert!(!is_allowed_https_url_with_ports(
            "https://auth.example.com:0/jwks.json",
            &["auth.example.com"],
            &[0, 443]
        ));
        // Host entry with embedded port is rejected as non-bare
        assert!(!is_allowed_https_url_with_ports(
            "https://auth.example.com:8443/jwks.json",
            &["auth.example.com:8443"],
            &[8443]
        ));
    }

    #[test]
    fn sign_jws_compact_frames_custom_signature_lengths() {
        let header = BorrowedJwtHeader {
            alg: "EdDSA",
            typ: Some("JWT"),
            kid: Some("ed-1"),
        };
        let claims = sample_hs256_claims();
        let token = sign_jws_compact::<64, _, _>(&header, &claims, |_| [0xABu8; 64]).unwrap();
        let parts = split_jwt_parts(token.as_str(), true).unwrap();
        let decoded_sig = base64url_decode_fixed::<64>(parts.sig_b64).unwrap();
        assert_eq!(decoded_sig, [0xABu8; 64]);
    }

    #[test]
    fn sign_jws_compact_returns_redacted_zeroize_on_drop_secret_string() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_value: &T) {}

        let header = BorrowedJwtHeader {
            alg: "EdDSA",
            typ: Some("JWT"),
            kid: Some("ed-1"),
        };
        let claims = sample_hs256_claims();
        let token = sign_jws_compact::<64, _, _>(&header, &claims, |_| [0xCDu8; 64]).unwrap();
        assert_zeroize_on_drop(&token);
        assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
        assert!(!format!("{token:?}").contains(token.as_str()));
    }

    #[test]
    fn verify_jwt_hs256_and_split_jwt_parts_reject_oversized_signature_in_o1() {
        assert_eq!(DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, 43);
        let key = Hs256Key::new([0x5Au8; 32]);
        let policy = JwtValidationPolicy::strict(
            "https://auth.example.internal",
            "billing-api",
            Some("JWT"),
            1_750_000_100,
            30,
            Some(3_600),
        );

        // 1 MiB signature suffix rejected before split_jwt_parts
        let one_mib_sig = format!("AAAA.BBBB.{}", "C".repeat(1024 * 1024));
        assert_eq!(
            verify_jwt_hs256(&one_mib_sig, &key, &policy),
            Err(JwtError::TokenTooLarge {
                actual: one_mib_sig.len(),
                max: DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
            })
        );
        assert_eq!(
            split_jwt_parts(&one_mib_sig, true),
            Err(JwtError::TokenTooLarge {
                actual: one_mib_sig.len(),
                max: DEFAULT_MAX_JWT_TOKEN_BYTES,
            })
        );

        // Total length within cap, but signature exceeds 43 bytes -> rejected before base64 decode
        let overlong_sig = format!(
            "AAAA.BBBB.{}",
            "C".repeat(DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES + 1)
        );
        assert_eq!(
            verify_jwt_hs256(&overlong_sig, &key, &policy),
            Err(JwtError::TokenTooLarge {
                actual: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES + 1,
                max: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES,
            })
        );
    }
}
