//! مطالبات `JWT` (`JwtClaims`، `JwtAudience`) والتحقق الزمني وفك ترميز المطالبات على المكدس.

use super::{
    DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, DEFAULT_MAX_JWT_CLAIMS_BYTES,
    InlineLabel, JwtError, MAX_DECODED_JWT_CLAIMS_BYTES, deserialize_non_null_string,
    deserialize_non_null_u64, normalize_jwt_typ, validate_safe_kid,
};
use crate::encoding::{base64url_decode_into, base64url_decoded_len_exact};
use authority_primitives::{HttpsUrl, ValidatedAuthority};
use serde::{Deserialize, Serialize};
use stack_buf_primitives::StackScratch;
use std::borrow::Cow;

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

    /// تمثيل نصي موحّد للعرض في الاستجابات ورسائل الخطأ مع استعارة [`Self::Single`] دون نسخ.
    pub fn as_display_string(&self) -> Cow<'_, str> {
        match self {
            Self::Single(aud) => Cow::Borrowed(aud.as_str()),
            Self::Multiple(auds) => Cow::Owned(auds.join(",")),
        }
    }

    /// يبني ملصقًا مضمَّنًا على المكدّس ([`InlineLabel`]) بصفر تخصيصات كومة لرسائل الخطأ.
    pub fn to_inline_label(&self) -> InlineLabel {
        match self {
            Self::Single(aud) => InlineLabel::from_str_trunc(aud),
            Self::Multiple(auds) => InlineLabel::from_joined(auds, ","),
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

/// سياسة التحقق الموحّدة المستعارة لرموز `JWT` دون أي تخصيصات كومة في المسار الساخن
/// (بحقول خاصة لمنع تجاوز حدود هامش الساعة وعمر الرمز عبر التهيئة المباشرة).
///
/// محاولة بناء حقول `JwtValidationPolicy` مباشرةً من خارج الوحدة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use token_primitives::JwtValidationPolicy;
///
/// let _forged = JwtValidationPolicy {
///     expected_iss: "https://auth.example.test",
///     expected_aud: "api.example.test",
///     expected_typ: None,
///     pinned_kid: None,
///     allowed_jku_hosts: &[],
///     now_unix: 1_700_000_000,
///     exp_nbf_leeway_secs: u64::MAX,
///     iat_leeway_secs: u64::MAX,
///     max_token_age_secs: None,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtValidationPolicy<'a> {
    expected_iss: &'a str,
    expected_aud: &'a str,
    /// نوع الرمز المتوقّع في `header.typ` (مثل `Some("JWT")` أو `Some("at+jwt")`).
    expected_typ: Option<&'a str>,
    /// معرّف المفتاح المثبّت (`kid`) إن كانت السياسة تفرض تثبيت `kid` معيّن.
    pinned_kid: Option<&'a str>,
    /// قائمة السلطات المحقَّقة مسبقًا (`https://`) المسموح بها في `jku`/`x5u` (فارغة افتراضيًا).
    allowed_jku_hosts: &'a [ValidatedAuthority<'a, HttpsUrl>],
    now_unix: u64,
    exp_nbf_leeway_secs: u64,
    iat_leeway_secs: u64,
    /// السقف الأقصى لعمر الرمز بالثواني (`None` لتعطيل السقف صراحةً).
    max_token_age_secs: Option<u64>,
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

    /// مُنشئ مُتحقَّق منه وقت البناء يفرض حدود `iss`/`aud` غير الفارغة، وسلامة `typ` إن وُجد،
    /// وسقف هامش الساعة (`<= DEFAULT_JWT_MAX_LEEWAY_SECS`)، وسقف عمر الرمز (`<= DEFAULT_JWT_MAX_TOKEN_AGE_SECS`).
    pub fn try_strict(
        expected_iss: &'a str,
        expected_aud: &'a str,
        expected_typ: Option<&'a str>,
        now_unix: u64,
        leeway_secs: u64,
        max_token_age_secs: Option<u64>,
    ) -> Result<Self, JwtError> {
        if expected_iss.is_empty() {
            return Err(JwtError::InvalidIssuer {
                expected: InlineLabel::from_str_trunc("non-empty issuer"),
                actual: InlineLabel::from_str_trunc(expected_iss),
            });
        }
        if expected_aud.is_empty() {
            return Err(JwtError::InvalidAudience {
                expected: InlineLabel::from_str_trunc("non-empty audience"),
                actual: InlineLabel::from_str_trunc(expected_aud),
            });
        }
        if let Some(typ) = expected_typ
            && normalize_jwt_typ(typ).is_none()
        {
            return Err(JwtError::InvalidTokenType {
                expected: InlineLabel::from_str_trunc("valid RFC 7515/9068 typ"),
                actual: Some(InlineLabel::from_str_trunc(typ)),
            });
        }
        validate_jwt_leeway(leeway_secs)?;
        if let Some(max_age) = max_token_age_secs
            && (max_age == 0 || max_age > DEFAULT_JWT_MAX_TOKEN_AGE_SECS)
        {
            return Err(JwtError::TokenLifetimeExceeded {
                lifetime_secs: max_age,
                max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            });
        }
        Ok(Self::strict(
            expected_iss,
            expected_aud,
            expected_typ,
            now_unix,
            leeway_secs,
            max_token_age_secs,
        ))
    }

    /// يثبّت معرّف المفتاح المتوقّع (`kid`) على سياسة التحقق.
    pub const fn with_pinned_kid(mut self, pinned_kid: &'a str) -> Self {
        self.pinned_kid = Some(pinned_kid);
        self
    }

    /// يثبّت معرّف المفتاح المتوقّع (`kid`) بعد التحقق من أمان محارفه عبر [`validate_safe_kid`].
    pub fn try_with_pinned_kid(mut self, pinned_kid: &'a str) -> Result<Self, JwtError> {
        validate_safe_kid(pinned_kid)?;
        self.pinned_kid = Some(pinned_kid);
        Ok(self)
    }

    /// يضبط قائمة سلطات `jku`/`x5u` المحقَّقة مسبقًا على سياسة التحقق.
    pub const fn with_allowed_jku_hosts(
        mut self,
        allowed_jku_hosts: &'a [ValidatedAuthority<'a, HttpsUrl>],
    ) -> Self {
        self.allowed_jku_hosts = allowed_jku_hosts;
        self
    }

    /// يضبط نوع الرمز المتوقّع (`expected_typ`) على سياسة التحقق.
    pub const fn with_expected_typ(mut self, expected_typ: Option<&'a str>) -> Self {
        self.expected_typ = expected_typ;
        self
    }

    /// يضبط المصدِر المتوقّع (`expected_iss`) على سياسة التحقق.
    pub const fn with_expected_iss(mut self, expected_iss: &'a str) -> Self {
        self.expected_iss = expected_iss;
        self
    }

    /// يضبط الجمهور المتوقّع (`expected_aud`) على سياسة التحقق.
    pub const fn with_expected_aud(mut self, expected_aud: &'a str) -> Self {
        self.expected_aud = expected_aud;
        self
    }

    /// يضبط الطابع الزمني الحالي (`now_unix`) على سياسة التحقق.
    pub const fn with_now_unix(mut self, now_unix: u64) -> Self {
        self.now_unix = now_unix;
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

    /// يضبط هامشي انحراف ساعة منفصلَين بعد التحقق من أن كليهما ضمن السقف القياسي (`<= 30s`).
    pub fn try_with_separate_leeways(
        mut self,
        exp_nbf_leeway_secs: u64,
        iat_leeway_secs: u64,
    ) -> Result<Self, JwtError> {
        validate_jwt_leeway(exp_nbf_leeway_secs)?;
        validate_jwt_leeway(iat_leeway_secs)?;
        self.exp_nbf_leeway_secs = exp_nbf_leeway_secs;
        self.iat_leeway_secs = iat_leeway_secs;
        Ok(self)
    }

    /// يضبط السقف الأقصى لعمر الرمز بعد التحقق من أنه ضمن النطاق الآمن (`1..=DEFAULT_JWT_MAX_TOKEN_AGE_SECS`).
    pub fn try_with_max_token_age(
        mut self,
        max_token_age_secs: Option<u64>,
    ) -> Result<Self, JwtError> {
        if let Some(max_age) = max_token_age_secs
            && (max_age == 0 || max_age > DEFAULT_JWT_MAX_TOKEN_AGE_SECS)
        {
            return Err(JwtError::TokenLifetimeExceeded {
                lifetime_secs: max_age,
                max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
            });
        }
        self.max_token_age_secs = max_token_age_secs;
        Ok(self)
    }

    /// يعيد المصدِر المتوقّع (`expected_iss`) للقراءة فقط.
    pub const fn expected_iss(&self) -> &'a str {
        self.expected_iss
    }

    /// يعيد الجمهور المتوقّع (`expected_aud`) للقراءة فقط.
    pub const fn expected_aud(&self) -> &'a str {
        self.expected_aud
    }

    /// يعيد نوع الرمز المتوقّع (`expected_typ`) للقراءة فقط.
    pub const fn expected_typ(&self) -> Option<&'a str> {
        self.expected_typ
    }

    /// يعيد معرّف المفتاح المثبّت (`pinned_kid`) للقراءة فقط.
    pub const fn pinned_kid(&self) -> Option<&'a str> {
        self.pinned_kid
    }

    /// يعيد قائمة سلطات `jku`/`x5u` المسموح بها للقراءة فقط.
    pub const fn allowed_jku_hosts(&self) -> &'a [ValidatedAuthority<'a, HttpsUrl>] {
        self.allowed_jku_hosts
    }

    /// يعيد الطابع الزمني الحالي (`now_unix`) للقراءة فقط.
    pub const fn now_unix(&self) -> u64 {
        self.now_unix
    }

    /// يعيد هامش انحراف الساعة لـ `exp`/`nbf` بالثواني للقراءة فقط.
    pub const fn exp_nbf_leeway_secs(&self) -> u64 {
        self.exp_nbf_leeway_secs
    }

    /// يعيد هامش انحراف الساعة لـ `iat` بالثواني للقراءة فقط.
    pub const fn iat_leeway_secs(&self) -> u64 {
        self.iat_leeway_secs
    }

    /// يعيد السقف الأقصى لعمر الرمز بالثواني للقراءة فقط.
    pub const fn max_token_age_secs(&self) -> Option<u64> {
        self.max_token_age_secs
    }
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
/// وسقف أقصى غير صفري لعمر الرمز (`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600` افتراضيًا).
///
/// جميع الحقول خاصة لمنع تمرير هوامش ساعة غير محصورة أو سقف عمر صفري بتجاوز البناة المتحقَّق منهم:
///
/// ```compile_fail,E0451
/// use token_primitives::JwtTemporalPolicy;
///
/// // ❌ خطأ ترجمة E0451: حقول JwtTemporalPolicy خاصة ويجب بناؤها عبر البناة المتحقَّق منهم
/// let _forged = JwtTemporalPolicy {
///     now_unix: 1_750_000_000,
///     exp_nbf_leeway_secs: 999,
///     iat_leeway_secs: 0,
///     max_token_age_secs: Some(0),
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtTemporalPolicy {
    now_unix: u64,
    exp_nbf_leeway_secs: u64,
    iat_leeway_secs: u64,
    max_token_age_secs: Option<u64>,
}

impl JwtTemporalPolicy {
    /// ينشئ سياسة زمنية متحقَّقًا منها تفرض `exp_nbf_leeway_secs <= 30s` و`iat_leeway_secs <= 30s`
    /// وتمنع `max_token_age_secs == Some(0)` بفشل مغلق.
    pub fn new(
        now_unix: u64,
        exp_nbf_leeway_secs: u64,
        iat_leeway_secs: u64,
        max_token_age_secs: Option<u64>,
    ) -> Result<Self, JwtError> {
        validate_jwt_leeway(exp_nbf_leeway_secs)?;
        validate_jwt_leeway(iat_leeway_secs)?;
        if matches!(max_token_age_secs, Some(0)) {
            return Err(JwtError::InvalidMaxTokenAge);
        }
        Ok(Self { now_unix, exp_nbf_leeway_secs, iat_leeway_secs, max_token_age_secs })
    }

    /// سياسة زمنية بهامش انحراف ساعة موحّد (`<= 30s`) لكل من `exp`/`nbf` و`iat` مع سقف عمر افتراضي (`3_600s`).
    pub fn with_uniform_leeway(now_unix: u64, leeway_secs: u64) -> Result<Self, JwtError> {
        Self::new(now_unix, leeway_secs, leeway_secs, Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS))
    }

    /// سياسة زمنية صارمة بهامش صفري لـ `exp`/`nbf` وهامش مخصّص (`<= 30s`) لـ `iat` فقط مع سقف عمر افتراضي (`3_600s`).
    pub fn strict_exp_nbf(now_unix: u64, iat_leeway_secs: u64) -> Result<Self, JwtError> {
        Self::new(now_unix, 0, iat_leeway_secs, Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS))
    }

    /// يضبط السقف الأقصى لعمر الرمز (`max_token_age_secs`) ويرفض `Some(0)` بفشل مغلق.
    pub fn with_max_token_age(mut self, max_token_age_secs: Option<u64>) -> Result<Self, JwtError> {
        if matches!(max_token_age_secs, Some(0)) {
            return Err(JwtError::InvalidMaxTokenAge);
        }
        self.max_token_age_secs = max_token_age_secs;
        Ok(self)
    }

    /// يعيد لحظة التحقق الحالية بالثواني منذ `UNIX_EPOCH`.
    pub const fn now_unix(&self) -> u64 { self.now_unix }

    /// يعيد هامش انحراف الساعة المضبوط لكل من `exp` و`nbf`.
    pub const fn exp_nbf_leeway_secs(&self) -> u64 { self.exp_nbf_leeway_secs }

    /// يعيد هامش انحراف الساعة المضبوط لـ `iat`.
    pub const fn iat_leeway_secs(&self) -> u64 { self.iat_leeway_secs }

    /// يعيد السقف الأقصى لعمر الرمز بالثواني إن كان مفعّلًا.
    pub const fn max_token_age_secs(&self) -> Option<u64> { self.max_token_age_secs }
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

/// يفك ترميز مطالبات `JWT` على مخزن مكدسي غير مهيّأ (`StackScratch` بسقف 12 KiB يهيّئ الطول الفعلي فقط)
/// دون تخصيص `Vec<u8>` وسيط، ويتحقق من `iss` و `aud` والثوابت الزمنية وفق [`JwtValidationPolicy`].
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
    let decoded_len =
        base64url_decoded_len_exact(claims_b64.len()).ok_or(JwtError::InvalidBase64Url)?;
    let mut claims_scratch = StackScratch::<MAX_DECODED_JWT_CLAIMS_BYTES>::new();
    let claims_buf = claims_scratch
        .init_prefix_zeroed(decoded_len)
        .map_err(|_| JwtError::InvalidBase64Url)?;
    let claims_bytes =
        base64url_decode_into(claims_b64, claims_buf).map_err(|_| JwtError::InvalidBase64Url)?;
    let claims: JwtClaims =
        serde_json::from_slice(claims_bytes).map_err(|_| JwtError::InvalidJson)?;

    if claims.iss != policy.expected_iss {
        return Err(JwtError::InvalidIssuer {
            expected: InlineLabel::from_str_trunc(policy.expected_iss),
            actual: InlineLabel::from_str_trunc(&claims.iss),
        });
    }

    if !claims.aud.contains(policy.expected_aud) {
        return Err(JwtError::InvalidAudience {
            expected: InlineLabel::from_str_trunc(policy.expected_aud),
            actual: claims.aud.to_inline_label(),
        });
    }

    let temporal_policy = JwtTemporalPolicy::new(
        policy.now_unix,
        policy.exp_nbf_leeway_secs,
        policy.iat_leeway_secs,
        policy.max_token_age_secs,
    )?;
    validate_jwt_temporal_claims(
        &JwtTemporalClaims {
            iat: claims.iat,
            nbf: claims.nbf,
            exp: claims.exp,
        },
        &temporal_policy,
    )?;

    Ok(claims)
}
