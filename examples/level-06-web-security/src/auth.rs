//! دفاعات المصادقة والهوية ومنع الاستيلاء على الحسابات (الدرس 6.1).
//!
//! يضمّ هذا النموذج:
//! - [`CanonicalEmail`]: تطبيع البريد لمنع هجمات Pre-Hijacking وإعادة التسجيل الملتبسة.
//! - [`validate_jwt_hs256`] و [`JwtPolicy`]: تحقق صارم من ترويسة ومطالبات JWT ضد `alg: none`،
//!   الخلط بين الخوارزميات، اجتياز المسار عبر `kid`، وروابط `jku`/`x5u` غير الموثوقة.
//! - [`AuthSession`]: آلة حالة `Typestate` باستخدام `PhantomData` تمنع تنفيذ العمليات الحساسة قبل `MFA`.
//! - [`constant_time_eq`] و [`LoginRateLimiter`]: مقارنة ثابتة الزمن ومقاومة التخمين بالقوة الغاشمة.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::marker::PhantomData;
use std::net::Ipv6Addr;
use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::{
    AlgorithmPolicy, JwtError, JwtHeaderPolicy, JwtTemporalClaims, JwtTemporalPolicy,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use token_primitives::{
    DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtAudience, JwtHeader,
    MIN_OAUTH_STATE_ENTROPY_BITS,
};

const MIN_HMAC_SECRET_LEN: usize = 32;
const DEFAULT_MAX_RATE_LIMIT_ENTRIES: usize = 10_000;

/// أخطاء المصادقة والهوية والتحقق من JWT.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("invalid email address")]
    InvalidEmail,
    #[error("HMAC secret must be at least 32 bytes")]
    WeakSecret,
    #[error("malformed JWT structure")]
    MalformedJwt,
    #[error("invalid base64url encoding")]
    InvalidBase64Url,
    #[error("invalid JSON in JWT segment")]
    InvalidJson,
    #[error("algorithm 'none' is explicitly forbidden")]
    AlgNoneForbidden,
    #[error("JWT algorithm '{0}' is not in the expected allowlist")]
    DisallowedAlgorithm(String),
    #[error("unsafe JWT kid header value")]
    UnsafeKid,
    #[error("untrusted JWT jku/x5u URL")]
    UntrustedKeyUrl,
    #[error("JWT signature verification failed")]
    InvalidSignature,
    #[error("JWT contains unsupported critical (crit) header parameter")]
    UnsupportedCritHeader,
    #[error("JWT typ header is missing or does not match expected type")]
    InvalidTokenType,
    #[error("JWT token has expired")]
    TokenExpired,
    #[error("JWT token is not yet valid (nbf)")]
    TokenNotYetValid,
    #[error("JWT has an invalid temporal window (nbf >= exp)")]
    InvalidTimeWindow,
    #[error("JWT issued-at (iat) claim is in the future beyond clock skew")]
    InvalidIssuedAt,
    #[error("JWT clock leeway {leeway_secs}s exceeds maximum allowed {max_leeway_secs}s")]
    ExcessiveLeeway {
        leeway_secs: u64,
        max_leeway_secs: u64,
    },
    #[error("JWT token exceeds maximum allowed age")]
    TokenTooOld,
    #[error("JWT issuer mismatch")]
    InvalidIssuer,
    #[error("JWT audience mismatch")]
    InvalidAudience,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("invalid MFA code")]
    InvalidMfaCode,
    #[error("account temporarily locked until unix timestamp {unlock_at}")]
    AccountLocked { unlock_at: u64 },
    #[error("client IP/subnet temporarily rate-limited until unix timestamp {unlock_at}")]
    IpRateLimited { unlock_at: u64 },
}

impl From<JwtError> for AuthError {
    fn from(err: JwtError) -> Self {
        match err {
            JwtError::MalformedToken => Self::MalformedJwt,
            JwtError::InvalidBase64Url => Self::InvalidBase64Url,
            JwtError::InvalidJson => Self::InvalidJson,
            JwtError::AlgNoneForbidden(_) => Self::AlgNoneForbidden,
            JwtError::DisallowedAlgorithm(alg) => Self::DisallowedAlgorithm(alg),
            JwtError::UnsupportedCriticalHeader(_) => Self::UnsupportedCritHeader,
            JwtError::UnsafeKid => Self::UnsafeKid,
            JwtError::UntrustedKeyUrl => Self::UntrustedKeyUrl,
            JwtError::InvalidTokenType { .. } => Self::InvalidTokenType,
            JwtError::ExcessiveLeeway {
                leeway_secs,
                max_leeway_secs,
            } => Self::ExcessiveLeeway {
                leeway_secs,
                max_leeway_secs,
            },
            JwtError::InvalidTimeWindow { .. } => Self::InvalidTimeWindow,
            JwtError::InvalidIssuedAt { .. } => Self::InvalidIssuedAt,
            JwtError::TokenExpired { .. } => Self::TokenExpired,
            JwtError::TokenNotYetValid { .. } => Self::TokenNotYetValid,
            JwtError::TokenLifetimeExceeded { .. } => Self::TokenTooOld,
        }
    }
}

/// بريد إلكتروني مطبَّع بشكل حتمي لمنع ازدواجية الحسابات وهجمات Pre-Hijacking.
///
/// يزيل المسافات الطرفية، يحوّل الأحرف اللاتينية إلى صغيرة، يرفض أحرف التحكم
/// والمسافات الداخلية، ويتحقق من وجود `@` واحدة ونطاق يحتوي على نقطة صالحة.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CanonicalEmail(String);

impl CanonicalEmail {
    /// يحلّل البريد ويطبّعه؛ يرفض أي صيغة مشبوهة أو أحرف تحكم.
    pub fn parse(raw: &str) -> Result<Self, AuthError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 254 {
            return Err(AuthError::InvalidEmail);
        }
        if !trimmed.is_ascii()
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(AuthError::InvalidEmail);
        }

        let mut parts = trimmed.split('@');
        let local = parts.next().ok_or(AuthError::InvalidEmail)?;
        let domain = parts.next().ok_or(AuthError::InvalidEmail)?;
        if parts.next().is_some() {
            return Err(AuthError::InvalidEmail);
        }
        if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.len() > 253 {
            return Err(AuthError::InvalidEmail);
        }
        if local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
            || !local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'%'))
        {
            return Err(AuthError::InvalidEmail);
        }
        if !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
            || !domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(AuthError::InvalidEmail);
        }

        let canonical = format!(
            "{}@{}",
            local.to_ascii_lowercase(),
            domain.to_ascii_lowercase()
        );
        Ok(Self(canonical))
    }

    /// يعيد التمثيل النصي المطبَّع للبريد.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// الخوارزميات المسموح بها صراحةً في سياسة التحقق من JWT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtAlgorithm {
    Hs256,
    Rs256,
    EdDsa,
}

impl JwtAlgorithm {
    /// الاسم المعياري للخوارزمية في ترويسة JWT.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Rs256 => "RS256",
            Self::EdDsa => "EdDSA",
        }
    }
}

/// مطالبات JWT القياسية.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: JwtAudience,
    pub exp: u64,
    #[serde(
        default,
        deserialize_with = "token_primitives::deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub nbf: Option<u64>,
    #[serde(
        default,
        deserialize_with = "token_primitives::deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub iat: Option<u64>,
}

/// سياسة التحقق الصارمة لـ JWT (قائمة سماح للخوارزميات، `typ`، المُصدِر، الجمهور، انحراف الساعة،
/// السقف الأقصى لعمر الرمز، ومضيفي `jku`).
#[derive(Debug, Clone)]
pub struct JwtPolicy {
    pub allowed_algorithms: Vec<JwtAlgorithm>,
    pub expected_issuer: String,
    pub expected_audience: String,
    pub allowed_jku_hosts: Vec<String>,
    /// القيمة المتوقّعة لترويسة `typ` (الافتراضي `Some("JWT")`).
    pub expected_typ: Option<String>,
    /// أقصى انحراف مسموح به للساعة بالثواني عند فحص `iat` المستقبلي (الافتراضي 30 ثانية).
    pub max_clock_skew_secs: u64,
    /// السقف الأقصى لعمر الرمز بالثواني منذ `iat` (أو مدة الصلاحية المتبقية إن غاب `iat`).
    pub max_token_age_secs: Option<u64>,
}

impl JwtPolicy {
    /// سياسة HS256 قياسية لا تسمح بأي روابط مفاتيح خارجية `jku`/`x5u` وتفرض `typ: "JWT"`.
    pub fn strict_hs256(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            allowed_algorithms: vec![JwtAlgorithm::Hs256],
            expected_issuer: issuer.into(),
            expected_audience: audience.into(),
            allowed_jku_hosts: Vec::new(),
            expected_typ: Some("JWT".to_string()),
            max_clock_skew_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
            max_token_age_secs: Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        }
    }
}

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق أحد المضيفين المصرّح بهم
/// وعلى المنفذ القياسي `443` فقط (أو `host:port` صريحًا في `allowed_hosts`؛ لتخصيص المنافذ عبر قائمة
/// منفصلة استخدم [`is_allowed_https_url_with_ports`]).
pub fn is_allowed_https_url(url: &str, allowed_hosts: &[String]) -> bool {
    token_primitives::is_allowed_https_url(url, allowed_hosts)
}

fn is_valid_bare_allowlist_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    !host.is_empty() && !host.contains([':', '[', ']'])
}

/// يتحقق من أن رابط `jku`/`x5u` يستخدم `https://` فقط ويطابق أحد المضيفين والمنافذ المصرّح بهم
/// عبر التفويض إلى [`token_primitives::is_allowed_https_url`].
pub fn is_allowed_https_url_with_ports(
    url: &str,
    allowed_hosts: &[String],
    allowed_ports: &[u16],
) -> bool {
    let expanded: Vec<String> = allowed_hosts
        .iter()
        .filter(|host| is_valid_bare_allowlist_host(host))
        .flat_map(|host| {
            allowed_ports
                .iter()
                .filter(|&&port| port != 0)
                .map(move |port| format!("{host}:{port}"))
        })
        .collect();
    token_primitives::is_allowed_https_url(url, &expanded)
}

/// يتحقق من أمان ترويسة JWT ضد `alg: none`، الخلط بين الخوارزميات (بفشل مغلق عبر `AlgorithmPolicy::AllowList`)،
/// `crit` غير المدعومة (RFC 7515 §4.1.11)، `kid` traversal (بما في ذلك `"."`)، روابط `jku`/`x5u`
/// غير الموثوقة (مع تثبيت المنفذ)، وتطابق `typ` عبر التفويض المباشر إلى `token-primitives`.
pub fn validate_jwt_header(header: &JwtHeader, policy: &JwtPolicy) -> Result<(), AuthError> {
    let allowed_algs: Vec<&str> = policy
        .allowed_algorithms
        .iter()
        .map(|alg| alg.as_str())
        .collect();
    let shared_policy = JwtHeaderPolicy {
        algorithm_policy: AlgorithmPolicy::AllowList(&allowed_algs),
        expected_typ: policy.expected_typ.as_deref(),
        allowed_jku_hosts: &policy.allowed_jku_hosts,
        validate_kid_chars: true,
    };
    Ok(token_primitives::validate_jwt_header(
        header,
        &shared_policy,
    )?)
}

/// ينشئ JWT موقَّعًا بـ HS256 (مفيد للاختبارات والتجارب المرجعية).
pub fn sign_jwt_hs256(
    header: &JwtHeader,
    claims: &JwtClaims,
    secret: &[u8],
) -> Result<String, AuthError> {
    if secret.len() < MIN_HMAC_SECRET_LEN {
        return Err(AuthError::WeakSecret);
    }
    let header_json = serde_json::to_vec(header).map_err(|_| AuthError::InvalidJson)?;
    let claims_json = serde_json::to_vec(claims).map_err(|_| AuthError::InvalidJson)?;
    let signing_input = format!(
        "{}.{}",
        base64url_encode(&header_json),
        base64url_encode(&claims_json)
    );

    let tag = token_primitives::compute_hs256_mac(secret, signing_input.as_bytes());

    Ok(format!("{signing_input}.{}", base64url_encode(&tag)))
}

/// يتحقق بشكل صارم من JWT موقَّع بـ HS256 (الترويسة، التوقيع بزمن ثابت، `exp`/`nbf`/`iss`/`aud`).
pub fn validate_jwt_hs256(
    token: &str,
    secret: &[u8],
    policy: &JwtPolicy,
    now_unix: u64,
) -> Result<JwtClaims, AuthError> {
    if secret.len() < MIN_HMAC_SECRET_LEN {
        return Err(AuthError::WeakSecret);
    }
    token_primitives::validate_jwt_leeway(policy.max_clock_skew_secs)?;
    let (h_b64, c_b64, sig_b64) = token_primitives::split_jwt_parts(token, true)?;
    let header = token_primitives::decode_jwt_header(h_b64)?;
    validate_jwt_header(&header, policy)?;
    if header.alg != JwtAlgorithm::Hs256.as_str() {
        return Err(AuthError::DisallowedAlgorithm(header.alg));
    }

    let provided_sig = base64url_decode(sig_b64)?;
    let signing_input = format!("{h_b64}.{c_b64}");
    let expected_sig = token_primitives::compute_hs256_mac(secret, signing_input.as_bytes());

    if !constant_time_eq(&expected_sig, &provided_sig) {
        return Err(AuthError::InvalidSignature);
    }

    let claims_bytes = base64url_decode(c_b64)?;
    let claims: JwtClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| AuthError::InvalidJson)?;

    token_primitives::validate_jwt_temporal_claims(
        &JwtTemporalClaims {
            iat: claims.iat,
            nbf: claims.nbf,
            exp: claims.exp,
        },
        &JwtTemporalPolicy::strict_exp_nbf(now_unix, policy.max_clock_skew_secs)
            .with_max_token_age(policy.max_token_age_secs),
    )?;
    if claims.iss != policy.expected_issuer {
        return Err(AuthError::InvalidIssuer);
    }
    if !claims.aud.contains(&policy.expected_audience) {
        return Err(AuthError::InvalidAudience);
    }

    Ok(claims)
}

// ----------------------------------------------------------------------------
// Typestate Session / MFA Guard (Unauthenticated -> PasswordVerified -> MfaVerified)
// ----------------------------------------------------------------------------

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من تنفيذ [`super::AuthState`] لحالة مزوّرة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات [`AuthSession`] في الحالات الشرعية المعرّفة داخل الوحدة فقط.
pub trait AuthState: sealed::Sealed {}

/// حالة جلسة غير مصادَق عليها بعد (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unauthenticated(());
/// حالة جلسة اجتازت كلمة المرور فقط ولم تجتز `MFA` (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordVerified(());
/// حالة جلسة اجتازت كلمة المرور و `MFA` بالكامل (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use level_06_web_security::auth::MfaVerified;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = MfaVerified(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfaVerified(());

impl sealed::Sealed for Unauthenticated {}
impl sealed::Sealed for PasswordVerified {}
impl sealed::Sealed for MfaVerified {}

impl AuthState for Unauthenticated {}
impl AuthState for PasswordVerified {}
impl AuthState for MfaVerified {}

/// جلسة مصادقة مختومة بنمط `Typestate` تضمن وقت الترجمة عدم تجاوز خطوة `MFA`
/// وتمنع تزوير حالات خارجية عبر `mod sealed` مع الحفاظ على `Send + Sync` عبر `PhantomData<fn() -> State>`.
///
/// ```compile_fail
/// use level_06_web_security::auth::AuthState;
///
/// struct ForgedState;
/// impl AuthState for ForgedState {} // ❌ خطأ ترجمة: السمة مختومة عبر mod sealed الخاص
/// ```
///
/// ```compile_fail
/// use level_06_web_security::auth::AuthSession;
///
/// struct ForgedState;
/// fn accept(_session: AuthSession<ForgedState>) {} // ❌ خطأ ترجمة: ForgedState لا ينفّذ AuthState
/// ```
#[derive(Debug)]
pub struct AuthSession<State: AuthState> {
    session_id: String,
    _state: PhantomData<fn() -> State>,
}

/// مدقّق كلمات المرور لترقية [`AuthSession<Unauthenticated>`] إلى `PasswordVerified`.
///
/// يمنع تزوير الانتقال بقيمة منطقية خام (`bool`) ويفرض تمرير كلمة المرور عبر مدقّق فعلي.
pub trait PasswordVerifier {
    /// يتحقق من مطابقة كلمة المرور المقدَّمة بالثوابت الأمنية (مثل المقارنة ثابتة الزمن أو `Argon2id`).
    fn verify_password(&self, password: &str) -> bool;
}

/// مدقّق رمز التحقق متعدد العوامل (`MFA` / `OTP`) لترقية الجلسة إلى `MfaVerified`.
pub trait MfaVerifier {
    /// يتحقق من صحة رمز `MFA` المقدَّم بزمن ثابت.
    fn verify_mfa(&self, otp_code: &str) -> bool;
}

/// مدقّق كلمة مرور مرجعي بزمن ثابت عبر `subtle::ConstantTimeEq` مع تصفير تلقائي عند الإسقاط
/// وحجب كامل في `Debug`.
///
/// > **تنبيه إنتاجي:** في الأنظمة الإنتاجية يجب استبداله بمدقّق `Argon2id` مقابل التجزئة المخزّنة.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ConstantTimePasswordVerifier {
    expected_password: String,
}

impl ConstantTimePasswordVerifier {
    /// يُنشئ مدقّق كلمة مرور ثابت الزمن.
    pub fn new(expected_password: impl Into<String>) -> Self {
        Self {
            expected_password: expected_password.into(),
        }
    }
}

impl fmt::Debug for ConstantTimePasswordVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConstantTimePasswordVerifier([REDACTED])")
    }
}

impl PasswordVerifier for ConstantTimePasswordVerifier {
    fn verify_password(&self, password: &str) -> bool {
        constant_time_eq(self.expected_password.as_bytes(), password.as_bytes())
    }
}

/// مدقّق `OTP`/`MFA` مرجعي بزمن ثابت عبر [`verify_otp_constant_time`] مع تصفير تلقائي عند الإسقاط
/// وحجب كامل في `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ConstantTimeOtpVerifier {
    expected_code: String,
}

impl ConstantTimeOtpVerifier {
    /// يُنشئ مدقّق رمز `MFA` ثابت الزمن.
    pub fn new(expected_code: impl Into<String>) -> Self {
        Self {
            expected_code: expected_code.into(),
        }
    }
}

impl fmt::Debug for ConstantTimeOtpVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConstantTimeOtpVerifier([REDACTED])")
    }
}

impl MfaVerifier for ConstantTimeOtpVerifier {
    fn verify_mfa(&self, otp_code: &str) -> bool {
        verify_otp_constant_time(&self.expected_code, otp_code)
    }
}

impl AuthSession<Unauthenticated> {
    /// يُنشئ جلسة جديدة في حالة غير مصادَق عليها.
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            _state: PhantomData,
        }
    }

    /// ينقل الجلسة إلى حالة `PasswordVerified` فقط بعد اجتياز مدقّق [`PasswordVerifier`].
    pub fn verify_password(
        self,
        password: &str,
        verifier: &impl PasswordVerifier,
    ) -> Result<AuthSession<PasswordVerified>, AuthError> {
        if !verifier.verify_password(password) {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(AuthSession {
            session_id: self.session_id,
            _state: PhantomData,
        })
    }
}

impl AuthSession<PasswordVerified> {
    /// ينقل الجلسة إلى `MfaVerified` فقط بعد اجتياز مدقّق [`MfaVerifier`]،
    /// مع تدوير معرّف الجلسة (`rot-{session_id}`) لمنع هجمات تثبيت الجلسة (`Session Fixation`).
    ///
    /// > في الإنتاج يُستبدل التدوير الحتمي بمعرّف عشوائي جديد من `CSPRNG` بطول ≥ 128 بت.
    pub fn verify_mfa(
        self,
        otp_code: &str,
        verifier: &impl MfaVerifier,
    ) -> Result<AuthSession<MfaVerified>, AuthError> {
        if !verifier.verify_mfa(otp_code) {
            return Err(AuthError::InvalidMfaCode);
        }
        Ok(AuthSession {
            session_id: format!("rot-{}", self.session_id),
            _state: PhantomData,
        })
    }
}

impl AuthSession<MfaVerified> {
    /// عملية حساسة متاحة **فقط** لجلسة اجتازت `MFA` بالكامل.
    pub fn perform_privileged_action(&self, action: &str) -> String {
        format!("{}:{action}", self.session_id)
    }

    /// يعيد معرّف الجلسة الموثَّقة.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
}

// ----------------------------------------------------------------------------
// Constant-Time Comparison & Brute-Force Lockout Window
// ----------------------------------------------------------------------------

/// مقارنة ثابتة الزمن للأسرار ورموز OTP والتوقيعات عبر `subtle::ConstantTimeEq`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// التحقق من رمز OTP بزمن ثابت.
pub fn verify_otp_constant_time(expected: &str, provided: &str) -> bool {
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

#[derive(Debug, Clone)]
struct FailureState {
    window_start: u64,
    failures: u32,
    locked_until: Option<u64>,
}

/// عمل وهمي ثابت الزمن للحسابات غير الموجودة لتوحيد زمن الاستجابة ومنع تعداد المستخدمين
/// (User Enumeration Timing Oracle).
///
/// في الإنتاج يجب استبداله بتحقق `Argon2id` حقيقي مقابل تجزئة وهمية ثابتة بنفس معاملات
/// الذاكرة والزمن المستخدَمة للحسابات الحقيقية.
pub fn dummy_credential_work(password_attempt: &[u8]) -> bool {
    const DUMMY_KEY: &[u8; 32] = b"dummy-user-enum-timing-pad-32b!!";
    let digest = token_primitives::compute_hs256_mac(DUMMY_KEY, password_attempt);
    // مقارنة ثابتة الزمن مع قيمة غير مطابقة لضمان نفس مسار التنفيذ
    let _ = constant_time_eq(&digest, DUMMY_KEY);
    false
}

/// محدِّد محاولات الدخول ثنائي الطبقة (IP/Subnet منفصل عن الحسابات) مع نافذة قفل زمني
/// ضد هجمات التخمين (`Brute Force`) و **Global Login DoS**.
///
/// ## التصميم الأمني لمنع `Global Login DoS` وتعداد المستخدمين
/// 1. **فصل جدول IP/Subnet (`ip_records`) عن جدول الحسابات (`records`):**
///    إغراق نقطة الدخول بآلاف أسماء المستخدمين العشوائية غير الموجودة لا يحجز أي خانة
///    في جدول الحسابات أبدًا (`account_exists == false`)، فلا يمكن للمهاجم إخراج المستخدمين
///    الشرعيين أو قفل النظام عالميًا.
/// 2. **إخلاء آمن لجدول IP عند الامتلاء:** عند امتلاء جدول `ip_records` بعد تنظيف السجلات
///    المنتهية، يُخلى أقدم سجل IP غير مقفل (أو الأقرب لانتهاء القفل) بدلًا من قفل جميع عناوين
///    IP الجديدة عالميًا.
/// 3. **منع تعداد المستخدمين (User Enumeration):** عند `account_exists == false` يجب على
///    المستدعي تنفيذ عمل وهمي متكافئ الزمن (مثل [`dummy_credential_work`] أو `Argon2id` وهمي)
///    وإرجاع رسالة خطأ موحّدة (`InvalidCredentials`).
#[derive(Debug, Clone)]
pub struct LoginRateLimiter {
    max_failures: u32,
    window_secs: u64,
    lockout_secs: u64,
    max_entries: usize,
    records: HashMap<String, FailureState>,
    ip_max_failures: u32,
    ip_window_secs: u64,
    ip_lockout_secs: u64,
    ip_max_entries: usize,
    ip_records: HashMap<String, FailureState>,
}

impl LoginRateLimiter {
    /// ينشئ محدِّدًا جديدًا بسقف محاولات ونافذة عدّ ومدة قفل بالثواني وسقف افتراضي للسجلات.
    pub fn new(max_failures: u32, window_secs: u64, lockout_secs: u64) -> Self {
        Self::with_max_entries(
            max_failures,
            window_secs,
            lockout_secs,
            DEFAULT_MAX_RATE_LIMIT_ENTRIES,
        )
    }

    /// ينشئ محدِّدًا جديدًا مع سقف صريح لعدد المفاتيح المتتبَّعة لمنع استنزاف الذاكرة.
    pub fn with_max_entries(
        max_failures: u32,
        window_secs: u64,
        lockout_secs: u64,
        max_entries: usize,
    ) -> Self {
        Self::with_ip_and_account_limits(
            max_failures,
            window_secs,
            lockout_secs,
            max_entries,
            max_failures.saturating_mul(5).max(1),
            window_secs,
            lockout_secs,
            max_entries,
        )
    }

    /// ينشئ محدِّدًا بحدود منفصلة صريحة لطبقة الحسابات وطبقة `IP/Subnet`.
    #[allow(clippy::too_many_arguments)]
    pub fn with_ip_and_account_limits(
        account_max_failures: u32,
        account_window_secs: u64,
        account_lockout_secs: u64,
        account_max_entries: usize,
        ip_max_failures: u32,
        ip_window_secs: u64,
        ip_lockout_secs: u64,
        ip_max_entries: usize,
    ) -> Self {
        Self {
            max_failures: account_max_failures.max(1),
            window_secs: account_window_secs.max(1),
            lockout_secs: account_lockout_secs.max(1),
            max_entries: account_max_entries.max(1),
            records: HashMap::new(),
            ip_max_failures: ip_max_failures.max(1),
            ip_window_secs: ip_window_secs.max(1),
            ip_lockout_secs: ip_lockout_secs.max(1),
            ip_max_entries: ip_max_entries.max(1),
            ip_records: HashMap::new(),
        }
    }

    fn is_expired(state: &FailureState, now_unix: u64, window_secs: u64) -> bool {
        match state.locked_until {
            Some(unlock_at) => now_unix >= unlock_at,
            None => now_unix.saturating_sub(state.window_start) >= window_secs,
        }
    }

    /// يزيل السجلات المنتهية صلاحيتها عند `now_unix` من جدولي الحسابات و IP.
    pub fn prune_expired(&mut self, now_unix: u64) {
        let window_secs = self.window_secs;
        self.records
            .retain(|_, state| !Self::is_expired(state, now_unix, window_secs));
        let ip_window_secs = self.ip_window_secs;
        self.ip_records
            .retain(|_, state| !Self::is_expired(state, now_unix, ip_window_secs));
    }

    /// يعيد عدد مفاتيح الحسابات المتتبَّعة حاليًا.
    pub fn tracked_keys_len(&self) -> usize {
        self.records.len()
    }

    /// يعيد عدد مفاتيح `IP/Subnet` المتتبَّعة حاليًا.
    pub fn tracked_ip_keys_len(&self) -> usize {
        self.ip_records.len()
    }

    fn evict_one_ip_entry(&mut self) {
        // نفضّل إخلاء أقدم سجل IP غير مقفل؛ وإن كانت جميعها مقفلة نُخلي الأقرب لانتهاء القفل
        // لضمان عدم تحوّل امتلاء جدول IP إلى Global Login DoS ضد المستخدمين الشرعيين.
        let victim_key = self
            .ip_records
            .iter()
            .filter(|(_, s)| s.locked_until.is_none())
            .min_by_key(|(_, s)| (s.window_start, s.failures))
            .or_else(|| {
                self.ip_records
                    .iter()
                    .min_by_key(|(_, s)| s.locked_until.unwrap_or(s.window_start))
            })
            .map(|(k, _)| k.clone());
        if let Some(k) = victim_key {
            self.ip_records.remove(&k);
        }
    }

    /// يتحقق مما إذا كان الطلب (بعنوان `client_ip` واسم `account`) مسموحًا له بمحاولة دخول.
    ///
    /// - يفحص أولًا قفل `client_ip` في جدول `ip_records` (بلا قفل عالمي عند امتلاء الجدول).
    /// - إذا كان `account_exists == true` وكان الحساب متتبَّعًا بالفعل في `records`، يفحص قفله
    ///   ويسمح بالمرور إذا لم يكن مقفلًا (حتى أثناء تشبّع الجدول).
    /// - إذا لم يكن الحساب متتبَّعًا في `records` (سواء كان `account_exists` صحيحًا أو خاطئًا)،
    ///   يفحص تشبّع جدول الحسابات عبر `saturated_unlock_at` ويرفض بشكل مغلق موحّد
    ///   (`AccountLocked`) دون إدراج أي سجل في `records` — لمنع قناة تعداد المستخدمين
    ///   (HTTP 429 مقابل HTTP 401) أثناء التشبّع.
    pub fn check_login_allowed(
        &self,
        client_ip: &str,
        account: &str,
        account_exists: bool,
        now_unix: u64,
    ) -> Result<(), AuthError> {
        if let Some(ip_state) = self.ip_records.get(client_ip)
            && let Some(unlock_at) = ip_state.locked_until
            && now_unix < unlock_at
        {
            return Err(AuthError::IpRateLimited { unlock_at });
        }
        if account_exists && let Some(acct_state) = self.records.get(account) {
            if let Some(unlock_at) = acct_state.locked_until
                && now_unix < unlock_at
            {
                return Err(AuthError::AccountLocked { unlock_at });
            }
            return Ok(());
        }
        if let Some(unlock_at) = self.saturated_unlock_at(now_unix) {
            return Err(AuthError::AccountLocked { unlock_at });
        }
        Ok(())
    }

    /// يسجّل محاولة دخول فاشلة مع فصل `client_ip` عن `account`:
    ///
    /// - يسجّل دائمًا ضد `client_ip` في جدول `ip_records` لكبح إغراق المصدر.
    /// - لا يحجز أي سجل في جدول الحسابات `records` إذا كان `account_exists == false`
    ///   (يمنع `Global Login DoS` عبر آلاف أسماء المستخدمين الوهمية).
    /// - على المستدعي تنفيذ عمل وهمي ثابت الزمن ([`dummy_credential_work`] أو `Argon2id` وهمي)
    ///   وإرجاع استجابة موحّدة لمنع تعداد المستخدمين.
    pub fn record_login_failure(
        &mut self,
        client_ip: &str,
        account: &str,
        account_exists: bool,
        now_unix: u64,
    ) -> Result<(), AuthError> {
        // 1) طبقة IP/Subnet
        if !self.ip_records.contains_key(client_ip) && self.ip_records.len() >= self.ip_max_entries
        {
            let ip_window = self.ip_window_secs;
            self.ip_records
                .retain(|_, state| !Self::is_expired(state, now_unix, ip_window));
            if self.ip_records.len() >= self.ip_max_entries {
                self.evict_one_ip_entry();
            }
        }

        let ip_entry = self
            .ip_records
            .entry(client_ip.to_string())
            .or_insert(FailureState {
                window_start: now_unix,
                failures: 0,
                locked_until: None,
            });
        let ip_locked = Self::increment_failure_state(
            ip_entry,
            now_unix,
            self.ip_max_failures,
            self.ip_window_secs,
            self.ip_lockout_secs,
        );

        // 2) طبقة الحساب: تُخصَّص فقط للحسابات الموجودة فعليًا
        let acct_locked = if account_exists {
            match self.record_failure(account, now_unix) {
                Ok(()) => None,
                Err(AuthError::AccountLocked { unlock_at }) => Some(unlock_at),
                Err(e) => return Err(e),
            }
        } else {
            None
        };

        if let Some(unlock_at) = ip_locked {
            return Err(AuthError::IpRateLimited { unlock_at });
        }
        if let Some(unlock_at) = acct_locked {
            return Err(AuthError::AccountLocked { unlock_at });
        }
        Ok(())
    }

    /// يصفر عدّاد الإخفاقات للحساب بعد تسجيل دخول ناجح مع الإبقاء على عدّاد `IP`
    /// لمنع المهاجم من تصفير عدّاد IP عبر تسجيل دخول ناجح لحساب يملكه.
    pub fn record_login_success(&mut self, _client_ip: &str, account: &str) {
        self.records.remove(account);
    }

    fn increment_failure_state(
        entry: &mut FailureState,
        now_unix: u64,
        max_failures: u32,
        window_secs: u64,
        lockout_secs: u64,
    ) -> Option<u64> {
        if let Some(unlock_at) = entry.locked_until {
            if now_unix < unlock_at {
                return Some(unlock_at);
            }
            entry.locked_until = None;
            entry.failures = 0;
            entry.window_start = now_unix;
        }

        if now_unix.saturating_sub(entry.window_start) >= window_secs {
            entry.window_start = now_unix;
            entry.failures = 0;
        }

        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= max_failures {
            let unlock_at = now_unix.saturating_add(lockout_secs);
            entry.locked_until = Some(unlock_at);
            return Some(unlock_at);
        }

        None
    }

    fn saturated_unlock_at(&self, now_unix: u64) -> Option<u64> {
        if self.records.len() < self.max_entries {
            return None;
        }
        if self
            .records
            .values()
            .any(|s| Self::is_expired(s, now_unix, self.window_secs))
        {
            return None;
        }
        let unlock_at = self
            .records
            .values()
            .map(|s| {
                s.locked_until
                    .unwrap_or_else(|| s.window_start.saturating_add(self.window_secs))
            })
            .min()
            .unwrap_or_else(|| now_unix.saturating_add(self.lockout_secs));
        Some(unlock_at)
    }

    /// يتحقق مما إذا كان المفتاح (البريد أو IP) مسموحًا له بمحاولة دخول في الوقت الحالي.
    pub fn check_allowed(&self, key: &str, now_unix: u64) -> Result<(), AuthError> {
        if let Some(state) = self.records.get(key) {
            if let Some(unlock_at) = state.locked_until
                && now_unix < unlock_at
            {
                return Err(AuthError::AccountLocked { unlock_at });
            }
            return Ok(());
        }
        if let Some(unlock_at) = self.saturated_unlock_at(now_unix) {
            return Err(AuthError::AccountLocked { unlock_at });
        }
        Ok(())
    }

    /// يسجّل محاولة فاشلة ويُفعّل القفل الزمني عند بلوغ السقف.
    pub fn record_failure(&mut self, key: &str, now_unix: u64) -> Result<(), AuthError> {
        if !self.records.contains_key(key) && self.records.len() >= self.max_entries {
            self.prune_expired(now_unix);
            if let Some(unlock_at) = self.saturated_unlock_at(now_unix) {
                return Err(AuthError::AccountLocked { unlock_at });
            }
        }

        let entry = self.records.entry(key.to_string()).or_insert(FailureState {
            window_start: now_unix,
            failures: 0,
            locked_until: None,
        });

        if let Some(unlock_at) = entry.locked_until {
            if now_unix < unlock_at {
                return Err(AuthError::AccountLocked { unlock_at });
            }
            entry.locked_until = None;
            entry.failures = 0;
            entry.window_start = now_unix;
        }

        if now_unix.saturating_sub(entry.window_start) >= self.window_secs {
            entry.window_start = now_unix;
            entry.failures = 0;
        }

        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.max_failures {
            let unlock_at = now_unix.saturating_add(self.lockout_secs);
            entry.locked_until = Some(unlock_at);
            return Err(AuthError::AccountLocked { unlock_at });
        }

        Ok(())
    }

    /// يصفر عدّاد الإخفاقات بعد تسجيل دخول ناجح.
    pub fn record_success(&mut self, key: &str) {
        self.records.remove(key);
    }
}

// ----------------------------------------------------------------------------
// Base64url (RFC 4648 §5, no padding — delegated to `token-primitives`)
// ----------------------------------------------------------------------------

pub(crate) fn base64url_encode(input: &[u8]) -> String {
    token_primitives::base64url_encode(input)
}

pub(crate) fn base64url_decode(input: &str) -> Result<Vec<u8>, AuthError> {
    if input.is_empty() {
        return Err(AuthError::InvalidBase64Url);
    }
    token_primitives::base64url_decode(input).map_err(|_| AuthError::InvalidBase64Url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_email_prevents_case_and_whitespace_prehijacking() {
        let a = CanonicalEmail::parse("  Alice@Company.COM ").unwrap();
        let b = CanonicalEmail::parse("alice@company.com").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.as_str(), "alice@company.com");

        assert_eq!(
            CanonicalEmail::parse("no-at-sign.com"),
            Err(AuthError::InvalidEmail)
        );
        assert_eq!(
            CanonicalEmail::parse("a@b@c.com"),
            Err(AuthError::InvalidEmail)
        );
        assert_eq!(
            CanonicalEmail::parse("a@localhost"),
            Err(AuthError::InvalidEmail)
        );
        assert_eq!(
            CanonicalEmail::parse("a\r\n@company.com"),
            Err(AuthError::InvalidEmail)
        );
    }

    #[test]
    fn jwt_validates_happy_path_and_rejects_attacks() {
        let secret = b"super-strong-jwt-hmac-key-32bytes!";
        let policy = JwtPolicy::strict_hs256("https://auth.example.com", "api.example.com");
        let header = JwtHeader {
            alg: "HS256".into(),
            typ: Some("JWT".into()),
            kid: Some("key-2026-01".into()),
            jku: None,
            x5u: None,
            crit: None,
        };
        let claims = JwtClaims {
            sub: "user-42".into(),
            iss: "https://auth.example.com".into(),
            aud: "api.example.com".into(),
            exp: 2_000,
            nbf: Some(1_000),
            iat: Some(1_000),
        };

        let token = sign_jwt_hs256(&header, &claims, secret).unwrap();
        let verified = validate_jwt_hs256(&token, secret, &policy, 1_500).unwrap();
        assert_eq!(verified.sub, "user-42");

        // Expired token
        assert_eq!(
            validate_jwt_hs256(&token, secret, &policy, 2_000),
            Err(AuthError::TokenExpired)
        );
        // Not yet valid
        assert_eq!(
            validate_jwt_hs256(&token, secret, &policy, 999),
            Err(AuthError::TokenNotYetValid)
        );
        // Wrong secret (>=32 bytes)
        assert_eq!(
            validate_jwt_hs256(
                &token,
                b"wrong-jwt-hmac-secret-at-least-32b!",
                &policy,
                1_500
            ),
            Err(AuthError::InvalidSignature)
        );
        // Short secrets (<32 bytes) rejected for both signing and validation
        assert_eq!(
            sign_jwt_hs256(&header, &claims, b""),
            Err(AuthError::WeakSecret)
        );
        assert_eq!(
            sign_jwt_hs256(&header, &claims, &[b'k'; 31]),
            Err(AuthError::WeakSecret)
        );
        assert_eq!(
            validate_jwt_hs256(&token, b"too-short", &policy, 1_500),
            Err(AuthError::WeakSecret)
        );

        // alg: none attack
        let alg_none = JwtHeader {
            alg: "None".into(),
            typ: Some("JWT".into()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };
        assert_eq!(
            validate_jwt_header(&alg_none, &policy),
            Err(AuthError::AlgNoneForbidden)
        );

        // kid path traversal
        let bad_kid = JwtHeader {
            alg: "HS256".into(),
            typ: None,
            kid: Some("../../etc/passwd".into()),
            jku: None,
            x5u: None,
            crit: None,
        };
        assert_eq!(
            validate_jwt_header(&bad_kid, &policy),
            Err(AuthError::UnsafeKid)
        );

        // untrusted jku URL
        let bad_jku = JwtHeader {
            alg: "HS256".into(),
            typ: None,
            kid: None,
            jku: Some("https://evil.example/jwks.json".into()),
            x5u: None,
            crit: None,
        };
        assert_eq!(
            validate_jwt_header(&bad_jku, &policy),
            Err(AuthError::UntrustedKeyUrl)
        );
    }

    #[test]
    fn typestate_mfa_guard_and_rate_limiter_work() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<AuthSession<Unauthenticated>>();
        assert_send_sync::<AuthSession<PasswordVerified>>();
        assert_send_sync::<AuthSession<MfaVerified>>();
        assert_eq!(std::mem::size_of::<Unauthenticated>(), 0);
        assert_eq!(std::mem::size_of::<PasswordVerified>(), 0);
        assert_eq!(std::mem::size_of::<MfaVerified>(), 0);
        assert_eq!(
            std::mem::size_of::<AuthSession<MfaVerified>>(),
            std::mem::size_of::<String>()
        );

        let pwd_verifier = ConstantTimePasswordVerifier::new("correct-horse-battery-staple");
        let mfa_verifier = ConstantTimeOtpVerifier::new("482910");
        assert_eq!(
            format!("{pwd_verifier:?}"),
            "ConstantTimePasswordVerifier([REDACTED])"
        );
        assert_eq!(
            format!("{mfa_verifier:?}"),
            "ConstantTimeOtpVerifier([REDACTED])"
        );

        assert_eq!(
            AuthSession::new("s1")
                .verify_password("wrong-password", &pwd_verifier)
                .unwrap_err(),
            AuthError::InvalidCredentials
        );
        let pwd_ok = AuthSession::new("s1")
            .verify_password("correct-horse-battery-staple", &pwd_verifier)
            .unwrap();
        assert_eq!(
            pwd_ok.verify_mfa("000000", &mfa_verifier).unwrap_err(),
            AuthError::InvalidMfaCode
        );

        let mfa_ok = AuthSession::new("s2")
            .verify_password("correct-horse-battery-staple", &pwd_verifier)
            .unwrap()
            .verify_mfa("482910", &mfa_verifier)
            .unwrap();
        assert_ne!(mfa_ok.session_id(), "s2");
        assert_eq!(mfa_ok.session_id(), "rot-s2");
        assert_eq!(mfa_ok.perform_privileged_action("export"), "rot-s2:export");

        assert!(verify_otp_constant_time("482910", "482910"));
        assert!(!verify_otp_constant_time("482910", "482911"));

        let mut limiter = LoginRateLimiter::new(3, 60, 300);
        assert!(limiter.record_failure("alice", 100).is_ok());
        assert!(limiter.record_failure("alice", 110).is_ok());
        assert_eq!(
            limiter.record_failure("alice", 120),
            Err(AuthError::AccountLocked { unlock_at: 420 })
        );
        assert_eq!(
            limiter.check_allowed("alice", 200),
            Err(AuthError::AccountLocked { unlock_at: 420 })
        );
        assert!(limiter.check_allowed("alice", 420).is_ok());
    }

    #[test]
    fn base64url_rejects_non_zero_trailing_bits() {
        // Canonical 2-char and 3-char encodings decode cleanly
        assert_eq!(base64url_decode("AA").unwrap(), vec![0]);
        assert_eq!(base64url_decode("AAA").unwrap(), vec![0, 0]);
        // Non-zero trailing bits must be rejected
        assert_eq!(base64url_decode("AB"), Err(AuthError::InvalidBase64Url));
        assert_eq!(base64url_decode("AAB"), Err(AuthError::InvalidBase64Url));
    }

    #[test]
    fn jku_url_validator_rejects_authority_smuggling_and_bad_ports() {
        let allowed = vec!["auth.example.com".to_string()];
        assert!(is_allowed_https_url(
            "https://auth.example.com:443/jwks.json",
            &allowed
        ));
        assert!(is_allowed_https_url(
            "https://auth.example.com?v=1",
            &allowed
        ));
        assert!(is_allowed_https_url_with_ports(
            "https://auth.example.com:8443/jwks.json",
            &allowed,
            &[443, 8443]
        ));

        for bad in [
            "https://evil.com?auth.example.com",
            "https://evil.com#auth.example.com",
            "https://auth.example.com:6379/jwks.json",
            "https://auth.example.com:8443/jwks.json",
            "https://auth.example.com:000443/jwks.json",
            "https://auth.example.com:80/jwks.json",
            "https://auth.example.com:notaport/jwks.json",
            "https://auth.example.com:99999/jwks.json",
            "https://auth.example.com:0/jwks.json",
            "https://auth.example.com:/jwks.json",
            "https://auth.example.com:443:80/jwks.json",
            "https://auth.example.com\n/jwks.json",
            "https://auth.example.com /jwks.json",
        ] {
            assert!(
                !is_allowed_https_url(bad, &allowed),
                "expected jku URL to be rejected: {bad}"
            );
        }

        // validate_jwt_header rejects non-443 ports on allowlisted jku/x5u hosts
        let mut policy = JwtPolicy::strict_hs256("https://auth.example.com", "api.example.com");
        policy.allowed_jku_hosts = allowed;
        let bad_port_header = JwtHeader {
            alg: "HS256".into(),
            typ: Some("JWT".into()),
            kid: None,
            jku: Some("https://auth.example.com:6379/jwks.json".into()),
            x5u: None,
            crit: None,
        };
        assert_eq!(
            validate_jwt_header(&bad_port_header, &policy),
            Err(AuthError::UntrustedKeyUrl)
        );
        let ok_port_header = JwtHeader {
            jku: Some("https://auth.example.com:443/jwks.json".into()),
            ..bad_port_header
        };
        assert!(validate_jwt_header(&ok_port_header, &policy).is_ok());
    }

    #[test]
    fn login_rate_limiter_prunes_expired_and_enforces_entry_cap() {
        let mut limiter = LoginRateLimiter::with_max_entries(3, 60, 300, 2);
        assert!(limiter.record_failure("u1", 100).is_ok());
        assert!(limiter.record_failure("u2", 110).is_ok());
        assert_eq!(limiter.tracked_keys_len(), 2);

        // At t=200 both u1 and u2 are expired; inserting u3 prunes them
        assert!(limiter.record_failure("u3", 200).is_ok());
        assert_eq!(limiter.tracked_keys_len(), 1);

        // Filling past cap while all slots hold active windows fails closed (no eviction)
        assert!(limiter.record_failure("u4", 205).is_ok());
        assert_eq!(
            limiter.check_allowed("u5", 210),
            Err(AuthError::AccountLocked { unlock_at: 260 })
        );
        assert_eq!(
            limiter.record_failure("u5", 210),
            Err(AuthError::AccountLocked { unlock_at: 260 })
        );
        assert_eq!(limiter.tracked_keys_len(), 2);

        // Once u3's window expires at t=260, pruning frees its slot for u5
        assert!(limiter.check_allowed("u5", 260).is_ok());
        assert!(limiter.record_failure("u5", 260).is_ok());
        assert_eq!(limiter.tracked_keys_len(), 2);
    }

    #[test]
    fn login_rate_limiter_fails_closed_when_all_slots_are_actively_locked() {
        let mut limiter = LoginRateLimiter::with_max_entries(2, 60, 300, 2);

        // Lock victim1 until 405
        assert!(limiter.record_failure("victim1", 100).is_ok());
        assert_eq!(
            limiter.record_failure("victim1", 105),
            Err(AuthError::AccountLocked { unlock_at: 405 })
        );

        // Lock victim2 until 415
        assert!(limiter.record_failure("victim2", 110).is_ok());
        assert_eq!(
            limiter.record_failure("victim2", 115),
            Err(AuthError::AccountLocked { unlock_at: 415 })
        );
        assert_eq!(limiter.tracked_keys_len(), 2);

        // Saturation: new key fails closed in both check_allowed and record_failure
        // with earliest active unlock_at (405) and neither locked victim is evicted
        assert_eq!(
            limiter.check_allowed("attacker", 120),
            Err(AuthError::AccountLocked { unlock_at: 405 })
        );
        assert_eq!(
            limiter.record_failure("attacker", 120),
            Err(AuthError::AccountLocked { unlock_at: 405 })
        );
        assert_eq!(limiter.tracked_keys_len(), 2);
        assert_eq!(
            limiter.check_allowed("victim1", 120),
            Err(AuthError::AccountLocked { unlock_at: 405 })
        );
        assert_eq!(
            limiter.check_allowed("victim2", 120),
            Err(AuthError::AccountLocked { unlock_at: 415 })
        );

        // Once victim1's lockout expires at t=405, check_allowed allows untracked keys
        // and prune_expired frees victim1's slot on record_failure
        assert!(limiter.check_allowed("attacker", 405).is_ok());
        assert!(limiter.record_failure("attacker", 405).is_ok());
        assert_eq!(limiter.tracked_keys_len(), 2);
        assert_eq!(
            limiter.check_allowed("victim2", 405),
            Err(AuthError::AccountLocked { unlock_at: 415 })
        );

        // Now victim2 is locked until 415 and attacker has an active window until 465;
        // untracked keys must fail closed with the earliest active expiry (415) without evicting attacker
        assert_eq!(
            limiter.check_allowed("another", 406),
            Err(AuthError::AccountLocked { unlock_at: 415 })
        );
        assert_eq!(
            limiter.record_failure("another", 406),
            Err(AuthError::AccountLocked { unlock_at: 415 })
        );
        assert_eq!(limiter.tracked_keys_len(), 2);
        assert_eq!(
            limiter.check_allowed("victim2", 406),
            Err(AuthError::AccountLocked { unlock_at: 415 })
        );

        // Once victim2's lockout expires at t=415, another is admitted without evicting attacker
        assert!(limiter.check_allowed("another", 415).is_ok());
        assert!(limiter.record_failure("another", 415).is_ok());
        assert_eq!(limiter.tracked_keys_len(), 2);
    }

    #[test]
    fn login_rate_limiter_blocks_dummy_account_eviction_attack() {
        let mut limiter = LoginRateLimiter::with_max_entries(3, 60, 300, 2);

        // Attacker sends 2 failed logins for victim (just below lockout threshold)
        assert!(limiter.record_failure("victim", 100).is_ok());
        assert!(limiter.record_failure("victim", 105).is_ok());

        // Attacker fills the remaining slot with dummy1, then tries dummy2 to evict victim
        assert!(limiter.record_failure("dummy1", 110).is_ok());
        assert_eq!(limiter.tracked_keys_len(), 2);
        assert_eq!(
            limiter.check_allowed("dummy2", 115),
            Err(AuthError::AccountLocked { unlock_at: 160 })
        );
        assert_eq!(
            limiter.record_failure("dummy2", 115),
            Err(AuthError::AccountLocked { unlock_at: 160 })
        );
        assert_eq!(limiter.tracked_keys_len(), 2);

        // Victim is still tracked and locks out on the 3rd failure even while capacity is full
        assert!(limiter.check_allowed("victim", 120).is_ok());
        assert_eq!(
            limiter.record_failure("victim", 120),
            Err(AuthError::AccountLocked { unlock_at: 420 })
        );
        assert_eq!(
            limiter.check_allowed("victim", 121),
            Err(AuthError::AccountLocked { unlock_at: 420 })
        );
    }

    #[test]
    fn canonical_email_rejects_invisible_unicode_and_non_ascii_letters() {
        // Valid RFC-safe local-part and DNS labels succeed
        for valid in [
            "alice+alerts@sub-1.company.com",
            "first.last_01%tag@example.co.uk",
        ] {
            assert!(
                CanonicalEmail::parse(valid).is_ok(),
                "expected valid email for {valid:?}"
            );
        }

        for bad in [
            "alice\u{200B}@company.com",
            "\u{FEFF}alice@company.com",
            "ali\u{200D}ce@company.com",
            "Älice@company.com",
            "alice@compäny.com",
            // Malformed local-part characters and dot placement
            "alice/admin@company.com",
            "alice:pass@company.com",
            "alice?x=1@company.com",
            "alice<script>@company.com",
            "alice;drop@company.com",
            ".alice@company.com",
            "alice.@company.com",
            "a..b@company.com",
            // Malformed DNS domain labels
            "alice@-company.com",
            "alice@company-.com",
            "alice@comp_any.com",
            "alice@company.com/evil",
            "alice@company.com:443",
        ] {
            assert_eq!(
                CanonicalEmail::parse(bad),
                Err(AuthError::InvalidEmail),
                "expected invalid email for {bad:?}"
            );
        }
    }

    #[test]
    fn jwt_rejects_crit_header_and_invalid_typ() {
        let secret = b"super-strong-jwt-hmac-key-32bytes!";
        let policy = JwtPolicy::strict_hs256("https://auth.example.com", "api.example.com");
        let claims = JwtClaims {
            sub: "user-1".into(),
            iss: "https://auth.example.com".into(),
            aud: "api.example.com".into(),
            exp: 2_000,
            nbf: None,
            iat: Some(1_400),
        };

        // Unknown `crit` parameter (RFC 7515 §4.1.11) must be rejected
        let crit_header = JwtHeader {
            alg: "HS256".into(),
            typ: Some("JWT".into()),
            kid: None,
            jku: None,
            x5u: None,
            crit: Some(vec!["exp".into(), "b64".into()]),
        };
        let crit_token = sign_jwt_hs256(&crit_header, &claims, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&crit_token, secret, &policy, 1_500),
            Err(AuthError::UnsupportedCritHeader)
        );

        // Empty `crit` array is also forbidden by RFC 7515 §4.1.11
        let empty_crit_header = JwtHeader {
            crit: Some(vec![]),
            ..crit_header.clone()
        };
        let empty_crit_token = sign_jwt_hs256(&empty_crit_header, &claims, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&empty_crit_token, secret, &policy, 1_500),
            Err(AuthError::UnsupportedCritHeader)
        );

        // Wrong `typ` (e.g., token confusion with refresh+jwt or secevent+jwt) rejected
        let bad_typ_header = JwtHeader {
            alg: "HS256".into(),
            typ: Some("refresh+jwt".into()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };
        let bad_typ_token = sign_jwt_hs256(&bad_typ_header, &claims, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&bad_typ_token, secret, &policy, 1_500),
            Err(AuthError::InvalidTokenType)
        );

        // Missing `typ` rejected when policy expects "JWT"
        let missing_typ_header = JwtHeader {
            typ: None,
            ..bad_typ_header
        };
        let missing_typ_token = sign_jwt_hs256(&missing_typ_header, &claims, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&missing_typ_token, secret, &policy, 1_500),
            Err(AuthError::InvalidTokenType)
        );

        // Explicit `crit: null` must fail closed (RFC 7515 §4.1.11)
        let null_hdr_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","crit":null}"#);
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let null_input = format!("{null_hdr_b64}.{claims_b64}");
        let null_sig = base64url_encode(&token_primitives::compute_hs256_mac(
            secret,
            null_input.as_bytes(),
        ));
        let null_token = format!("{null_input}.{null_sig}");
        assert_eq!(
            validate_jwt_hs256(&null_token, secret, &policy, 1_500),
            Err(AuthError::InvalidJson)
        );

        // Case-insensitive `typ` (`AT+JWT` matches `at+jwt`)
        let mut at_policy = JwtPolicy::strict_hs256("https://auth.example.com", "api.example.com");
        assert_eq!(at_policy.max_clock_skew_secs, DEFAULT_JWT_MAX_LEEWAY_SECS);
        at_policy.expected_typ = Some("at+jwt".into());
        let at_header = JwtHeader {
            alg: "HS256".into(),
            typ: Some("AT+JWT".into()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };
        let at_token = sign_jwt_hs256(&at_header, &claims, secret).unwrap();
        assert!(validate_jwt_hs256(&at_token, secret, &at_policy, 1_500).is_ok());

        // Untrusted `x5u` rejected
        let x5u_header = JwtHeader {
            x5u: Some("https://evil.example/cert.pem".into()),
            ..at_header
        };
        let x5u_token = sign_jwt_hs256(&x5u_header, &claims, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&x5u_token, secret, &at_policy, 1_500),
            Err(AuthError::UntrustedKeyUrl)
        );

        // Excessive clock leeway (> 30s) rejected
        at_policy.max_clock_skew_secs = DEFAULT_JWT_MAX_LEEWAY_SECS + 1;
        assert_eq!(
            validate_jwt_hs256(&at_token, secret, &at_policy, 1_500),
            Err(AuthError::ExcessiveLeeway {
                leeway_secs: 31,
                max_leeway_secs: 30,
            })
        );
    }

    #[test]
    fn jwt_supports_single_and_array_aud_claims() {
        let secret = b"super-strong-jwt-hmac-key-32bytes!";
        let policy = JwtPolicy::strict_hs256("https://auth.example.com", "api-2");
        let header = JwtHeader {
            alg: "HS256".into(),
            typ: Some("JWT".into()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };

        // Array `aud` containing expected audience passes
        let array_claims = JwtClaims {
            sub: "user-7".into(),
            iss: "https://auth.example.com".into(),
            aud: vec!["api-1".to_string(), "api-2".to_string()].into(),
            exp: 2_000,
            nbf: None,
            iat: Some(1_400),
        };
        let array_token = sign_jwt_hs256(&header, &array_claims, secret).unwrap();
        let verified = validate_jwt_hs256(&array_token, secret, &policy, 1_500).unwrap();
        assert_eq!(verified.sub, "user-7");

        // Array `aud` not containing expected audience fails
        let wrong_array_claims = JwtClaims {
            aud: vec!["api-1".to_string(), "api-3".to_string()].into(),
            ..array_claims.clone()
        };
        let wrong_array_token = sign_jwt_hs256(&header, &wrong_array_claims, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&wrong_array_token, secret, &policy, 1_500),
            Err(AuthError::InvalidAudience)
        );

        // Empty array `aud` fails
        let empty_array_claims = JwtClaims {
            aud: Vec::<String>::new().into(),
            ..array_claims
        };
        let empty_array_token = sign_jwt_hs256(&header, &empty_array_claims, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&empty_array_token, secret, &policy, 1_500),
            Err(AuthError::InvalidAudience)
        );
    }

    #[test]
    fn jwt_validates_future_iat_clock_skew_and_max_token_age() {
        let secret = b"super-strong-jwt-hmac-key-32bytes!";
        let mut policy = JwtPolicy::strict_hs256("https://auth.example.com", "api.example.com");
        policy.max_clock_skew_secs = 30;
        policy.max_token_age_secs = Some(900);

        let header = JwtHeader {
            alg: "HS256".into(),
            typ: Some("JWT".into()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };

        // iat within clock skew (+30s) passes
        let within_skew = JwtClaims {
            sub: "u1".into(),
            iss: "https://auth.example.com".into(),
            aud: "api.example.com".into(),
            exp: 2_000,
            nbf: None,
            iat: Some(1_530),
        };
        let t_ok = sign_jwt_hs256(&header, &within_skew, secret).unwrap();
        assert!(validate_jwt_hs256(&t_ok, secret, &policy, 1_500).is_ok());

        // Future-dated iat beyond clock skew (+31s) is rejected
        let future_iat = JwtClaims {
            iat: Some(1_531),
            ..within_skew.clone()
        };
        let t_future = sign_jwt_hs256(&header, &future_iat, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&t_future, secret, &policy, 1_500),
            Err(AuthError::InvalidIssuedAt)
        );

        // Token older than max_token_age_secs (now - iat = 1000 > 900) is rejected even if not expired
        let too_old = JwtClaims {
            exp: 2_600,
            iat: Some(1_000),
            ..within_skew.clone()
        };
        let t_old = sign_jwt_hs256(&header, &too_old, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&t_old, secret, &policy, 2_000),
            Err(AuthError::TokenTooOld)
        );

        // Overly long-lived token (exp - iat = 86_400 > 900) is rejected even when freshly minted
        let excessive_lifetime = JwtClaims {
            exp: 87_900,
            iat: Some(1_500),
            ..within_skew.clone()
        };
        let t_long = sign_jwt_hs256(&header, &excessive_lifetime, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&t_long, secret, &policy, 1_501),
            Err(AuthError::TokenTooOld)
        );

        // Inverted lifetime where iat > exp (even within clock skew) must be rejected
        let iat_after_exp = JwtClaims {
            exp: 1_510,
            iat: Some(1_520),
            ..within_skew.clone()
        };
        let t_inverted = sign_jwt_hs256(&header, &iat_after_exp, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&t_inverted, secret, &policy, 1_500),
            Err(AuthError::InvalidIssuedAt)
        );

        // Degenerate 0-second lifetime where iat == exp (within clock skew) must also be rejected
        let iat_equals_exp = JwtClaims {
            exp: 1_510,
            iat: Some(1_510),
            ..within_skew
        };
        let t_zero_lifetime = sign_jwt_hs256(&header, &iat_equals_exp, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&t_zero_lifetime, secret, &policy, 1_500),
            Err(AuthError::InvalidIssuedAt)
        );
    }

    #[test]
    fn login_rate_limiter_resists_global_login_dos_from_nonexistent_username_flood() {
        let mut limiter = LoginRateLimiter::with_ip_and_account_limits(
            3,   // account max failures
            60,  // account window
            300, // account lockout
            4,   // small account cap to prove non-existent users never fill it
            5,   // IP max failures
            60,  // IP window
            300, // IP lockout
            16,  // small IP cap to prove botnet IP flood never globally locks out legitimate IPs
        );

        // Legitimate existing user `alice@example.com` has 1 prior failed attempt
        assert!(
            limiter
                .record_login_failure("203.0.113.10", "alice@example.com", true, 1_000)
                .is_ok()
        );
        assert_eq!(limiter.tracked_keys_len(), 1);

        // Attacker floods 2,000 non-existent usernames across 500 botnet IPs
        for i in 0..2_000usize {
            let bot_ip = format!("198.51.{}.{}", (i / 250) % 255, i % 250);
            let ghost_user = format!("nonexistent-{i}@example.com");
            let _ = limiter.check_login_allowed(&bot_ip, &ghost_user, false, 1_005);
            let _ = dummy_credential_work(b"wrong-pass");
            let _ = limiter.record_login_failure(&bot_ip, &ghost_user, false, 1_005);
        }

        // Account table MUST NOT have allocated a single entry for any non-existent username!
        assert_eq!(limiter.tracked_keys_len(), 1);

        // Legitimate existing user from a legitimate IP is NOT locked out and NOT evicted
        assert!(
            limiter
                .check_login_allowed("203.0.113.10", "alice@example.com", true, 1_010)
                .is_ok()
        );
        // A brand-new legitimate user from a fresh IP can also log in freely
        assert!(
            limiter
                .check_login_allowed("203.0.113.99", "bob@example.com", true, 1_010)
                .is_ok()
        );

        // Single-IP flood of non-existent usernames still rate-limits that attacker IP
        let mut ip_blocked = false;
        for i in 0..6 {
            let res = limiter.record_login_failure(
                "192.0.2.55",
                &format!("ghost-single-{i}@example.com"),
                false,
                1_015,
            );
            if matches!(res, Err(AuthError::IpRateLimited { .. })) {
                ip_blocked = true;
            }
        }
        assert!(ip_blocked);
        assert_eq!(limiter.tracked_keys_len(), 1);
    }

    #[test]
    fn login_rate_limiter_preserves_ip_counter_across_valid_logins() {
        let mut limiter = LoginRateLimiter::with_ip_and_account_limits(
            3,   // account max failures
            60,  // account window
            300, // account lockout
            10,  // account max entries
            4,   // IP max failures
            60,  // IP window
            300, // IP lockout
            10,  // IP max entries
        );
        let attacker_ip = "203.0.113.50";

        // Attacker accumulates 3 failed attempts from attacker_ip across multiple accounts
        assert!(
            limiter
                .record_login_failure(attacker_ip, "victim1@example.com", true, 1_000)
                .is_ok()
        );
        assert!(
            limiter
                .record_login_failure(attacker_ip, "victim2@example.com", true, 1_001)
                .is_ok()
        );
        assert!(
            limiter
                .record_login_failure(attacker_ip, "attacker@example.com", true, 1_002)
                .is_ok()
        );

        // Attacker performs a valid login on their own account; account record resets, IP counter MUST NOT reset
        limiter.record_login_success(attacker_ip, "attacker@example.com");
        assert_eq!(limiter.tracked_keys_len(), 2);
        assert_eq!(limiter.tracked_ip_keys_len(), 1);

        // Next failure from the same IP hits ip_max_failures (4) and locks the IP
        assert_eq!(
            limiter.record_login_failure(attacker_ip, "victim3@example.com", true, 1_003),
            Err(AuthError::IpRateLimited { unlock_at: 1_303 })
        );
        assert_eq!(
            limiter.check_login_allowed(attacker_ip, "victim4@example.com", true, 1_004),
            Err(AuthError::IpRateLimited { unlock_at: 1_303 })
        );
    }

    #[test]
    fn login_rate_limiter_fails_closed_for_untracked_existing_accounts_when_saturated() {
        let mut limiter = LoginRateLimiter::with_ip_and_account_limits(
            3,   // account max failures
            60,  // account window
            300, // account lockout
            2,   // small account table capacity
            10,  // IP max failures
            60,  // IP window
            300, // IP lockout
            10,  // IP max entries
        );

        // Saturate the account table with 2 active existing accounts
        assert!(
            limiter
                .record_login_failure("203.0.113.10", "acct1@example.com", true, 1_000)
                .is_ok()
        );
        assert!(
            limiter
                .record_login_failure("203.0.113.11", "acct2@example.com", true, 1_005)
                .is_ok()
        );
        assert_eq!(limiter.tracked_keys_len(), 2);

        // Untracked existing account fails closed with AccountLocked while table is saturated
        assert_eq!(
            limiter.check_login_allowed("203.0.113.99", "acct3@example.com", true, 1_010),
            Err(AuthError::AccountLocked { unlock_at: 1_060 })
        );

        // Non-existent account also receives AccountLocked under saturation to prevent
        // HTTP 429 vs 401 user enumeration, without inserting into `records`.
        assert_eq!(
            limiter.check_login_allowed("203.0.113.99", "ghost@example.com", false, 1_010),
            Err(AuthError::AccountLocked { unlock_at: 1_060 })
        );
        assert!(
            limiter
                .record_login_failure("203.0.113.99", "ghost@example.com", false, 1_010)
                .is_ok()
        );
        assert_eq!(limiter.tracked_keys_len(), 2);

        // Already-tracked unlocked existing account remains allowed
        assert!(
            limiter
                .check_login_allowed("203.0.113.10", "acct1@example.com", true, 1_010)
                .is_ok()
        );

        // Once the oldest window expires at t=1060, untracked existing and non-existent
        // accounts are both admitted again
        assert!(
            limiter
                .check_login_allowed("203.0.113.99", "acct3@example.com", true, 1_060)
                .is_ok()
        );
        assert!(
            limiter
                .check_login_allowed("203.0.113.99", "ghost@example.com", false, 1_060)
                .is_ok()
        );
    }

    #[test]
    fn jwt_header_enforces_empty_allowlist_dot_kid_typ_media_type_and_explicit_nulls() {
        let secret = b"super-strong-jwt-hmac-key-32bytes!";
        let mut empty_policy =
            JwtPolicy::strict_hs256("https://auth.example.com", "api.example.com");
        empty_policy.allowed_algorithms.clear();

        let hs256_hdr = JwtHeader {
            alg: "HS256".into(),
            typ: Some("JWT".into()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };
        assert_eq!(
            validate_jwt_header(&hs256_hdr, &empty_policy),
            Err(AuthError::DisallowedAlgorithm("HS256".into()))
        );

        let none_hdr = JwtHeader {
            alg: "none".into(),
            ..hs256_hdr.clone()
        };
        assert_eq!(
            validate_jwt_header(&none_hdr, &empty_policy),
            Err(AuthError::AlgNoneForbidden)
        );

        // `kid == "."` rejected
        let policy = JwtPolicy::strict_hs256("https://auth.example.com", "api.example.com");
        let dot_kid_hdr = JwtHeader {
            kid: Some(".".into()),
            ..hs256_hdr.clone()
        };
        assert_eq!(
            validate_jwt_header(&dot_kid_hdr, &policy),
            Err(AuthError::UnsafeKid)
        );

        // RFC 9068 `application/at+jwt` normalization
        let mut at_policy = policy.clone();
        at_policy.expected_typ = Some("at+jwt".into());
        let app_at_hdr = JwtHeader {
            typ: Some("application/at+jwt".into()),
            ..hs256_hdr.clone()
        };
        assert_eq!(validate_jwt_header(&app_at_hdr, &at_policy), Ok(()));

        let bad_media_hdr = JwtHeader {
            typ: Some("text/at+jwt".into()),
            ..hs256_hdr
        };
        assert_eq!(
            validate_jwt_header(&bad_media_hdr, &at_policy),
            Err(AuthError::InvalidTokenType)
        );

        // Explicit JSON `null` in optional string header fields fails with InvalidJson
        let claims = JwtClaims {
            sub: "user-1".into(),
            iss: "https://auth.example.com".into(),
            aud: "api.example.com".into(),
            exp: 2_000,
            nbf: None,
            iat: Some(1_400),
        };
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let null_kid_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","kid":null}"#);
        let input = format!("{null_kid_b64}.{claims_b64}");
        let sig = base64url_encode(&token_primitives::compute_hs256_mac(
            secret,
            input.as_bytes(),
        ));
        assert_eq!(
            validate_jwt_hs256(&format!("{input}.{sig}"), secret, &policy, 1_500),
            Err(AuthError::InvalidJson)
        );
    }

    #[test]
    fn jwt_claims_rejects_explicit_null_nbf_and_iat_and_roundtrips_omitted_fields() {
        let secret = b"super-strong-jwt-hmac-key-32bytes!";
        let policy = JwtPolicy::strict_hs256("https://auth.example.com", "api.example.com");
        let header = JwtHeader {
            alg: "HS256".into(),
            typ: Some("JWT".into()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };

        // Omitted `nbf` and `iat` round-trip cleanly without serializing JSON `null`
        let omitted_claims = JwtClaims {
            sub: "user-42".into(),
            iss: "https://auth.example.com".into(),
            aud: "api.example.com".into(),
            exp: 2_000,
            nbf: None,
            iat: None,
        };
        let serialized_claims = serde_json::to_string(&omitted_claims).unwrap();
        assert!(!serialized_claims.contains("\"nbf\""));
        assert!(!serialized_claims.contains("\"iat\""));

        let token = sign_jwt_hs256(&header, &omitted_claims, secret).unwrap();
        let verified = validate_jwt_hs256(&token, secret, &policy, 1_500).unwrap();
        assert_eq!(verified, omitted_claims);

        // Explicit JSON `null` in `nbf` or `iat` must fail closed with `AuthError::InvalidJson`
        let hdr_b64 = base64url_encode(&serde_json::to_vec(&header).unwrap());
        for raw_claims in [
            br#"{"sub":"user-42","iss":"https://auth.example.com","aud":"api.example.com","exp":2000,"nbf":null}"#.as_slice(),
            br#"{"sub":"user-42","iss":"https://auth.example.com","aud":"api.example.com","exp":2000,"iat":null}"#.as_slice(),
            br#"{"sub":"user-42","iss":"https://auth.example.com","aud":"api.example.com","exp":2000,"nbf":null,"iat":1400}"#.as_slice(),
            br#"{"sub":"user-42","iss":"https://auth.example.com","aud":"api.example.com","exp":2000,"nbf":1000,"iat":null}"#.as_slice(),
            br#"{"sub":"user-42","iss":"https://auth.example.com","aud":"api.example.com","exp":2000,"nbf":null,"iat":null}"#.as_slice(),
        ] {
            let claims_b64 = base64url_encode(raw_claims);
            let signing_input = format!("{hdr_b64}.{claims_b64}");
            let sig_b64 = base64url_encode(&token_primitives::compute_hs256_mac(
                secret,
                signing_input.as_bytes(),
            ));
            let forged_token = format!("{signing_input}.{sig_b64}");
            assert_eq!(
                validate_jwt_hs256(&forged_token, secret, &policy, 1_500),
                Err(AuthError::InvalidJson),
                "expected explicit null claims to fail closed: {}",
                String::from_utf8_lossy(raw_claims)
            );
        }
    }

    #[test]
    fn is_allowed_https_url_with_ports_supports_canonical_ipv6_and_rejects_malformed_entries() {
        // Expanded IPv6 allowlist entry matches compressed & uppercase URLs on allowed ports
        let expanded_ipv6 = vec!["[2001:0db8:0000:0000:0000:0000:0000:0001]".to_string()];
        assert!(is_allowed_https_url_with_ports(
            "https://[2001:db8::1]/jwks.json",
            &expanded_ipv6,
            &[443, 8443]
        ));
        assert!(is_allowed_https_url_with_ports(
            "https://[2001:DB8::1]:443/jwks.json",
            &expanded_ipv6,
            &[443, 8443]
        ));
        assert!(is_allowed_https_url_with_ports(
            "https://[2001:db8::1]:8443/jwks.json",
            &expanded_ipv6,
            &[443, 8443]
        ));
        assert!(!is_allowed_https_url_with_ports(
            "https://[2001:db8::1]:9443/jwks.json",
            &expanded_ipv6,
            &[443, 8443]
        ));
        assert!(!is_allowed_https_url_with_ports(
            "https://[2001:db8::1]:08443/jwks.json",
            &expanded_ipv6,
            &[443, 8443]
        ));

        // Compressed IPv6 allowlist entry matches expanded URL on explicit non-443 port only
        let compressed_ipv6 = vec!["[2001:db8::1]".to_string()];
        assert!(is_allowed_https_url_with_ports(
            "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:8443/jwks.json",
            &compressed_ipv6,
            &[8443]
        ));
        assert!(!is_allowed_https_url_with_ports(
            "https://[2001:db8::1]/jwks.json",
            &compressed_ipv6,
            &[8443]
        ));
        assert!(!is_allowed_https_url_with_ports(
            "https://[2001:db8::1]:443/jwks.json",
            &compressed_ipv6,
            &[8443]
        ));

        // Loopback canonicalization (`[0:0:0:0:0:0:0:1]` <-> `[::1]`)
        assert!(is_allowed_https_url_with_ports(
            "https://[::1]:8443/jwks.json",
            &["[0:0:0:0:0:0:0:1]".to_string()],
            &[8443]
        ));

        // Zero ports are ignored/rejected
        assert!(!is_allowed_https_url_with_ports(
            "https://[2001:db8::1]/jwks.json",
            &compressed_ipv6,
            &[0]
        ));
        assert!(!is_allowed_https_url_with_ports(
            "https://[2001:db8::1]:0/jwks.json",
            &compressed_ipv6,
            &[0, 8443]
        ));
        assert!(is_allowed_https_url_with_ports(
            "https://[2001:db8::1]:8443/jwks.json",
            &compressed_ipv6,
            &[0, 8443]
        ));

        // Malformed allowlist entries (host:port, empty, unbracketed IPv6, non-IPv6 in brackets, bad brackets)
        for (bad_host, probe_url) in [
            ("[2001:db8::1]:443", "https://[2001:db8::1]:443/jwks.json"),
            ("[2001:db8::1]:443", "https://[2001:db8::1]:8443/jwks.json"),
            (
                "auth.example.com:443",
                "https://auth.example.com:443/jwks.json",
            ),
            ("", "https://auth.example.com:443/jwks.json"),
            ("2001:db8::1", "https://[2001:db8::1]:443/jwks.json"),
            ("[not-ipv6]", "https://[not-ipv6]:443/jwks.json"),
            ("[127.0.0.1]", "https://[127.0.0.1]:443/jwks.json"),
            ("[]", "https://[]:443/jwks.json"),
            ("[fe80::1%eth0]", "https://[fe80::1%eth0]:443/jwks.json"),
            ("[2001:db8::1", "https://[2001:db8::1]:443/jwks.json"),
            ("2001:db8::1]", "https://[2001:db8::1]:443/jwks.json"),
            ("[[2001:db8::1]]", "https://[2001:db8::1]:443/jwks.json"),
            ("[2001:db8::1]]", "https://[2001:db8::1]:443/jwks.json"),
            ("[2001:db8::1]extra", "https://[2001:db8::1]:443/jwks.json"),
            (
                "auth[1].example.com",
                "https://auth[1].example.com:443/jwks.json",
            ),
            (
                "auth.example.com]",
                "https://auth.example.com]:443/jwks.json",
            ),
        ] {
            assert!(
                !is_allowed_https_url_with_ports(probe_url, &[bad_host.to_string()], &[443, 8443]),
                "expected malformed allowlist host '{bad_host}' to be rejected for '{probe_url}'"
            );
        }

        // Malformed URL brackets/ports still rejected against a valid IPv6 allowlist
        for bad_url in [
            "https://[2001:db8::1/jwks.json",
            "https://2001:db8::1:8443/jwks.json",
            "https://[2001:db8::1]::8443/jwks.json",
            "https://[2001:db8::1]:8443:443/jwks.json",
            "https://[2001:db8::1]:/jwks.json",
            "https://[2001:db8::1]extra:8443/jwks.json",
        ] {
            assert!(
                !is_allowed_https_url_with_ports(bad_url, &compressed_ipv6, &[443, 8443]),
                "expected malformed URL '{bad_url}' to be rejected"
            );
        }
    }

    #[test]
    fn jwt_rejects_inverted_nbf_exp_window_and_preserves_zero_exp_nbf_leeway() {
        let secret = b"super-strong-jwt-hmac-key-32bytes!";
        let policy = JwtPolicy::strict_hs256("https://auth.example.com", "api.example.com");
        let header = JwtHeader {
            alg: "HS256".into(),
            typ: Some("JWT".into()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };

        let inverted = JwtClaims {
            sub: "user-1".into(),
            iss: "https://auth.example.com".into(),
            aud: "api.example.com".into(),
            exp: 1_500,
            nbf: Some(1_500),
            iat: Some(1_400),
        };
        let tok_inverted = sign_jwt_hs256(&header, &inverted, secret).unwrap();
        assert_eq!(
            validate_jwt_hs256(&tok_inverted, secret, &policy, 1_500),
            Err(AuthError::InvalidTimeWindow)
        );
    }
}
