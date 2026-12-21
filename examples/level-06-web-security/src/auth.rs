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
use std::marker::PhantomData;
use subtle::ConstantTimeEq;
use thiserror::Error;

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
    #[error("JWT token has expired")]
    TokenExpired,
    #[error("JWT token is not yet valid (nbf)")]
    TokenNotYetValid,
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
        if local.is_empty() || local.len() > 64 || domain.is_empty() {
            return Err(AuthError::InvalidEmail);
        }
        if !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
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

/// ترويسة JWT المفكّكة.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(default)]
    pub typ: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub jku: Option<String>,
    #[serde(default)]
    pub x5u: Option<String>,
}

/// مطالبات JWT القياسية.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub exp: u64,
    #[serde(default)]
    pub nbf: Option<u64>,
}

/// سياسة التحقق الصارمة لـ JWT (قائمة سماح للخوارزميات، المُصدِر، الجمهور، ومضيفي `jku`).
#[derive(Debug, Clone)]
pub struct JwtPolicy {
    pub allowed_algorithms: Vec<JwtAlgorithm>,
    pub expected_issuer: String,
    pub expected_audience: String,
    pub allowed_jku_hosts: Vec<String>,
}

impl JwtPolicy {
    /// سياسة HS256 قياسية لا تسمح بأي روابط مفاتيح خارجية `jku`/`x5u`.
    pub fn strict_hs256(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            allowed_algorithms: vec![JwtAlgorithm::Hs256],
            expected_issuer: issuer.into(),
            expected_audience: audience.into(),
            allowed_jku_hosts: Vec::new(),
        }
    }
}

/// يتحقق من أمان ترويسة JWT ضد `alg: none`، الخلط بين الخوارزميات، `kid` traversal، و `jku`/`x5u`.
pub fn validate_jwt_header(header: &JwtHeader, policy: &JwtPolicy) -> Result<(), AuthError> {
    if header.alg.eq_ignore_ascii_case("none") {
        return Err(AuthError::AlgNoneForbidden);
    }

    let alg_allowed = policy
        .allowed_algorithms
        .iter()
        .any(|alg| alg.as_str() == header.alg);
    if !alg_allowed {
        return Err(AuthError::DisallowedAlgorithm(header.alg.clone()));
    }

    if let Some(kid) = &header.kid {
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
            return Err(AuthError::UnsafeKid);
        }
    }

    for url in [&header.jku, &header.x5u].into_iter().flatten() {
        if !is_allowed_https_url(url, &policy.allowed_jku_hosts) {
            return Err(AuthError::UntrustedKeyUrl);
        }
    }

    Ok(())
}

fn is_allowed_https_url(url: &str, allowed_hosts: &[String]) -> bool {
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
    let mut parts = token.split('.');
    let h_b64 = parts.next().ok_or(AuthError::MalformedJwt)?;
    let c_b64 = parts.next().ok_or(AuthError::MalformedJwt)?;
    let sig_b64 = parts.next().ok_or(AuthError::MalformedJwt)?;
    if parts.next().is_some() || h_b64.is_empty() || c_b64.is_empty() || sig_b64.is_empty() {
        return Err(AuthError::MalformedJwt);
    }

    let header_bytes = base64url_decode(h_b64)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| AuthError::InvalidJson)?;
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

    if claims.exp <= now_unix {
        return Err(AuthError::TokenExpired);
    }
    if let Some(nbf) = claims.nbf {
        if now_unix < nbf {
            return Err(AuthError::TokenNotYetValid);
        }
    }
    if claims.iss != policy.expected_issuer {
        return Err(AuthError::InvalidIssuer);
    }
    if claims.aud != policy.expected_audience {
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

/// حالة جلسة غير مصادَق عليها بعد.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unauthenticated;
/// حالة جلسة اجتازت كلمة المرور فقط ولم تجتز `MFA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordVerified;
/// حالة جلسة اجتازت كلمة المرور و `MFA` بالكامل.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfaVerified;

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

impl AuthSession<Unauthenticated> {
    /// يُنشئ جلسة جديدة في حالة غير مصادَق عليها.
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            _state: PhantomData,
        }
    }

    /// ينقل الجلسة إلى حالة `PasswordVerified` فقط عند صحة كلمة المرور.
    pub fn verify_password(
        self,
        password_ok: bool,
    ) -> Result<AuthSession<PasswordVerified>, AuthError> {
        if !password_ok {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(AuthSession {
            session_id: self.session_id,
            _state: PhantomData,
        })
    }
}

impl AuthSession<PasswordVerified> {
    /// ينقل الجلسة إلى `MfaVerified` فقط عند نجاح التحقق متعدد العوامل.
    pub fn verify_mfa(self, mfa_ok: bool) -> Result<AuthSession<MfaVerified>, AuthError> {
        if !mfa_ok {
            return Err(AuthError::InvalidMfaCode);
        }
        Ok(AuthSession {
            session_id: self.session_id,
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

/// محدِّد محاولات الدخول مع نافذة قفل زمني ضد هجمات التخمين (Brute Force).
#[derive(Debug, Clone)]
pub struct LoginRateLimiter {
    max_failures: u32,
    window_secs: u64,
    lockout_secs: u64,
    max_entries: usize,
    records: HashMap<String, FailureState>,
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
        Self {
            max_failures: max_failures.max(1),
            window_secs: window_secs.max(1),
            lockout_secs: lockout_secs.max(1),
            max_entries: max_entries.max(1),
            records: HashMap::new(),
        }
    }

    fn is_expired(state: &FailureState, now_unix: u64, window_secs: u64) -> bool {
        match state.locked_until {
            Some(unlock_at) => now_unix >= unlock_at,
            None => now_unix.saturating_sub(state.window_start) >= window_secs,
        }
    }

    /// يزيل السجلات المنتهية صلاحيتها عند `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) {
        let window_secs = self.window_secs;
        self.records
            .retain(|_, state| !Self::is_expired(state, now_unix, window_secs));
    }

    /// يعيد عدد المفاتيح المتتبَّعة حاليًا.
    pub fn tracked_keys_len(&self) -> usize {
        self.records.len()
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
            if let Some(unlock_at) = state.locked_until {
                if now_unix < unlock_at {
                    return Err(AuthError::AccountLocked { unlock_at });
                }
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
        };
        let claims = JwtClaims {
            sub: "user-42".into(),
            iss: "https://auth.example.com".into(),
            aud: "api.example.com".into(),
            exp: 2_000,
            nbf: Some(1_000),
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
        assert_eq!(
            std::mem::size_of::<AuthSession<MfaVerified>>(),
            std::mem::size_of::<String>()
        );

        assert!(AuthSession::new("s1").verify_password(false).is_err());
        let pwd_ok = AuthSession::new("s1").verify_password(true).unwrap();
        assert!(pwd_ok.verify_mfa(false).is_err());

        let mfa_ok = AuthSession::new("s2")
            .verify_password(true)
            .unwrap()
            .verify_mfa(true)
            .unwrap();
        assert_eq!(mfa_ok.perform_privileged_action("export"), "s2:export");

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

        for bad in [
            "https://evil.com?auth.example.com",
            "https://evil.com#auth.example.com",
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
        for bad in [
            "alice\u{200B}@company.com",
            "\u{FEFF}alice@company.com",
            "ali\u{200D}ce@company.com",
            "Älice@company.com",
            "alice@compäny.com",
        ] {
            assert_eq!(
                CanonicalEmail::parse(bad),
                Err(AuthError::InvalidEmail),
                "expected invalid email for {bad:?}"
            );
        }
    }
}
