//! الدرس 5.3: مختبر المصادقة والرموز الأمنية للمستوى 5.
//!
//! يفوّض هذا المختبر البدائيات السلكية التشفيرية (`PAE`، `PASETO v4.local` القياسي بـ `nonce`
//! طوله 32 بايت، `PKCE S256`، `HMAC-SHA256`، و`Base64url`) إلى الحزمة المشتركة
//! `token-primitives` (التي يُعاد تصديرها قياسيًا عبر `level-09-crypto-pqc::tokens`)،
//! ويركّز هنا على دمج المصادقة مع `Axum` و`OIDC` وسياسة التحقق وقائمة إلغاء `jti`:
//! - **PKCE S256** (RFC 7636): التحقق من `code_verifier`، اشتقاق `code_challenge`، والمقارنة ثابتة الزمن.
//! - **OIDC**: التحقق من `state` و `nonce` بزمن ثابت، وفحص `iss` و `aud` و `exp` و `nbf`.
//! - **JWT HS256 الصارم**: تثبيت الخوارزمية `"HS256"` ورفض `alg: none` وأي خوارزمية مغايرة،
//!   والتحقق ثابت الزمن من توقيع `HMAC-SHA256` قبل الوثوق بالمطالبات.
//! - **PASETO v4 (`v4.local.`)**: التشفير المصادَق المتوافق سلكيًا بـ `nonce` طوله 32 بايت
//!   مع اشتقاق `BLAKE2b` المفتاحي و `XChaCha20` ووسم `BLAKE2b-256` فوق `PAE`.
//! - **إلغاء الرموز (`RevocationList`)**: قائمة رفض في الذاكرة مفهرسة بـ `jti` وآمنة للتزامن.
//!
//! > **تنبيه تعليمي:** هذا التنفيذ مخصّص للتعلّم وفهم الثوابت الأمنية محليًا؛ في الأنظمة الإنتاجية
//! > استخدم مكتبات معيارية مدقَّقة ومواكبة للمواصفات مع مولّد عشوائي تشفيري (`CSPRNG`) للـ `nonce`.

use std::collections::HashSet;
use std::fmt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::PrimitiveError;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use token_primitives::{
    pae_encode, PasetoLocalKey, PASETO_V4_LOCAL_HEADER, PASETO_V4_LOCAL_NONCE_LEN,
    PKCE_MAX_VERIFIER_LEN, PKCE_MIN_VERIFIER_LEN,
};

/// طول الـ `nonce` القياسي لرموز `PASETO v4.local` (32 بايت = 256-bit، متوافق مع المستوى 9).
pub const PASETO_LOCAL_NONCE_LEN: usize = PASETO_V4_LOCAL_NONCE_LEN;

/// مفتاح توقيع `HMAC-SHA256` بطول 256-bit يُصفَّر تلقائيًا عند التحرير ويحجب قيمته في `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Hs256Key([u8; 32]);

impl Hs256Key {
    /// ينشئ مفتاح توقيع `HS256` محميًا بـ `ZeroizeOnDrop`.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// يعير بايتات المفتاح لبدائية `HMAC` دون نسخ.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Hs256Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hs256Key([REDACTED])")
    }
}

/// أخطاء وحدة المصادقة والرموز الأمنية.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthError {
    #[error("PKCE verifier length {0} is outside RFC 7636 bounds (43..=128)")]
    InvalidPkceVerifierLength(usize),
    #[error("PKCE verifier contains disallowed byte 0x{0:02x}")]
    InvalidPkceVerifierChar(u8),
    #[error("PKCE S256 challenge verification failed")]
    PkceChallengeMismatch,
    #[error("OIDC state must not be empty")]
    EmptyOidcState,
    #[error("OIDC state mismatch")]
    OidcStateMismatch,
    #[error("OIDC nonce must not be empty")]
    EmptyOidcNonce,
    #[error("OIDC nonce mismatch")]
    OidcNonceMismatch,
    #[error("malformed token structure")]
    MalformedToken,
    #[error("invalid unpadded base64url encoding")]
    InvalidBase64Url,
    #[error("invalid JSON header or payload")]
    InvalidJson,
    #[error("unsupported JWT algorithm '{0}' (expected 'HS256')")]
    UnsupportedAlgorithm(String),
    #[error("JWT signature verification failed")]
    InvalidSignature,
    #[error("token expired at {exp} (now={now})")]
    TokenExpired { exp: u64, now: u64 },
    #[error("token not valid before {nbf} (now={now})")]
    TokenNotYetValid { nbf: u64, now: u64 },
    #[error("issuer mismatch: expected '{expected}', got '{actual}'")]
    InvalidIssuer { expected: String, actual: String },
    #[error("audience mismatch: expected '{expected}', got '{actual}'")]
    InvalidAudience { expected: String, actual: String },
    #[error("token jti '{0}' has been revoked")]
    TokenRevoked(String),
    #[error("invalid PASETO header (expected 'v4.local.')")]
    InvalidPasetoHeader,
    #[error("PASETO v4.local payload shorter than 32-byte nonce + 32-byte BLAKE2b-256 MAC")]
    PasetoPayloadTooShort,
    #[error("PASETO local encryption failed")]
    PasetoEncryptionFailed,
    #[error("PASETO local authentication or decryption failed")]
    PasetoDecryptionFailed,
}

impl From<PrimitiveError> for AuthError {
    fn from(err: PrimitiveError) -> Self {
        match err {
            PrimitiveError::MalformedToken => Self::MalformedToken,
            PrimitiveError::InvalidBase64Url => Self::InvalidBase64Url,
            PrimitiveError::InvalidPasetoHeader => Self::InvalidPasetoHeader,
            PrimitiveError::PasetoPayloadTooShort => Self::PasetoPayloadTooShort,
            PrimitiveError::PasetoEncryptionFailed => Self::PasetoEncryptionFailed,
            PrimitiveError::PasetoDecryptionFailed => Self::PasetoDecryptionFailed,
            PrimitiveError::InvalidPkceVerifierLength(len) => Self::InvalidPkceVerifierLength(len),
            PrimitiveError::InvalidPkceVerifierChar(byte) => Self::InvalidPkceVerifierChar(byte),
        }
    }
}

// ============================================================================
// 1. OAuth 2.0 PKCE S256 (RFC 7636 — delegated to `token-primitives`)
// ============================================================================

/// يتحقق من مطابقة `code_verifier` لقيود RFC 7636 (الطول `43..=128` وأحرف `unreserved` فقط).
pub fn validate_pkce_verifier(verifier: &str) -> Result<(), AuthError> {
    Ok(token_primitives::validate_pkce_verifier(verifier)?)
}

/// يشتق `code_challenge = BASE64URL-UNPADDED(SHA256(code_verifier))` وفق `PKCE S256`.
pub fn derive_pkce_s256_challenge(verifier: &str) -> Result<String, AuthError> {
    Ok(token_primitives::derive_pkce_s256_challenge(verifier)?)
}

/// يتحقق من مطابقة `code_verifier` مع `expected_challenge` باستخدام مقارنة ثابتة الزمن (`subtle`).
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> Result<(), AuthError> {
    if token_primitives::verify_pkce_s256(verifier, expected_challenge)? {
        Ok(())
    } else {
        Err(AuthError::PkceChallengeMismatch)
    }
}

// ============================================================================
// 2. OIDC (state / nonce / iss / aud / exp / nbf)
// ============================================================================

/// مطالبات رمز الهوية `OIDC ID Token` الأساسية.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcIdClaims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub nonce: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
}

/// سياسة التحقق الحتمية لمطالبات رد نداء `OIDC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcValidationPolicy {
    pub expected_state: String,
    pub expected_nonce: String,
    pub expected_iss: String,
    pub expected_aud: String,
    pub now_unix: u64,
    pub leeway_secs: u64,
}

/// يتحقق من مطابقة قيمة `state` في رد نداء OAuth/OIDC بزمن ثابت لمنع هجمات Login CSRF.
pub fn verify_oidc_state(expected_state: &str, received_state: &str) -> Result<(), AuthError> {
    if expected_state.is_empty() || received_state.is_empty() {
        return Err(AuthError::EmptyOidcState);
    }

    if bool::from(expected_state.as_bytes().ct_eq(received_state.as_bytes())) {
        Ok(())
    } else {
        Err(AuthError::OidcStateMismatch)
    }
}

/// يتحقق من جميع ثوابت `OIDC`: `state` و `nonce` (بزمن ثابت) و `iss` و `aud` و `exp` و `nbf`.
pub fn validate_oidc_claims(
    received_state: &str,
    claims: &OidcIdClaims,
    policy: &OidcValidationPolicy,
) -> Result<(), AuthError> {
    verify_oidc_state(&policy.expected_state, received_state)?;

    if policy.expected_nonce.is_empty() || claims.nonce.is_empty() {
        return Err(AuthError::EmptyOidcNonce);
    }
    if !bool::from(
        policy
            .expected_nonce
            .as_bytes()
            .ct_eq(claims.nonce.as_bytes()),
    ) {
        return Err(AuthError::OidcNonceMismatch);
    }

    if claims.iss != policy.expected_iss {
        return Err(AuthError::InvalidIssuer {
            expected: policy.expected_iss.clone(),
            actual: claims.iss.clone(),
        });
    }

    if claims.aud != policy.expected_aud {
        return Err(AuthError::InvalidAudience {
            expected: policy.expected_aud.clone(),
            actual: claims.aud.clone(),
        });
    }

    if policy.now_unix >= claims.exp.saturating_add(policy.leeway_secs) {
        return Err(AuthError::TokenExpired {
            exp: claims.exp,
            now: policy.now_unix,
        });
    }

    if let Some(nbf) = claims.nbf {
        if policy.now_unix.saturating_add(policy.leeway_secs) < nbf {
            return Err(AuthError::TokenNotYetValid {
                nbf,
                now: policy.now_unix,
            });
        }
    }

    Ok(())
}

// ============================================================================
// 3. Strict HS256 JWT
// ============================================================================

/// ترويسة `JWT` مع حقل الخوارزمية المثبّتة.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// مطالبات `JWT` القياسية مع معرّف فريد `jti` لدعم الإلغاء.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub jti: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
}

/// سياسة التحقق الصارمة لرموز `JWT HS256`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtValidationPolicy {
    pub expected_iss: String,
    pub expected_aud: String,
    pub now_unix: u64,
    pub leeway_secs: u64,
}

/// يوقّع مطالبات `JWT` بخوارزمية `HS256` مثبّتة.
pub fn sign_jwt_hs256(key: &Hs256Key, claims: &JwtClaims) -> Result<String, AuthError> {
    let header = JwtHeader {
        alg: "HS256".to_string(),
        typ: Some("JWT".to_string()),
        kid: None,
    };

    let header_json = serde_json::to_vec(&header).map_err(|_| AuthError::InvalidJson)?;
    let claims_json = serde_json::to_vec(claims).map_err(|_| AuthError::InvalidJson)?;

    let header_b64 = token_primitives::base64url_encode(&header_json);
    let claims_b64 = token_primitives::base64url_encode(&claims_json);

    let signing_input = format!("{header_b64}.{claims_b64}");
    let tag = token_primitives::compute_hs256_mac(key.as_bytes(), signing_input.as_bytes());
    let sig_b64 = token_primitives::base64url_encode(&tag);

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// يتحقق بصرامة من رمز `JWT HS256`:
/// 1. يشترط 3 مقاطع غير فارغة بالضبط (`header.payload.signature`).
/// 2. يثبّت `alg == "HS256"` ويرفض `alg: none` وأي خوارزمية أخرى.
/// 3. يتحقق من وسم `HMAC-SHA256` بزمن ثابت (`subtle::ConstantTimeEq`) قبل تحليل المطالبات.
/// 4. يفحص `iss` و `aud` و `exp` و `nbf`.
pub fn verify_jwt_hs256(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy,
) -> Result<JwtClaims, AuthError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(claims_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthError::MalformedToken);
    };

    if header_b64.is_empty() || claims_b64.is_empty() || sig_b64.is_empty() {
        return Err(AuthError::MalformedToken);
    }

    let header_bytes = token_primitives::base64url_decode(header_b64)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| AuthError::InvalidJson)?;

    if header.alg != "HS256" {
        return Err(AuthError::UnsupportedAlgorithm(header.alg));
    }

    let sig_bytes = token_primitives::base64url_decode(sig_b64)?;
    let signing_input = format!("{header_b64}.{claims_b64}");
    let expected_mac =
        token_primitives::compute_hs256_mac(key.as_bytes(), signing_input.as_bytes());

    if !bool::from(expected_mac.as_slice().ct_eq(&sig_bytes)) {
        return Err(AuthError::InvalidSignature);
    }

    let claims_bytes = token_primitives::base64url_decode(claims_b64)?;
    let claims: JwtClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| AuthError::InvalidJson)?;

    if claims.iss != policy.expected_iss {
        return Err(AuthError::InvalidIssuer {
            expected: policy.expected_iss.clone(),
            actual: claims.iss,
        });
    }

    if claims.aud != policy.expected_aud {
        return Err(AuthError::InvalidAudience {
            expected: policy.expected_aud.clone(),
            actual: claims.aud,
        });
    }

    if policy.now_unix >= claims.exp.saturating_add(policy.leeway_secs) {
        return Err(AuthError::TokenExpired {
            exp: claims.exp,
            now: policy.now_unix,
        });
    }

    if let Some(nbf) = claims.nbf {
        if policy.now_unix.saturating_add(policy.leeway_secs) < nbf {
            return Err(AuthError::TokenNotYetValid {
                nbf,
                now: policy.now_unix,
            });
        }
    }

    Ok(claims)
}

// ============================================================================
// 4. Wire-Compatible PASETO v4.local (`v4.local.` — delegated to `token-primitives`)
// ============================================================================

/// يشفّر حمولة في رمز محلي متوافق سلكيًا مع `PASETO v4.local` (32-byte nonce
/// مع اشتقاق `BLAKE2b` المفتاحي و `XChaCha20` ووسم `BLAKE2b-256` فوق `PAE`) المفوَّض إلى `token-primitives`.
pub fn seal_paseto_v4_local(
    key: &PasetoLocalKey,
    nonce: &[u8; PASETO_LOCAL_NONCE_LEN],
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<String, AuthError> {
    Ok(token_primitives::seal_paseto_v4_local(
        key,
        nonce,
        plaintext,
        footer,
        implicit_assertion,
    )?)
}

/// يفك تشفير رمز محلي متوافق سلكيًا مع `PASETO v4.local` ويتحقق من مصادقة الترويسة والتذييل والادعاء الضمني
/// عبر البناء القياسي المفوَّض إلى `token-primitives`.
pub fn open_paseto_v4_local(
    key: &PasetoLocalKey,
    token: &str,
    implicit_assertion: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), AuthError> {
    Ok(token_primitives::open_paseto_v4_local(
        key,
        token,
        implicit_assertion,
    )?)
}

// ============================================================================
// 5. In-Memory `jti` Revocation Denylist
// ============================================================================

/// قائمة رفض في الذاكرة مفهرسة بمعرّف الرمز `jti` لإلغاء الجلسات والرموز فورًا.
#[derive(Debug, Default)]
pub struct RevocationList {
    revoked_jtis: RwLock<HashSet<String>>,
}

impl RevocationList {
    /// ينشئ قائمة إلغاء فارغة.
    pub fn new() -> Self {
        Self::default()
    }

    /// يضيف معرّف الرمز `jti` إلى قائمة الإلغاء.
    pub fn revoke(&self, jti: impl Into<String>) {
        let mut guard = self
            .revoked_jtis
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(jti.into());
    }

    /// يتحقق مما إذا كان معرّف الرمز `jti` ملغًى.
    pub fn is_revoked(&self, jti: &str) -> bool {
        let guard = self
            .revoked_jtis
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.contains(jti)
    }

    /// عدد الرموز الملغاة المسجّلة حاليًا.
    pub fn len(&self) -> usize {
        let guard = self
            .revoked_jtis
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.len()
    }

    /// يعيد `true` إذا كانت القائمة فارغة.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_jwt_claims() -> JwtClaims {
        JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.test".to_string(),
            aud: "level-05-api".to_string(),
            jti: "jti-001".to_string(),
            iat: 1_700_000_000,
            exp: 1_700_000_900,
            nbf: Some(1_700_000_000),
        }
    }

    fn sample_jwt_policy(now_unix: u64) -> JwtValidationPolicy {
        JwtValidationPolicy {
            expected_iss: "https://auth.example.test".to_string(),
            expected_aud: "level-05-api".to_string(),
            now_unix,
            leeway_secs: 0,
        }
    }

    #[test]
    fn pkce_s256_matches_rfc7636_test_vector_and_rejects_bad_inputs() {
        // متجه اختبار RFC 7636 الملحق B
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        let derived = derive_pkce_s256_challenge(verifier).unwrap();
        assert_eq!(derived, expected);
        assert_eq!(verify_pkce_s256(verifier, expected), Ok(()));

        assert_eq!(
            verify_pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl", expected),
            Err(AuthError::PkceChallengeMismatch)
        );
        assert_eq!(
            validate_pkce_verifier("too-short"),
            Err(AuthError::InvalidPkceVerifierLength(9))
        );
        assert_eq!(
            validate_pkce_verifier(&"a".repeat(129)),
            Err(AuthError::InvalidPkceVerifierLength(129))
        );
        let with_space = format!("{} ", "a".repeat(43));
        assert_eq!(
            validate_pkce_verifier(&with_space),
            Err(AuthError::InvalidPkceVerifierChar(b' '))
        );
    }

    #[test]
    fn oidc_validation_enforces_state_nonce_iss_aud_exp_and_nbf() {
        let claims = OidcIdClaims {
            sub: "user-99".to_string(),
            iss: "https://idp.example.test".to_string(),
            aud: "client-web".to_string(),
            nonce: "nonce-xyz-123".to_string(),
            iat: 1_700_000_000,
            exp: 1_700_000_600,
            nbf: Some(1_700_000_010),
        };
        let policy = OidcValidationPolicy {
            expected_state: "state-abc-789".to_string(),
            expected_nonce: "nonce-xyz-123".to_string(),
            expected_iss: "https://idp.example.test".to_string(),
            expected_aud: "client-web".to_string(),
            now_unix: 1_700_000_100,
            leeway_secs: 0,
        };

        assert_eq!(
            validate_oidc_claims("state-abc-789", &claims, &policy),
            Ok(())
        );
        assert_eq!(
            validate_oidc_claims("", &claims, &policy),
            Err(AuthError::EmptyOidcState)
        );
        assert_eq!(
            validate_oidc_claims("wrong-state", &claims, &policy),
            Err(AuthError::OidcStateMismatch)
        );

        let mut bad_nonce = claims.clone();
        bad_nonce.nonce = "other-nonce".to_string();
        assert_eq!(
            validate_oidc_claims("state-abc-789", &bad_nonce, &policy),
            Err(AuthError::OidcNonceMismatch)
        );

        let mut bad_iss = claims.clone();
        bad_iss.iss = "https://evil.example.test".to_string();
        assert_eq!(
            validate_oidc_claims("state-abc-789", &bad_iss, &policy),
            Err(AuthError::InvalidIssuer {
                expected: policy.expected_iss.clone(),
                actual: "https://evil.example.test".to_string(),
            })
        );

        let mut bad_aud = claims.clone();
        bad_aud.aud = "other-client".to_string();
        assert_eq!(
            validate_oidc_claims("state-abc-789", &bad_aud, &policy),
            Err(AuthError::InvalidAudience {
                expected: policy.expected_aud.clone(),
                actual: "other-client".to_string(),
            })
        );

        // مقبول قبل الحد الدقيق بثانية واحدة (now_unix == exp + leeway_secs - 1)
        let mut before_exp_policy = policy.clone();
        before_exp_policy.now_unix = claims.exp + before_exp_policy.leeway_secs - 1;
        assert_eq!(
            validate_oidc_claims("state-abc-789", &claims, &before_exp_policy),
            Ok(())
        );

        // منتهي الصلاحية عند الحد الدقيق (now_unix == exp + leeway_secs) وفق RFC 7519 §4.1.4
        let mut exact_exp_policy = policy.clone();
        exact_exp_policy.now_unix = claims.exp + exact_exp_policy.leeway_secs;
        assert_eq!(
            validate_oidc_claims("state-abc-789", &claims, &exact_exp_policy),
            Err(AuthError::TokenExpired {
                exp: 1_700_000_600,
                now: 1_700_000_600,
            })
        );

        // التحقق من الحد الدقيق مع هامش سماح غير صفري (leeway_secs = 5)
        let mut leeway_policy = policy.clone();
        leeway_policy.leeway_secs = 5;
        leeway_policy.now_unix = claims.exp + leeway_policy.leeway_secs - 1;
        assert_eq!(
            validate_oidc_claims("state-abc-789", &claims, &leeway_policy),
            Ok(())
        );
        leeway_policy.now_unix = claims.exp + leeway_policy.leeway_secs;
        assert_eq!(
            validate_oidc_claims("state-abc-789", &claims, &leeway_policy),
            Err(AuthError::TokenExpired {
                exp: 1_700_000_600,
                now: 1_700_000_605,
            })
        );

        let mut expired_policy = policy.clone();
        expired_policy.now_unix = 1_700_000_601;
        assert_eq!(
            validate_oidc_claims("state-abc-789", &claims, &expired_policy),
            Err(AuthError::TokenExpired {
                exp: 1_700_000_600,
                now: 1_700_000_601,
            })
        );

        let mut early_policy = policy;
        early_policy.now_unix = 1_700_000_005;
        assert_eq!(
            validate_oidc_claims("state-abc-789", &claims, &early_policy),
            Err(AuthError::TokenNotYetValid {
                nbf: 1_700_000_010,
                now: 1_700_000_005,
            })
        );
    }

    #[test]
    fn jwt_hs256_roundtrip_and_attack_rejections() {
        let key = Hs256Key::new([0x42; 32]);
        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);

        let token = sign_jwt_hs256(&key, &claims).unwrap();
        let verified = verify_jwt_hs256(&token, &key, &policy).unwrap();
        assert_eq!(verified, claims);

        // 1. رفض alg: none حتى لو وُقّع بمفتاح أو أُرسل بتوقيع شكلي
        let none_header = token_primitives::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload_b64 = token_primitives::base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let none_token = format!("{none_header}.{payload_b64}.sig");
        assert_eq!(
            verify_jwt_hs256(&none_token, &key, &policy),
            Err(AuthError::UnsupportedAlgorithm("none".to_string()))
        );

        // 2. رفض خوارزمية مغايرة (RS256)
        let rs256_header = token_primitives::base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let rs256_token = format!("{rs256_header}.{payload_b64}.sig");
        assert_eq!(
            verify_jwt_hs256(&rs256_token, &key, &policy),
            Err(AuthError::UnsupportedAlgorithm("RS256".to_string()))
        );

        // 3. رفض توقيع مفتاح مختلف أو حمولة معدّلة
        let wrong_key = Hs256Key::new([0x99; 32]);
        assert_eq!(
            verify_jwt_hs256(&token, &wrong_key, &policy),
            Err(AuthError::InvalidSignature)
        );

        // 4. رفض انتهاء الصلاحية (بما في ذلك الحد الدقيق now_unix == exp + leeway_secs)
        let before_exp_policy = sample_jwt_policy(1_700_000_899);
        assert_eq!(
            verify_jwt_hs256(&token, &key, &before_exp_policy),
            Ok(claims.clone())
        );

        let exact_exp_policy = sample_jwt_policy(1_700_000_900);
        assert_eq!(
            verify_jwt_hs256(&token, &key, &exact_exp_policy),
            Err(AuthError::TokenExpired {
                exp: 1_700_000_900,
                now: 1_700_000_900,
            })
        );

        let mut leeway_policy = sample_jwt_policy(1_700_000_904);
        leeway_policy.leeway_secs = 5;
        assert_eq!(verify_jwt_hs256(&token, &key, &leeway_policy), Ok(claims));
        leeway_policy.now_unix = 1_700_000_905;
        assert_eq!(
            verify_jwt_hs256(&token, &key, &leeway_policy),
            Err(AuthError::TokenExpired {
                exp: 1_700_000_900,
                now: 1_700_000_905,
            })
        );

        let expired_policy = sample_jwt_policy(1_700_000_901);
        assert_eq!(
            verify_jwt_hs256(&token, &key, &expired_policy),
            Err(AuthError::TokenExpired {
                exp: 1_700_000_900,
                now: 1_700_000_901,
            })
        );

        // 5. رفض iss / aud غير متطابقين
        let mut wrong_iss_policy = policy.clone();
        wrong_iss_policy.expected_iss = "https://other.example.test".to_string();
        assert!(matches!(
            verify_jwt_hs256(&token, &key, &wrong_iss_policy),
            Err(AuthError::InvalidIssuer { .. })
        ));

        let mut wrong_aud_policy = policy;
        wrong_aud_policy.expected_aud = "other-api".to_string();
        assert!(matches!(
            verify_jwt_hs256(&token, &key, &wrong_aud_policy),
            Err(AuthError::InvalidAudience { .. })
        ));
    }

    #[test]
    fn paseto_v4_local_roundtrip_domain_separation_and_tamper_rejection() {
        assert_eq!(PASETO_LOCAL_NONCE_LEN, 32);
        let key = PasetoLocalKey::new([0x11; 32]);
        let nonce = [0x22; PASETO_LOCAL_NONCE_LEN];
        let plaintext = br#"{"sub":"user-42","scope":"read:items"}"#;
        let footer = br#"{"kid":"k1"}"#;
        let implicit = b"tenant=acme";

        let token = seal_paseto_v4_local(&key, &nonce, plaintext, footer, implicit).unwrap();
        assert!(token.starts_with(PASETO_V4_LOCAL_HEADER));

        let (opened, opened_footer) = open_paseto_v4_local(&key, &token, implicit).unwrap();
        assert_eq!(opened, plaintext);
        assert_eq!(opened_footer, footer);

        // بدون تذييل
        let no_footer_token = seal_paseto_v4_local(&key, &nonce, plaintext, b"", implicit).unwrap();
        let (opened2, opened_footer2) =
            open_paseto_v4_local(&key, &no_footer_token, implicit).unwrap();
        assert_eq!(opened2, plaintext);
        assert!(opened_footer2.is_empty());

        // رفض ادعاء ضمني مختلف
        assert_eq!(
            open_paseto_v4_local(&key, &token, b"tenant=other"),
            Err(AuthError::PasetoDecryptionFailed)
        );

        // رفض تذييل معدّل
        let parts: Vec<&str> = token.split('.').collect();
        let forged_footer = token_primitives::base64url_encode(br#"{"kid":"k2"}"#);
        let tampered_footer_token =
            format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], forged_footer);
        assert_eq!(
            open_paseto_v4_local(&key, &tampered_footer_token, implicit),
            Err(AuthError::PasetoDecryptionFailed)
        );

        // رفض ترويسة غير v4.local.
        let wrong_header = token.replacen("v4.local.", "v4.public.", 1);
        assert_eq!(
            open_paseto_v4_local(&key, &wrong_header, implicit),
            Err(AuthError::InvalidPasetoHeader)
        );

        // فصل النطاق في PAE يمنع غموض اللصق
        assert_ne!(pae_encode(&[b"ab", b"c"]), pae_encode(&[b"a", b"bc"]));
    }

    #[test]
    fn revocation_list_tracks_revoked_jtis_and_keys_redact_debug() {
        let list = RevocationList::new();
        assert!(list.is_empty());
        assert!(!list.is_revoked("jti-1"));

        list.revoke("jti-1");
        assert_eq!(list.len(), 1);
        assert!(list.is_revoked("jti-1"));
        assert!(!list.is_revoked("jti-2"));

        let hs_key = Hs256Key::new([0xAA; 32]);
        let paseto_key = PasetoLocalKey::new([0xBB; 32]);
        assert_eq!(format!("{hs_key:?}"), "Hs256Key([REDACTED])");
        assert_eq!(format!("{paseto_key:?}"), "PasetoLocalKey([REDACTED])");
    }
}
