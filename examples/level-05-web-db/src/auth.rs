//! الدرس 5.3: مختبر المصادقة والرموز الأمنية للمستوى 5.
//!
//! يفوّض هذا المختبر البدائيات السلكية التشفيرية (`PAE`، `PASETO v4.local` القياسي بـ `nonce`
//! طوله 32 بايت، `PKCE S256`، `HMAC-SHA256`، و`Base64url`) إلى الحزمة المشتركة
//! `token-primitives` (التي يُعاد تصديرها قياسيًا عبر `level-09-crypto-pqc::tokens`)،
//! ويركّز هنا على دمج المصادقة مع `Axum` و`OIDC` وسياسة التحقق وقائمة إلغاء `jti`:
//! - **PKCE S256** (RFC 7636): التحقق من `code_verifier`، اشتقاق `code_challenge`، والمقارنة ثابتة الزمن.
//! - **OIDC**: التحقق من `state` و `nonce` بزمن ثابت، وفحص `iss` و `aud` و `exp` و `nbf`.
//! - **JWT HS256 الصارم**: تثبيت الخوارزمية `"HS256"` ورفض `alg: none` وأي خوارزمية مغايرة،
//!   والتحقق ثابت الزمن من توقيع `HMAC-SHA256` قبل الوثوق بالمطالبات (مستقل عن `JWKS`).
//! - **JWKS غير المتماثل (`Ed25519`/`EdDSA`) والتحديث غير الحاجب**: تخزين المفاتيح العامة فقط
//!   في لقطات قراءة حرة من القفل (`tokio::sync::watch<Arc<HashMap<...>>>`) مع تحديث غير متزامن
//!   أحادي الرحلة (`tokio::sync::Mutex`) وحارس تبريد (`cooldown_secs`) لمنع حجب خيوط `Tokio`.
//! - **PASETO v4 (`v4.local.`)**: التشفير المصادَق المتوافق سلكيًا بـ `nonce` طوله 32 بايت
//!   مع اشتقاق `BLAKE2b` المفتاحي و `XChaCha20` ووسم `BLAKE2b-256` فوق `PAE`.
//! - **إلغاء الرموز (`RevocationList`)**: قائمة رفض في الذاكرة مفهرسة بـ `jti` وآمنة للتزامن.
//!
//! > **تنبيه تعليمي:** هذا التنفيذ مخصّص للتعلّم وفهم الثوابت الأمنية محليًا؛ في الأنظمة الإنتاجية
//! > استخدم مكتبات معيارية مدقَّقة ومواكبة للمواصفات مع مولّد عشوائي تشفيري (`CSPRNG`) للـ `nonce`.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::{
    JwtError, JwtHeaderPolicy, JwtTemporalClaims, JwtTemporalPolicy, PrimitiveError,
};
use tokio::sync::{Mutex as AsyncMutex, watch};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
pub use token_primitives::{
    DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtAudience as Audience,
    JwtHeader, MIN_OAUTH_STATE_ENTROPY_BITS, PASETO_V4_LOCAL_HEADER, PASETO_V4_LOCAL_NONCE_LEN,
    PKCE_MAX_VERIFIER_LEN, PKCE_MIN_VERIFIER_LEN, PasetoLocalKey, pae_encode,
    revocation_retain_until_unix,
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
    #[error("unsupported JWT algorithm '{0}'")]
    UnsupportedAlgorithm(String),
    #[error("invalid JWT typ header: expected '{expected}', got {actual:?}")]
    InvalidTokenType {
        expected: String,
        actual: Option<String>,
    },
    #[error("unsupported JWT critical header(s): {0:?}")]
    UnsupportedCriticalHeader(Vec<String>),
    #[error("unsafe JWT kid header value")]
    UnsafeKid,
    #[error("untrusted JWT jku/x5u URL")]
    UntrustedKeyUrl,
    #[error("JWT clock leeway {leeway_secs}s exceeds maximum allowed {max_leeway_secs}s")]
    ExcessiveLeeway {
        leeway_secs: u64,
        max_leeway_secs: u64,
    },
    #[error("JWT signature verification failed")]
    InvalidSignature,
    #[error("invalid token temporal window: nbf ({nbf}) must be strictly less than exp ({exp})")]
    InvalidTimeWindow { nbf: u64, exp: u64 },
    #[error("invalid token lifetime: exp ({exp}) must be greater than iat ({iat})")]
    InvalidTokenLifetime { iat: u64, exp: u64 },
    #[error("token lifetime {ttl_secs}s exceeds configured maximum {max_ttl_secs}s")]
    TokenLifetimeExceeded { ttl_secs: u64, max_ttl_secs: u64 },
    #[error("token issued in the future at {iat} (now={now})")]
    TokenIssuedInFuture { iat: u64, now: u64 },
    #[error("token expired at {exp} (now={now})")]
    TokenExpired { exp: u64, now: u64 },
    #[error("token not valid before {nbf} (now={now})")]
    TokenNotYetValid { nbf: u64, now: u64 },
    #[error("issuer mismatch: expected '{expected}', got '{actual}'")]
    InvalidIssuer { expected: String, actual: String },
    #[error("audience mismatch: expected '{expected}', got '{actual}'")]
    InvalidAudience { expected: String, actual: String },
    #[error("OIDC ID token with multiple audiences is missing required 'azp' claim")]
    MissingAuthorizedParty,
    #[error("authorized party (azp) mismatch: expected '{expected}', got '{actual}'")]
    InvalidAuthorizedParty { expected: String, actual: String },
    #[error("token jti '{0}' has been revoked")]
    TokenRevoked(String),
    #[error("token jti claim is missing or empty")]
    MissingJti,
    #[error(
        "revocation store retention leeway ({store_leeway_secs}s) is shorter than JWT policy leeway ({policy_leeway_secs}s)"
    )]
    RevocationLeewayMismatch {
        store_leeway_secs: u64,
        policy_leeway_secs: u64,
    },
    #[error("JWT header is missing required 'kid'")]
    MissingKeyId,
    #[error("unknown JWT key id '{0}'")]
    UnknownKeyId(String),
    #[error("JWKS refresh returned an empty key set")]
    EmptyJwks,
    #[error("JWKS refresh contains duplicate key id '{0}'")]
    DuplicateKeyId(String),
    #[error("JWKS refresh failed: {0}")]
    JwksRefreshFailed(String),
    #[error("invalid PASETO header (expected 'v4.local.')")]
    InvalidPasetoHeader,
    #[error("PASETO v4.local payload shorter than 32-byte nonce + 32-byte BLAKE2b-256 MAC")]
    PasetoPayloadTooShort,
    #[error("PASETO local encryption failed")]
    PasetoEncryptionFailed,
    #[error("PASETO local authentication or decryption failed")]
    PasetoDecryptionFailed,
    #[error("PAE encoded length overflow")]
    PaeLengthOverflow,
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
            PrimitiveError::PaeLengthOverflow => Self::PaeLengthOverflow,
            PrimitiveError::InvalidPkceVerifierLength(len) => Self::InvalidPkceVerifierLength(len),
            PrimitiveError::InvalidPkceVerifierChar(byte) => Self::InvalidPkceVerifierChar(byte),
        }
    }
}

impl From<JwtError> for AuthError {
    fn from(err: JwtError) -> Self {
        match err {
            JwtError::MalformedToken => Self::MalformedToken,
            JwtError::InvalidBase64Url => Self::InvalidBase64Url,
            JwtError::InvalidJson => Self::InvalidJson,
            JwtError::AlgNoneForbidden(alg) | JwtError::DisallowedAlgorithm(alg) => {
                Self::UnsupportedAlgorithm(alg)
            }
            JwtError::UnsupportedCriticalHeader(crit) => Self::UnsupportedCriticalHeader(crit),
            JwtError::UnsafeKid => Self::UnsafeKid,
            JwtError::UntrustedKeyUrl => Self::UntrustedKeyUrl,
            JwtError::InvalidTokenType { expected, actual } => {
                Self::InvalidTokenType { expected, actual }
            }
            JwtError::ExcessiveLeeway {
                leeway_secs,
                max_leeway_secs,
            } => Self::ExcessiveLeeway {
                leeway_secs,
                max_leeway_secs,
            },
            JwtError::InvalidTimeWindow { nbf, exp } => Self::InvalidTimeWindow { nbf, exp },
            JwtError::InvalidIssuedAt { iat, exp, now } => {
                if iat >= exp {
                    Self::InvalidTokenLifetime { iat, exp }
                } else {
                    Self::TokenIssuedInFuture { iat, now }
                }
            }
            JwtError::TokenExpired { exp, now } => Self::TokenExpired { exp, now },
            JwtError::TokenNotYetValid { nbf, now } => Self::TokenNotYetValid { nbf, now },
            JwtError::TokenLifetimeExceeded {
                lifetime_secs,
                max_token_age_secs,
            } => Self::TokenLifetimeExceeded {
                ttl_secs: lifetime_secs,
                max_ttl_secs: max_token_age_secs,
            },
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

/// مطالبات رمز الهوية `OIDC ID Token` الأساسية (مع دعم `aud` المتعدد ومطالبة `azp` وفق OIDC Core §3.1.3.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcIdClaims {
    pub sub: String,
    pub iss: String,
    pub aud: Audience,
    #[serde(
        default,
        deserialize_with = "token_primitives::deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub azp: Option<String>,
    pub nonce: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(
        default,
        deserialize_with = "token_primitives::deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub nbf: Option<u64>,
}

/// سياسة التحقق الحتمية لمطالبات رد نداء `OIDC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcValidationPolicy {
    pub expected_state: String,
    pub expected_nonce: String,
    pub expected_iss: String,
    pub expected_aud: String,
    /// الطرف المفوَّض المتوقّع (`azp`) عند تعدد الجماهير؛ إن كان `None` يُفترض أنه `expected_aud`.
    pub expected_azp: Option<String>,
    pub now_unix: u64,
    pub leeway_secs: u64,
    pub max_ttl_secs: u64,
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

    if !claims.aud.contains(&policy.expected_aud) {
        return Err(AuthError::InvalidAudience {
            expected: policy.expected_aud.clone(),
            actual: claims.aud.as_display_string(),
        });
    }

    let expected_azp = policy
        .expected_azp
        .as_deref()
        .unwrap_or(&policy.expected_aud);
    if claims.aud.len() > 1 {
        let Some(ref azp) = claims.azp else {
            return Err(AuthError::MissingAuthorizedParty);
        };
        if azp != expected_azp {
            return Err(AuthError::InvalidAuthorizedParty {
                expected: expected_azp.to_string(),
                actual: azp.clone(),
            });
        }
    } else if let Some(ref azp) = claims.azp
        && azp != expected_azp
    {
        return Err(AuthError::InvalidAuthorizedParty {
            expected: expected_azp.to_string(),
            actual: azp.clone(),
        });
    }

    validate_temporal_and_max_ttl(
        claims.iat,
        claims.nbf,
        claims.exp,
        policy.now_unix,
        policy.leeway_secs,
        policy.max_ttl_secs,
    )?;

    Ok(())
}

// ============================================================================
// 3. Strict HS256 JWT (header parsing & validation delegated to `token-primitives`)
// ============================================================================

/// مطالبات `JWT` القياسية مع معرّف فريد `jti` لدعم الإلغاء ودعم `aud` كنص أو مصفوفة.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: Audience,
    pub jti: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(
        default,
        deserialize_with = "token_primitives::deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub nbf: Option<u64>,
}

/// سياسة التحقق الصارمة لرموز `JWT` وفق RFC 8725.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtValidationPolicy {
    pub expected_iss: String,
    pub expected_aud: String,
    /// نوع الرمز المتوقّع في `header.typ` (مثل `"JWT"` أو `"at+jwt"`) لمنع خلط الأنواع.
    pub expected_typ: String,
    pub now_unix: u64,
    pub leeway_secs: u64,
    /// السقف الأقصى المسموح به لعمر الرمز (`exp - iat`) بالثواني.
    pub max_ttl_secs: u64,
}

/// يوقّع مطالبات `JWT` بخوارزمية `HS256` مثبّتة.
pub fn sign_jwt_hs256(key: &Hs256Key, claims: &JwtClaims) -> Result<String, AuthError> {
    sign_jwt_hs256_internal(key, None, claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `HS256` مثبّتة مع تضمين معرّف المفتاح `kid` في الترويسة.
pub fn sign_jwt_hs256_with_kid(
    key: &Hs256Key,
    kid: impl Into<String>,
    claims: &JwtClaims,
) -> Result<String, AuthError> {
    sign_jwt_hs256_internal(key, Some(kid.into()), claims)
}

fn sign_jwt_hs256_internal(
    key: &Hs256Key,
    kid: Option<String>,
    claims: &JwtClaims,
) -> Result<String, AuthError> {
    if let Some(ref kid) = kid {
        token_primitives::validate_safe_kid(kid)?;
    }

    let header = JwtHeader {
        alg: "HS256".to_string(),
        typ: Some("JWT".to_string()),
        kid,
        jku: None,
        x5u: None,
        crit: None,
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

fn split_jwt_parts(token: &str) -> Result<(&str, &str, &str), AuthError> {
    Ok(token_primitives::split_jwt_parts(token, true)?)
}

fn decode_jwt_header(header_b64: &str) -> Result<JwtHeader, AuthError> {
    Ok(token_primitives::decode_jwt_header(header_b64)?)
}

fn validate_jwt_header(
    header: &JwtHeader,
    allowed_algorithms: &[&str],
    policy: &JwtValidationPolicy,
) -> Result<(), AuthError> {
    token_primitives::validate_jwt_leeway(policy.leeway_secs)?;
    let header_policy =
        JwtHeaderPolicy::with_allowlist(allowed_algorithms, Some(&policy.expected_typ));
    Ok(token_primitives::validate_jwt_header(
        header,
        &header_policy,
    )?)
}

fn validate_temporal_and_max_ttl(
    iat: u64,
    nbf: Option<u64>,
    exp: u64,
    now_unix: u64,
    leeway_secs: u64,
    max_ttl_secs: u64,
) -> Result<(), AuthError> {
    token_primitives::validate_jwt_temporal_claims(
        &JwtTemporalClaims {
            iat: Some(iat),
            nbf,
            exp,
        },
        &JwtTemporalPolicy::with_uniform_leeway(now_unix, leeway_secs)
            .with_max_token_age(Some(max_ttl_secs)),
    )?;
    Ok(())
}

fn decode_and_validate_jwt_claims(
    claims_b64: &str,
    policy: &JwtValidationPolicy,
) -> Result<JwtClaims, AuthError> {
    let claims_bytes = token_primitives::base64url_decode(claims_b64)?;
    let claims: JwtClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| AuthError::InvalidJson)?;

    if claims.iss != policy.expected_iss {
        return Err(AuthError::InvalidIssuer {
            expected: policy.expected_iss.clone(),
            actual: claims.iss,
        });
    }

    if !claims.aud.contains(&policy.expected_aud) {
        return Err(AuthError::InvalidAudience {
            expected: policy.expected_aud.clone(),
            actual: claims.aud.as_display_string(),
        });
    }

    validate_temporal_and_max_ttl(
        claims.iat,
        claims.nbf,
        claims.exp,
        policy.now_unix,
        policy.leeway_secs,
        policy.max_ttl_secs,
    )?;

    Ok(claims)
}

fn verify_hs256_signature_and_claims(
    header_b64: &str,
    claims_b64: &str,
    sig_b64: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy,
) -> Result<JwtClaims, AuthError> {
    let sig_bytes = token_primitives::base64url_decode(sig_b64)?;
    let signing_input = format!("{header_b64}.{claims_b64}");
    let expected_mac =
        token_primitives::compute_hs256_mac(key.as_bytes(), signing_input.as_bytes());

    if !bool::from(expected_mac.as_slice().ct_eq(&sig_bytes)) {
        return Err(AuthError::InvalidSignature);
    }

    decode_and_validate_jwt_claims(claims_b64, policy)
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) الحتمية غير المتماثلة.
pub fn sign_jwt_eddsa(key: &SigningKey, claims: &JwtClaims) -> Result<String, AuthError> {
    sign_jwt_eddsa_internal(key, None, claims)
}

/// يوقّع مطالبات `JWT` بخوارزمية `EdDSA` (`Ed25519`) مع تضمين معرّف المفتاح `kid` في الترويسة.
pub fn sign_jwt_eddsa_with_kid(
    key: &SigningKey,
    kid: impl Into<String>,
    claims: &JwtClaims,
) -> Result<String, AuthError> {
    sign_jwt_eddsa_internal(key, Some(kid.into()), claims)
}

fn sign_jwt_eddsa_internal(
    key: &SigningKey,
    kid: Option<String>,
    claims: &JwtClaims,
) -> Result<String, AuthError> {
    if let Some(ref kid) = kid {
        token_primitives::validate_safe_kid(kid)?;
    }

    let header = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: Some("JWT".to_string()),
        kid,
        jku: None,
        x5u: None,
        crit: None,
    };

    let header_json = serde_json::to_vec(&header).map_err(|_| AuthError::InvalidJson)?;
    let claims_json = serde_json::to_vec(claims).map_err(|_| AuthError::InvalidJson)?;

    let header_b64 = token_primitives::base64url_encode(&header_json);
    let claims_b64 = token_primitives::base64url_encode(&claims_json);

    let signing_input = format!("{header_b64}.{claims_b64}");
    let signature = key.sign(signing_input.as_bytes());
    let sig_b64 = token_primitives::base64url_encode(&signature.to_bytes());

    Ok(format!("{signing_input}.{sig_b64}"))
}

fn verify_eddsa_signature_and_claims(
    header_b64: &str,
    claims_b64: &str,
    sig_b64: &str,
    verifying_key: &VerifyingKey,
    policy: &JwtValidationPolicy,
) -> Result<JwtClaims, AuthError> {
    let sig_bytes = token_primitives::base64url_decode(sig_b64)?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| AuthError::InvalidSignature)?;
    let signature = Ed25519Signature::from_bytes(&sig_array);
    let signing_input = format!("{header_b64}.{claims_b64}");

    verifying_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|_| AuthError::InvalidSignature)?;

    decode_and_validate_jwt_claims(claims_b64, policy)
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
    let (header_b64, claims_b64, sig_b64) = split_jwt_parts(token)?;
    let header = decode_jwt_header(header_b64)?;

    validate_jwt_header(&header, &["HS256"], policy)?;

    verify_hs256_signature_and_claims(header_b64, claims_b64, sig_b64, key, policy)
}

/// يتحقق من رمز `JWT HS256` مع فرض فحص إلغاء `jti` بفشل مغلق (`Fail-Closed`):
/// يرفض أي `jti` فارغ أو ملغًى حتى لو كان التوقيع والمطالبات الزمنية صحيحة، مع إزاحة الفحص للخلف
/// بمقدار `policy.leeway_secs` حتى لا يُبعَث رمز ملغًى أثناء نافذة هامش انحراف الساعة.
pub fn verify_jwt_hs256_with_revocation(
    token: &str,
    key: &Hs256Key,
    policy: &JwtValidationPolicy,
    revocations: &dyn RevocationStore,
) -> Result<JwtClaims, AuthError> {
    let claims = verify_jwt_hs256(token, key, policy)?;
    enforce_jti_revocation(
        &claims.jti,
        policy.now_unix,
        policy.leeway_secs,
        revocations,
    )?;
    Ok(claims)
}

fn enforce_jti_revocation(
    jti: &str,
    now_unix: u64,
    leeway_secs: u64,
    revocations: &dyn RevocationStore,
) -> Result<(), AuthError> {
    let store_leeway_secs = revocations.retention_leeway_secs();
    if store_leeway_secs < leeway_secs {
        return Err(AuthError::RevocationLeewayMismatch {
            store_leeway_secs,
            policy_leeway_secs: leeway_secs,
        });
    }
    if jti.trim().is_empty() {
        return Err(AuthError::MissingJti);
    }
    if revocations.is_revoked_at(jti, now_unix.saturating_sub(leeway_secs)) {
        return Err(AuthError::TokenRevoked(jti.to_string()));
    }
    Ok(())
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
// 5. In-Memory Bounded/TTL-Aware `jti` Revocation Denylist (`RevocationStore`)
// ============================================================================

/// سمة تجريدية لمخزن إلغاء الرموز (`jti` Denylist) آمنة للمشاركة بين الخيوط (`Send + Sync`).
pub trait RevocationStore: Send + Sync {
    /// يعيد `true` إذا كان معرّف الرمز `jti` ملغًى وفعّالًا عند اللحظة `now_unix`.
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;

    /// يعيد هامش الاحتفاظ بالثواني الذي يضمن المخزن بقاء قيود الإلغاء خلاله بعد انتهاء صلاحية الرمز (`exp`).
    fn retention_leeway_secs(&self) -> u64;
}

/// قائمة رفض في الذاكرة مفهرسة بمعرّف الرمز `jti` مع دعم وقت الانتهاء (`TTL`) الشامل لهامش انحراف الساعة
/// وتقليم القيود المنتهية حتى لا تنمو الذاكرة بلا حد ولا يُبعَث رمز ملغًى أثناء نافذة الـ `leeway`.
#[derive(Debug)]
pub struct RevocationList {
    /// الخريطة: `jti -> Option<retain_until_unix>` (`None` تعني إلغاءً دائمًا بلا انتهاء).
    revoked_jtis: RwLock<HashMap<String, Option<u64>>>,
    /// السقف الأقصى لهامش انحراف الساعة المضاف تلقائيًا لوقت انتهاء الرمز (`<= DEFAULT_JWT_MAX_LEEWAY_SECS`).
    max_leeway_secs: u64,
}

impl Default for RevocationList {
    fn default() -> Self {
        Self {
            revoked_jtis: RwLock::new(HashMap::new()),
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        }
    }
}

impl RevocationList {
    /// ينشئ قائمة إلغاء فارغة بهامش الاحتفاظ الافتراضي (`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`).
    pub fn new() -> Self {
        Self::default()
    }

    /// ينشئ قائمة إلغاء فارغة بسقف هامش مخصّص (`<= DEFAULT_JWT_MAX_LEEWAY_SECS`) بفشل مغلق.
    pub fn with_max_leeway(max_leeway_secs: u64) -> Result<Self, AuthError> {
        token_primitives::validate_jwt_leeway(max_leeway_secs)?;
        Ok(Self {
            revoked_jtis: RwLock::new(HashMap::new()),
            max_leeway_secs,
        })
    }

    /// يعيد هامش الاحتفاظ بالثواني المضاف لقيود `revoke_until`.
    pub fn max_leeway_secs(&self) -> u64 {
        self.max_leeway_secs
    }

    /// يضيف معرّف الرمز `jti` إلى قائمة الإلغاء بشكل دائم (بلا وقت انتهاء).
    pub fn revoke(&self, jti: impl Into<String>) {
        let mut guard = self
            .revoked_jtis
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(jti.into(), None);
    }

    /// يضيف معرّف الرمز `jti` إلى قائمة الإلغاء حتى `expires_at_unix.saturating_add(self.max_leeway_secs)`
    /// حتى يظل القيد فعّالًا ومحصّنًا ضد التقليم طوال نافذة هامش انحراف الساعة.
    ///
    /// إذا كان `jti` ملغًى بشكل دائم مسبقًا فإنه يحتفظ بالإلغاء الدائم؛ وإذا كان له وقت احتفاظ سابق
    /// يُحتفَظ بالأطول حتى لا يُضعَف الإلغاء القائم.
    pub fn revoke_until(&self, jti: impl Into<String>, expires_at_unix: u64) {
        let retain_until_unix = expires_at_unix.saturating_add(self.max_leeway_secs);
        let mut guard = self
            .revoked_jtis
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .entry(jti.into())
            .and_modify(|existing| {
                if let Some(current_retain_until) = existing {
                    *current_retain_until = (*current_retain_until).max(retain_until_unix);
                }
            })
            .or_insert(Some(retain_until_unix));
    }

    /// يتحقق مما إذا كان معرّف الرمز `jti` مسجّلًا في قائمة الإلغاء (بصرف النظر عن الساعة).
    pub fn is_revoked(&self, jti: &str) -> bool {
        let guard = self
            .revoked_jtis
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.contains_key(jti)
    }

    /// يتحقق مما إذا كان معرّف الرمز `jti` ملغًى وفعّالًا عند اللحظة `now_unix`
    /// (`now_unix < retain_until_unix` للقيود المؤقتة).
    pub fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool {
        let guard = self
            .revoked_jtis
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.get(jti) {
            Some(None) => true,
            Some(Some(retain_until)) => now_unix < *retain_until,
            None => false,
        }
    }

    /// يقلّم جميع قيود الإلغاء التي انقضت نافذة الاحتفاظ بها (`retain_until_unix <= now_unix`)
    /// لمنع نمو الذاكرة بلا حد، ويعيد عدد القيود التي أُزيلت.
    pub fn prune_expired(&self, now_unix: u64) -> usize {
        let mut guard = self
            .revoked_jtis
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = guard.len();
        guard.retain(|_, retain_until| match retain_until {
            None => true,
            Some(until) => *until > now_unix,
        });
        before - guard.len()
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

impl RevocationStore for RevocationList {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool {
        RevocationList::is_revoked_at(self, jti, now_unix)
    }

    fn retention_leeway_secs(&self) -> u64 {
        self.max_leeway_secs
    }
}

// ============================================================================
// 6. Asymmetric Ed25519 JWKS with Lock-Free Snapshots & Non-Blocking Refresh
// ============================================================================

/// الخوارزمية غير المتماثلة المثبّتة لمفتاح داخل مجموعة `JWKS` (تُقرأ من المفتاح الموثوق لا من ترويسة الرمز).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwkAlgorithm {
    EdDsa,
}

impl JwkAlgorithm {
    /// قائمة الخوارزميات غير المتماثلة المدعومة للتحقق المبكر قبل البحث في الكاش أو تحديث `JWKS`.
    pub const SUPPORTED_ALGORITHMS: &'static [&'static str] = &[Self::EdDsa.as_str()];

    /// الاسم القياسي للخوارزمية وفق سجل IANA JOSE.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
        }
    }
}

/// قيد مفتاح عام واحد داخل `JWKS` يربط `kid` بالخوارزمية المثبّتة ومفتاح التحقق العام `Ed25519` فقط.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwkEntry {
    pub kid: String,
    pub alg: JwkAlgorithm,
    pub verifying_key: VerifyingKey,
}

impl JwkEntry {
    /// ينشئ قيد مفتاح عام `Ed25519` (`EdDSA`) جديدًا داخل `JWKS`.
    pub fn ed25519(kid: impl Into<String>, verifying_key: VerifyingKey) -> Self {
        Self {
            kid: kid.into(),
            alg: JwkAlgorithm::EdDsa,
            verifying_key,
        }
    }
}

/// مزوّد `JWKS` غير متزامن قابل للاختبار الحتمي دون شبكات حقيقية وآمن للمشاركة بين الخيوط (`Send + Sync`).
pub trait JwksProvider: Send + Sync {
    /// يجلب أحدث لقطة من مفاتيح `JWKS` العامة الموثوقة دون حجب خيوط `Tokio`.
    fn fetch_jwks(&self) -> impl Future<Output = Result<Vec<JwkEntry>, AuthError>> + Send;
}

/// ساعة رتيبة (`Monotonic Clock`) غير متأثرة بقفزات NTP لحساب فترات تبريد تحديث `JWKS`.
pub trait MonotonicClock: Send + Sync {
    /// يعيد لحظة رتيبة حالية (`Instant`).
    fn now(&self) -> Instant;
}

/// الساعة الرتيبة القياسية المعتمدة على `std::time::Instant::now`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemMonotonicClock;

impl MonotonicClock for SystemMonotonicClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// محقّق `JWT` غير متماثل (`Ed25519`/`EdDSA`) ينشر لقطات الكاش عبر `tokio::sync::watch`
/// (`Arc<HashMap<String, JwkEntry>>`) حتى لا تنتظر القراءات المخزَّنة أثناء التحديث،
/// ويسلسل التحديث البطيء عبر `tokio::sync::Mutex<Option<Instant>>` مع إعادة الفحص
/// وحارس تبريد رتيب (`MonotonicClock`) آمن ضد الإلغاء (`Cancel-Safe`).
pub struct JwksVerifier<P: JwksProvider, C: MonotonicClock = SystemMonotonicClock> {
    keys_tx: watch::Sender<Arc<HashMap<String, JwkEntry>>>,
    refresh_gate: AsyncMutex<Option<Instant>>,
    cooldown: Duration,
    provider: P,
    clock: C,
}

fn build_validated_jwks_map(
    entries: Vec<JwkEntry>,
    allow_empty: bool,
) -> Result<HashMap<String, JwkEntry>, AuthError> {
    if !allow_empty && entries.is_empty() {
        return Err(AuthError::EmptyJwks);
    }
    let mut keys = HashMap::with_capacity(entries.len());
    for entry in entries {
        if entry.kid.is_empty() {
            return Err(AuthError::MissingKeyId);
        }
        token_primitives::validate_safe_kid(&entry.kid)?;
        if keys.contains_key(&entry.kid) {
            return Err(AuthError::DuplicateKeyId(entry.kid));
        }
        keys.insert(entry.kid.clone(), entry);
    }
    Ok(keys)
}

impl<P: JwksProvider> JwksVerifier<P, SystemMonotonicClock> {
    /// ينشئ محقّقًا بكاش مبدئي وفترة تبريد دنيا (`cooldown_secs`) باستخدام الساعة الرتيبة للنظام (`Instant`).
    ///
    /// يرفض الباني أي `kid` مبدئي فارغ أو غير آمن أو مكرر بفشل مغلق، مع السماح بقائمة مبدئية
    /// فارغة (`vec![]`) لبدء التشغيل الكسول الذي يجلب المفاتيح عند أول طلب.
    pub fn new(
        initial_keys: Vec<JwkEntry>,
        cooldown_secs: u64,
        provider: P,
    ) -> Result<Self, AuthError> {
        Self::with_clock(initial_keys, cooldown_secs, provider, SystemMonotonicClock)
    }
}

impl<P: JwksProvider, C: MonotonicClock> JwksVerifier<P, C> {
    /// ينشئ محقّقًا بساعة رتيبة مخصّصة (`MonotonicClock`) لتسهيل الاختبارات الحتمية دون انتظار حقيقي.
    ///
    /// يرفض الباني أي `kid` مبدئي فارغ أو غير آمن أو مكرر بفشل مغلق، مع السماح بقائمة مبدئية
    /// فارغة (`vec![]`) لبدء التشغيل الكسول.
    pub fn with_clock(
        initial_keys: Vec<JwkEntry>,
        cooldown_secs: u64,
        provider: P,
        clock: C,
    ) -> Result<Self, AuthError> {
        let keys = build_validated_jwks_map(initial_keys, true)?;
        let (keys_tx, _keys_rx) = watch::channel(Arc::new(keys));
        Ok(Self {
            keys_tx,
            refresh_gate: AsyncMutex::new(None),
            cooldown: Duration::from_secs(cooldown_secs),
            provider,
            clock,
        })
    }

    /// يعيد عدد المفاتيح المخزَّنة حاليًا في أحدث لقطة كاش.
    pub fn cached_key_count(&self) -> usize {
        self.keys_tx.borrow().len()
    }

    /// يتحقق من رمز `JWT` غير متزامنًا عبر:
    /// 1. رفض `alg: none` (بأي حالة أحرف) وأي خوارزمية غير مدرجة في `JwkAlgorithm::SUPPORTED_ALGORITHMS` والترويسات الحرجة `crit` و`typ` غير المطابق مبكرًا قبل أي بحث في الكاش أو تحديث `JWKS`.
    /// 2. استخراج `kid` غير الفارغ من الترويسة، وقراءة لقطة `watch` فورًا دون قفل كتابة.
    /// 3. عند غياب `kid`: الدخول إلى بوابة `tokio::sync::Mutex` (دون حجب القارئين المخزَّنين)،
    ///    إعادة فحص اللقطة، تطبيق حارس التبريد الرتيب `cooldown`، وجلب `fetch_jwks().await` مرة واحدة:
    ///    - **إلغاء المستقبل (`Cancel-Safety`):** إسقاط `.await` قبل اكتماله لا يختم التبريد،
    ///      فيُعيد الطلب التالي المحاولة فورًا دون قفل التحديثات.
    ///    - **فشل مكتمل أو حمولة مشوَّهة:** فور اكتمال `.await` يُسجَّل وقت التبريد قبل فحص الخطأ (`?`)
    ///      وقبل رفض اللقطة الفارغة أو `kid` الفارغ/المكرر، مع الإبقاء على اللقطة المخزَّنة الصالحة
    ///      دون مسحها عبر `send_replace`.
    /// 4. تثبيت `header.alg` بصرامة ضد `entry.alg` (يرفض `HS256` حتى لو وُقّع ببايتات المفتاح العام).
    /// 5. التحقق من توقيع `Ed25519` والمطالبات، ثم فرض فحص إلغاء `jti` عند تمرير `revocations`.
    pub async fn verify_jwt(
        &self,
        token: &str,
        policy: &JwtValidationPolicy,
        revocations: Option<&dyn RevocationStore>,
    ) -> Result<JwtClaims, AuthError> {
        let (header_b64, claims_b64, sig_b64) = split_jwt_parts(token)?;
        let header = decode_jwt_header(header_b64)?;

        validate_jwt_header(&header, JwkAlgorithm::SUPPORTED_ALGORITHMS, policy)?;

        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or(AuthError::MissingKeyId)?;

        // المسار السريع (قراءة لقطة Arc من watch دون قفل تحديث): المفتاح موجود في الكاش.
        let snapshot = Arc::clone(&*self.keys_tx.borrow());
        if let Some(entry) = snapshot.get(kid) {
            return Self::verify_with_entry(
                header_b64,
                claims_b64,
                sig_b64,
                &header,
                entry,
                policy,
                revocations,
            );
        }

        // المسار البطيء (kid مجهول): تسلسل أحادي الرحلة عبر tokio::sync::Mutex دون حجب القارئين.
        let mut last_refresh = self.refresh_gate.lock().await;

        let latest = Arc::clone(&*self.keys_tx.borrow());
        if let Some(entry) = latest.get(kid) {
            drop(last_refresh);
            return Self::verify_with_entry(
                header_b64,
                claims_b64,
                sig_b64,
                &header,
                entry,
                policy,
                revocations,
            );
        }

        if let Some(last_ts) = *last_refresh
            && self.clock.now().saturating_duration_since(last_ts) < self.cooldown
        {
            return Err(AuthError::UnknownKeyId(kid.to_string()));
        }

        // أمان ضد الإلغاء مقابل تضخيم الفشل: لا نسجّل وقت التبريد قبل `.await` (فإلغاء المستقبل
        // تحت `TimeoutLayer` يترك `last_refresh` دون تغيير)، لكن فور اكتمال `fetch_jwks().await`
        // نختم التبريد مباشرةً قبل `?` وقبل فحص صحة اللقطة حتى لا تتسبّب الأخطاء أو الحمولة
        // المشوَّهة في إغراق مزوّد الهوية.
        let fetch_res = self.provider.fetch_jwks().await;
        *last_refresh = Some(self.clock.now());
        let refreshed = fetch_res?;

        // منع مسح كاش JWKS الصالح: نرفض اللقطة الفارغة أو التي تحوي `kid` فارغًا أو غير آمن أو مكررًا
        // قبل `send_replace` حتى تبقى المفاتيح المخزَّنة الصالحة تعمل دون انقطاع.
        let next_keys = build_validated_jwks_map(refreshed, false)?;

        let new_snapshot = Arc::new(next_keys);
        self.keys_tx.send_replace(Arc::clone(&new_snapshot));
        drop(last_refresh);

        let entry = new_snapshot
            .get(kid)
            .ok_or_else(|| AuthError::UnknownKeyId(kid.to_string()))?;

        Self::verify_with_entry(
            header_b64,
            claims_b64,
            sig_b64,
            &header,
            entry,
            policy,
            revocations,
        )
    }

    fn verify_with_entry(
        header_b64: &str,
        claims_b64: &str,
        sig_b64: &str,
        header: &JwtHeader,
        entry: &JwkEntry,
        policy: &JwtValidationPolicy,
        revocations: Option<&dyn RevocationStore>,
    ) -> Result<JwtClaims, AuthError> {
        // تثبيت الخوارزمية وفق المفتاح العام الموثوق في JWKS لا وفق ترويسة الرمز غير الموثوقة.
        if header.alg != entry.alg.as_str() {
            return Err(AuthError::UnsupportedAlgorithm(header.alg.clone()));
        }

        let claims = match entry.alg {
            JwkAlgorithm::EdDsa => verify_eddsa_signature_and_claims(
                header_b64,
                claims_b64,
                sig_b64,
                &entry.verifying_key,
                policy,
            )?,
        };

        if let Some(store) = revocations {
            enforce_jti_revocation(&claims.jti, policy.now_unix, policy.leeway_secs, store)?;
        }

        Ok(claims)
    }
}

// ============================================================================
// 7. Sealed Typestate (`AuthToken<State>`) with `PhantomData<fn() -> State>`
// ============================================================================

mod sealed {
    /// سمة داخلية خاصة تمنع أي وحدة خارجية من تنفيذ `TokenState` لحالة مزوّرة.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات `AuthToken<State>` في الحالات الشرعية داخل هذه الوحدة
/// وتربط كل حالة بحمولتها الخاصة وقت الترجمة دون أي `enum` تشغيلي أو `unreachable!()`.
pub trait TokenState: sealed::Sealed {
    /// نوع الحمولة المملوكة حصريًا لهذه الحالة.
    type Payload;
}

/// علامة حالة الرمز الخام غير المُتحقَّق منه (0 بايت، غير قابلة للإنشاء خارج الوحدة).
#[derive(Debug, PartialEq, Eq)]
pub struct Unverified(());

/// علامة حالة الرمز المُتحقَّق منه تشفيريًا وسياسيًا (0 بايت، غير قابلة للإنشاء خارج الوحدة).
#[derive(Debug, PartialEq, Eq)]
pub struct Verified(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for Verified {}
impl TokenState for Unverified {
    type Payload = Zeroizing<String>;
}
impl TokenState for Verified {
    type Payload = JwtClaims;
}

/// غلاف `Typestate` محصّن للرمز يخزّن حمولة الحالة مباشرةً عبر `State::Payload`
/// ويستخدم `PhantomData<fn() -> State>` غير المالِكة حتى لا يسرّب `!Send`/`!Sync`.
///
/// يمنع استنساخ `AuthToken<Unverified>` للحفاظ على الاستهلاك الأفيني أحادي الاستخدام:
///
/// ```compile_fail
/// use level_05_web_db::auth::AuthToken;
///
/// let raw = AuthToken::from_raw("eyJ.eyJ.sig");
/// // ❌ لا يُترجم: AuthToken<Unverified> لا ينفّذ Clone للحفاظ على الاستهلاك الأفيني
/// let _dup = raw.clone();
/// ```
pub struct AuthToken<State: TokenState> {
    payload: State::Payload,
    _state: PhantomData<fn() -> State>,
}

impl fmt::Debug for AuthToken<Unverified> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthToken<Unverified>([REDACTED])")
    }
}

impl fmt::Debug for AuthToken<Verified> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AuthToken<Verified>")
            .field(&self.payload)
            .finish()
    }
}

impl Clone for AuthToken<Verified> {
    fn clone(&self) -> Self {
        Self {
            payload: self.payload.clone(),
            _state: PhantomData,
        }
    }
}

impl PartialEq for AuthToken<Verified> {
    fn eq(&self, other: &Self) -> bool {
        self.payload == other.payload
    }
}

impl Eq for AuthToken<Verified> {}

impl AuthToken<Unverified> {
    /// بوابة الدخول الوحيدة: تغليف رمز خام قادم من ترويسة `Authorization` داخل `Zeroizing<String>`.
    pub fn from_raw(raw: impl Into<String>) -> Self {
        Self {
            payload: Zeroizing::new(raw.into()),
            _state: PhantomData,
        }
    }

    /// انتقال أفيني (`Affine Transition`) يستهلك `AuthToken<Unverified>` بالملكية
    /// ولا ينتج `AuthToken<Verified>` إلا بعد نجاح التحقق الكامل عبر `JwksVerifier`.
    pub async fn verify_with_jwks<P: JwksProvider, C: MonotonicClock>(
        self,
        verifier: &JwksVerifier<P, C>,
        policy: &JwtValidationPolicy,
        revocations: Option<&dyn RevocationStore>,
    ) -> Result<AuthToken<Verified>, AuthError> {
        let claims = verifier
            .verify_jwt(&self.payload, policy, revocations)
            .await?;
        Ok(AuthToken {
            payload: claims,
            _state: PhantomData,
        })
    }
}

impl AuthToken<Verified> {
    /// يعيد المطالبات الموثَّقة للرمز (متاحة فقط على `AuthToken<Verified>` وقت الترجمة).
    pub fn claims(&self) -> &JwtClaims {
        &self.payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_jwt_claims() -> JwtClaims {
        JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.test".to_string(),
            aud: Audience::Single("level-05-api".to_string()),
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
            expected_typ: "JWT".to_string(),
            now_unix,
            leeway_secs: 0,
            max_ttl_secs: 3_600,
        }
    }

    struct ManualClock {
        base: Instant,
        offset_secs: std::sync::atomic::AtomicU64,
    }

    impl ManualClock {
        fn new() -> Self {
            Self {
                base: Instant::now(),
                offset_secs: std::sync::atomic::AtomicU64::new(0),
            }
        }

        fn advance_secs(&self, secs: u64) {
            self.offset_secs
                .fetch_add(secs, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl MonotonicClock for ManualClock {
        fn now(&self) -> Instant {
            let secs = self.offset_secs.load(std::sync::atomic::Ordering::SeqCst);
            self.base + Duration::from_secs(secs)
        }
    }

    impl MonotonicClock for Arc<ManualClock> {
        fn now(&self) -> Instant {
            self.as_ref().now()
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
            aud: Audience::Single("client-web".to_string()),
            azp: None,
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
            expected_azp: None,
            now_unix: 1_700_000_100,
            leeway_secs: 0,
            max_ttl_secs: 3_600,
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
        bad_aud.aud = Audience::Single("other-client".to_string());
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
        assert_ne!(
            pae_encode(&[b"ab", b"c"]).unwrap(),
            pae_encode(&[b"a", b"bc"]).unwrap()
        );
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

    #[test]
    fn jti_revocation_check_enforces_denylist_empty_jti_and_ttl_pruning() {
        let key = Hs256Key::new([0x33; 32]);
        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);
        let revocations = RevocationList::new();

        // 1. رمز صالح بـ jti غير ملغى ينجح
        let valid_token = sign_jwt_hs256(&key, &claims).unwrap();
        assert_eq!(
            verify_jwt_hs256_with_revocation(&valid_token, &key, &policy, &revocations),
            Ok(claims.clone())
        );

        // 2. رمز بـ jti فارغ أو مسافات يُرفض بفشل مغلق رغم صحة التوقيع والمطالبات
        for bad_jti in ["", "   "] {
            let empty_jti_claims = JwtClaims {
                jti: bad_jti.to_string(),
                ..claims.clone()
            };
            let empty_jti_token = sign_jwt_hs256(&key, &empty_jti_claims).unwrap();
            assert_eq!(
                verify_jwt_hs256_with_revocation(&empty_jti_token, &key, &policy, &revocations),
                Err(AuthError::MissingJti)
            );
        }

        // 3. رمز ملغى بـ TTL يُرفض رغم صحة التوقيع و iss/aud/nbf/exp
        revocations.revoke_until(&claims.jti, claims.exp);
        revocations.revoke_until("jti-short-lived", 1_700_000_150);
        revocations.revoke("jti-permanent");
        assert_eq!(revocations.len(), 3);
        assert_eq!(
            verify_jwt_hs256_with_revocation(&valid_token, &key, &policy, &revocations),
            Err(AuthError::TokenRevoked(claims.jti.clone()))
        );

        // 4. تقليم القيود المنتهية يحافظ على القيود طوال نافذة هامش الساعة (30 ثانية افتراضيًا)
        //    ويزيلها فور انقضاء `expires_at_unix + DEFAULT_JWT_MAX_LEEWAY_SECS`
        assert_eq!(revocations.prune_expired(1_700_000_150), 0);
        assert_eq!(
            revocations.prune_expired(1_700_000_150 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1),
            0
        );
        assert_eq!(
            revocations.prune_expired(1_700_000_150 + DEFAULT_JWT_MAX_LEEWAY_SECS),
            1
        );
        assert!(!revocations.is_revoked("jti-short-lived"));
        assert!(revocations.is_revoked_at(&claims.jti, 1_700_000_150));
        assert!(revocations.is_revoked_at("jti-permanent", 9_999_999_999));

        // لا يُقلَّم قيد claims.jti عند claims.exp وحده بل بعد انتهاء نافذة الـ leeway الكاملة
        assert_eq!(revocations.prune_expired(claims.exp), 0);
        assert_eq!(
            revocations.prune_expired(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS),
            1
        );
        assert_eq!(revocations.len(), 1);
        assert!(revocations.is_revoked("jti-permanent"));
    }

    #[tokio::test]
    async fn revoked_jwt_never_resurrects_across_leeway_window_even_after_pruning_at_exp() {
        let hs_key = Hs256Key::new([0x44; 32]);
        let sk = SigningKey::from_bytes(&[0x45; 32]);
        let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-leeway".to_string())]);
        let jwks_verifier = JwksVerifier::new(
            vec![JwkEntry::ed25519("kid-leeway", sk.verifying_key())],
            30,
            provider,
        )
        .unwrap();

        let claims = sample_jwt_claims();
        let hs_token = sign_jwt_hs256(&hs_key, &claims).unwrap();
        let ed_token = sign_jwt_eddsa_with_kid(&sk, "kid-leeway", &claims).unwrap();

        let revocations = RevocationList::new();
        assert_eq!(revocations.max_leeway_secs(), DEFAULT_JWT_MAX_LEEWAY_SECS);
        revocations.revoke_until(&claims.jti, claims.exp);

        // تقليم عند claims.exp أو قبل نهاية نافذة الـ leeway بثانية لا يحذف القيد
        assert_eq!(revocations.prune_expired(claims.exp), 0);
        assert_eq!(
            revocations.prune_expired(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1),
            0
        );

        // طوال [claims.exp, claims.exp + 30) يظل الرمز الملغى مرفوضًا بـ TokenRevoked
        for now in [claims.exp, claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1] {
            let mut policy = sample_jwt_policy(now);
            policy.leeway_secs = DEFAULT_JWT_MAX_LEEWAY_SECS;

            assert_eq!(
                verify_jwt_hs256_with_revocation(&hs_token, &hs_key, &policy, &revocations),
                Err(AuthError::TokenRevoked(claims.jti.clone()))
            );
            assert_eq!(
                jwks_verifier
                    .verify_jwt(&ed_token, &policy, Some(&revocations))
                    .await,
                Err(AuthError::TokenRevoked(claims.jti.clone()))
            );
        }

        // عند claims.exp + 30 تنتهي الصلاحية كليًا ويُقلَّم القيد بأمان
        let mut expired_policy = sample_jwt_policy(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS);
        expired_policy.leeway_secs = DEFAULT_JWT_MAX_LEEWAY_SECS;
        assert_eq!(
            verify_jwt_hs256_with_revocation(&hs_token, &hs_key, &expired_policy, &revocations),
            Err(AuthError::TokenExpired {
                exp: claims.exp,
                now: claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS,
            })
        );
        assert_eq!(
            jwks_verifier
                .verify_jwt(&ed_token, &expired_policy, Some(&revocations))
                .await,
            Err(AuthError::TokenExpired {
                exp: claims.exp,
                now: claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS,
            })
        );
        assert_eq!(
            revocations.prune_expired(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS),
            1
        );
        assert!(revocations.is_empty());
    }

    #[tokio::test]
    async fn custom_revocation_store_with_raw_exp_still_rejects_during_leeway_via_lookback() {
        struct RawExpStore {
            entries: HashMap<String, u64>,
        }

        impl RevocationStore for RawExpStore {
            fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool {
                self.entries.get(jti).is_some_and(|&exp| now_unix < exp)
            }

            fn retention_leeway_secs(&self) -> u64 {
                DEFAULT_JWT_MAX_LEEWAY_SECS
            }
        }

        let hs_key = Hs256Key::new([0x46; 32]);
        let sk = SigningKey::from_bytes(&[0x47; 32]);
        let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-raw".to_string())]);
        let jwks_verifier = JwksVerifier::new(
            vec![JwkEntry::ed25519("kid-raw", sk.verifying_key())],
            30,
            provider,
        )
        .unwrap();

        let claims = sample_jwt_claims();
        let hs_token = sign_jwt_hs256(&hs_key, &claims).unwrap();
        let ed_token = sign_jwt_eddsa_with_kid(&sk, "kid-raw", &claims).unwrap();

        let mut entries = HashMap::new();
        entries.insert(claims.jti.clone(), claims.exp);
        let raw_store = RawExpStore { entries };

        for now in [claims.exp, claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1] {
            let mut policy = sample_jwt_policy(now);
            policy.leeway_secs = DEFAULT_JWT_MAX_LEEWAY_SECS;

            assert_eq!(
                verify_jwt_hs256_with_revocation(&hs_token, &hs_key, &policy, &raw_store),
                Err(AuthError::TokenRevoked(claims.jti.clone()))
            );
            assert_eq!(
                jwks_verifier
                    .verify_jwt(&ed_token, &policy, Some(&raw_store))
                    .await,
                Err(AuthError::TokenRevoked(claims.jti.clone()))
            );
        }

        // التحقق من الطرح المشبع عند now_unix < leeway_secs (لا فيضان سالب)
        let small_claims = JwtClaims {
            iat: 0,
            exp: 20,
            nbf: Some(0),
            jti: "jti-near-epoch".to_string(),
            ..claims
        };
        let small_tok = sign_jwt_hs256(&hs_key, &small_claims).unwrap();
        let mut small_entries = HashMap::new();
        small_entries.insert(small_claims.jti.clone(), small_claims.exp);
        let small_store = RawExpStore {
            entries: small_entries,
        };
        let mut small_policy = sample_jwt_policy(10);
        small_policy.leeway_secs = DEFAULT_JWT_MAX_LEEWAY_SECS;
        assert_eq!(
            verify_jwt_hs256_with_revocation(&small_tok, &hs_key, &small_policy, &small_store),
            Err(AuthError::TokenRevoked("jti-near-epoch".to_string()))
        );
    }

    #[test]
    fn revocation_list_with_max_leeway_validates_ceiling_and_saturates_u64_max() {
        let zero = RevocationList::with_max_leeway(0).unwrap();
        assert_eq!(zero.max_leeway_secs(), 0);
        zero.revoke_until("jti-zero", 1_000);
        assert_eq!(zero.prune_expired(999), 0);
        assert_eq!(zero.prune_expired(1_000), 1);

        assert_eq!(
            RevocationList::with_max_leeway(DEFAULT_JWT_MAX_LEEWAY_SECS + 1).unwrap_err(),
            AuthError::ExcessiveLeeway {
                leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
                max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
            }
        );

        let bounded = RevocationList::with_max_leeway(DEFAULT_JWT_MAX_LEEWAY_SECS).unwrap();
        bounded.revoke_until("jti-max", u64::MAX - 5);
        assert!(bounded.is_revoked_at("jti-max", u64::MAX - 1));
        assert_eq!(bounded.prune_expired(u64::MAX - 1), 0);
        assert_eq!(bounded.prune_expired(u64::MAX), 1);
    }

    #[tokio::test]
    async fn verifier_fails_closed_when_revocation_store_leeway_is_shorter_than_policy() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct SpyRevocationStore {
            leeway_secs: u64,
            lookup_calls: AtomicUsize,
        }

        impl RevocationStore for SpyRevocationStore {
            fn is_revoked_at(&self, _jti: &str, _now_unix: u64) -> bool {
                self.lookup_calls.fetch_add(1, Ordering::SeqCst);
                false
            }

            fn retention_leeway_secs(&self) -> u64 {
                self.leeway_secs
            }
        }

        let hs_key = Hs256Key::new([0x51; 32]);
        let sk = SigningKey::from_bytes(&[0x52; 32]);
        let provider =
            MockJwksProvider::new(vec![(sk.verifying_key(), "kid-mismatch".to_string())]);
        let jwks_verifier = JwksVerifier::new(
            vec![JwkEntry::ed25519("kid-mismatch", sk.verifying_key())],
            30,
            provider,
        )
        .unwrap();

        let claims = sample_jwt_claims();
        let hs_token = sign_jwt_hs256(&hs_key, &claims).unwrap();
        let ed_token = sign_jwt_eddsa_with_kid(&sk, "kid-mismatch", &claims).unwrap();

        // 1. مخزن بهامش 0 مع سياسة بهامش 30: يفشل بفشل مغلق حتى بعد تقليم القيد عند exp
        // ويمنع بعث الرمز الملغى أثناء نافذة انحراف الساعة (claims.exp + 10)
        let zero_store = RevocationList::with_max_leeway(0).unwrap();
        assert_eq!(zero_store.retention_leeway_secs(), 0);
        zero_store.revoke_until(&claims.jti, claims.exp);
        assert_eq!(zero_store.prune_expired(claims.exp), 1);

        let mut leeway_policy = sample_jwt_policy(claims.exp + 10);
        leeway_policy.leeway_secs = 30;
        let expected_err = Err(AuthError::RevocationLeewayMismatch {
            store_leeway_secs: 0,
            policy_leeway_secs: 30,
        });

        assert_eq!(
            verify_jwt_hs256_with_revocation(&hs_token, &hs_key, &leeway_policy, &zero_store),
            expected_err
        );
        assert_eq!(
            jwks_verifier
                .verify_jwt(&ed_token, &leeway_policy, Some(&zero_store))
                .await,
            expected_err
        );

        // 2. حتى للرموز السليمة غير الملغاة، يجب أن يفشل التكوين غير المتطابق بفشل مغلق قبل استدعاء is_revoked_at
        let spy_store = SpyRevocationStore {
            leeway_secs: 5,
            lookup_calls: AtomicUsize::new(0),
        };
        let mut active_policy = sample_jwt_policy(1_700_000_100);
        active_policy.leeway_secs = 10;
        let expected_spy_err = Err(AuthError::RevocationLeewayMismatch {
            store_leeway_secs: 5,
            policy_leeway_secs: 10,
        });

        assert_eq!(
            verify_jwt_hs256_with_revocation(&hs_token, &hs_key, &active_policy, &spy_store),
            expected_spy_err
        );
        assert_eq!(
            jwks_verifier
                .verify_jwt(&ed_token, &active_policy, Some(&spy_store))
                .await,
            expected_spy_err
        );
        assert_eq!(spy_store.lookup_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn verifier_accepts_matching_or_larger_revocation_store_leeway() {
        let hs_key = Hs256Key::new([0x53; 32]);
        let sk = SigningKey::from_bytes(&[0x54; 32]);
        let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-match".to_string())]);
        let jwks_verifier = JwksVerifier::new(
            vec![JwkEntry::ed25519("kid-match", sk.verifying_key())],
            30,
            provider,
        )
        .unwrap();

        let claims = sample_jwt_claims();
        let hs_token = sign_jwt_hs256(&hs_key, &claims).unwrap();
        let ed_token = sign_jwt_eddsa_with_kid(&sk, "kid-match", &claims).unwrap();

        // تطابق تام: store_leeway_secs == policy.leeway_secs == 5
        let exact_store = RevocationList::with_max_leeway(5).unwrap();
        assert_eq!(exact_store.retention_leeway_secs(), 5);
        let mut active_policy = sample_jwt_policy(1_700_000_100);
        active_policy.leeway_secs = 5;

        assert_eq!(
            verify_jwt_hs256_with_revocation(&hs_token, &hs_key, &active_policy, &exact_store),
            Ok(claims.clone())
        );
        assert_eq!(
            jwks_verifier
                .verify_jwt(&ed_token, &active_policy, Some(&exact_store))
                .await,
            Ok(claims.clone())
        );

        // إلغاء الرمز ثم التقليم عند exp لا يزيل القيد قبل exp + 5، فيظل مرفوضًا أثناء نافذة الـ leeway
        exact_store.revoke_until(&claims.jti, claims.exp);
        assert_eq!(exact_store.prune_expired(claims.exp), 0);
        let mut leeway_policy = sample_jwt_policy(claims.exp + 4);
        leeway_policy.leeway_secs = 5;

        assert_eq!(
            verify_jwt_hs256_with_revocation(&hs_token, &hs_key, &leeway_policy, &exact_store),
            Err(AuthError::TokenRevoked(claims.jti.clone()))
        );
        assert_eq!(
            jwks_verifier
                .verify_jwt(&ed_token, &leeway_policy, Some(&exact_store))
                .await,
            Err(AuthError::TokenRevoked(claims.jti.clone()))
        );

        // مخزن أكبر من هامش السياسة: store_leeway_secs (10) > policy.leeway_secs (5)
        let wider_store = RevocationList::with_max_leeway(10).unwrap();
        assert_eq!(
            verify_jwt_hs256_with_revocation(&hs_token, &hs_key, &active_policy, &wider_store),
            Ok(claims.clone())
        );
        assert_eq!(
            jwks_verifier
                .verify_jwt(&ed_token, &active_policy, Some(&wider_store))
                .await,
            Ok(claims)
        );
    }

    struct MockJwksProvider {
        fetch_count: std::sync::atomic::AtomicUsize,
        next_keys: std::sync::Mutex<Vec<(VerifyingKey, String)>>,
    }

    impl MockJwksProvider {
        fn new(keys: Vec<(VerifyingKey, String)>) -> Self {
            Self {
                fetch_count: std::sync::atomic::AtomicUsize::new(0),
                next_keys: std::sync::Mutex::new(keys),
            }
        }

        fn set_keys(&self, keys: Vec<(VerifyingKey, String)>) {
            *self.next_keys.lock().unwrap() = keys;
        }

        fn fetch_count(&self) -> usize {
            self.fetch_count.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl JwksProvider for MockJwksProvider {
        async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, AuthError> {
            self.fetch_count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let entries = self
                .next_keys
                .lock()
                .unwrap()
                .iter()
                .map(|(vk, kid)| JwkEntry::ed25519(kid.clone(), *vk))
                .collect();
            Ok(entries)
        }
    }

    #[tokio::test]
    async fn jwks_verifier_rotates_on_unknown_kid_enforces_cooldown_and_rejects_alg_confusion() {
        let sk_v1 = SigningKey::from_bytes(&[0x11; 32]);
        let sk_v2 = SigningKey::from_bytes(&[0x22; 32]);
        let sk_v3 = SigningKey::from_bytes(&[0x33; 32]);

        let provider = MockJwksProvider::new(vec![
            (sk_v1.verifying_key(), "kid-v1".to_string()),
            (sk_v2.verifying_key(), "kid-v2".to_string()),
        ]);
        let clock = Arc::new(ManualClock::new());
        let verifier = JwksVerifier::with_clock(
            vec![JwkEntry::ed25519("kid-v1", sk_v1.verifying_key())],
            30,
            provider,
            Arc::clone(&clock),
        )
        .unwrap();
        let revocations = RevocationList::new();
        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);

        // 1. kid موجود في الكاش ينجح دون استدعاء upstream
        let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
        assert_eq!(
            verifier
                .verify_jwt(&tok_v1, &policy, Some(&revocations))
                .await,
            Ok(claims.clone())
        );
        assert_eq!(verifier.provider.fetch_count(), 0);

        // 2. تدوير مفتاح جديد (kid-v2): يطلق تحديثًا واحدًا وينجح التحقق
        let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();
        assert_eq!(
            verifier
                .verify_jwt(&tok_v2, &policy, Some(&revocations))
                .await,
            Ok(claims.clone())
        );
        assert_eq!(verifier.provider.fetch_count(), 1);
        assert_eq!(verifier.cached_key_count(), 2);

        // 3. إغراق بـ kid عشوائية أثناء فترة التبريد (30 ثانية رتيبة) لا يطلق أي تحديث إضافي (Anti-DoS)
        // حتى لو قفزت ساعة الحائط (now_unix) للأمام، تبقى الساعة الرتيبة (Instant) حاكمة للتبريد!
        clock.advance_secs(10);
        for i in 0..5 {
            let flood_tok =
                sign_jwt_eddsa_with_kid(&sk_v3, format!("random-attacker-kid-{i}"), &claims)
                    .unwrap();
            let flood_policy = sample_jwt_policy(1_700_000_110 + i);
            assert_eq!(
                verifier
                    .verify_jwt(&flood_tok, &flood_policy, Some(&revocations))
                    .await,
                Err(AuthError::UnknownKeyId(format!("random-attacker-kid-{i}")))
            );
        }
        assert_eq!(verifier.provider.fetch_count(), 1);

        // 4. بعد انقضاء التبريد الرتيب (30 ثانية): kid غير موجود حتى بعد التحديث يُرفض بفشل مغلق
        clock.advance_secs(20);
        let after_cooldown = sample_jwt_policy(1_700_000_130);
        let missing_tok = sign_jwt_eddsa_with_kid(&sk_v3, "kid-ghost", &claims).unwrap();
        assert_eq!(
            verifier
                .verify_jwt(&missing_tok, &after_cooldown, Some(&revocations))
                .await,
            Err(AuthError::UnknownKeyId("kid-ghost".to_string()))
        );
        assert_eq!(verifier.provider.fetch_count(), 2);

        // 5. نشر kid-v3 وبعد انقضاء التبريد التالي ينجح التدوير
        verifier.provider.set_keys(vec![
            (sk_v2.verifying_key(), "kid-v2".to_string()),
            (sk_v3.verifying_key(), "kid-v3".to_string()),
        ]);
        clock.advance_secs(30);
        let tok_v3 = sign_jwt_eddsa_with_kid(&sk_v3, "kid-v3", &claims).unwrap();
        let next_window = sample_jwt_policy(1_700_000_160);
        assert_eq!(
            verifier
                .verify_jwt(&tok_v3, &next_window, Some(&revocations))
                .await,
            Ok(claims.clone())
        );
        assert_eq!(verifier.provider.fetch_count(), 3);

        // 6. رفض هجوم خلط الخوارزميات EdDSA -> HS256 (توقيع HS256 باستخدام بايتات المفتاح العام Ed25519)
        let confused_hs_key = Hs256Key::new(sk_v3.verifying_key().to_bytes());
        let confused_hs_token =
            sign_jwt_hs256_with_kid(&confused_hs_key, "kid-v3", &claims).unwrap();
        assert_eq!(
            verifier
                .verify_jwt(&confused_hs_token, &next_window, Some(&revocations))
                .await,
            Err(AuthError::UnsupportedAlgorithm("HS256".to_string()))
        );

        // 7. تثبيت الخوارزمية: رفض RS256 و alg: none حتى لـ kid معروف
        let rs256_hdr =
            token_primitives::base64url_encode(br#"{"alg":"RS256","typ":"JWT","kid":"kid-v3"}"#);
        let payload_b64 = token_primitives::base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let forged_alg = format!("{rs256_hdr}.{payload_b64}.sig");
        assert_eq!(
            verifier
                .verify_jwt(&forged_alg, &next_window, Some(&revocations))
                .await,
            Err(AuthError::UnsupportedAlgorithm("RS256".to_string()))
        );

        let none_hdr = token_primitives::base64url_encode(
            br#"{"alg":"None","typ":"JWT","kid":"kid-unknown"}"#,
        );
        let forged_none = format!("{none_hdr}.{payload_b64}.sig");
        assert_eq!(
            verifier
                .verify_jwt(&forged_none, &next_window, Some(&revocations))
                .await,
            Err(AuthError::UnsupportedAlgorithm("None".to_string()))
        );
        // رفض alg: None مبكرًا لا يستهلك تحديث JWKS
        assert_eq!(verifier.provider.fetch_count(), 3);
    }

    #[tokio::test]
    async fn jwks_verifier_rejects_unsupported_algs_before_refresh_without_cooldown() {
        let sk_v1 = SigningKey::from_bytes(&[0x19; 32]);
        let sk_v2 = SigningKey::from_bytes(&[0x29; 32]);

        let provider = MockJwksProvider::new(vec![
            (sk_v1.verifying_key(), "kid-v1".to_string()),
            (sk_v2.verifying_key(), "kid-v2".to_string()),
        ]);
        let clock = Arc::new(ManualClock::new());
        let verifier = JwksVerifier::with_clock(
            vec![JwkEntry::ed25519("kid-v1", sk_v1.verifying_key())],
            30,
            provider,
            Arc::clone(&clock),
        )
        .unwrap();
        let revocations = RevocationList::new();
        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);

        // 1. رمز HS256 بـ kid مجهول يُرفض مبكرًا قبل البحث في الكاش أو جلب JWKS
        let hs_key = Hs256Key::new([0xAA; 32]);
        let hs256_unknown_kid =
            sign_jwt_hs256_with_kid(&hs_key, "kid-unknown-hs256", &claims).unwrap();
        assert_eq!(
            verifier
                .verify_jwt(&hs256_unknown_kid, &policy, Some(&revocations))
                .await,
            Err(AuthError::UnsupportedAlgorithm("HS256".to_string()))
        );
        assert_eq!(verifier.provider.fetch_count(), 0);

        // 2. رمز RS256 بـ kid مجهول يُرفض مبكرًا قبل البحث في الكاش أو جلب JWKS
        let rs256_hdr = token_primitives::base64url_encode(
            br#"{"alg":"RS256","typ":"JWT","kid":"kid-unknown-rs256"}"#,
        );
        let payload_b64 = token_primitives::base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let rs256_unknown_kid = format!("{rs256_hdr}.{payload_b64}.sig");
        assert_eq!(
            verifier
                .verify_jwt(&rs256_unknown_kid, &policy, Some(&revocations))
                .await,
            Err(AuthError::UnsupportedAlgorithm("RS256".to_string()))
        );
        assert_eq!(verifier.provider.fetch_count(), 0);

        // 3. دون تقديم الساعة الرتيبة: التبريد لم يُستهلك، فينجح تدوير مفتاح EdDSA صالح فورًا
        let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();
        assert_eq!(
            verifier
                .verify_jwt(&tok_v2, &policy, Some(&revocations))
                .await,
            Ok(claims)
        );
        assert_eq!(verifier.provider.fetch_count(), 1);
    }

    #[tokio::test]
    async fn jwks_verifier_deduplicates_concurrent_refresh_and_does_not_block_cached_reads() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        struct SlowGatedJwksProvider {
            fetch_count: AtomicUsize,
            fetch_started: Arc<Notify>,
            release_fetch: Arc<Notify>,
            keys: Vec<(VerifyingKey, String)>,
        }

        impl JwksProvider for SlowGatedJwksProvider {
            async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, AuthError> {
                self.fetch_count.fetch_add(1, Ordering::SeqCst);
                self.fetch_started.notify_one();
                self.release_fetch.notified().await;
                Ok(self
                    .keys
                    .iter()
                    .map(|(vk, kid)| JwkEntry::ed25519(kid.clone(), *vk))
                    .collect())
            }
        }

        let sk_v1 = SigningKey::from_bytes(&[0x41; 32]);
        let sk_v2 = SigningKey::from_bytes(&[0x42; 32]);
        let fetch_started = Arc::new(Notify::new());
        let release_fetch = Arc::new(Notify::new());

        let verifier = Arc::new(
            JwksVerifier::new(
                vec![JwkEntry::ed25519("kid-v1", sk_v1.verifying_key())],
                30,
                SlowGatedJwksProvider {
                    fetch_count: AtomicUsize::new(0),
                    fetch_started: Arc::clone(&fetch_started),
                    release_fetch: Arc::clone(&release_fetch),
                    keys: vec![
                        (sk_v1.verifying_key(), "kid-v1".to_string()),
                        (sk_v2.verifying_key(), "kid-v2".to_string()),
                    ],
                },
            )
            .unwrap(),
        );

        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);
        let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
        let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();

        // مهمتان متزامنتان تطلبان المفتاح المدوَّر kid-v2 غير الموجود بعد في الكاش.
        let v_a = Arc::clone(&verifier);
        let t_a = tok_v2.clone();
        let p_a = policy.clone();
        let miss_a = tokio::spawn(async move { v_a.verify_jwt(&t_a, &p_a, None).await });

        // انتظر حتى تبدأ عملية الجلب البطيئة وتبقى معلّقة على release_fetch.
        fetch_started.notified().await;

        let v_b = Arc::clone(&verifier);
        let t_b = tok_v2.clone();
        let p_b = policy.clone();
        let miss_b = tokio::spawn(async move { v_b.verify_jwt(&t_b, &p_b, None).await });
        tokio::task::yield_now().await;

        // أثناء تعليق الجلب البطيء، يجب أن يكتمل التحقق من المفتاح المخزَّن kid-v1 فورًا دون انتظار!
        let cached_result = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            verifier.verify_jwt(&tok_v1, &policy, None),
        )
        .await
        .expect("cached key read must not block while refresh is in-flight");
        assert_eq!(cached_result, Ok(claims.clone()));

        // أطلق الجلب البطيء وتحقّق من نجاح المهمتَين معًا بعد استدعاء fetch_jwks مرة واحدة فقط.
        release_fetch.notify_one();
        assert_eq!(miss_a.await.unwrap(), Ok(claims.clone()));
        assert_eq!(miss_b.await.unwrap(), Ok(claims));
        assert_eq!(verifier.provider.fetch_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sealed_auth_token_typestate_transitions_cleanly_and_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<AuthToken<Unverified>>();
        assert_send_sync::<AuthToken<Verified>>();
        assert_eq!(std::mem::size_of::<Unverified>(), 0);
        assert_eq!(std::mem::size_of::<Verified>(), 0);

        let sk = SigningKey::from_bytes(&[0x77; 32]);
        let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-1".to_string())]);
        let verifier = JwksVerifier::new(vec![], 15, provider).unwrap();
        let revocations = RevocationList::new();
        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);

        let raw = sign_jwt_eddsa_with_kid(&sk, "kid-1", &claims).unwrap();
        let verified = AuthToken::from_raw(raw.clone())
            .verify_with_jwks(&verifier, &policy, Some(&revocations))
            .await
            .unwrap();
        assert_eq!(verified.claims(), &claims);

        // بعد إلغاء jti يفشل الانتقال إلى AuthToken<Verified>
        revocations.revoke_until(&claims.jti, claims.exp);
        let err = AuthToken::from_raw(raw)
            .verify_with_jwks(&verifier, &policy, Some(&revocations))
            .await
            .unwrap_err();
        assert_eq!(err, AuthError::TokenRevoked(claims.jti));
    }

    #[tokio::test]
    async fn auth_token_debug_redacts_raw_jwt_and_formats_verified_claims() {
        let sk = SigningKey::from_bytes(&[0x77; 32]);
        let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-1".to_string())]);
        let verifier = JwksVerifier::new(vec![], 15, provider).unwrap();
        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);

        let raw = sign_jwt_eddsa_with_kid(&sk, "kid-1", &claims).unwrap();

        let unverified = AuthToken::from_raw(raw.clone());
        let unverified_dbg = format!("{unverified:?}");
        assert_eq!(unverified_dbg, "AuthToken<Unverified>([REDACTED])");
        assert!(!unverified_dbg.contains(&raw));
        for segment in raw.split('.') {
            assert!(!unverified_dbg.contains(segment));
        }

        let verified = unverified
            .verify_with_jwks(&verifier, &policy, None)
            .await
            .unwrap();
        let verified_dbg = format!("{verified:?}");
        assert!(verified_dbg.contains(&claims.sub));
        assert!(verified_dbg.contains(&claims.jti));
        assert!(!verified_dbg.contains(&raw));
    }

    fn sign_hs256_custom_header(key: &Hs256Key, header: &JwtHeader, claims: &JwtClaims) -> String {
        let header_b64 = token_primitives::base64url_encode(&serde_json::to_vec(header).unwrap());
        let claims_b64 = token_primitives::base64url_encode(&serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{header_b64}.{claims_b64}");
        let tag = token_primitives::compute_hs256_mac(key.as_bytes(), signing_input.as_bytes());
        let sig_b64 = token_primitives::base64url_encode(&tag);
        format!("{signing_input}.{sig_b64}")
    }

    #[test]
    fn rfc8725_validates_typ_and_rejects_crit_headers() {
        let key = Hs256Key::new([0x55; 32]);
        let claims = sample_jwt_claims();
        let mut policy = sample_jwt_policy(1_700_000_100);
        policy.expected_typ = "at+jwt".to_string();

        // 1. typ مطابق (مع عدم حساسية حالة الأحرف وفق RFC 7515) ينجح
        let ok_header = JwtHeader {
            alg: "HS256".to_string(),
            typ: Some("AT+JWT".to_string()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };
        let ok_tok = sign_hs256_custom_header(&key, &ok_header, &claims);
        assert_eq!(verify_jwt_hs256(&ok_tok, &key, &policy), Ok(claims.clone()));

        // 2. رفض خلط الأنواع: id_token أو logout+jwt أو غياب typ
        for bad_typ in [Some("id_token"), Some("logout+jwt"), None] {
            let bad_header = JwtHeader {
                alg: "HS256".to_string(),
                typ: bad_typ.map(str::to_string),
                kid: None,
                jku: None,
                x5u: None,
                crit: None,
            };
            let bad_tok = sign_hs256_custom_header(&key, &bad_header, &claims);
            assert_eq!(
                verify_jwt_hs256(&bad_tok, &key, &policy),
                Err(AuthError::InvalidTokenType {
                    expected: "at+jwt".to_string(),
                    actual: bad_typ.map(str::to_string),
                })
            );
        }

        // 3. رفض أي ترويسة crit غير مدعومة (سواء غير فارغة أو قائمة فارغة)
        for crit in [vec!["b64".to_string()], vec![]] {
            let crit_header = JwtHeader {
                alg: "HS256".to_string(),
                typ: Some("at+jwt".to_string()),
                kid: None,
                jku: None,
                x5u: None,
                crit: Some(crit.clone()),
            };
            let crit_tok = sign_hs256_custom_header(&key, &crit_header, &claims);
            assert_eq!(
                verify_jwt_hs256(&crit_tok, &key, &policy),
                Err(AuthError::UnsupportedCriticalHeader(crit))
            );
        }

        // 4. رفض `crit: null` الصريح (RFC 7515 §4.1.11)
        let claims_b64 = token_primitives::base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let null_crit_b64 =
            token_primitives::base64url_encode(br#"{"alg":"HS256","typ":"at+jwt","crit":null}"#);
        let null_input = format!("{null_crit_b64}.{claims_b64}");
        let null_sig = token_primitives::base64url_encode(&token_primitives::compute_hs256_mac(
            key.as_bytes(),
            null_input.as_bytes(),
        ));
        let null_tok = format!("{null_input}.{null_sig}");
        assert_eq!(
            verify_jwt_hs256(&null_tok, &key, &policy),
            Err(AuthError::InvalidJson)
        );

        // 5. رفض روابط `jku` و `x5u` غير الموثوقة
        for header in [
            JwtHeader {
                alg: "HS256".to_string(),
                typ: Some("at+jwt".to_string()),
                kid: None,
                jku: Some("https://evil.example/jwks.json".to_string()),
                x5u: None,
                crit: None,
            },
            JwtHeader {
                alg: "HS256".to_string(),
                typ: Some("at+jwt".to_string()),
                kid: None,
                jku: None,
                x5u: Some("https://evil.example/cert.pem".to_string()),
                crit: None,
            },
        ] {
            let tok = sign_hs256_custom_header(&key, &header, &claims);
            assert_eq!(
                verify_jwt_hs256(&tok, &key, &policy),
                Err(AuthError::UntrustedKeyUrl)
            );
        }

        // 6. رفض هامش ساعة يتجاوز 30 ثانية
        let mut excessive_leeway_policy = policy.clone();
        excessive_leeway_policy.leeway_secs = DEFAULT_JWT_MAX_LEEWAY_SECS + 1;
        assert_eq!(
            verify_jwt_hs256(&ok_tok, &key, &excessive_leeway_policy),
            Err(AuthError::ExcessiveLeeway {
                leeway_secs: 31,
                max_leeway_secs: 30,
            })
        );
    }

    #[test]
    fn rfc7519_multi_audience_jwt_and_oidc_azp_validation() {
        let key = Hs256Key::new([0x66; 32]);
        let mut claims = sample_jwt_claims();
        claims.aud = Audience::Multiple(vec!["api-a".to_string(), "api-b".to_string()]);

        let token = sign_jwt_hs256(&key, &claims).unwrap();
        let mut policy = sample_jwt_policy(1_700_000_100);
        policy.expected_aud = "api-b".to_string();
        assert_eq!(verify_jwt_hs256(&token, &key, &policy), Ok(claims.clone()));

        policy.expected_aud = "api-c".to_string();
        assert_eq!(
            verify_jwt_hs256(&token, &key, &policy),
            Err(AuthError::InvalidAudience {
                expected: "api-c".to_string(),
                actual: "api-a,api-b".to_string(),
            })
        );

        // OIDC: تعدد الجماهير يتطلب azp مطابقًا (OIDC Core §3.1.3.7)
        let mut oidc_claims = OidcIdClaims {
            sub: "user-99".to_string(),
            iss: "https://idp.example.test".to_string(),
            aud: Audience::Multiple(vec!["client-web".to_string(), "partner-api".to_string()]),
            azp: Some("client-web".to_string()),
            nonce: "nonce-xyz".to_string(),
            iat: 1_700_000_000,
            exp: 1_700_000_600,
            nbf: Some(1_700_000_000),
        };
        let oidc_policy = OidcValidationPolicy {
            expected_state: "state-ok".to_string(),
            expected_nonce: "nonce-xyz".to_string(),
            expected_iss: "https://idp.example.test".to_string(),
            expected_aud: "client-web".to_string(),
            expected_azp: None,
            now_unix: 1_700_000_100,
            leeway_secs: 0,
            max_ttl_secs: 3_600,
        };
        assert_eq!(
            validate_oidc_claims("state-ok", &oidc_claims, &oidc_policy),
            Ok(())
        );

        // غياب azp مع تعدد الجماهير -> MissingAuthorizedParty
        oidc_claims.azp = None;
        assert_eq!(
            validate_oidc_claims("state-ok", &oidc_claims, &oidc_policy),
            Err(AuthError::MissingAuthorizedParty)
        );

        // azp لا يطابق العميل -> InvalidAuthorizedParty
        oidc_claims.azp = Some("other-client".to_string());
        assert_eq!(
            validate_oidc_claims("state-ok", &oidc_claims, &oidc_policy),
            Err(AuthError::InvalidAuthorizedParty {
                expected: "client-web".to_string(),
                actual: "other-client".to_string(),
            })
        );
    }

    #[test]
    fn jwt_enforces_maximum_ttl_cap_on_exp_minus_iat() {
        let key = Hs256Key::new([0x77; 32]);
        let mut policy = sample_jwt_policy(1_700_000_100);
        policy.max_ttl_secs = 900;

        // عمر مطابق للسقف الأقصى (exp - iat == 900) يُقبل
        let boundary_claims = sample_jwt_claims();
        let boundary_tok = sign_jwt_hs256(&key, &boundary_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(&boundary_tok, &key, &policy),
            Ok(boundary_claims.clone())
        );

        // عمر يتجاوز السقف الأقصى (exp - iat == 901) يُرفض
        let over_cap_claims = JwtClaims {
            exp: boundary_claims.iat + 901,
            ..boundary_claims.clone()
        };
        let over_cap_tok = sign_jwt_hs256(&key, &over_cap_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(&over_cap_tok, &key, &policy),
            Err(AuthError::TokenLifetimeExceeded {
                ttl_secs: 901,
                max_ttl_secs: 900,
            })
        );

        // عمر غير صالح (exp <= iat) يُرفض
        let inverted_claims = JwtClaims {
            iat: 1_700_000_500,
            exp: 1_700_000_500,
            ..boundary_claims
        };
        let inverted_tok = sign_jwt_hs256(&key, &inverted_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(&inverted_tok, &key, &policy),
            Err(AuthError::InvalidTokenLifetime {
                iat: 1_700_000_500,
                exp: 1_700_000_500,
            })
        );
    }

    #[tokio::test]
    async fn jwks_verifier_rejects_empty_and_duplicate_kid_without_wiping_cache() {
        let sk_v1 = SigningKey::from_bytes(&[0x1A; 32]);
        let sk_v2 = SigningKey::from_bytes(&[0x2B; 32]);

        let clock = Arc::new(ManualClock::new());
        let provider = MockJwksProvider::new(vec![]);
        let verifier = JwksVerifier::with_clock(
            vec![JwkEntry::ed25519("kid-v1", sk_v1.verifying_key())],
            60,
            provider,
            Arc::clone(&clock),
        )
        .unwrap();

        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);
        let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
        let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();

        // 1. استلام قائمة فارغة [] يُرفض دون مسح المفتاح الصالح kid-v1
        assert_eq!(
            verifier.verify_jwt(&tok_v2, &policy, None).await,
            Err(AuthError::EmptyJwks)
        );
        assert_eq!(verifier.cached_key_count(), 1);
        assert_eq!(
            verifier.verify_jwt(&tok_v1, &policy, None).await,
            Ok(claims.clone())
        );

        // 2. بعد انقضاء التبريد: استلام قائمة تحوي kid مكررًا يُرفض دون مسح المفتاح الصالح kid-v1
        clock.advance_secs(60);
        verifier.provider.set_keys(vec![
            (sk_v1.verifying_key(), "kid-dup".to_string()),
            (sk_v2.verifying_key(), "kid-dup".to_string()),
        ]);
        assert_eq!(
            verifier.verify_jwt(&tok_v2, &policy, None).await,
            Err(AuthError::DuplicateKeyId("kid-dup".to_string()))
        );
        assert_eq!(verifier.cached_key_count(), 1);
        assert_eq!(
            verifier.verify_jwt(&tok_v1, &policy, None).await,
            Ok(claims)
        );
    }

    #[tokio::test]
    async fn jwks_verifier_enforces_cooldown_after_failed_or_malformed_refresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        enum RefreshOutcome {
            Failed,
            Empty,
            MissingKid(VerifyingKey),
            UnsafeKid(VerifyingKey),
            DuplicateKid(VerifyingKey, VerifyingKey),
        }

        struct FaultyJwksProvider {
            fetch_count: AtomicUsize,
            outcome: RefreshOutcome,
        }

        impl FaultyJwksProvider {
            fn new(outcome: RefreshOutcome) -> Self {
                Self {
                    fetch_count: AtomicUsize::new(0),
                    outcome,
                }
            }

            fn fetch_count(&self) -> usize {
                self.fetch_count.load(Ordering::SeqCst)
            }
        }

        impl JwksProvider for FaultyJwksProvider {
            async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, AuthError> {
                self.fetch_count.fetch_add(1, Ordering::SeqCst);
                match &self.outcome {
                    RefreshOutcome::Failed => {
                        Err(AuthError::JwksRefreshFailed("upstream 503".to_string()))
                    }
                    RefreshOutcome::Empty => Ok(vec![]),
                    RefreshOutcome::MissingKid(vk) => Ok(vec![JwkEntry::ed25519("", *vk)]),
                    RefreshOutcome::UnsafeKid(vk) => {
                        Ok(vec![JwkEntry::ed25519("../etc/passwd", *vk)])
                    }
                    RefreshOutcome::DuplicateKid(vk1, vk2) => Ok(vec![
                        JwkEntry::ed25519("kid-dup", *vk1),
                        JwkEntry::ed25519("kid-dup", *vk2),
                    ]),
                }
            }
        }

        let sk_v1 = SigningKey::from_bytes(&[0x5E; 32]);
        let sk_v2 = SigningKey::from_bytes(&[0x6F; 32]);
        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);
        let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
        let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();

        let cases = [
            (
                RefreshOutcome::Failed,
                AuthError::JwksRefreshFailed("upstream 503".to_string()),
            ),
            (RefreshOutcome::Empty, AuthError::EmptyJwks),
            (
                RefreshOutcome::MissingKid(sk_v2.verifying_key()),
                AuthError::MissingKeyId,
            ),
            (
                RefreshOutcome::UnsafeKid(sk_v2.verifying_key()),
                AuthError::UnsafeKid,
            ),
            (
                RefreshOutcome::DuplicateKid(sk_v1.verifying_key(), sk_v2.verifying_key()),
                AuthError::DuplicateKeyId("kid-dup".to_string()),
            ),
        ];

        for (outcome, expected_first_err) in cases {
            let clock = Arc::new(ManualClock::new());
            let verifier = JwksVerifier::with_clock(
                vec![JwkEntry::ed25519("kid-v1", sk_v1.verifying_key())],
                60,
                FaultyJwksProvider::new(outcome),
                Arc::clone(&clock),
            )
            .unwrap();

            // 5 طلبات متتالية بـ kid مجهول تحت ساعة مجمَّدة وفترة تبريد 60 ثانية -> استدعاء واحد فقط.
            assert_eq!(
                verifier.verify_jwt(&tok_v2, &policy, None).await,
                Err(expected_first_err.clone())
            );
            for _ in 0..4 {
                assert_eq!(
                    verifier.verify_jwt(&tok_v2, &policy, None).await,
                    Err(AuthError::UnknownKeyId("kid-v2".to_string()))
                );
            }
            assert_eq!(verifier.provider.fetch_count(), 1);

            // الكاش الصالح يظل فعّالًا بعد كل فشل أو حمولة مشوَّهة.
            assert_eq!(verifier.cached_key_count(), 1);
            assert_eq!(
                verifier.verify_jwt(&tok_v1, &policy, None).await,
                Ok(claims.clone())
            );

            // بعد انقضاء التبريد (60s) يُسمح بمحاولة جديدة.
            clock.advance_secs(60);
            assert_eq!(
                verifier.verify_jwt(&tok_v2, &policy, None).await,
                Err(expected_first_err)
            );
            assert_eq!(verifier.provider.fetch_count(), 2);
        }
    }

    #[tokio::test]
    async fn jwks_verifier_refresh_is_cancel_safe_and_does_not_lock_out_cooldown() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        struct CancellableProvider {
            attempts: AtomicUsize,
            first_started: Arc<Notify>,
            keys: Vec<(VerifyingKey, String)>,
        }

        impl JwksProvider for CancellableProvider {
            async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, AuthError> {
                let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    // المحاولة الأولى تتوقف إلى ما لا نهاية لمحاكاة إلغاء تحت TimeoutLayer.
                    self.first_started.notify_one();
                    std::future::pending::<()>().await;
                }
                Ok(self
                    .keys
                    .iter()
                    .map(|(vk, kid)| JwkEntry::ed25519(kid.clone(), *vk))
                    .collect())
            }
        }

        let sk_v1 = SigningKey::from_bytes(&[0x3C; 32]);
        let sk_v2 = SigningKey::from_bytes(&[0x4D; 32]);
        let first_started = Arc::new(Notify::new());

        let verifier = Arc::new(
            JwksVerifier::new(
                vec![JwkEntry::ed25519("kid-v1", sk_v1.verifying_key())],
                60,
                CancellableProvider {
                    attempts: AtomicUsize::new(0),
                    first_started: Arc::clone(&first_started),
                    keys: vec![
                        (sk_v1.verifying_key(), "kid-v1".to_string()),
                        (sk_v2.verifying_key(), "kid-v2".to_string()),
                    ],
                },
            )
            .unwrap(),
        );

        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);
        let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();

        // نطلق محاولة التحديث الأولى ثم نلغيها بعد بدئها (محاكاة TimeoutLayer).
        let v_first = Arc::clone(&verifier);
        let t_first = tok_v2.clone();
        let p_first = policy.clone();
        let handle =
            tokio::spawn(async move { v_first.verify_jwt(&t_first, &p_first, None).await });
        first_started.notified().await;
        handle.abort();
        let _ = handle.await;

        // الطلب التالي يجب أن ينجح فورًا دون حظره لمدة 60 ثانية بسبب التبريد!
        assert_eq!(
            verifier.verify_jwt(&tok_v2, &policy, None).await,
            Ok(claims)
        );
        assert_eq!(verifier.provider.attempts.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn jwt_and_oidc_reject_future_iat_and_enforce_leeway_and_overflow_bounds() {
        let key = Hs256Key::new([0x88; 32]);
        let now = 1_700_000_100;
        let mut policy = sample_jwt_policy(now);
        policy.leeway_secs = 5;
        policy.max_ttl_secs = 900;

        // 1. رمز مؤرّخ في المستقبل دون nbf (مثل iat = now + 365 يومًا) يُرفض بـ TokenIssuedInFuture
        let post_dated_iat = now + 365 * 86_400;
        let post_dated_claims = JwtClaims {
            iat: post_dated_iat,
            exp: post_dated_iat + 60,
            nbf: None,
            ..sample_jwt_claims()
        };
        let post_dated_tok = sign_jwt_hs256(&key, &post_dated_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(&post_dated_tok, &key, &policy),
            Err(AuthError::TokenIssuedInFuture {
                iat: post_dated_iat,
                now,
            })
        );

        // 2. الحد الدقيق لهامش الساعة: iat == now_unix + leeway_secs يُقبل، و +1 يُرفض
        let at_boundary_claims = JwtClaims {
            iat: now + policy.leeway_secs,
            exp: now + policy.leeway_secs + 60,
            nbf: None,
            ..sample_jwt_claims()
        };
        let at_boundary_tok = sign_jwt_hs256(&key, &at_boundary_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(&at_boundary_tok, &key, &policy),
            Ok(at_boundary_claims)
        );

        let past_boundary_claims = JwtClaims {
            iat: now + policy.leeway_secs + 1,
            exp: now + policy.leeway_secs + 61,
            nbf: None,
            ..sample_jwt_claims()
        };
        let past_boundary_tok = sign_jwt_hs256(&key, &past_boundary_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(&past_boundary_tok, &key, &policy),
            Err(AuthError::TokenIssuedInFuture {
                iat: now + policy.leeway_secs + 1,
                now,
            })
        );

        // 3. أمان الفيضان عند u64::MAX: saturating_add لا يفيض ولا ينهار
        let max_policy = JwtValidationPolicy {
            now_unix: u64::MAX - 5,
            leeway_secs: 10,
            max_ttl_secs: 900,
            ..policy.clone()
        };
        let max_claims = JwtClaims {
            iat: u64::MAX - 1,
            exp: u64::MAX,
            nbf: None,
            ..sample_jwt_claims()
        };
        let max_tok = sign_jwt_hs256(&key, &max_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(&max_tok, &key, &max_policy),
            Ok(max_claims)
        );

        // 4. التحقق نفسه عبر validate_oidc_claims: رفض iat المستقبلي وحد الهامش وأمان u64::MAX
        let oidc_policy = OidcValidationPolicy {
            expected_state: "state-iat".to_string(),
            expected_nonce: "nonce-iat".to_string(),
            expected_iss: "https://idp.example.test".to_string(),
            expected_aud: "client-web".to_string(),
            expected_azp: None,
            now_unix: now,
            leeway_secs: 5,
            max_ttl_secs: 900,
        };
        let mut oidc_claims = OidcIdClaims {
            sub: "user-iat".to_string(),
            iss: "https://idp.example.test".to_string(),
            aud: Audience::Single("client-web".to_string()),
            azp: None,
            nonce: "nonce-iat".to_string(),
            iat: now + oidc_policy.leeway_secs,
            exp: now + oidc_policy.leeway_secs + 60,
            nbf: None,
        };
        assert_eq!(
            validate_oidc_claims("state-iat", &oidc_claims, &oidc_policy),
            Ok(())
        );

        oidc_claims.iat = now + oidc_policy.leeway_secs + 1;
        oidc_claims.exp = oidc_claims.iat + 60;
        assert_eq!(
            validate_oidc_claims("state-iat", &oidc_claims, &oidc_policy),
            Err(AuthError::TokenIssuedInFuture {
                iat: now + oidc_policy.leeway_secs + 1,
                now,
            })
        );

        let max_oidc_policy = OidcValidationPolicy {
            now_unix: u64::MAX - 5,
            leeway_secs: 10,
            ..oidc_policy
        };
        let max_oidc_claims = OidcIdClaims {
            iat: u64::MAX - 1,
            exp: u64::MAX,
            ..oidc_claims
        };
        assert_eq!(
            validate_oidc_claims("state-iat", &max_oidc_claims, &max_oidc_policy),
            Ok(())
        );
    }

    #[tokio::test]
    async fn jwks_verifier_rejects_future_iat_without_nbf() {
        let sk = SigningKey::from_bytes(&[0x5E; 32]);
        let verifier = JwksVerifier::new(
            vec![JwkEntry::ed25519("kid-future", sk.verifying_key())],
            60,
            MockJwksProvider::new(vec![]),
        )
        .unwrap();

        let now = 1_700_000_100;
        let mut policy = sample_jwt_policy(now);
        policy.leeway_secs = 5;

        let future_iat = now + 6;
        let claims = JwtClaims {
            iat: future_iat,
            exp: future_iat + 60,
            nbf: None,
            ..sample_jwt_claims()
        };
        let tok = sign_jwt_eddsa_with_kid(&sk, "kid-future", &claims).unwrap();

        assert_eq!(
            verifier.verify_jwt(&tok, &policy, None).await,
            Err(AuthError::TokenIssuedInFuture {
                iat: future_iat,
                now,
            })
        );
    }

    #[tokio::test]
    async fn jwt_and_jwks_enforce_hardened_header_rules() {
        let key = Hs256Key::new([0x42; 32]);
        let claims = sample_jwt_claims();
        let claims_b64 = token_primitives::base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let mut at_policy = sample_jwt_policy(1_700_000_100);
        at_policy.expected_typ = "at+jwt".to_string();

        // RFC 9068: قبول `application/at+jwt` عند توقع `at+jwt`
        let app_at_hdr =
            token_primitives::base64url_encode(br#"{"alg":"HS256","typ":"application/at+jwt"}"#);
        let input = format!("{app_at_hdr}.{claims_b64}");
        let sig = token_primitives::base64url_encode(&token_primitives::compute_hs256_mac(
            key.as_bytes(),
            input.as_bytes(),
        ));
        assert_eq!(
            verify_jwt_hs256(&format!("{input}.{sig}"), &key, &at_policy),
            Ok(claims.clone())
        );

        // رفض `typ: null` الصريح بـ InvalidJson
        let null_typ_hdr = token_primitives::base64url_encode(br#"{"alg":"HS256","typ":null}"#);
        let null_input = format!("{null_typ_hdr}.{claims_b64}");
        let null_sig = token_primitives::base64url_encode(&token_primitives::compute_hs256_mac(
            key.as_bytes(),
            null_input.as_bytes(),
        ));
        assert_eq!(
            verify_jwt_hs256(&format!("{null_input}.{null_sig}"), &key, &at_policy),
            Err(AuthError::InvalidJson)
        );

        // JWKS مع AllowList يرفض `alg: none` و `kid: "."` قبل البحث في الكاش
        let sk = SigningKey::from_bytes(&[0x6A; 32]);
        let verifier = JwksVerifier::new(
            vec![JwkEntry::ed25519("kid-ok", sk.verifying_key())],
            60,
            MockJwksProvider::new(vec![]),
        )
        .unwrap();
        let policy = sample_jwt_policy(1_700_000_100);

        let none_hdr =
            token_primitives::base64url_encode(br#"{"alg":"none","typ":"JWT","kid":"kid-ok"}"#);
        let none_tok = format!("{none_hdr}.{claims_b64}.sig");
        assert_eq!(
            verifier.verify_jwt(&none_tok, &policy, None).await,
            Err(AuthError::UnsupportedAlgorithm("none".to_string()))
        );

        let dot_kid_hdr =
            token_primitives::base64url_encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"."}"#);
        let dot_kid_input = format!("{dot_kid_hdr}.{claims_b64}");
        let dot_kid_sig =
            token_primitives::base64url_encode(&sk.sign(dot_kid_input.as_bytes()).to_bytes());
        let dot_kid_tok = format!("{dot_kid_input}.{dot_kid_sig}");
        assert_eq!(
            verifier.verify_jwt(&dot_kid_tok, &policy, None).await,
            Err(AuthError::UnsafeKid)
        );
    }

    #[test]
    fn jwt_and_oidc_claims_reject_explicit_null_for_optional_fields() {
        // JwtClaims: حذف `nbf` مقبول (None) بينما `"nbf": null` يُرفض بفشل مغلق
        let omitted_jwt: JwtClaims = serde_json::from_str(
            r#"{"sub":"u1","iss":"https://auth.example.com","aud":"api","jti":"j1","iat":100,"exp":200}"#,
        )
        .expect("omitted nbf should deserialize as None");
        assert_eq!(omitted_jwt.nbf, None);
        let serialized_jwt = serde_json::to_string(&omitted_jwt).unwrap();
        assert!(!serialized_jwt.contains("nbf"));

        assert!(serde_json::from_str::<JwtClaims>(
            r#"{"sub":"u1","iss":"https://auth.example.com","aud":"api","jti":"j1","iat":100,"exp":200,"nbf":null}"#,
        )
        .is_err());

        // التحقق السلكي الكامل لرمز HS256 يحمل `"nbf": null` يُعيد AuthError::InvalidJson
        let key = Hs256Key::new(*b"0123456789abcdef0123456789abcdef");
        let policy = sample_jwt_policy(1_700_000_100);
        let hdr_b64 = token_primitives::base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let null_nbf_claims_b64 = token_primitives::base64url_encode(
            br#"{"sub":"user-42","iss":"https://auth.example.com","aud":"level-05-api","jti":"jti-null-nbf","iat":1700000000,"exp":1700000900,"nbf":null}"#,
        );
        let signing_input = format!("{hdr_b64}.{null_nbf_claims_b64}");
        let sig_b64 = token_primitives::base64url_encode(&token_primitives::compute_hs256_mac(
            key.as_bytes(),
            signing_input.as_bytes(),
        ));
        let token = format!("{signing_input}.{sig_b64}");
        assert_eq!(
            verify_jwt_hs256(&token, &key, &policy),
            Err(AuthError::InvalidJson)
        );

        // OidcIdClaims: حذف `azp` و `nbf` مقبول بينما القيمة الصريحة `null` لأي منهما تُرفض
        let omitted_oidc: OidcIdClaims = serde_json::from_str(
            r#"{"sub":"u1","iss":"https://idp.example.com","aud":"client-1","nonce":"n1","iat":100,"exp":200}"#,
        )
        .expect("omitted azp and nbf should deserialize as None");
        assert_eq!(omitted_oidc.azp, None);
        assert_eq!(omitted_oidc.nbf, None);
        let serialized_oidc = serde_json::to_string(&omitted_oidc).unwrap();
        assert!(!serialized_oidc.contains("azp"));
        assert!(!serialized_oidc.contains("nbf"));

        assert!(serde_json::from_str::<OidcIdClaims>(
            r#"{"sub":"u1","iss":"https://idp.example.com","aud":"client-1","azp":null,"nonce":"n1","iat":100,"exp":200}"#,
        )
        .is_err());

        assert!(serde_json::from_str::<OidcIdClaims>(
            r#"{"sub":"u1","iss":"https://idp.example.com","aud":"client-1","nonce":"n1","iat":100,"exp":200,"nbf":null}"#,
        )
        .is_err());
    }

    #[test]
    fn jwt_signers_reject_unsafe_kid_values() {
        let hs_key = Hs256Key::new(*b"0123456789abcdef0123456789abcdef");
        let ed_key = SigningKey::from_bytes(&[0x7B; 32]);
        let claims = sample_jwt_claims();

        for unsafe_kid in [
            "",
            ".",
            "..",
            "../etc/passwd",
            "dir/key",
            "key\0null",
            "bad kid",
        ] {
            assert_eq!(
                sign_jwt_hs256_with_kid(&hs_key, unsafe_kid, &claims),
                Err(AuthError::UnsafeKid),
                "HS256 signer must reject unsafe kid {unsafe_kid:?}"
            );
            assert_eq!(
                sign_jwt_eddsa_with_kid(&ed_key, unsafe_kid, &claims),
                Err(AuthError::UnsafeKid),
                "EdDSA signer must reject unsafe kid {unsafe_kid:?}"
            );
        }
    }

    #[tokio::test]
    async fn jwks_verifier_rejects_invalid_initial_kids_and_preserves_cache_on_unsafe_refresh() {
        let sk_valid = SigningKey::from_bytes(&[0x8C; 32]);
        let sk_unsafe = SigningKey::from_bytes(&[0x9D; 32]);
        let sk_missing = SigningKey::from_bytes(&[0xAE; 32]);
        let claims = sample_jwt_claims();
        let policy = sample_jwt_policy(1_700_000_100);

        // البانيان `new` و `with_clock` يرفضان `kid` الفارغ أو غير الآمن أو المكرر بفشل مغلق.
        let clock = Arc::new(ManualClock::new());
        assert_eq!(
            JwksVerifier::new(
                vec![JwkEntry::ed25519("", sk_unsafe.verifying_key())],
                60,
                MockJwksProvider::new(vec![]),
            )
            .err(),
            Some(AuthError::MissingKeyId)
        );
        for unsafe_kid in [".", "../../etc/passwd", "bad kid"] {
            assert_eq!(
                JwksVerifier::with_clock(
                    vec![
                        JwkEntry::ed25519("kid-valid", sk_valid.verifying_key()),
                        JwkEntry::ed25519(unsafe_kid, sk_unsafe.verifying_key()),
                    ],
                    60,
                    MockJwksProvider::new(vec![]),
                    Arc::clone(&clock),
                )
                .err(),
                Some(AuthError::UnsafeKid),
                "constructor must reject unsafe initial kid {unsafe_kid:?}"
            );
        }
        assert_eq!(
            JwksVerifier::new(
                vec![
                    JwkEntry::ed25519("kid-dup", sk_valid.verifying_key()),
                    JwkEntry::ed25519("kid-dup", sk_unsafe.verifying_key()),
                ],
                60,
                MockJwksProvider::new(vec![]),
            )
            .err(),
            Some(AuthError::DuplicateKeyId("kid-dup".to_string()))
        );

        // القائمة المبدئية الفارغة مقبولة لبدء التشغيل الكسول.
        let lazy_verifier = JwksVerifier::with_clock(
            vec![],
            60,
            MockJwksProvider::new(vec![]),
            Arc::clone(&clock),
        )
        .unwrap();
        assert_eq!(lazy_verifier.cached_key_count(), 0);

        let verifier = JwksVerifier::with_clock(
            vec![JwkEntry::ed25519("kid-valid", sk_valid.verifying_key())],
            60,
            MockJwksProvider::new(vec![
                (sk_missing.verifying_key(), "kid-new".to_string()),
                (sk_unsafe.verifying_key(), ".".to_string()),
            ]),
            Arc::clone(&clock),
        )
        .unwrap();
        assert_eq!(verifier.cached_key_count(), 1);

        let valid_tok = sign_jwt_eddsa_with_kid(&sk_valid, "kid-valid", &claims).unwrap();
        assert_eq!(
            verifier.verify_jwt(&valid_tok, &policy, None).await,
            Ok(claims.clone())
        );

        // تحديث JWKS يحوي `kid` غير آمن (".") إلى جانب مفتاح صالح يُرفض بالكامل ولا يمسح الكاش الصالح.
        let missing_tok = sign_jwt_eddsa_with_kid(&sk_missing, "kid-new", &claims).unwrap();
        assert_eq!(
            verifier.verify_jwt(&missing_tok, &policy, None).await,
            Err(AuthError::UnsafeKid)
        );
        assert_eq!(verifier.cached_key_count(), 1);
        assert_eq!(
            verifier.verify_jwt(&valid_tok, &policy, None).await,
            Ok(claims)
        );
    }

    #[test]
    fn jwt_and_oidc_reject_inverted_nbf_exp_windows_under_leeway() {
        let key = Hs256Key::new([0x7Au8; 32]);
        let now = 1_750_000_100;

        let mut jwt_policy = sample_jwt_policy(now);
        jwt_policy.leeway_secs = DEFAULT_JWT_MAX_LEEWAY_SECS;

        // Inverted [nbf, exp) window within 2 * leeway_secs: exp = now - 20, nbf = now + 20
        let inverted_jwt_claims = JwtClaims {
            iat: now - 100,
            exp: now - 20,
            nbf: Some(now + 20),
            ..sample_jwt_claims()
        };
        let inverted_jwt_tok = sign_jwt_hs256(&key, &inverted_jwt_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(&inverted_jwt_tok, &key, &jwt_policy),
            Err(AuthError::InvalidTimeWindow {
                nbf: now + 20,
                exp: now - 20,
            })
        );

        // Degenerate empty [nbf, exp) window where nbf == exp
        let empty_jwt_claims = JwtClaims {
            iat: now - 100,
            exp: now,
            nbf: Some(now),
            ..sample_jwt_claims()
        };
        let empty_jwt_tok = sign_jwt_hs256(&key, &empty_jwt_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256(&empty_jwt_tok, &key, &jwt_policy),
            Err(AuthError::InvalidTimeWindow { nbf: now, exp: now })
        );

        // Same fail-closed rejection via validate_oidc_claims
        let oidc_policy = OidcValidationPolicy {
            expected_state: "state-window".to_string(),
            expected_nonce: "nonce-window".to_string(),
            expected_iss: "https://idp.example.test".to_string(),
            expected_aud: "client-web".to_string(),
            expected_azp: None,
            now_unix: now,
            leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
            max_ttl_secs: 3_600,
        };
        let inverted_oidc_claims = OidcIdClaims {
            sub: "user-window".to_string(),
            iss: "https://idp.example.test".to_string(),
            aud: Audience::Single("client-web".to_string()),
            azp: None,
            nonce: "nonce-window".to_string(),
            iat: now - 100,
            exp: now - 20,
            nbf: Some(now + 20),
        };
        assert_eq!(
            validate_oidc_claims("state-window", &inverted_oidc_claims, &oidc_policy),
            Err(AuthError::InvalidTimeWindow {
                nbf: now + 20,
                exp: now - 20,
            })
        );

        let empty_oidc_claims = OidcIdClaims {
            exp: now,
            nbf: Some(now),
            ..inverted_oidc_claims
        };
        assert_eq!(
            validate_oidc_claims("state-window", &empty_oidc_claims, &oidc_policy),
            Err(AuthError::InvalidTimeWindow { nbf: now, exp: now })
        );
    }
}
