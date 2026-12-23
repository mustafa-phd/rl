//! مختبر أمن الرموز للمستوى 9: `JWS HS256` الصارم، وترميز `PAE` مع `PASETO v4.local`،
//! وتحدي `PKCE S256` (RFC 7636) باستخدام الحزم المثبّتة مسبقًا في مساحة العمل فقط.
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس بديلًا عن مكتبات الإنتاج المدقَّقة):**
//! > هذا المختبر يعرض البدائيات الأمنية الأساسية لفهم آليات التحقق الصارم من `JWS HS256`
//! > وترميز `PAE` وبنية `v4.local` المتوافقة سلكيًا (باستخدام اشتقاق `BLAKE2b` المفتاحي و`XChaCha20` ووسم `BLAKE2b-256`) وتحدي `PKCE S256`.
//! > في الأنظمة الإنتاجية استخدم دائمًا مكتبات معيارية مدقَّقة ومواكبة للمواصفات الكاملة
//! > (مثل `jsonwebtoken` أو `pasetors` أو `oauth2`) مع توليد قيم `nonce` عشوائية تشفيريًا لكل رمز.

use serde::{Deserialize, Serialize};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// إعادة تصدير البدائيات السلكية المشتركة من `token-primitives` بوصف المستوى 9 المرجع القياسي.
pub use token_primitives::{
    AlgorithmPolicy, DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtAudience,
    JwtError, JwtHeader, JwtHeaderPolicy, JwtTemporalClaims, JwtTemporalPolicy,
    MIN_OAUTH_STATE_ENTROPY_BITS, PASETO_V4_LOCAL_HEADER, PASETO_V4_LOCAL_NONCE_LEN,
    PKCE_MAX_VERIFIER_LEN, PKCE_MIN_VERIFIER_LEN, PasetoLocalKey, PrimitiveError, base64url_decode,
    base64url_encode, compute_hs256_mac, derive_pkce_s256_challenge, deserialize_non_null_crit,
    deserialize_non_null_string, deserialize_non_null_u64, open_paseto_v4_local, pae_encode,
    seal_paseto_v4_local, validate_jwt_temporal_claims, validate_pkce_verifier, verify_pkce_s256,
};

/// مفتاح توقيع `HMAC-SHA256` بطول 256-bit يُصفَّر تلقائيًا عند التحرير ويحجب قيمته في `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HmacSigningKey([u8; 32]);

impl HmacSigningKey {
    /// ينشئ مفتاح `HMAC-SHA256` محميًا بـ `ZeroizeOnDrop`.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// يعير بايتات المفتاح لبدائية `HMAC` دون نسخ.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for HmacSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSigningKey([REDACTED])")
    }
}

/// ترويسة `JWS` (RFC 7515) تتطلب تثبيت الخوارزمية ومعرّف المفتاح `kid`،
/// وتلتقط الحقل الحرج `crit` (RFC 7515 §4.1.11) عبر `token_primitives::deserialize_non_null_crit`
/// لرفض `crit: null` وأي امتدادات غير مدعومة، مع رفض الحقول المجهولة عبر `deny_unknown_fields`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwsHeader {
    pub alg: String,
    pub kid: String,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub typ: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_crit",
        skip_serializing_if = "Option::is_none"
    )]
    pub crit: Option<Vec<String>>,
}

/// مطالبات `JWT` القياسية (RFC 7519) مع دعم `aud` كنص مفرد أو مصفوفة نصوص.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: JwtAudience,
    pub iat: u64,
    pub exp: u64,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_u64",
        skip_serializing_if = "Option::is_none"
    )]
    pub nbf: Option<u64>,
}

/// سياسة التحقق الصارمة لرموز `JWS HS256` (حتمية بلا اعتماد على ساعة النظام لتجنّب اختبارات متذبذبة).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwsValidationPolicy {
    pub expected_iss: String,
    pub expected_aud: String,
    pub pinned_kid: String,
    pub now_unix: u64,
    pub leeway_secs: u64,
    /// السقف الأقصى لعمر الرمز بالثواني (`exp - iat` و`now_unix - iat`).
    pub max_token_age_secs: u64,
}

/// أخطاء توقيع وتحقق وتشفير الرموز الأمنية.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    MalformedToken,
    InvalidBase64Url,
    InvalidJson,
    UnsupportedAlgorithm(String),
    UnsupportedCriticalHeader(Vec<String>),
    InvalidTokenType {
        expected: String,
        actual: Option<String>,
    },
    UnpinnedKeyId {
        expected: String,
        actual: String,
    },
    UnsafeKid,
    UntrustedKeyUrl,
    ExcessiveLeeway {
        leeway_secs: u64,
        max_leeway_secs: u64,
    },
    InvalidSignature,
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
    InvalidIssuer {
        expected: String,
        actual: String,
    },
    InvalidAudience {
        expected: String,
        actual: String,
    },
    InvalidPasetoHeader,
    PasetoPayloadTooShort,
    PasetoEncryptionFailed,
    PasetoDecryptionFailed,
    PaeLengthOverflow,
    InvalidPkceVerifierLength(usize),
    InvalidPkceVerifierChar(u8),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedToken => f.write_str("malformed token structure"),
            Self::InvalidBase64Url => f.write_str("invalid unpadded base64url encoding"),
            Self::InvalidJson => f.write_str("invalid JSON payload or header"),
            Self::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported JWS algorithm '{alg}' (expected 'HS256')")
            }
            Self::UnsupportedCriticalHeader(crit) => {
                write!(f, "unsupported JWS critical header extensions: {crit:?}")
            }
            Self::InvalidTokenType { expected, actual } => {
                write!(
                    f,
                    "invalid JWS typ header: got {actual:?}, expected '{expected}'"
                )
            }
            Self::UnpinnedKeyId { expected, actual } => {
                write!(f, "unpinned JWS kid '{actual}' (expected '{expected}')")
            }
            Self::UnsafeKid => f.write_str("unsafe JWS kid header value"),
            Self::UntrustedKeyUrl => f.write_str("untrusted JWS jku/x5u URL"),
            Self::ExcessiveLeeway {
                leeway_secs,
                max_leeway_secs,
            } => write!(
                f,
                "JWS clock leeway {leeway_secs}s exceeds maximum allowed {max_leeway_secs}s"
            ),
            Self::InvalidSignature => f.write_str("JWS HMAC-SHA256 signature verification failed"),
            Self::InvalidTimeWindow { nbf, exp } => write!(
                f,
                "invalid JWT temporal window: nbf ({nbf}) must be strictly less than exp ({exp})"
            ),
            Self::InvalidIssuedAt { iat, exp, now } => {
                write!(f, "invalid JWT iat ({iat}) for exp ({exp}) at now ({now})")
            }
            Self::TokenExpired { exp, now } => {
                write!(f, "JWT expired at {exp} (now={now})")
            }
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
            Self::InvalidIssuer { expected, actual } => {
                write!(
                    f,
                    "JWT issuer mismatch: got '{actual}', expected '{expected}'"
                )
            }
            Self::InvalidAudience { expected, actual } => {
                write!(
                    f,
                    "JWT audience mismatch: got '{actual}', expected '{expected}'"
                )
            }
            Self::InvalidPasetoHeader => {
                f.write_str("invalid PASETO header (expected 'v4.local.')")
            }
            Self::PasetoPayloadTooShort => f.write_str(
                "PASETO v4.local payload shorter than 32-byte nonce + 32-byte BLAKE2b-256 MAC",
            ),
            Self::PasetoEncryptionFailed => f.write_str("PASETO v4.local encryption failed"),
            Self::PasetoDecryptionFailed => {
                f.write_str("PASETO v4.local authentication or decryption failed")
            }
            Self::PaeLengthOverflow => f.write_str("PAE encoded length overflow"),
            Self::InvalidPkceVerifierLength(len) => write!(
                f,
                "PKCE verifier length {len} outside RFC 7636 bounds ({PKCE_MIN_VERIFIER_LEN}..={PKCE_MAX_VERIFIER_LEN})"
            ),
            Self::InvalidPkceVerifierChar(byte) => {
                write!(f, "PKCE verifier contains disallowed byte 0x{byte:02x}")
            }
        }
    }
}

impl std::error::Error for TokenError {}

impl From<PrimitiveError> for TokenError {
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

impl From<JwtError> for TokenError {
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
            JwtError::InvalidIssuedAt { iat, exp, now } => Self::InvalidIssuedAt { iat, exp, now },
            JwtError::TokenExpired { exp, now } => Self::TokenExpired { exp, now },
            JwtError::TokenNotYetValid { nbf, now } => Self::TokenNotYetValid { nbf, now },
            JwtError::TokenLifetimeExceeded {
                lifetime_secs,
                max_token_age_secs,
            } => Self::TokenLifetimeExceeded {
                lifetime_secs,
                max_token_age_secs,
            },
        }
    }
}

/// يوقّع مطالبات `JWT` باستخدام `JWS HS256` مع تثبيت `alg = "HS256"` ومعرّف المفتاح `kid`
/// وترويسة `typ` الافتراضية `"JWT"`.
pub fn sign_jws_hs256(
    key: &HmacSigningKey,
    kid: &str,
    claims: &JwtClaims,
) -> Result<String, TokenError> {
    sign_jws_hs256_with_typ(key, kid, Some("JWT"), claims)
}

/// يوقّع مطالبات `JWT` باستخدام `JWS HS256` مع إمكانية تحديد نوع الرمز الصريح `typ`
/// (مثل `"at+jwt"` لرموز الوصول وفق RFC 9068 لمنع خلط أنواع الرموز).
pub fn sign_jws_hs256_with_typ(
    key: &HmacSigningKey,
    kid: &str,
    typ: Option<&str>,
    claims: &JwtClaims,
) -> Result<String, TokenError> {
    token_primitives::validate_safe_kid(kid)?;
    let header = JwsHeader {
        alg: "HS256".to_string(),
        kid: kid.to_string(),
        typ: typ.map(str::to_string),
        crit: None,
    };

    let header_json = serde_json::to_vec(&header).map_err(|_| TokenError::InvalidJson)?;
    let claims_json = serde_json::to_vec(claims).map_err(|_| TokenError::InvalidJson)?;

    let header_b64 = base64url_encode(&header_json);
    let claims_b64 = base64url_encode(&claims_json);

    let signing_input = format!("{header_b64}.{claims_b64}");
    let tag = compute_hs256_mac(key.as_bytes(), signing_input.as_bytes());
    let sig_b64 = base64url_encode(&tag);

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// يتحقق بصرامة من رمز `JWS HS256` دون تقييد حقل `header.typ`
/// (لتثبيت نوع رمز محدد مثل `"at+jwt"` استدعِ [`verify_jws_hs256_with_typ`]):
/// 1. يرفض أي بنية لا تتكوّن من 3 أجزاء بالضبط (`header.payload.signature`).
/// 2. يرفض أي حقل `crit` غير مدعوم وفق RFC 7515 §4.1.11.
/// 3. يرفض `alg: none` أو أي خوارزمية غير `"HS256"` صراحةً.
/// 4. يرفض أي معرّف مفتاح `kid` لا يطابق `policy.pinned_kid`.
/// 5. يتحقق من وسم `HMAC-SHA256` عبر مقارنة ثابتة الزمن (`subtle::ConstantTimeEq`) قبل الوثوق بالمطالبات.
/// 6. يتحقق من `iss` و `aud` و `exp` و `nbf` و `iat` والسقف الأقصى لعمر الرمز `max_token_age_secs` وفق `policy`.
///
/// **تحذيرات أمنية مهمة للإنتاج:**
/// - **مفاتيح JSON المكررة (`Duplicate Keys`):** هياكل `#[derive(Deserialize)]` ذات الحقول الصريحة
///   (مثل [`JwtHeader`] و[`JwsHeader`] و[`JwtClaims`]) ترفض مفاتيح JSON المكررة افتراضيًا عبر
///   `serde::de::Error::duplicate_field`؛ أما `serde_json::Value` والخرائط (`HashMap`/`BTreeMap`)
///   وحقول `#[serde(flatten)]` فتستبدل المفتاح المكرر بصمت وفق قاعدة «آخر مفتاح يفوز» (مثل
///   `{"alg":"HS256","alg":"none"}`)، مما قد يُحدث تباينًا خطيرًا بين بوابة API والمخدّم الخلفي.
///   لذلك تجنّب `Value`/الخرائط/`#[serde(flatten)]` عند فك الترويسات والمطالبات، ولا تلجأ إلى
///   `serde_with::rust::maps_duplicate_key_is_error` أو `Visitor` مخصّص إلا عند الاضطرار لخرائط ديناميكية.
/// - **توقيعات `Ed25519` (`EdDSA`):** عند التحقق من رموز `JWT` الموقّعة بـ `Ed25519` (مثل `ed25519-dalek`)
///   استخدم دائمًا `VerifyingKey::verify_strict` بدل `verify` لمنع قابلية تطويع التوقيع (malleability)
///   وغموض الزمر الجزئية الصغيرة (small-subgroup / cofactor ambiguity).
pub fn verify_jws_hs256(
    token: &str,
    key: &HmacSigningKey,
    policy: &JwsValidationPolicy,
) -> Result<JwtClaims, TokenError> {
    verify_jws_hs256_with_typ(token, key, policy, None)
}

/// يتحقق بصرامة من رمز `JWS HS256` مع دعم التحقق الاختياري من ترويسة `header.typ`
/// (مثل `Some("at+jwt")` وفق RFC 9068 لمنع الخلط بين `Access Token` و `ID Token`)،
/// مع رفض أي امتداد `crit` غير مدعوم (RFC 7515 §4.1.11).
///
/// **تحذيرات أمنية:** راجع ملاحظات [`verify_jws_hs256`] حول سلوك `serde_json` مع مفاتيح JSON المكررة
/// (رفضها في الهياكل المشتقة بحقول صريحة مقابل استبدالها في `Value`/الخرائط/`#[serde(flatten)]`)
/// ووجوب استخدام `verify_strict` عند التحقق من توقيعات `Ed25519`.
pub fn verify_jws_hs256_with_typ(
    token: &str,
    key: &HmacSigningKey,
    policy: &JwsValidationPolicy,
    expected_typ: Option<&str>,
) -> Result<JwtClaims, TokenError> {
    token_primitives::validate_jwt_leeway(policy.leeway_secs)?;
    let (header_b64, claims_b64, sig_b64) = token_primitives::split_jwt_parts(token, false)?;
    let header = token_primitives::decode_jwt_header(header_b64)?;

    let header_policy = JwtHeaderPolicy {
        algorithm_policy: AlgorithmPolicy::AllowList(&["HS256"]),
        expected_typ,
        allowed_jku_hosts: &[],
        validate_kid_chars: false,
    };
    token_primitives::validate_jwt_header(&header, &header_policy)?;

    let kid = header.kid.ok_or(TokenError::InvalidJson)?;
    if kid != policy.pinned_kid {
        return Err(TokenError::UnpinnedKeyId {
            expected: policy.pinned_kid.clone(),
            actual: kid,
        });
    }
    token_primitives::validate_safe_kid(&kid)?;

    let sig_bytes = base64url_decode(sig_b64)?;
    let signing_input = format!("{header_b64}.{claims_b64}");
    let expected_mac = compute_hs256_mac(key.as_bytes(), signing_input.as_bytes());

    if !bool::from(expected_mac.as_slice().ct_eq(&sig_bytes)) {
        return Err(TokenError::InvalidSignature);
    }

    let claims_bytes = base64url_decode(claims_b64)?;
    let claims: JwtClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| TokenError::InvalidJson)?;

    if claims.iss != policy.expected_iss {
        return Err(TokenError::InvalidIssuer {
            expected: policy.expected_iss.clone(),
            actual: claims.iss,
        });
    }

    if !claims.aud.contains(&policy.expected_aud) {
        return Err(TokenError::InvalidAudience {
            expected: policy.expected_aud.clone(),
            actual: claims.aud.as_display_string(),
        });
    }

    validate_jwt_temporal_claims(
        &JwtTemporalClaims {
            iat: Some(claims.iat),
            nbf: claims.nbf,
            exp: claims.exp,
        },
        &JwtTemporalPolicy::with_uniform_leeway(policy.now_unix, policy.leeway_secs)
            .with_max_token_age(Some(policy.max_token_age_secs)),
    )?;

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> JwsValidationPolicy {
        JwsValidationPolicy {
            expected_iss: "https://auth.example.internal".to_string(),
            expected_aud: "billing-api".to_string(),
            pinned_kid: "hs256-key-2026-q1".to_string(),
            now_unix: 1_750_000_100,
            leeway_secs: 30,
            max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        }
    }

    fn sample_claims() -> JwtClaims {
        JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: JwtAudience::from("billing-api"),
            iat: 1_750_000_000,
            exp: 1_750_000_600,
            nbf: Some(1_750_000_000),
        }
    }

    #[test]
    fn jws_hs256_roundtrip_accepts_valid_token() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();
        let claims = sample_claims();

        let token = sign_jws_hs256(&key, &policy.pinned_kid, &claims).unwrap();
        let verified = verify_jws_hs256(&token, &key, &policy).unwrap();
        assert_eq!(verified, claims);
    }

    #[test]
    fn jws_hs256_rejects_alg_none_and_wrong_alg() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();
        let claims = sample_claims();
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());

        for bad_alg in ["none", "None", "RS256", "HS512"] {
            let forged_header = JwsHeader {
                alg: bad_alg.to_string(),
                kid: policy.pinned_kid.clone(),
                typ: Some("JWT".to_string()),
                crit: None,
            };
            let header_b64 = base64url_encode(&serde_json::to_vec(&forged_header).unwrap());
            let signing_input = format!("{header_b64}.{claims_b64}");
            let sig_b64 = if bad_alg.eq_ignore_ascii_case("none") {
                String::new()
            } else {
                base64url_encode(&compute_hs256_mac(key.as_bytes(), signing_input.as_bytes()))
            };
            let forged = format!("{signing_input}.{sig_b64}");

            assert_eq!(
                verify_jws_hs256(&forged, &key, &policy),
                Err(TokenError::UnsupportedAlgorithm(bad_alg.to_string()))
            );
        }
    }

    #[test]
    fn jws_hs256_rejects_tampered_mac_and_tampered_payload() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let wrong_key = HmacSigningKey::new([0x5Bu8; 32]);
        let policy = sample_policy();
        let claims = sample_claims();

        let token = sign_jws_hs256(&key, &policy.pinned_kid, &claims).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);

        // 1) تغيير بت واحد في التوقيع
        let mut sig_bytes = base64url_decode(parts[2]).unwrap();
        sig_bytes[0] ^= 0x01;
        let tampered_sig = format!("{}.{}.{}", parts[0], parts[1], base64url_encode(&sig_bytes));
        assert_eq!(
            verify_jws_hs256(&tampered_sig, &key, &policy),
            Err(TokenError::InvalidSignature)
        );

        // 2) استبدال الحمولة مع الإبقاء على التوقيع القديم
        let mut escalated = claims;
        escalated.sub = "admin".to_string();
        let escalated_b64 = base64url_encode(&serde_json::to_vec(&escalated).unwrap());
        let tampered_payload = format!("{}.{}.{}", parts[0], escalated_b64, parts[2]);
        assert_eq!(
            verify_jws_hs256(&tampered_payload, &key, &policy),
            Err(TokenError::InvalidSignature)
        );

        // 3) مفتاح خاطئ
        assert_eq!(
            verify_jws_hs256(&token, &wrong_key, &policy),
            Err(TokenError::InvalidSignature)
        );
    }

    #[test]
    fn jws_hs256_rejects_unpinned_kid() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();
        let claims = sample_claims();

        let forged_header = JwsHeader {
            alg: "HS256".to_string(),
            kid: "../../etc/passwd".to_string(),
            typ: Some("JWT".to_string()),
            crit: None,
        };
        let header_b64 = base64url_encode(&serde_json::to_vec(&forged_header).unwrap());
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig_b64 =
            base64url_encode(&compute_hs256_mac(key.as_bytes(), signing_input.as_bytes()));
        let token = format!("{signing_input}.{sig_b64}");

        assert_eq!(
            verify_jws_hs256(&token, &key, &policy),
            Err(TokenError::UnpinnedKeyId {
                expected: policy.pinned_kid,
                actual: "../../etc/passwd".to_string(),
            })
        );
    }

    #[test]
    fn jws_hs256_rejects_expired_not_yet_valid_wrong_iss_and_wrong_aud() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();

        // منتهي الصلاحية عند الحد الدقيق (exp + leeway_secs == now_unix) وفق RFC 7519 §4.1.4
        let mut exact_boundary = sample_claims();
        exact_boundary.exp = policy.now_unix - policy.leeway_secs;
        let tok_boundary = sign_jws_hs256(&key, &policy.pinned_kid, &exact_boundary).unwrap();
        assert_eq!(
            verify_jws_hs256(&tok_boundary, &key, &policy),
            Err(TokenError::TokenExpired {
                exp: exact_boundary.exp,
                now: policy.now_unix,
            })
        );

        // مقبول قبل الحد الدقيق بثانية واحدة (exp + leeway_secs == now_unix + 1)
        let mut one_sec_left = sample_claims();
        one_sec_left.exp = policy.now_unix - policy.leeway_secs + 1;
        let tok_valid_boundary = sign_jws_hs256(&key, &policy.pinned_kid, &one_sec_left).unwrap();
        assert_eq!(
            verify_jws_hs256(&tok_valid_boundary, &key, &policy),
            Ok(one_sec_left)
        );

        // منتهي الصلاحية بعد تجاوز هامش السماح
        let mut expired = sample_claims();
        expired.exp = policy.now_unix - policy.leeway_secs - 1;
        let tok_expired = sign_jws_hs256(&key, &policy.pinned_kid, &expired).unwrap();
        assert_eq!(
            verify_jws_hs256(&tok_expired, &key, &policy),
            Err(TokenError::TokenExpired {
                exp: expired.exp,
                now: policy.now_unix,
            })
        );

        // غير صالح بعد (nbf في المستقبل)
        let mut future = sample_claims();
        future.nbf = Some(policy.now_unix + policy.leeway_secs + 10);
        let tok_future = sign_jws_hs256(&key, &policy.pinned_kid, &future).unwrap();
        assert_eq!(
            verify_jws_hs256(&tok_future, &key, &policy),
            Err(TokenError::TokenNotYetValid {
                nbf: future.nbf.unwrap(),
                now: policy.now_unix,
            })
        );

        // مُصدر خاطئ
        let mut wrong_iss = sample_claims();
        wrong_iss.iss = "https://evil.example".to_string();
        let tok_iss = sign_jws_hs256(&key, &policy.pinned_kid, &wrong_iss).unwrap();
        assert_eq!(
            verify_jws_hs256(&tok_iss, &key, &policy),
            Err(TokenError::InvalidIssuer {
                expected: policy.expected_iss.clone(),
                actual: "https://evil.example".to_string(),
            })
        );

        // جمهور خاطئ
        let mut wrong_aud = sample_claims();
        wrong_aud.aud = JwtAudience::from("admin-api");
        let tok_aud = sign_jws_hs256(&key, &policy.pinned_kid, &wrong_aud).unwrap();
        assert_eq!(
            verify_jws_hs256(&tok_aud, &key, &policy),
            Err(TokenError::InvalidAudience {
                expected: policy.expected_aud.clone(),
                actual: "admin-api".to_string(),
            })
        );
    }

    #[test]
    fn jws_hs256_supports_multi_audience_and_rejects_missing_or_empty_audience() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();

        // مصفوفة جماهير RFC 7519 تحتوي الجمهور المتوقّع تُقبل
        let multi_claims = JwtClaims {
            aud: JwtAudience::Multiple(vec![
                "analytics-api".to_string(),
                "billing-api".to_string(),
            ]),
            ..sample_claims()
        };
        let multi_tok = sign_jws_hs256(&key, &policy.pinned_kid, &multi_claims).unwrap();
        assert_eq!(
            verify_jws_hs256(&multi_tok, &key, &policy),
            Ok(multi_claims)
        );

        // مصفوفة جماهير لا تحتوي الجمهور المتوقّع تُرفض بـ InvalidAudience
        let mismatched_multi = JwtClaims {
            aud: JwtAudience::Multiple(vec!["analytics-api".to_string(), "admin-api".to_string()]),
            ..sample_claims()
        };
        let mismatched_tok = sign_jws_hs256(&key, &policy.pinned_kid, &mismatched_multi).unwrap();
        assert_eq!(
            verify_jws_hs256(&mismatched_tok, &key, &policy),
            Err(TokenError::InvalidAudience {
                expected: policy.expected_aud.clone(),
                actual: "analytics-api,admin-api".to_string(),
            })
        );

        // مصفوفة جماهير فارغة `[]` تُرفض بفشل مغلق
        let empty_array_claims = JwtClaims {
            aud: JwtAudience::Multiple(Vec::new()),
            ..sample_claims()
        };
        let empty_array_tok =
            sign_jws_hs256(&key, &policy.pinned_kid, &empty_array_claims).unwrap();
        assert_eq!(
            verify_jws_hs256(&empty_array_tok, &key, &policy),
            Err(TokenError::InvalidAudience {
                expected: policy.expected_aud.clone(),
                actual: String::new(),
            })
        );

        // سلسلة جمهور فارغة `""` تُرفض بفشل مغلق
        let empty_str_claims = JwtClaims {
            aud: JwtAudience::Single(String::new()),
            ..sample_claims()
        };
        let empty_str_tok = sign_jws_hs256(&key, &policy.pinned_kid, &empty_str_claims).unwrap();
        assert_eq!(
            verify_jws_hs256(&empty_str_tok, &key, &policy),
            Err(TokenError::InvalidAudience {
                expected: policy.expected_aud,
                actual: String::new(),
            })
        );
    }

    #[test]
    fn pae_encode_is_canonical_and_prevents_concatenation_ambiguity() {
        assert_eq!(pae_encode(&[]).unwrap(), 0u64.to_le_bytes());

        let a = pae_encode(&[b"ab", b"c"]).unwrap();
        let b = pae_encode(&[b"a", b"bc"]).unwrap();
        assert_ne!(a, b);

        let mut expected = Vec::new();
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.extend_from_slice(b"ab");
        expected.extend_from_slice(&1u64.to_le_bytes());
        expected.extend_from_slice(b"c");
        assert_eq!(a, expected);
    }

    #[test]
    fn paseto_v4_local_roundtrip_with_and_without_footer() {
        let key = PasetoLocalKey::new([0x77u8; 32]);
        let nonce = [0x12u8; 32];
        let payload = br#"{"sub":"user-42","scope":"read:orders"}"#;
        let footer = br#"{"kid":"k4.lid.2026-01"}"#;
        let implicit = b"tenant=acme;channel=mtls";

        // مع footer و implicit assertion
        let token = seal_paseto_v4_local(&key, &nonce, payload, footer, implicit).unwrap();
        assert!(token.starts_with(PASETO_V4_LOCAL_HEADER));
        let (pt, decoded_footer) = open_paseto_v4_local(&key, &token, implicit).unwrap();
        assert_eq!(pt, payload);
        assert_eq!(decoded_footer, footer);

        // بدون footer
        let no_footer_token = seal_paseto_v4_local(&key, &nonce, payload, b"", implicit).unwrap();
        assert_eq!(no_footer_token.matches('.').count(), 2);
        let (pt2, empty_footer) = open_paseto_v4_local(&key, &no_footer_token, implicit).unwrap();
        assert_eq!(pt2, payload);
        assert!(empty_footer.is_empty());
    }

    #[test]
    fn paseto_v4_local_rejects_tampered_payload_footer_and_implicit_assertion() {
        let key = PasetoLocalKey::new([0x77u8; 32]);
        let wrong_key = PasetoLocalKey::new([0x78u8; 32]);
        let nonce = [0x34u8; 32];
        let payload = b"secret session state";
        let footer = b"kid=v4-primary";
        let implicit = b"tenant=acme";

        let token = seal_paseto_v4_local(&key, &nonce, payload, footer, implicit).unwrap();
        let rest = token.strip_prefix(PASETO_V4_LOCAL_HEADER).unwrap();
        let (body_b64, footer_b64) = rest.split_once('.').unwrap();

        // 1) العبث ببايت واحد في النص المشفّر (بعد الـ 32 بايت الخاصة بالـ nonce)
        let mut body_bytes = base64url_decode(body_b64).unwrap();
        body_bytes[32] ^= 0x01;
        let tampered_payload = format!(
            "{PASETO_V4_LOCAL_HEADER}{}.{footer_b64}",
            base64url_encode(&body_bytes)
        );
        assert_eq!(
            open_paseto_v4_local(&key, &tampered_payload, implicit),
            Err(PrimitiveError::PasetoDecryptionFailed)
        );

        // 2) العبث بالتذييل (footer)
        let forged_footer = base64url_encode(b"kid=v4-attacker");
        let tampered_footer = format!("{PASETO_V4_LOCAL_HEADER}{body_b64}.{forged_footer}");
        assert_eq!(
            open_paseto_v4_local(&key, &tampered_footer, implicit),
            Err(PrimitiveError::PasetoDecryptionFailed)
        );

        // 3) تغيير الادعاء الضمني (implicit assertion)
        assert_eq!(
            open_paseto_v4_local(&key, &token, b"tenant=other"),
            Err(PrimitiveError::PasetoDecryptionFailed)
        );

        // 4) مفتاح خاطئ أو ترويسة خاطئة
        assert_eq!(
            open_paseto_v4_local(&wrong_key, &token, implicit),
            Err(PrimitiveError::PasetoDecryptionFailed)
        );
        assert_eq!(
            open_paseto_v4_local(&key, "v2.local.abc", implicit),
            Err(PrimitiveError::InvalidPasetoHeader)
        );
    }

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector_and_verifies_constant_time() {
        // متجه الاختبار الرسمي في RFC 7636 Appendix B
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        let derived = derive_pkce_s256_challenge(verifier).unwrap();
        assert_eq!(derived, expected_challenge);
        assert!(verify_pkce_s256(verifier, expected_challenge).unwrap());
        assert!(
            !verify_pkce_s256(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN").unwrap()
        );
    }

    #[test]
    fn pkce_s256_rejects_invalid_length_and_disallowed_chars() {
        assert_eq!(
            derive_pkce_s256_challenge("too-short"),
            Err(PrimitiveError::InvalidPkceVerifierLength(9))
        );

        let too_long = "a".repeat(PKCE_MAX_VERIFIER_LEN + 1);
        assert_eq!(
            derive_pkce_s256_challenge(&too_long),
            Err(PrimitiveError::InvalidPkceVerifierLength(
                PKCE_MAX_VERIFIER_LEN + 1
            ))
        );

        let bad_char = format!("{}+", "a".repeat(PKCE_MIN_VERIFIER_LEN));
        assert_eq!(
            derive_pkce_s256_challenge(&bad_char),
            Err(PrimitiveError::InvalidPkceVerifierChar(b'+'))
        );
    }

    #[test]
    fn token_keys_redact_debug_and_zeroize() {
        let mut hmac_key = HmacSigningKey::new([0xABu8; 32]);
        assert_eq!(format!("{hmac_key:?}"), "HmacSigningKey([REDACTED])");
        hmac_key.zeroize();
        assert_eq!(hmac_key.as_bytes(), &[0u8; 32]);

        let mut paseto_key = PasetoLocalKey::new([0xCDu8; 32]);
        assert_eq!(format!("{paseto_key:?}"), "PasetoLocalKey([REDACTED])");
        paseto_key.zeroize();
        assert_eq!(paseto_key.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn jws_hs256_rejects_unsupported_crit_header() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();
        let claims = sample_claims();
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());

        for crit_list in [vec!["b64".to_string()], vec!["exp".to_string()], vec![]] {
            let hdr = JwsHeader {
                alg: "HS256".to_string(),
                kid: policy.pinned_kid.clone(),
                typ: Some("JWT".to_string()),
                crit: Some(crit_list.clone()),
            };
            let header_b64 = base64url_encode(&serde_json::to_vec(&hdr).unwrap());
            let signing_input = format!("{header_b64}.{claims_b64}");
            let sig_b64 =
                base64url_encode(&compute_hs256_mac(key.as_bytes(), signing_input.as_bytes()));
            let token = format!("{signing_input}.{sig_b64}");

            assert_eq!(
                verify_jws_hs256(&token, &key, &policy),
                Err(TokenError::UnsupportedCriticalHeader(crit_list))
            );
        }
    }

    #[test]
    fn jws_hs256_with_typ_validates_matching_and_rejects_mismatching_or_missing_typ() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();
        let claims = sample_claims();

        // رمز وصول بنوع صريح "at+jwt" أو "AT+JWT" (مقارنة غير حساسة لحالة الأحرف وفق RFC 7515/9068)
        let at_token =
            sign_jws_hs256_with_typ(&key, &policy.pinned_kid, Some("at+jwt"), &claims).unwrap();
        assert_eq!(
            verify_jws_hs256_with_typ(&at_token, &key, &policy, Some("at+jwt")),
            Ok(claims.clone())
        );
        let upper_at_token =
            sign_jws_hs256_with_typ(&key, &policy.pinned_kid, Some("AT+JWT"), &claims).unwrap();
        assert_eq!(
            verify_jws_hs256_with_typ(&upper_at_token, &key, &policy, Some("at+jwt")),
            Ok(claims.clone())
        );

        // رفض رمز بنوع "JWT" عندما تتطلب السياسة "at+jwt"
        let jwt_token = sign_jws_hs256(&key, &policy.pinned_kid, &claims).unwrap();
        assert_eq!(
            verify_jws_hs256_with_typ(&jwt_token, &key, &policy, Some("at+jwt")),
            Err(TokenError::InvalidTokenType {
                expected: "at+jwt".to_string(),
                actual: Some("JWT".to_string()),
            })
        );

        // رفض رمز بلا حقل typ عندما تتطلب السياسة "at+jwt"
        let no_typ_token =
            sign_jws_hs256_with_typ(&key, &policy.pinned_kid, None, &claims).unwrap();
        assert_eq!(
            verify_jws_hs256_with_typ(&no_typ_token, &key, &policy, Some("at+jwt")),
            Err(TokenError::InvalidTokenType {
                expected: "at+jwt".to_string(),
                actual: None,
            })
        );

        // قبول الرمز بلا تقييد typ عند تمرير expected_typ = None
        assert_eq!(
            verify_jws_hs256_with_typ(&no_typ_token, &key, &policy, None),
            Ok(claims)
        );
    }

    #[test]
    fn jws_hs256_rejects_explicit_null_crit_and_preserves_absent_crit() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();
        let claims = sample_claims();
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());

        // ترويسة تحتوي صراحةً على `"crit": null` يجب أن تُرفض بـ InvalidJson حتى مع توقيع صحيح
        let null_crit_json = format!(
            r#"{{"alg":"HS256","kid":"{}","typ":"JWT","crit":null}}"#,
            policy.pinned_kid
        );
        let header_b64 = base64url_encode(null_crit_json.as_bytes());
        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig_b64 =
            base64url_encode(&compute_hs256_mac(key.as_bytes(), signing_input.as_bytes()));
        let token = format!("{signing_input}.{sig_b64}");

        assert_eq!(
            verify_jws_hs256(&token, &key, &policy),
            Err(TokenError::InvalidJson)
        );

        // غياب حقل `crit` يبقى `None` ويُقبل الرمز بشكل طبيعي
        let absent_crit_json = format!(
            r#"{{"alg":"HS256","kid":"{}","typ":"JWT"}}"#,
            policy.pinned_kid
        );
        let parsed: JwsHeader = serde_json::from_str(&absent_crit_json).unwrap();
        assert_eq!(parsed.crit, None);

        let absent_b64 = base64url_encode(absent_crit_json.as_bytes());
        let absent_input = format!("{absent_b64}.{claims_b64}");
        let absent_sig =
            base64url_encode(&compute_hs256_mac(key.as_bytes(), absent_input.as_bytes()));
        let valid_token = format!("{absent_input}.{absent_sig}");
        assert_eq!(
            verify_jws_hs256(&valid_token, &key, &policy),
            Ok(claims.clone())
        );

        // رفض روابط `jku` و `x5u` غير الموثوقة
        for raw_hdr in [
            format!(
                r#"{{"alg":"HS256","kid":"{}","typ":"JWT","jku":"https://evil.example/jwks.json"}}"#,
                policy.pinned_kid
            ),
            format!(
                r#"{{"alg":"HS256","kid":"{}","typ":"JWT","x5u":"https://evil.example/cert.pem"}}"#,
                policy.pinned_kid
            ),
        ] {
            let b64 = base64url_encode(raw_hdr.as_bytes());
            let input = format!("{b64}.{claims_b64}");
            let sig = base64url_encode(&compute_hs256_mac(key.as_bytes(), input.as_bytes()));
            assert_eq!(
                verify_jws_hs256(&format!("{input}.{sig}"), &key, &policy),
                Err(TokenError::UntrustedKeyUrl)
            );
        }

        // رفض هامش ساعة يتجاوز 30 ثانية
        let mut bad_leeway_policy = policy;
        bad_leeway_policy.leeway_secs = DEFAULT_JWT_MAX_LEEWAY_SECS + 1;
        assert_eq!(
            verify_jws_hs256(&valid_token, &key, &bad_leeway_policy),
            Err(TokenError::ExcessiveLeeway {
                leeway_secs: 31,
                max_leeway_secs: 30,
            })
        );
    }

    #[test]
    fn jws_hs256_hardens_typ_normalization_null_fields_and_dot_kid() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();
        let claims = sample_claims();
        let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());

        // JwsHeader يرفض `"typ": null` صراحةً بينما يقبل غياب `typ` كـ `None`
        let null_typ_jws = format!(
            r#"{{"alg":"HS256","kid":"{}","typ":null}}"#,
            policy.pinned_kid
        );
        assert!(serde_json::from_str::<JwsHeader>(&null_typ_jws).is_err());

        let absent_typ_jws = format!(r#"{{"alg":"HS256","kid":"{}"}}"#, policy.pinned_kid);
        let parsed: JwsHeader = serde_json::from_str(&absent_typ_jws).unwrap();
        assert_eq!(parsed.typ, None);

        // verify_jws_hs256 يرفض `"typ": null` بـ InvalidJson
        let null_b64 = base64url_encode(null_typ_jws.as_bytes());
        let null_input = format!("{null_b64}.{claims_b64}");
        let null_sig = base64url_encode(&compute_hs256_mac(key.as_bytes(), null_input.as_bytes()));
        assert_eq!(
            verify_jws_hs256(&format!("{null_input}.{null_sig}"), &key, &policy),
            Err(TokenError::InvalidJson)
        );

        // RFC 9068: قبول `application/at+jwt` ورفض `text/at+jwt`
        let app_at_token = sign_jws_hs256_with_typ(
            &key,
            &policy.pinned_kid,
            Some("application/at+jwt"),
            &claims,
        )
        .unwrap();
        assert_eq!(
            verify_jws_hs256_with_typ(&app_at_token, &key, &policy, Some("at+jwt")),
            Ok(claims.clone())
        );

        let text_at_token =
            sign_jws_hs256_with_typ(&key, &policy.pinned_kid, Some("text/at+jwt"), &claims)
                .unwrap();
        assert_eq!(
            verify_jws_hs256_with_typ(&text_at_token, &key, &policy, Some("at+jwt")),
            Err(TokenError::InvalidTokenType {
                expected: "at+jwt".to_string(),
                actual: Some("text/at+jwt".to_string()),
            })
        );

        // رفض `kid == "."` حتى لو طابق pinned_kid (برمز مزوّر مباشرة لأن التوقيع يرفض kid غير الآمن)
        let mut dot_policy = policy;
        dot_policy.pinned_kid = ".".to_string();
        let dot_header = JwsHeader {
            alg: "HS256".to_string(),
            kid: ".".to_string(),
            typ: Some("JWT".to_string()),
            crit: None,
        };
        let dot_header_b64 = base64url_encode(&serde_json::to_vec(&dot_header).unwrap());
        let dot_input = format!("{dot_header_b64}.{claims_b64}");
        let dot_sig = base64url_encode(&compute_hs256_mac(key.as_bytes(), dot_input.as_bytes()));
        let dot_token = format!("{dot_input}.{dot_sig}");
        assert_eq!(
            verify_jws_hs256(&dot_token, &key, &dot_policy),
            Err(TokenError::UnsafeKid)
        );
    }

    #[test]
    fn sign_jws_hs256_rejects_unsafe_kid_values() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let claims = sample_claims();
        let overlong = "k".repeat(129);

        for bad_kid in [
            "",
            ".",
            "..",
            "../../etc/passwd",
            "key/1",
            "key\\1",
            "key\0id",
            "key with space",
            overlong.as_str(),
        ] {
            assert_eq!(
                sign_jws_hs256(&key, bad_kid, &claims),
                Err(TokenError::UnsafeKid),
                "expected sign_jws_hs256 to reject unsafe kid '{bad_kid:?}'"
            );
            assert_eq!(
                sign_jws_hs256_with_typ(&key, bad_kid, Some("at+jwt"), &claims),
                Err(TokenError::UnsafeKid),
                "expected sign_jws_hs256_with_typ to reject unsafe kid '{bad_kid:?}'"
            );
        }
    }

    #[test]
    fn verify_jws_hs256_rejects_explicit_null_nbf_and_preserves_omitted_nbf() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();
        let header = JwsHeader {
            alg: "HS256".to_string(),
            kid: policy.pinned_kid.clone(),
            typ: Some("JWT".to_string()),
            crit: None,
        };
        let header_b64 = base64url_encode(&serde_json::to_vec(&header).unwrap());

        // explicit `"nbf": null` must fail closed with InvalidJson even with a valid signature
        let null_nbf_claims = br#"{"sub":"user-42","iss":"https://auth.example.internal","aud":"billing-api","iat":1750000000,"exp":1750000600,"nbf":null}"#;
        let null_claims_b64 = base64url_encode(null_nbf_claims);
        let null_input = format!("{header_b64}.{null_claims_b64}");
        let null_sig = base64url_encode(&compute_hs256_mac(key.as_bytes(), null_input.as_bytes()));
        let null_token = format!("{null_input}.{null_sig}");
        assert_eq!(
            verify_jws_hs256(&null_token, &key, &policy),
            Err(TokenError::InvalidJson)
        );

        // omitted `nbf` deserializes to None and succeeds
        let omitted_nbf_claims = br#"{"sub":"user-42","iss":"https://auth.example.internal","aud":"billing-api","iat":1750000000,"exp":1750000600}"#;
        let omitted_claims_b64 = base64url_encode(omitted_nbf_claims);
        let omitted_input = format!("{header_b64}.{omitted_claims_b64}");
        let omitted_sig =
            base64url_encode(&compute_hs256_mac(key.as_bytes(), omitted_input.as_bytes()));
        let omitted_token = format!("{omitted_input}.{omitted_sig}");
        let verified = verify_jws_hs256(&omitted_token, &key, &policy).unwrap();
        assert_eq!(verified.nbf, None);
    }

    #[test]
    fn verify_jws_hs256_rejects_inverted_window_under_leeway_and_invalid_iat() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy(); // now_unix = 1_750_000_100, leeway_secs = 30

        // Inverted [nbf, exp) window within 2 * leeway_secs: exp = 1_750_000_080, nbf = 1_750_000_120
        let inverted_claims = JwtClaims {
            exp: 1_750_000_080,
            nbf: Some(1_750_000_120),
            ..sample_claims()
        };
        let inverted_tok = sign_jws_hs256(&key, &policy.pinned_kid, &inverted_claims).unwrap();
        assert_eq!(
            verify_jws_hs256_with_typ(&inverted_tok, &key, &policy, Some("JWT")),
            Err(TokenError::InvalidTimeWindow {
                nbf: 1_750_000_120,
                exp: 1_750_000_080,
            })
        );

        // Empty [nbf, exp) window where nbf == exp
        let empty_window_claims = JwtClaims {
            exp: 1_750_000_100,
            nbf: Some(1_750_000_100),
            ..sample_claims()
        };
        let empty_window_tok =
            sign_jws_hs256(&key, &policy.pinned_kid, &empty_window_claims).unwrap();
        assert_eq!(
            verify_jws_hs256_with_typ(&empty_window_tok, &key, &policy, Some("JWT")),
            Err(TokenError::InvalidTimeWindow {
                nbf: 1_750_000_100,
                exp: 1_750_000_100,
            })
        );

        // iat == exp and iat > exp must fail closed
        for bad_iat in [1_750_000_600, 1_750_000_650, u64::MAX] {
            let bad_iat_claims = JwtClaims {
                iat: bad_iat,
                nbf: None,
                ..sample_claims()
            };
            let bad_iat_tok = sign_jws_hs256(&key, &policy.pinned_kid, &bad_iat_claims).unwrap();
            assert_eq!(
                verify_jws_hs256_with_typ(&bad_iat_tok, &key, &policy, Some("JWT")),
                Err(TokenError::InvalidIssuedAt {
                    iat: bad_iat,
                    exp: bad_iat_claims.exp,
                    now: policy.now_unix,
                })
            );
        }

        // Future iat beyond now_unix + leeway_secs must fail closed even when iat < exp
        let future_iat = policy.now_unix + policy.leeway_secs + 1;
        let future_iat_claims = JwtClaims {
            iat: future_iat,
            exp: future_iat + 60,
            nbf: None,
            ..sample_claims()
        };
        let future_iat_tok = sign_jws_hs256(&key, &policy.pinned_kid, &future_iat_claims).unwrap();
        assert_eq!(
            verify_jws_hs256_with_typ(&future_iat_tok, &key, &policy, Some("JWT")),
            Err(TokenError::InvalidIssuedAt {
                iat: future_iat,
                exp: future_iat + 60,
                now: policy.now_unix,
            })
        );
    }

    #[test]
    fn verify_jws_hs256_enforces_max_token_age_secs() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let mut policy = sample_policy();
        policy.max_token_age_secs = 900;

        // Exact boundary (exp - iat == max_token_age_secs) passes
        let boundary_claims = JwtClaims {
            iat: 1_750_000_000,
            exp: 1_750_000_900,
            nbf: Some(1_750_000_000),
            ..sample_claims()
        };
        let boundary_tok = sign_jws_hs256(&key, &policy.pinned_kid, &boundary_claims).unwrap();
        assert_eq!(
            verify_jws_hs256(&boundary_tok, &key, &policy),
            Ok(boundary_claims.clone())
        );

        // Oversized TTL (exp - iat == 901 > 900) fails closed
        let oversized_claims = JwtClaims {
            exp: boundary_claims.iat + 901,
            ..boundary_claims.clone()
        };
        let oversized_tok = sign_jws_hs256(&key, &policy.pinned_kid, &oversized_claims).unwrap();
        assert_eq!(
            verify_jws_hs256(&oversized_tok, &key, &policy),
            Err(TokenError::TokenLifetimeExceeded {
                lifetime_secs: 901,
                max_token_age_secs: 900,
            })
        );
        assert_eq!(
            verify_jws_hs256_with_typ(&oversized_tok, &key, &policy, Some("JWT")),
            Err(TokenError::TokenLifetimeExceeded {
                lifetime_secs: 901,
                max_token_age_secs: 900,
            })
        );

        // Age exceeding max_token_age_secs under post-expiration leeway (now - iat == 910 > 900)
        let mut aged_policy = policy;
        aged_policy.now_unix = boundary_claims.exp + 10;
        assert_eq!(
            verify_jws_hs256(&boundary_tok, &key, &aged_policy),
            Err(TokenError::TokenLifetimeExceeded {
                lifetime_secs: 910,
                max_token_age_secs: 900,
            })
        );
    }

    #[test]
    fn jws_header_and_jwt_claims_reject_duplicate_json_keys_while_value_overwrites() {
        let key = HmacSigningKey::new([0x5Au8; 32]);
        let policy = sample_policy();
        let claims = sample_claims();

        // 1) Derived JwsHeader with explicit fields rejects duplicate JSON keys
        let dup_header_json = format!(
            r#"{{"alg":"HS256","alg":"none","kid":"{}","typ":"JWT"}}"#,
            policy.pinned_kid
        );
        let hdr_err = serde_json::from_str::<JwsHeader>(&dup_header_json)
            .expect_err("JwsHeader must reject duplicate JSON keys");
        assert!(
            hdr_err.to_string().contains("duplicate field"),
            "expected duplicate field error for JwsHeader, got: {hdr_err}"
        );

        // 2) Derived JwtClaims with explicit fields rejects duplicate JSON keys
        let dup_claims_json = r#"{"sub":"user-42","sub":"admin","iss":"https://auth.example.internal","aud":"billing-api","iat":1750000000,"exp":1750000600}"#;
        let claims_err = serde_json::from_str::<JwtClaims>(dup_claims_json)
            .expect_err("JwtClaims must reject duplicate JSON keys");
        assert!(
            claims_err.to_string().contains("duplicate field"),
            "expected duplicate field error for JwtClaims, got: {claims_err}"
        );

        // 3) End-to-end verify_jws_hs256 rejects validly signed tokens with duplicate keys
        let valid_claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
        let dup_hdr_b64 = base64url_encode(dup_header_json.as_bytes());
        let dup_hdr_input = format!("{dup_hdr_b64}.{valid_claims_b64}");
        let dup_hdr_sig =
            base64url_encode(&compute_hs256_mac(key.as_bytes(), dup_hdr_input.as_bytes()));
        assert_eq!(
            verify_jws_hs256(&format!("{dup_hdr_input}.{dup_hdr_sig}"), &key, &policy),
            Err(TokenError::InvalidJson)
        );

        let valid_hdr = JwsHeader {
            alg: "HS256".to_string(),
            kid: policy.pinned_kid.clone(),
            typ: Some("JWT".to_string()),
            crit: None,
        };
        let valid_hdr_b64 = base64url_encode(&serde_json::to_vec(&valid_hdr).unwrap());
        let dup_claims_b64 = base64url_encode(dup_claims_json.as_bytes());
        let dup_claims_input = format!("{valid_hdr_b64}.{dup_claims_b64}");
        let dup_claims_sig = base64url_encode(&compute_hs256_mac(
            key.as_bytes(),
            dup_claims_input.as_bytes(),
        ));
        assert_eq!(
            verify_jws_hs256(
                &format!("{dup_claims_input}.{dup_claims_sig}"),
                &key,
                &policy
            ),
            Err(TokenError::InvalidJson)
        );

        // 4) By contrast, serde_json::Value silently overwrites duplicate keys (last-key-wins)
        let hdr_val: serde_json::Value = serde_json::from_str(&dup_header_json)
            .expect("serde_json::Value overwrites duplicate keys");
        assert_eq!(hdr_val["alg"], "none");

        let claims_val: serde_json::Value = serde_json::from_str(dup_claims_json)
            .expect("serde_json::Value overwrites duplicate keys");
        assert_eq!(claims_val["sub"], "admin");
    }
}
