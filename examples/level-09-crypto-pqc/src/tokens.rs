//! مختبر أمن الرموز للمستوى 9: `JWS HS256` الصارم، وترميز `PAE` مع `PASETO v4.local`،
//! وتحدي `PKCE S256` (RFC 7636) باستخدام الحزم المثبّتة مسبقًا في مساحة العمل فقط.
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس بديلًا عن مكتبات الإنتاج المدقَّقة):**
//! > هذا المختبر يعرض البدائيات الأمنية الأساسية لفهم آليات التحقق الصارم من `JWS HS256`
//! > وترميز `PAE` وبنية `v4.local` (باستخدام `XChaCha20Poly1305` و `BLAKE2b`) وتحدي `PKCE S256`.
//! > في الأنظمة الإنتاجية استخدم دائمًا مكتبات معيارية مدقَّقة ومواكبة للمواصفات الكاملة
//! > (مثل `jsonwebtoken` أو `pasetors` أو `oauth2`) مع توليد قيم `nonce` عشوائية تشفيريًا لكل رمز.

use base64ct::{Base64UrlUnpadded, Encoding};
use blake2::{Blake2b512, Digest as Blake2Digest};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// ترويسة الرمز المحلي بنمط `PASETO v4.local`.
pub const PASETO_V4_LOCAL_HEADER: &str = "v4.local.";

/// سياق فصل النطاق لاشتقاق مفتاح التشفير و `XNonce` داخل `v4.local` التعليمي.
const PASETO_V4_LOCAL_KDF_DOMAIN: &[u8] = b"paseto-v4-local-style-xchacha20poly1305-v1";

/// الحد الأدنى لطول `code_verifier` وفق RFC 7636 القسم 4.1.
pub const PKCE_MIN_VERIFIER_LEN: usize = 43;

/// الحد الأقصى لطول `code_verifier` وفق RFC 7636 القسم 4.1.
pub const PKCE_MAX_VERIFIER_LEN: usize = 128;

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

/// مفتاح تشفير متماثل بطول 256-bit لرموز `v4.local` يُصفَّر تلقائيًا عند التحرير ويحجب قيمته في `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PasetoLocalKey([u8; 32]);

impl PasetoLocalKey {
    /// ينشئ مفتاحًا محليًا بطول 32 بايت محميًا بـ `ZeroizeOnDrop`.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// يعير بايتات المفتاح لبدائيات الاشتقاق والتشفير دون نسخ.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for PasetoLocalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasetoLocalKey([REDACTED])")
    }
}

/// ترويسة `JWS` (RFC 7515) تتطلب تثبيت الخوارزمية ومعرّف المفتاح `kid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwsHeader {
    pub alg: String,
    pub kid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
}

/// مطالبات `JWT` القياسية (RFC 7519).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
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
}

/// أخطاء توقيع وتحقق وتشفير الرموز الأمنية.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    MalformedToken,
    InvalidBase64Url,
    InvalidJson,
    UnsupportedAlgorithm(String),
    UnpinnedKeyId { expected: String, actual: String },
    InvalidSignature,
    TokenExpired { exp: u64, now: u64 },
    TokenNotYetValid { nbf: u64, now: u64 },
    InvalidIssuer { expected: String, actual: String },
    InvalidAudience { expected: String, actual: String },
    InvalidPasetoHeader,
    PasetoPayloadTooShort,
    PasetoEncryptionFailed,
    PasetoDecryptionFailed,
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
            Self::UnpinnedKeyId { expected, actual } => {
                write!(f, "unpinned JWS kid '{actual}' (expected '{expected}')")
            }
            Self::InvalidSignature => f.write_str("JWS HMAC-SHA256 signature verification failed"),
            Self::TokenExpired { exp, now } => {
                write!(f, "JWT expired at {exp} (now={now})")
            }
            Self::TokenNotYetValid { nbf, now } => {
                write!(f, "JWT not valid before {nbf} (now={now})")
            }
            Self::InvalidIssuer { expected, actual } => {
                write!(f, "JWT issuer mismatch: got '{actual}', expected '{expected}'")
            }
            Self::InvalidAudience { expected, actual } => {
                write!(f, "JWT audience mismatch: got '{actual}', expected '{expected}'")
            }
            Self::InvalidPasetoHeader => {
                f.write_str("invalid PASETO header (expected 'v4.local.')")
            }
            Self::PasetoPayloadTooShort => {
                f.write_str("PASETO v4.local payload shorter than nonce + Poly1305 tag")
            }
            Self::PasetoEncryptionFailed => f.write_str("PASETO v4.local encryption failed"),
            Self::PasetoDecryptionFailed => {
                f.write_str("PASETO v4.local authentication or decryption failed")
            }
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

fn compute_hs256_mac(key: &HmacSigningKey, signing_input: &[u8]) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(signing_input);
    let result = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&result);
    tag
}

/// يوقّع مطالبات `JWT` باستخدام `JWS HS256` مع تثبيت `alg = "HS256"` ومعرّف المفتاح `kid`.
pub fn sign_jws_hs256(
    key: &HmacSigningKey,
    kid: &str,
    claims: &JwtClaims,
) -> Result<String, TokenError> {
    let header = JwsHeader {
        alg: "HS256".to_string(),
        kid: kid.to_string(),
        typ: Some("JWT".to_string()),
    };

    let header_json = serde_json::to_vec(&header).map_err(|_| TokenError::InvalidJson)?;
    let claims_json = serde_json::to_vec(claims).map_err(|_| TokenError::InvalidJson)?;

    let header_b64 = Base64UrlUnpadded::encode_string(&header_json);
    let claims_b64 = Base64UrlUnpadded::encode_string(&claims_json);

    let signing_input = format!("{header_b64}.{claims_b64}");
    let tag = compute_hs256_mac(key, signing_input.as_bytes());
    let sig_b64 = Base64UrlUnpadded::encode_string(&tag);

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// يتحقق بصرامة من رمز `JWS HS256`:
/// 1. يرفض أي بنية لا تتكوّن من 3 أجزاء بالضبط (`header.payload.signature`).
/// 2. يرفض `alg: none` أو أي خوارزمية غير `"HS256"` صراحةً.
/// 3. يرفض أي معرّف مفتاح `kid` لا يطابق `policy.pinned_kid`.
/// 4. يتحقق من وسم `HMAC-SHA256` عبر مقارنة ثابتة الزمن (`subtle::ConstantTimeEq`) قبل الوثوق بالمطالبات.
/// 5. يتحقق من `iss` و `aud` و `exp` و `nbf` وفق `policy`.
pub fn verify_jws_hs256(
    token: &str,
    key: &HmacSigningKey,
    policy: &JwsValidationPolicy,
) -> Result<JwtClaims, TokenError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(claims_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenError::MalformedToken);
    };

    if header_b64.is_empty() || claims_b64.is_empty() {
        return Err(TokenError::MalformedToken);
    }

    let header_bytes =
        Base64UrlUnpadded::decode_vec(header_b64).map_err(|_| TokenError::InvalidBase64Url)?;
    let header: JwsHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| TokenError::InvalidJson)?;

    if header.alg != "HS256" {
        return Err(TokenError::UnsupportedAlgorithm(header.alg));
    }

    if header.kid != policy.pinned_kid {
        return Err(TokenError::UnpinnedKeyId {
            expected: policy.pinned_kid.clone(),
            actual: header.kid,
        });
    }

    let sig_bytes =
        Base64UrlUnpadded::decode_vec(sig_b64).map_err(|_| TokenError::InvalidBase64Url)?;
    let signing_input = format!("{header_b64}.{claims_b64}");
    let expected_mac = compute_hs256_mac(key, signing_input.as_bytes());

    if !bool::from(expected_mac.as_slice().ct_eq(&sig_bytes)) {
        return Err(TokenError::InvalidSignature);
    }

    let claims_bytes =
        Base64UrlUnpadded::decode_vec(claims_b64).map_err(|_| TokenError::InvalidBase64Url)?;
    let claims: JwtClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| TokenError::InvalidJson)?;

    if claims.iss != policy.expected_iss {
        return Err(TokenError::InvalidIssuer {
            expected: policy.expected_iss.clone(),
            actual: claims.iss,
        });
    }

    if claims.aud != policy.expected_aud {
        return Err(TokenError::InvalidAudience {
            expected: policy.expected_aud.clone(),
            actual: claims.aud,
        });
    }

    if policy.now_unix > claims.exp.saturating_add(policy.leeway_secs) {
        return Err(TokenError::TokenExpired {
            exp: claims.exp,
            now: policy.now_unix,
        });
    }

    if let Some(nbf) = claims.nbf {
        if policy.now_unix.saturating_add(policy.leeway_secs) < nbf {
            return Err(TokenError::TokenNotYetValid {
                nbf,
                now: policy.now_unix,
            });
        }
    }

    Ok(claims)
}

/// ترميز ما قبل المصادقة القياسي (`PAE` — Pre-Authentication Encoding) وفق مواصفة PASETO.
///
/// يكتب عدد القطع كـ `u64` بترتيب `Little-Endian`، ثم لكل قطعة يكتب طولها كـ `u64` (`LE`)
/// متبوعًا ببايتات القطعة؛ مما يمنع غموض اللصق (`PAE(["ab", "c"]) != PAE(["a", "bc"])`).
pub fn pae_encode(pieces: &[&[u8]]) -> Vec<u8> {
    let total_len = 8usize
        .saturating_add(pieces.len().saturating_mul(8))
        .saturating_add(pieces.iter().map(|p| p.len()).sum::<usize>());
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    out
}

fn derive_paseto_subkey_and_nonce(
    key: &PasetoLocalKey,
    nonce: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, [u8; 24]) {
    let mut hasher = Blake2b512::new();
    hasher.update(PASETO_V4_LOCAL_KDF_DOMAIN);
    hasher.update(nonce);
    hasher.update(key.as_bytes());
    let mut digest = Zeroizing::new([0u8; 64]);
    digest.copy_from_slice(&hasher.finalize());

    let mut enc_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&digest[..32]);

    let mut xnonce = [0u8; 24];
    xnonce.copy_from_slice(&digest[32..56]);

    (enc_key, xnonce)
}

/// يشفّر حمولة في رمز محلي بنمط `PASETO v4.local` باستخدام `BLAKE2b` و `XChaCha20Poly1305` و `PAE`.
///
/// يصادق هذا البناء على الترويسة (`v4.local.`)، والـ `nonce` (32 بايت)، والنص المشفّر،
/// والتذييل الاختياري (`footer`)، والادعاء الضمني (`implicit_assertion`) معًا دون السماح بأي عبث.
///
/// **قاعدة أمنية:** يجب تمرير `nonce` عشوائي تشفيريًا بطول 32 بايت لكل رمز في الإنتاج؛
/// وتمريره كمعامل صريح هنا يتيح اختبارات حتمية بلا تقلّب.
pub fn seal_paseto_v4_local(
    key: &PasetoLocalKey,
    nonce: &[u8; 32],
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<String, TokenError> {
    let (enc_key, xnonce_bytes) = derive_paseto_subkey_and_nonce(key, nonce);
    let aad = pae_encode(&[
        PASETO_V4_LOCAL_HEADER.as_bytes(),
        nonce,
        footer,
        implicit_assertion,
    ]);

    let cipher = XChaCha20Poly1305::new(enc_key.as_ref().into());
    let xnonce = XNonce::from_slice(&xnonce_bytes);
    let ciphertext = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| TokenError::PasetoEncryptionFailed)?;

    let mut body = Vec::with_capacity(32 + ciphertext.len());
    body.extend_from_slice(nonce);
    body.extend_from_slice(&ciphertext);

    let body_b64 = Base64UrlUnpadded::encode_string(&body);
    if footer.is_empty() {
        Ok(format!("{PASETO_V4_LOCAL_HEADER}{body_b64}"))
    } else {
        let footer_b64 = Base64UrlUnpadded::encode_string(footer);
        Ok(format!("{PASETO_V4_LOCAL_HEADER}{body_b64}.{footer_b64}"))
    }
}

/// يفك تشفير رمز بنمط `PASETO v4.local` ويتحقق من مصادقة الحمولة والتذييل (`footer`) والادعاء الضمني.
pub fn open_paseto_v4_local(
    key: &PasetoLocalKey,
    token: &str,
    implicit_assertion: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), TokenError> {
    let rest = token
        .strip_prefix(PASETO_V4_LOCAL_HEADER)
        .ok_or(TokenError::InvalidPasetoHeader)?;

    let mut parts = rest.split('.');
    let body_b64 = parts.next().ok_or(TokenError::MalformedToken)?;
    let footer_b64 = parts.next();
    if parts.next().is_some() || body_b64.is_empty() {
        return Err(TokenError::MalformedToken);
    }

    let footer = match footer_b64 {
        Some("") => return Err(TokenError::MalformedToken),
        Some(encoded) => {
            Base64UrlUnpadded::decode_vec(encoded).map_err(|_| TokenError::InvalidBase64Url)?
        }
        None => Vec::new(),
    };

    let body = Base64UrlUnpadded::decode_vec(body_b64).map_err(|_| TokenError::InvalidBase64Url)?;
    // 32 بايت للـ nonce + 16 بايت لوسم Poly1305 كحد أدنى
    if body.len() < 32 + 16 {
        return Err(TokenError::PasetoPayloadTooShort);
    }

    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&body[..32]);
    let ciphertext = &body[32..];

    let (enc_key, xnonce_bytes) = derive_paseto_subkey_and_nonce(key, &nonce);
    let aad = pae_encode(&[
        PASETO_V4_LOCAL_HEADER.as_bytes(),
        &nonce,
        &footer,
        implicit_assertion,
    ]);

    let cipher = XChaCha20Poly1305::new(enc_key.as_ref().into());
    let xnonce = XNonce::from_slice(&xnonce_bytes);
    let plaintext = cipher
        .decrypt(
            xnonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| TokenError::PasetoDecryptionFailed)?;

    Ok((plaintext, footer))
}

/// يتحقق من مطابقة `code_verifier` لقيود RFC 7636 (الطول `43..=128` وأحرف `unreserved` فقط).
pub fn validate_pkce_verifier(verifier: &str) -> Result<(), TokenError> {
    let len = verifier.len();
    if !(PKCE_MIN_VERIFIER_LEN..=PKCE_MAX_VERIFIER_LEN).contains(&len) {
        return Err(TokenError::InvalidPkceVerifierLength(len));
    }

    for &byte in verifier.as_bytes() {
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if !allowed {
            return Err(TokenError::InvalidPkceVerifierChar(byte));
        }
    }

    Ok(())
}

/// يشتق تحدي `PKCE S256` (`BASE64URL-NO-PAD(SHA256(ASCII(code_verifier)))`) وفق RFC 7636.
pub fn derive_pkce_s256_challenge(verifier: &str) -> Result<String, TokenError> {
    validate_pkce_verifier(verifier)?;
    let digest = Sha256::digest(verifier.as_bytes());
    Ok(Base64UrlUnpadded::encode_string(&digest))
}

/// يتحقق من مطابقة `code_verifier` لتحدي `PKCE S256` المتوقَّع باستخدام مقارنة ثابتة الزمن (`subtle`).
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> Result<bool, TokenError> {
    let computed = derive_pkce_s256_challenge(verifier)?;
    Ok(bool::from(
        computed.as_bytes().ct_eq(expected_challenge.as_bytes()),
    ))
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
        }
    }

    fn sample_claims() -> JwtClaims {
        JwtClaims {
            sub: "user-42".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: "billing-api".to_string(),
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
        let claims_b64 = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&claims).unwrap());

        for bad_alg in ["none", "None", "RS256", "HS512"] {
            let forged_header = JwsHeader {
                alg: bad_alg.to_string(),
                kid: policy.pinned_kid.clone(),
                typ: Some("JWT".to_string()),
            };
            let header_b64 =
                Base64UrlUnpadded::encode_string(&serde_json::to_vec(&forged_header).unwrap());
            let signing_input = format!("{header_b64}.{claims_b64}");
            let sig_b64 = if bad_alg.eq_ignore_ascii_case("none") {
                String::new()
            } else {
                Base64UrlUnpadded::encode_string(&compute_hs256_mac(&key, signing_input.as_bytes()))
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
        let mut sig_bytes = Base64UrlUnpadded::decode_vec(parts[2]).unwrap();
        sig_bytes[0] ^= 0x01;
        let tampered_sig = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            Base64UrlUnpadded::encode_string(&sig_bytes)
        );
        assert_eq!(
            verify_jws_hs256(&tampered_sig, &key, &policy),
            Err(TokenError::InvalidSignature)
        );

        // 2) استبدال الحمولة مع الإبقاء على التوقيع القديم
        let mut escalated = claims;
        escalated.sub = "admin".to_string();
        let escalated_b64 =
            Base64UrlUnpadded::encode_string(&serde_json::to_vec(&escalated).unwrap());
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

        let token = sign_jws_hs256(&key, "../../etc/passwd", &claims).unwrap();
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
        wrong_aud.aud = "admin-api".to_string();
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
    fn pae_encode_is_canonical_and_prevents_concatenation_ambiguity() {
        assert_eq!(pae_encode(&[]), 0u64.to_le_bytes());

        let a = pae_encode(&[b"ab", b"c"]);
        let b = pae_encode(&[b"a", b"bc"]);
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
        let mut body_bytes = Base64UrlUnpadded::decode_vec(body_b64).unwrap();
        body_bytes[32] ^= 0x01;
        let tampered_payload = format!(
            "{PASETO_V4_LOCAL_HEADER}{}.{footer_b64}",
            Base64UrlUnpadded::encode_string(&body_bytes)
        );
        assert_eq!(
            open_paseto_v4_local(&key, &tampered_payload, implicit),
            Err(TokenError::PasetoDecryptionFailed)
        );

        // 2) العبث بالتذييل (footer)
        let forged_footer = Base64UrlUnpadded::encode_string(b"kid=v4-attacker");
        let tampered_footer = format!("{PASETO_V4_LOCAL_HEADER}{body_b64}.{forged_footer}");
        assert_eq!(
            open_paseto_v4_local(&key, &tampered_footer, implicit),
            Err(TokenError::PasetoDecryptionFailed)
        );

        // 3) تغيير الادعاء الضمني (implicit assertion)
        assert_eq!(
            open_paseto_v4_local(&key, &token, b"tenant=other"),
            Err(TokenError::PasetoDecryptionFailed)
        );

        // 4) مفتاح خاطئ أو ترويسة خاطئة
        assert_eq!(
            open_paseto_v4_local(&wrong_key, &token, implicit),
            Err(TokenError::PasetoDecryptionFailed)
        );
        assert_eq!(
            open_paseto_v4_local(&key, "v2.local.abc", implicit),
            Err(TokenError::InvalidPasetoHeader)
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
            Err(TokenError::InvalidPkceVerifierLength(9))
        );

        let too_long = "a".repeat(PKCE_MAX_VERIFIER_LEN + 1);
        assert_eq!(
            derive_pkce_s256_challenge(&too_long),
            Err(TokenError::InvalidPkceVerifierLength(
                PKCE_MAX_VERIFIER_LEN + 1
            ))
        );

        let bad_char = format!("{}+", "a".repeat(PKCE_MIN_VERIFIER_LEN));
        assert_eq!(
            derive_pkce_s256_challenge(&bad_char),
            Err(TokenError::InvalidPkceVerifierChar(b'+'))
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
}
