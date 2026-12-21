#![forbid(unsafe_code)]

//! البدائيات السلكية التشفيرية الموحّدة لرموز المصادقة عبر مستويات الدورة (المستويات 5 و 6 و 9).
//!
//! تُجمّع هذه الحزمة الخفيفة التنفيذ المرجعي الوحيد لبدائيات السلك التشفيرية دون سحب أي
//! اعتماديات ما بعد كمّية (`ml-kem`/`ml-dsa`) أو اعتماديات اختبار عشوائي (`arbitrary`):
//! - ترميز وفك ترميز `Base64url` غير المبطَّن (RFC 4648 §5) عبر `base64ct`.
//! - حساب وسم `HMAC-SHA256` (`compute_hs256_mac`) للتحقق الصارم من `JWS`/`JWT HS256`.
//! - ترميز ما قبل المصادقة القياسي `PAE` (`pae_encode`).
//! - التشفير المصادَق القياسي بنمط `PASETO v4.local` (`seal_paseto_v4_local` / `open_paseto_v4_local`)
//!   بـ `nonce` طوله 32 بايت مع اشتقاق `BLAKE2b` للمفتاح الفرعي و `XNonce` وتشفير `XChaCha20Poly1305`.
//! - التحقق من `PKCE S256` وفق RFC 7636 (`validate_pkce_verifier`، `derive_pkce_s256_challenge`،
//!   `verify_pkce_s256`) بمقارنة ثابتة الزمن عبر `subtle`.
//!
//! يُعاد تصدير هذه البدائيات علنًا من `level_09_crypto_pqc::tokens` بوصفه المرجع التعليمي
//! القياسي في المنهج، وتفوّض إليها `level_05_web_db::auth` و `level_06_web_security::auth`.
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس بديلًا عن مكتبات الإنتاج المدقَّقة):**
//! > في الأنظمة الإنتاجية استخدم مكتبات معيارية مدقَّقة ومواكبة للمواصفات الكاملة
//! > (مثل `jsonwebtoken` أو `pasetors` أو `oauth2`) مع توليد قيم `nonce` عشوائية تشفيريًا لكل رمز.

use base64ct::{Base64UrlUnpadded, Encoding};
use blake2::{Blake2b512, Digest as Blake2Digest};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::{Digest as Sha2Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// ترويسة الرمز المحلي بنمط `PASETO v4.local`.
pub const PASETO_V4_LOCAL_HEADER: &str = "v4.local.";

/// طول الـ `nonce` القياسي في بناء `PASETO v4.local` (32 بايت = 256-bit).
pub const PASETO_V4_LOCAL_NONCE_LEN: usize = 32;

/// طول وسم المصادقة `Poly1305` (16 بايت = 128-bit).
const POLY1305_TAG_LEN: usize = 16;

/// سياق فصل النطاق لاشتقاق مفتاح التشفير و `XNonce` داخل `v4.local` التعليمي.
const PASETO_V4_LOCAL_KDF_DOMAIN: &[u8] = b"paseto-v4-local-style-xchacha20poly1305-v1";

/// الحد الأدنى لطول `code_verifier` وفق RFC 7636 القسم 4.1.
pub const PKCE_MIN_VERIFIER_LEN: usize = 43;

/// الحد الأقصى لطول `code_verifier` وفق RFC 7636 القسم 4.1.
pub const PKCE_MAX_VERIFIER_LEN: usize = 128;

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

/// أخطاء البدائيات السلكية التشفيرية المشتركة (`Base64url`، `PASETO v4.local`، و `PKCE S256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimitiveError {
    MalformedToken,
    InvalidBase64Url,
    InvalidPasetoHeader,
    PasetoPayloadTooShort,
    PasetoEncryptionFailed,
    PasetoDecryptionFailed,
    InvalidPkceVerifierLength(usize),
    InvalidPkceVerifierChar(u8),
}

impl fmt::Display for PrimitiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedToken => f.write_str("malformed token structure"),
            Self::InvalidBase64Url => f.write_str("invalid unpadded base64url encoding"),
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

impl std::error::Error for PrimitiveError {}

/// يرمّز شريحة بايتات بترميز `Base64url` دون حشو (`=` غير مسموح) وفق RFC 4648 §5.
pub fn base64url_encode(input: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(input)
}

/// يفك ترميز نص `Base64url` غير مبطَّن بصرامة (يرفض الحشو والأحرف غير القياسية والبتات الزائدة غير الصفرية).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, PrimitiveError> {
    Base64UrlUnpadded::decode_vec(input).map_err(|_| PrimitiveError::InvalidBase64Url)
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت على مدخل التوقيع `signing_input`.
pub fn compute_hs256_mac(key: &[u8], signing_input: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(signing_input);
    let result = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&result);
    tag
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
    nonce: &[u8; PASETO_V4_LOCAL_NONCE_LEN],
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
    nonce: &[u8; PASETO_V4_LOCAL_NONCE_LEN],
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<String, PrimitiveError> {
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
        .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;

    let mut body = Vec::with_capacity(PASETO_V4_LOCAL_NONCE_LEN + ciphertext.len());
    body.extend_from_slice(nonce);
    body.extend_from_slice(&ciphertext);

    let body_b64 = base64url_encode(&body);
    if footer.is_empty() {
        Ok(format!("{PASETO_V4_LOCAL_HEADER}{body_b64}"))
    } else {
        let footer_b64 = base64url_encode(footer);
        Ok(format!("{PASETO_V4_LOCAL_HEADER}{body_b64}.{footer_b64}"))
    }
}

/// يفك تشفير رمز بنمط `PASETO v4.local` ويتحقق من مصادقة الحمولة والتذييل (`footer`) والادعاء الضمني.
pub fn open_paseto_v4_local(
    key: &PasetoLocalKey,
    token: &str,
    implicit_assertion: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), PrimitiveError> {
    let rest = token
        .strip_prefix(PASETO_V4_LOCAL_HEADER)
        .ok_or(PrimitiveError::InvalidPasetoHeader)?;

    let mut parts = rest.split('.');
    let body_b64 = parts.next().ok_or(PrimitiveError::MalformedToken)?;
    let footer_b64 = parts.next();
    if parts.next().is_some() || body_b64.is_empty() {
        return Err(PrimitiveError::MalformedToken);
    }

    let footer = match footer_b64 {
        Some("") => return Err(PrimitiveError::MalformedToken),
        Some(encoded) => base64url_decode(encoded)?,
        None => Vec::new(),
    };

    let body = base64url_decode(body_b64)?;
    // 32 بايت للـ nonce + 16 بايت لوسم Poly1305 كحد أدنى
    if body.len() < PASETO_V4_LOCAL_NONCE_LEN + POLY1305_TAG_LEN {
        return Err(PrimitiveError::PasetoPayloadTooShort);
    }

    let mut nonce = [0u8; PASETO_V4_LOCAL_NONCE_LEN];
    nonce.copy_from_slice(&body[..PASETO_V4_LOCAL_NONCE_LEN]);
    let ciphertext = &body[PASETO_V4_LOCAL_NONCE_LEN..];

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
        .map_err(|_| PrimitiveError::PasetoDecryptionFailed)?;

    Ok((plaintext, footer))
}

/// يتحقق من مطابقة `code_verifier` لقيود RFC 7636 (الطول `43..=128` وأحرف `unreserved` فقط).
pub fn validate_pkce_verifier(verifier: &str) -> Result<(), PrimitiveError> {
    let len = verifier.len();
    if !(PKCE_MIN_VERIFIER_LEN..=PKCE_MAX_VERIFIER_LEN).contains(&len) {
        return Err(PrimitiveError::InvalidPkceVerifierLength(len));
    }

    for &byte in verifier.as_bytes() {
        let allowed = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if !allowed {
            return Err(PrimitiveError::InvalidPkceVerifierChar(byte));
        }
    }

    Ok(())
}

/// يشتق تحدي `PKCE S256` (`BASE64URL-NO-PAD(SHA256(ASCII(code_verifier)))`) وفق RFC 7636.
pub fn derive_pkce_s256_challenge(verifier: &str) -> Result<String, PrimitiveError> {
    validate_pkce_verifier(verifier)?;
    let digest = Sha256::digest(verifier.as_bytes());
    Ok(base64url_encode(&digest))
}

/// يتحقق من مطابقة `code_verifier` لتحدي `PKCE S256` المتوقَّع باستخدام مقارنة ثابتة الزمن (`subtle`).
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> Result<bool, PrimitiveError> {
    let computed = derive_pkce_s256_challenge(verifier)?;
    Ok(bool::from(
        computed.as_bytes().ct_eq(expected_challenge.as_bytes()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_roundtrip_and_canonical_rejection() {
        let raw = b"\x00\x10\x83\x10\x51\x87\x20\x92\x8b\x30\xd3\x8f\x41\x14\x93";
        let encoded = base64url_encode(raw);
        assert!(!encoded.contains('='));
        assert_eq!(base64url_decode(&encoded).unwrap(), raw);

        // Non-zero trailing bits must be rejected
        assert_eq!(base64url_decode("AA").unwrap(), vec![0]);
        assert_eq!(base64url_decode("AAA").unwrap(), vec![0, 0]);
        assert_eq!(
            base64url_decode("AB"),
            Err(PrimitiveError::InvalidBase64Url)
        );
        assert_eq!(
            base64url_decode("AAB"),
            Err(PrimitiveError::InvalidBase64Url)
        );
    }

    #[test]
    fn hs256_mac_is_deterministic_and_key_sensitive() {
        let key_a = [0x11u8; 32];
        let key_b = [0x12u8; 32];
        let msg = b"header.payload";
        let mac_a1 = compute_hs256_mac(&key_a, msg);
        let mac_a2 = compute_hs256_mac(&key_a, msg);
        let mac_b = compute_hs256_mac(&key_b, msg);
        assert_eq!(mac_a1, mac_a2);
        assert_ne!(mac_a1, mac_b);
    }

    #[test]
    fn pae_encode_prevents_concatenation_ambiguity() {
        assert_eq!(pae_encode(&[]), 0u64.to_le_bytes());
        assert_ne!(pae_encode(&[b"ab", b"c"]), pae_encode(&[b"a", b"bc"]));
    }

    #[test]
    fn paseto_v4_local_uses_32_byte_nonce_and_rejects_tampering() {
        let key = PasetoLocalKey::new([0x77u8; 32]);
        let nonce = [0x12u8; PASETO_V4_LOCAL_NONCE_LEN];
        let payload = br#"{"sub":"user-42"}"#;
        let footer = br#"{"kid":"k4.lid.1"}"#;
        let implicit = b"tenant=acme";

        let token = seal_paseto_v4_local(&key, &nonce, payload, footer, implicit).unwrap();
        assert!(token.starts_with(PASETO_V4_LOCAL_HEADER));

        let (pt, decoded_footer) = open_paseto_v4_local(&key, &token, implicit).unwrap();
        assert_eq!(pt, payload);
        assert_eq!(decoded_footer, footer);

        assert_eq!(
            open_paseto_v4_local(&key, &token, b"tenant=other"),
            Err(PrimitiveError::PasetoDecryptionFailed)
        );
        assert_eq!(
            open_paseto_v4_local(&key, "v2.local.abc", implicit),
            Err(PrimitiveError::InvalidPasetoHeader)
        );
    }

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(derive_pkce_s256_challenge(verifier).unwrap(), expected);
        assert!(verify_pkce_s256(verifier, expected).unwrap());
        assert!(
            !verify_pkce_s256(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN").unwrap()
        );
    }

    #[test]
    fn paseto_local_key_redacts_debug_and_zeroizes() {
        let mut key = PasetoLocalKey::new([0xCDu8; 32]);
        assert_eq!(format!("{key:?}"), "PasetoLocalKey([REDACTED])");
        key.zeroize();
        assert_eq!(key.as_bytes(), &[0u8; 32]);
    }
}
