//! الدرس 8.2: التشفير المصادَق (`AES-256-GCM`)، المقارنة ثابتة الزمن (`subtle`)،
//! وتصفير الأسرار تلقائيًا عند التحرير (`zeroize::ZeroizeOnDrop`).

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// مفتاح سري بطول 256-bit يُصفَّر تلقائيًا عند الخروج من النطاق ويخفي قيمته في `Debug`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    /// ينشئ مفتاحًا سريًا محميًا بـ `ZeroizeOnDrop`.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// يعير بايتات المفتاح للاستخدام المباشر في بدائيات التشفير دون نسخ غير ضروري.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// أخطاء التشفير وفك التشفير المصادَق (AEAD).
#[derive(Debug, PartialEq, Eq)]
pub enum AeadError {
    EncryptionFailed,
    AuthenticationFailed,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncryptionFailed => f.write_str("AES-256-GCM encryption failed"),
            Self::AuthenticationFailed => {
                f.write_str("AES-256-GCM authentication failed (tampered ciphertext, AAD, or wrong key)")
            }
        }
    }
}

impl std::error::Error for AeadError {}

/// مقارنة ثابتة الزمن للأسرار ورموز المصادقة عبر `subtle::ConstantTimeEq`.
///
/// تمنع تسريب البايتات عبر قياس زمن الاستجابة (Timing Side-Channel).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// يشفّر رسالة ويصادق عليها مع بيانات مرتبطة (`AAD`) باستخدام `AES-256-GCM`.
///
/// **قاعدة أمنية:** يجب أن يكون `nonce` (12 بايت) فريدًا تمامًا لكل رسالة تحت نفس المفتاح.
pub fn seal_aes_256_gcm(
    key: &SecretKey,
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = Aes256Gcm::new(key.as_bytes().into());
    let nonce = Nonce::from(*nonce);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AeadError::EncryptionFailed)
}

/// يفك تشفير نص مشفّر بـ `AES-256-GCM` ويتحقق من وسم المصادقة والـ `AAD`.
pub fn open_aes_256_gcm(
    key: &SecretKey,
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = Aes256Gcm::new(key.as_bytes().into());
    let nonce = Nonce::from(*nonce);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| AeadError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_256_gcm_roundtrip_succeeds() {
        let key = SecretKey::new([0x42u8; 32]);
        let nonce = [0x01u8; 12];
        let aad = b"frame-hdr-v1";
        let plaintext = b"confidential telemetry payload";

        let ciphertext = seal_aes_256_gcm(&key, &nonce, aad, plaintext).unwrap();
        assert_ne!(ciphertext.as_slice(), plaintext);
        assert_eq!(ciphertext.len(), plaintext.len() + 16); // + 16-byte GCM tag

        let decrypted = open_aes_256_gcm(&key, &nonce, aad, &ciphertext).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn aes_256_gcm_rejects_tampered_ciphertext_aad_and_wrong_key() {
        let key = SecretKey::new([0x42u8; 32]);
        let wrong_key = SecretKey::new([0x43u8; 32]);
        let nonce = [0x09u8; 12];
        let aad = b"session-42";

        let mut ciphertext = seal_aes_256_gcm(&key, &nonce, aad, b"transfer=100").unwrap();

        // 1) تغيير بت واحد في النص المشفّر يبطل المصادقة فورًا
        ciphertext[0] ^= 0x01;
        assert_eq!(
            open_aes_256_gcm(&key, &nonce, aad, &ciphertext),
            Err(AeadError::AuthenticationFailed)
        );
        ciphertext[0] ^= 0x01;

        // 2) تغيير البيانات المرتبطة (AAD) يبطل المصادقة
        assert_eq!(
            open_aes_256_gcm(&key, &nonce, b"session-99", &ciphertext),
            Err(AeadError::AuthenticationFailed)
        );

        // 3) مفتاح خاطئ يبطل المصادقة
        assert_eq!(
            open_aes_256_gcm(&wrong_key, &nonce, aad, &ciphertext),
            Err(AeadError::AuthenticationFailed)
        );
    }

    #[test]
    fn constant_time_equality_behaves_correctly() {
        let tag_a = [0xABu8; 32];
        let tag_b = [0xABu8; 32];
        let mut tag_c = [0xABu8; 32];
        tag_c[31] ^= 0x01;

        assert!(constant_time_eq(&tag_a, &tag_b));
        assert!(!constant_time_eq(&tag_a, &tag_c));
        assert!(!constant_time_eq(&tag_a, &tag_a[..16]));
    }

    #[test]
    fn secret_key_debug_redacts_material_and_zeroizes_explicitly() {
        let mut key = SecretKey::new([0xDEu8; 32]);
        let rendered = format!("{key:?}");
        assert_eq!(rendered, "SecretKey([REDACTED])");
        assert!(!rendered.contains("222"));
        assert!(!rendered.contains("DE"));

        key.zeroize();
        assert_eq!(key.as_bytes(), &[0u8; 32]);
    }
}
