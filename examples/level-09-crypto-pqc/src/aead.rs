//! الدرس 9.2: التشفير المصادَق (`AES-256-GCM`)، المقارنة ثابتة الزمن (`subtle`)،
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
    NonceOverflow,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncryptionFailed => f.write_str("AES-256-GCM encryption failed"),
            Self::AuthenticationFailed => {
                f.write_str("AES-256-GCM authentication failed (tampered ciphertext, AAD, or wrong key)")
            }
            Self::NonceOverflow => {
                f.write_str("AEAD deterministic nonce sequence counter exhausted (u64::MAX)")
            }
        }
    }
}

impl std::error::Error for AeadError {}

/// يبني `Nonce` حتميًا بطول 96-bit على طريقة TLS 1.3 (`static_iv XOR seq_u64`
/// بترتيب Big-Endian على البايتات الثمانية الأخيرة) لمنع تصادم الـ `Nonce` حتى `2^64` رسالة.
pub fn derive_nonce(static_iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *static_iv;
    for (dst, src) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *dst ^= src;
    }
    nonce
}

/// مولّد `Nonce` حتمي رتيب (`IV ^ seq_u64`) يرفض الالتفاف عند استنفاد `u64::MAX`.
///
/// لا يطبّق `Clone` عمدًا؛ لأن نسخ `(static_iv, next_seq)` يسمح بإصدار نفس الـ `Nonce`
/// مرتين تحت نفس المفتاح، وهو ما يكسر سرية ومصادقة `AES-256-GCM`.
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::NonceSequence;
///
/// let nonces = NonceSequence::new([0x07u8; 12]);
/// // ❌ خطأ ترجمة E0599: `NonceSequence` لا يطبّق `Clone` لمنع تكرار الـ Nonce
/// let _dup = nonces.clone();
/// ```
#[derive(Debug)]
pub struct NonceSequence {
    static_iv: [u8; 12],
    next_seq: Option<u64>,
}

impl NonceSequence {
    /// ينشئ مولّد `Nonce` يبدأ من رقم التسلسل `0` فوق `static_iv` فريد لكل جلسة واتجاه.
    pub fn new(static_iv: [u8; 12]) -> Self {
        Self {
            static_iv,
            next_seq: Some(0),
        }
    }

    /// ينشئ مولّد `Nonce` يبدأ من رقم تسلسل محدد (مفيد لاختبار حدّ `u64::MAX`).
    pub fn starting_at(static_iv: [u8; 12], start_seq: u64) -> Self {
        Self {
            static_iv,
            next_seq: Some(start_seq),
        }
    }

    /// ينتج `(nonce, seq)` التالي بشكل رتيب؛ ويرجع `Err(AeadError::NonceOverflow)` بعد `u64::MAX`.
    pub fn next_nonce(&mut self) -> Result<([u8; 12], u64), AeadError> {
        let seq = self.next_seq.ok_or(AeadError::NonceOverflow)?;
        self.next_seq = seq.checked_add(1);
        Ok((derive_nonce(&self.static_iv, seq), seq))
    }
}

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

    #[test]
    fn deterministic_nonce_sequence_xors_counter_and_rejects_u64_overflow() {
        let iv = [
            0x10, 0x20, 0x30, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0F,
        ];
        let mut seq_gen = NonceSequence::new(iv);

        let (n0, s0) = seq_gen.next_nonce().unwrap();
        let (n1, s1) = seq_gen.next_nonce().unwrap();
        assert_eq!(s0, 0);
        assert_eq!(s1, 1);
        assert_eq!(n0, iv);
        assert_eq!(&n1[0..4], &iv[0..4]);
        assert_eq!(n1[11], 0x0F ^ 0x01);
        assert_ne!(n0, n1);
        assert_eq!(derive_nonce(&iv, 1), n1);

        // عند الوصول إلى u64::MAX يُسمح باستخدامه مرة واحدة ثم يُرفض الالتفاف بـ NonceOverflow
        let mut near_limit = NonceSequence::starting_at(iv, u64::MAX);
        let (n_max, s_max) = near_limit.next_nonce().unwrap();
        assert_eq!(s_max, u64::MAX);
        assert_eq!(n_max, derive_nonce(&iv, u64::MAX));
        assert_eq!(near_limit.next_nonce(), Err(AeadError::NonceOverflow));
    }
}
