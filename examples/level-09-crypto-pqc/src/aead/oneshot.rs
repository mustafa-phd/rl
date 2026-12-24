//! الدرس 9.2: دوال التشفير وفك التشفير أحادية اللقطة (`seal_aes_256_gcm` و`open_aes_256_gcm`)
//! باستخدام `AES-256-GCM` وقيم `Nonce` أفينية أحادية الاستخدام.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};

use super::primitives::{
    AES_GCM_TAG_LEN, AeadError, AesGcmInboundNonce, AesGcmOutboundNonce, SecretBuffer, SecretKey,
};
#[cfg(doc)]
use super::session::{AeadOpener, AeadSealer, derive_directional_channels};

/// يشفّر رسالة ويصادق عليها مع بيانات مرتبطة (`AAD`) باستخدام `AES-256-GCM`.
///
/// **قاعدة أمنية:** للجلسات المتدفقة استخدم [`derive_directional_channels`] لإنتاج [`AeadSealer`]
/// و[`AeadOpener`] بمفاتيح اتجاهية مستقلة.
/// تستهلك هذه الدالة [`AesGcmOutboundNonce`] بالملكية (`move`) لمنع إعادة استخدام
/// نفس الـ `nonce` (12 بايت) مرتين تحت نفس المفتاح وقت الترجمة:
///
/// ```compile_fail,E0382
/// use level_09_crypto_pqc::aead::{NonceSequence, SecretKey, SecretKeyBytes, seal_aes_256_gcm};
///
/// let key = SecretKey::new([0x42u8; 32]);
/// let mut seq = NonceSequence::new(SecretKeyBytes::new([0x01u8; 12]));
/// let (nonce, _) = seq.next_nonce().unwrap();
/// let _ct1 = seal_aes_256_gcm(&key, nonce, b"hdr", b"msg-1").unwrap();
/// // ❌ خطأ ترجمة E0382: تم استهلاك AesGcmOutboundNonce بالنقل ولا يمكن إعادة استخدامه
/// let _ct2 = seal_aes_256_gcm(&key, nonce, b"hdr", b"msg-2").unwrap();
/// ```
pub fn seal_aes_256_gcm(
    key: &SecretKey,
    nonce: AesGcmOutboundNonce,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = Aes256Gcm::new(key.as_bytes().into());
    nonce.consume_with(|nonce_bytes| {
        cipher
            .encrypt(
                &Nonce::from(*nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AeadError::EncryptionFailed)
    })
}

/// يفك تشفير نص مشفّر بـ `AES-256-GCM` باستخدام [`AesGcmInboundNonce`] وارد ويتحقق من وسم المصادقة والـ `AAD`،
/// ويعيد النص الواضح داخل [`SecretBuffer`] (`ZeroizeOnDrop` مع حجب `Debug`).
///
/// **ضبط دفاعي مغلق على الفشل (`Fail-Closed`):**
/// يتحقق تلقائيًا من أن `AES_GCM_TAG_LEN <= ciphertext.len() <= max_plaintext.saturating_add(AES_GCM_TAG_LEN)`
/// **قبل** استدعاء `Aes256Gcm::decrypt` لرفض النصوص المبتورة ومنع تخصيص ذاكرة غير محدود (`OOM DoS`).
pub fn open_aes_256_gcm(
    key: &SecretKey,
    nonce: &AesGcmInboundNonce,
    aad: &[u8],
    ciphertext: &[u8],
    max_plaintext: usize,
) -> Result<SecretBuffer, AeadError> {
    if ciphertext.len() < AES_GCM_TAG_LEN {
        return Err(AeadError::CiphertextTooShort {
            ciphertext_len: ciphertext.len(),
            min_ciphertext_len: AES_GCM_TAG_LEN,
        });
    }
    let max_ciphertext_len = max_plaintext.saturating_add(AES_GCM_TAG_LEN);
    if ciphertext.len() > max_ciphertext_len {
        return Err(AeadError::CiphertextTooLarge {
            ciphertext_len: ciphertext.len(),
            max_ciphertext_len,
        });
    }
    let cipher = Aes256Gcm::new(key.as_bytes().into());
    cipher
        .decrypt(
            &Nonce::from(*nonce.as_bytes()),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(SecretBuffer::new)
        .map_err(|_| AeadError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_256_gcm_roundtrip_succeeds() {
        let key = SecretKey::new([0x42u8; 32]);
        let nonce_bytes = [0x01u8; 12];
        let inbound_nonce = AesGcmInboundNonce::from_bytes(nonce_bytes);
        let aad = b"frame-hdr-v1";
        let plaintext = b"confidential telemetry payload";

        let ciphertext = seal_aes_256_gcm(
            &key,
            AesGcmOutboundNonce::from_bytes(nonce_bytes),
            aad,
            plaintext,
        )
        .unwrap();
        assert_ne!(ciphertext.as_slice(), plaintext);
        assert_eq!(ciphertext.len(), plaintext.len() + 16); // + 16-byte GCM tag

        let decrypted =
            open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext, plaintext.len()).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);
        assert_eq!(format!("{decrypted:?}"), "SecretBuffer([REDACTED])");
    }

    #[test]
    fn aes_256_gcm_rejects_tampered_ciphertext_aad_and_wrong_key() {
        let key = SecretKey::new([0x42u8; 32]);
        let wrong_key = SecretKey::new([0x43u8; 32]);
        let nonce_bytes = [0x09u8; 12];
        let inbound_nonce = AesGcmInboundNonce::from_bytes(nonce_bytes);
        let aad = b"session-42";

        let mut ciphertext = seal_aes_256_gcm(
            &key,
            AesGcmOutboundNonce::from_bytes(nonce_bytes),
            aad,
            b"transfer=100",
        )
        .unwrap();

        // 1) تغيير بت واحد في النص المشفّر يبطل المصادقة فورًا
        ciphertext[0] ^= 0x01;
        assert_eq!(
            open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext, 64).unwrap_err(),
            AeadError::AuthenticationFailed
        );
        ciphertext[0] ^= 0x01;

        // 2) تغيير البيانات المرتبطة (AAD) يبطل المصادقة
        assert_eq!(
            open_aes_256_gcm(&key, &inbound_nonce, b"session-99", &ciphertext, 64).unwrap_err(),
            AeadError::AuthenticationFailed
        );

        // 3) مفتاح خاطئ يبطل المصادقة
        assert_eq!(
            open_aes_256_gcm(&wrong_key, &inbound_nonce, aad, &ciphertext, 64).unwrap_err(),
            AeadError::AuthenticationFailed
        );
    }

    #[test]
    fn aes_256_gcm_rejects_truncated_and_oversized_ciphertext_before_decrypt() {
        let key = SecretKey::new([0x42u8; 32]);
        let nonce_bytes = [0x0Au8; 12];
        let inbound_nonce = AesGcmInboundNonce::from_bytes(nonce_bytes);
        let aad = b"bounds-check";
        let plaintext = [0xABu8; 32];

        let ciphertext = seal_aes_256_gcm(
            &key,
            AesGcmOutboundNonce::from_bytes(nonce_bytes),
            aad,
            &plaintext,
        )
        .unwrap();
        assert_eq!(ciphertext.len(), 48);

        for bad_len in [0usize, 15] {
            assert_eq!(
                open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext[..bad_len], 64)
                    .unwrap_err(),
                AeadError::CiphertextTooShort {
                    ciphertext_len: bad_len,
                    min_ciphertext_len: AES_GCM_TAG_LEN,
                }
            );
        }

        assert_eq!(
            open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext, 31).unwrap_err(),
            AeadError::CiphertextTooLarge {
                ciphertext_len: 48,
                max_ciphertext_len: 47,
            }
        );

        // max_plaintext = usize::MAX يتشبع بأمان دون فيضان
        let opened = open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext, usize::MAX).unwrap();
        assert_eq!(opened.as_slice(), &plaintext);
    }
}
