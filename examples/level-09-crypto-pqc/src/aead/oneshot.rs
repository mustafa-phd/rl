//! الدرس 9.2: دوال التشفير وفك التشفير أحادية اللقطة (`seal_aes_256_gcm` و`open_aes_256_gcm`)
//! ونظيرتاها الموضعيتان عديمتا التخصيص (`seal_aes_256_gcm_in_place` و`open_aes_256_gcm_in_place`)
//! ومخزن المكدس المُصفَّر ([`SecretStackBuf`]) باستخدام `AES-256-GCM` وقيم `Nonce` أفينية أحادية الاستخدام.

use std::fmt;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, AeadInOut, Buffer, KeyInit, Payload},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::primitives::{
    AES_GCM_TAG_LEN, AeadError, AesGcmInboundNonce, AesGcmOutboundNonce, SecretBuffer, SecretKey,
};
#[cfg(doc)]
use super::session::{AeadOpener, AeadSealer, derive_directional_channels};

/// مخزن أسرار ثابت السعة على المكدس بطول `N` بايت يطبّق [`aes_gcm::aead::Buffer`]
/// لدعم التشفير وفك التشفير الموضعيين (`In-Place`) بصفر تخصيص على الكومة (`AllocDelta::ZERO`).
///
/// **الضمانات الأمنية:**
/// - يُصفَّر تلقائيًا عند الخروج من النطاق عبر [`ZeroizeOnDrop`] وعند التقصير عبر [`Buffer::truncate`].
/// - يحجب بايتاته في [`fmt::Debug`] (`[REDACTED]`) لمنع التسرب إلى السجلات.
/// - لا يطبّق `Clone` أو `Copy` أو `PartialEq` أو `Eq` لمنع النسخ غير المُصفَّرة والمقارنة قصيرة الدائرة:
///
/// ```compile_fail,E0369
/// use level_09_crypto_pqc::aead::SecretStackBuf;
///
/// let a = SecretStackBuf::<48>::new();
/// let b = SecretStackBuf::<48>::new();
/// // ❌ خطأ ترجمة E0369: SecretStackBuf لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
/// let _ = a == b;
/// ```
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::SecretStackBuf;
///
/// let a = SecretStackBuf::<48>::new();
/// // ❌ خطأ ترجمة E0599: SecretStackBuf لا يطبّق Clone لمنع نسخ الأسرار على المكدس
/// let _ = a.clone();
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretStackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> SecretStackBuf<N> {
    /// ينشئ مخزن أسرار فارغًا على المكدس بسعة ثابتة `N` بايت.
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    /// يعيد عدد البايتات النشطة حاليًا داخل المخزن.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// يعيد `true` عندما يكون المخزن فارغًا.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// يعيد السعة القصوى الثابتة `N` بالبايتات.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// يعيد شريحة غير قابلة للتعديل للبايتات النشطة.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// يعيد شريحة قابلة للتعديل للبايتات النشطة.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }

    /// يصفّر جميع البايتات النشطة ويعيد الطول إلى الصفر لإعادة الاستخدام الآمن.
    pub fn clear(&mut self) {
        self.buf[..self.len].zeroize();
        self.len = 0;
    }

    /// يلحق شريحة بايتات بنهاية المخزن، أو يعيد خطأ إذا تجاوز الطول السعة الثابتة `N`.
    pub fn try_extend_from_slice(&mut self, other: &[u8]) -> Result<(), AeadError> {
        let end = self
            .len
            .checked_add(other.len())
            .ok_or(AeadError::EncryptionFailed)?;
        if end > N {
            return Err(AeadError::EncryptionFailed);
        }
        self.buf[self.len..end].copy_from_slice(other);
        self.len = end;
        Ok(())
    }
}

impl<const N: usize> Default for SecretStackBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for SecretStackBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretStackBuf")
            .field("len", &self.len)
            .field("capacity", &N)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl<const N: usize> AsRef<[u8]> for SecretStackBuf<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<const N: usize> AsMut<[u8]> for SecretStackBuf<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_bytes()
    }
}

impl<const N: usize> Buffer for SecretStackBuf<N> {
    fn extend_from_slice(&mut self, other: &[u8]) -> aes_gcm::aead::Result<()> {
        let Some(end) = self.len.checked_add(other.len()) else {
            return Err(aes_gcm::aead::Error);
        };
        if end > N {
            return Err(aes_gcm::aead::Error);
        }
        self.buf[self.len..end].copy_from_slice(other);
        self.len = end;
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        if len < self.len {
            self.buf[len..self.len].zeroize();
            self.len = len;
        }
    }
}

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

/// يشفّر البيانات في الموضع داخل مخزن حُجز في نهايته مسبقًا [`AES_GCM_TAG_LEN`] بايت للوسم،
/// ويصفّر المخزن ويقصّره إلى الصفر (إغلاق على الفشل `Fail-Closed`) عند أي فشل تشفير بعد التعديل.
pub(super) fn encrypt_in_place_reserved(
    cipher: &Aes256Gcm,
    nonce: AesGcmOutboundNonce,
    aad: &[u8],
    plaintext_len: usize,
    buffer: &mut impl Buffer,
) -> Result<(), AeadError> {
    nonce.consume_with(|nonce_bytes| {
        let (msg, tag_dst) = buffer.as_mut().split_at_mut(plaintext_len);
        match cipher.encrypt_inout_detached(&Nonce::from(*nonce_bytes), aad, msg.into()) {
            Ok(tag) => {
                tag_dst.copy_from_slice(tag.as_slice());
                Ok(())
            }
            Err(_) => {
                buffer.as_mut().zeroize();
                buffer.truncate(0);
                Err(AeadError::EncryptionFailed)
            }
        }
    })
}

/// يشفّر رسالة ويصادق عليها في الموضع (`In-Place`) داخل أي مخزن يطبّق [`aes_gcm::aead::Buffer`]
/// (مثل [`SecretStackBuf`] على المكدس) بصفر تخصيص على الكومة (`AllocDelta::ZERO`).
///
/// تستهلك هذه الدالة [`AesGcmOutboundNonce`] بالملكية (`move`) لمنع إعادة استخدام نفس الـ `nonce`
/// وقت الترجمة، وتلحق وسم المصادقة (`16` بايت) بنهاية المخزن:
///
/// ```compile_fail,E0382
/// use level_09_crypto_pqc::aead::{
///     NonceSequence, SecretKey, SecretKeyBytes, SecretStackBuf, seal_aes_256_gcm_in_place,
/// };
///
/// let key = SecretKey::new([0x42u8; 32]);
/// let mut seq = NonceSequence::new(SecretKeyBytes::new([0x01u8; 12]));
/// let (nonce, _) = seq.next_nonce().unwrap();
/// let mut buf = SecretStackBuf::<64>::new();
/// buf.try_extend_from_slice(b"msg-1").unwrap();
/// seal_aes_256_gcm_in_place(&key, nonce, b"hdr", &mut buf).unwrap();
/// // ❌ خطأ ترجمة E0382: تم استهلاك AesGcmOutboundNonce بالنقل ولا يمكن إعادة استخدامه
/// seal_aes_256_gcm_in_place(&key, nonce, b"hdr", &mut buf).unwrap();
/// ```
///
/// ```
/// use level_09_crypto_pqc::aead::{
///     AES_GCM_TAG_LEN, NonceSequence, SecretKey, SecretKeyBytes, SecretStackBuf,
///     derive_inbound_nonce, open_aes_256_gcm_in_place, seal_aes_256_gcm_in_place,
/// };
///
/// let key = SecretKey::new([0x42u8; 32]);
/// let iv = [0x01u8; 12];
/// let mut seq = NonceSequence::new(SecretKeyBytes::new(iv));
/// let (out_nonce, frame_seq) = seq.next_nonce().unwrap();
///
/// let mut buf = SecretStackBuf::<{ 32 + AES_GCM_TAG_LEN }>::new();
/// buf.try_extend_from_slice(b"stack-only-dek-material").unwrap();
/// seal_aes_256_gcm_in_place(&key, out_nonce, b"aad", &mut buf).unwrap();
/// assert_eq!(buf.len(), b"stack-only-dek-material".len() + AES_GCM_TAG_LEN);
///
/// let in_nonce = derive_inbound_nonce(&iv, frame_seq);
/// open_aes_256_gcm_in_place(&key, &in_nonce, b"aad", &mut buf).unwrap();
/// assert_eq!(buf.as_bytes(), b"stack-only-dek-material");
/// ```
pub fn seal_aes_256_gcm_in_place(
    key: &SecretKey,
    nonce: AesGcmOutboundNonce,
    aad: &[u8],
    buffer: &mut impl Buffer,
) -> Result<(), AeadError> {
    let plaintext_len = buffer.len();
    buffer
        .extend_from_slice(&[0u8; AES_GCM_TAG_LEN])
        .map_err(|_| AeadError::EncryptionFailed)?;
    let cipher = Aes256Gcm::new(key.as_bytes().into());
    encrypt_in_place_reserved(&cipher, nonce, aad, plaintext_len, buffer)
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

/// يفك تشفير نص مشفّر بـ `AES-256-GCM` في الموضع (`In-Place`) داخل أي مخزن يطبّق [`aes_gcm::aead::Buffer`]
/// (مثل [`SecretStackBuf`]) بصفر تخصيص على الكومة، ويزيل وسم المصادقة (`16` بايت) عند النجاح.
///
/// **ضبط دفاعي مغلق على الفشل (`Fail-Closed`):**
/// يرفض أي مخزن أقصر من [`AES_GCM_TAG_LEN`] فورًا بخطأ [`AeadError::CiphertextTooShort`] قبل
/// استدعاء فك التشفير، وعند فشل المصادقة يعيد [`AeadError::AuthenticationFailed`].
pub fn open_aes_256_gcm_in_place(
    key: &SecretKey,
    nonce: &AesGcmInboundNonce,
    aad: &[u8],
    buffer: &mut impl Buffer,
) -> Result<(), AeadError> {
    if buffer.len() < AES_GCM_TAG_LEN {
        return Err(AeadError::CiphertextTooShort {
            ciphertext_len: buffer.len(),
            min_ciphertext_len: AES_GCM_TAG_LEN,
        });
    }
    let cipher = Aes256Gcm::new(key.as_bytes().into());
    cipher
        .decrypt_in_place(&Nonce::from(*nonce.as_bytes()), aad, buffer)
        .map_err(|_| AeadError::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::{NonceSequence, SecretKeyBytes, derive_inbound_nonce};

    #[test]
    fn oneshot_in_place_roundtrip_matches_allocating_api() {
        let key = SecretKey::new([0x5Au8; 32]);
        let iv = [0x3Cu8; 12];
        let aad = b"oneshot-in-place-aad";
        let plaintext = [0xA5u8; 32];

        let mut seq_a = NonceSequence::new(SecretKeyBytes::new(iv));
        let (nonce_a, s_a) = seq_a.next_nonce().unwrap();
        let ct_vec = seal_aes_256_gcm(&key, nonce_a, aad, &plaintext).unwrap();

        let mut seq_b = NonceSequence::new(SecretKeyBytes::new(iv));
        let (nonce_b, s_b) = seq_b.next_nonce().unwrap();
        assert_eq!(s_a, s_b);

        let mut stack_buf = SecretStackBuf::<{ 32 + AES_GCM_TAG_LEN }>::new();
        stack_buf.try_extend_from_slice(&plaintext).unwrap();
        seal_aes_256_gcm_in_place(&key, nonce_b, aad, &mut stack_buf).unwrap();
        assert_eq!(stack_buf.as_bytes(), ct_vec.as_slice());

        let inbound = derive_inbound_nonce(&iv, s_b);
        open_aes_256_gcm_in_place(&key, &inbound, aad, &mut stack_buf).unwrap();
        assert_eq!(stack_buf.as_bytes(), plaintext.as_slice());
    }

    #[test]
    fn oneshot_in_place_rejects_short_tampered_and_undersized_buffers() {
        let key = SecretKey::new([0x11u8; 32]);
        let iv = [0x22u8; 12];
        let mut seq = NonceSequence::new(SecretKeyBytes::new(iv));

        // 1) مخزن أصغر من أن يستوعب النص الواضح + وسم 16 بايت يُرفض قبل تعديل أي بايت
        let (nonce0, _) = seq.next_nonce().unwrap();
        let original = [0x77u8; 10];
        let mut tiny = SecretStackBuf::<20>::new();
        tiny.try_extend_from_slice(&original).unwrap();
        assert_eq!(
            seal_aes_256_gcm_in_place(&key, nonce0, b"aad", &mut tiny),
            Err(AeadError::EncryptionFailed)
        );
        assert_eq!(tiny.len(), original.len());
        assert_eq!(tiny.as_bytes(), &original);
        assert!(tiny.buf[original.len()..].iter().all(|&b| b == 0));

        // 2) مخزن أقصر من AES_GCM_TAG_LEN يُرفض مغلقًا على الفشل قبل فك التشفير
        let inbound = derive_inbound_nonce(&iv, 0);
        let mut short = SecretStackBuf::<32>::new();
        short
            .try_extend_from_slice(&[0xABu8; AES_GCM_TAG_LEN - 1])
            .unwrap();
        assert_eq!(
            open_aes_256_gcm_in_place(&key, &inbound, b"aad", &mut short),
            Err(AeadError::CiphertextTooShort {
                ciphertext_len: AES_GCM_TAG_LEN - 1,
                min_ciphertext_len: AES_GCM_TAG_LEN,
            })
        );

        // 3) العبث بالوسم أو AAD يُرفض بـ AuthenticationFailed
        let (nonce1, s1) = seq.next_nonce().unwrap();
        let mut buf = SecretStackBuf::<48>::new();
        buf.try_extend_from_slice(b"secret-dek-bytes").unwrap();
        seal_aes_256_gcm_in_place(&key, nonce1, b"aad", &mut buf).unwrap();
        let inbound1 = derive_inbound_nonce(&iv, s1);
        assert_eq!(
            open_aes_256_gcm_in_place(&key, &inbound1, b"wrong-aad", &mut buf),
            Err(AeadError::AuthenticationFailed)
        );
        let last = buf.len() - 1;
        buf.as_mut_bytes()[last] ^= 0x01;
        assert_eq!(
            open_aes_256_gcm_in_place(&key, &inbound1, b"aad", &mut buf),
            Err(AeadError::AuthenticationFailed)
        );
    }

    #[test]
    fn secret_stack_buf_redacts_debug_and_zeroizes_on_truncate_and_clear() {
        let mut buf = SecretStackBuf::<32>::new();
        buf.try_extend_from_slice(b"TOP_SECRET_KEY!!").unwrap();
        let dbg = format!("{buf:?}");
        assert!(dbg.contains("[REDACTED]"), "Debug must redact bytes: {dbg}");
        assert!(!dbg.contains("TOP_SECRET"), "Debug leaked secret: {dbg}");

        buf.truncate(4);
        assert_eq!(buf.len(), 4);
        assert!(buf.buf[4..].iter().all(|&b| b == 0));

        buf.clear();
        assert!(buf.is_empty());
        assert!(buf.buf.iter().all(|&b| b == 0));
    }
}
