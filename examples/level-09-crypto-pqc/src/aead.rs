//! الدرس 9.2: التشفير المصادَق (`AES-256-GCM`)، المقارنة ثابتة الزمن (`subtle`)،
//! وتصفير الأسرار تلقائيًا عند التحرير (`zeroize::ZeroizeOnDrop`).

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
pub use secret_primitives::{CtDigest32, SecretBuffer, SecretKeyBytes};
use std::fmt;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// مفتاح سري بطول 256-bit يُصفَّر تلقائيًا عند الخروج من النطاق ويخفي قيمته في `Debug`
/// ويُقارن بزمن ثابت عبر [`ConstantTimeEq`] فقط (دون `PartialEq` قصير الدائرة).
///
/// ```compile_fail,E0369
/// use level_09_crypto_pqc::aead::SecretKey;
///
/// let a = SecretKey::new([0x11u8; 32]);
/// let b = SecretKey::new([0x11u8; 32]);
/// // ❌ خطأ ترجمة E0369: SecretKey لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
/// let _ = a == b;
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(SecretKeyBytes<32>);

impl SecretKey {
    /// ينشئ مفتاحًا سريًا محميًا بـ `ZeroizeOnDrop`.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(SecretKeyBytes::new(bytes))
    }

    /// ينشئ مفتاحًا سريًا بتهيئة `[0u8; 32]` مباشرة داخل `SecretKey` وملء البايتات في الموضع
    /// دون إنشاء نسخة وسطية غير مصفَّرة على المكدس.
    pub fn from_writer(fill: impl FnOnce(&mut [u8; 32])) -> Self {
        Self(SecretKeyBytes::from_writer(fill))
    }

    /// ينشئ مفتاحًا سريًا بملء البايتات في الموضع عبر دالة قد تفشل؛
    /// وعند الفشل يُصفَّر المفتاح الجزئي تلقائيًا عبر `ZeroizeOnDrop`.
    pub fn try_from_writer<E>(
        fill: impl FnOnce(&mut [u8; 32]) -> Result<(), E>,
    ) -> Result<Self, E> {
        Ok(Self(SecretKeyBytes::try_from_writer(fill)?))
    }

    /// يعير بايتات المفتاح للاستخدام المباشر في بدائيات التشفير دون نسخ غير ضروري.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl ConstantTimeEq for SecretKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// السقف الافتراضي لعدد الرسائل المشفَّرة بمفتاح `AES-256-GCM` واحد قبل وجوب إعادة توليد المفتاح
/// (`2^23` رسالة وفق RFC 9001 §6.6 للحد من احتمالية تصادم وسم المصادقة وتآكل حدود أمان GCM).
pub const DEFAULT_MAX_MESSAGES: u64 = 1 << 23;

/// أخطاء التشفير وفك التشفير المصادَق (AEAD).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AeadError {
    #[error("AES-256-GCM encryption failed")]
    EncryptionFailed,
    #[error("AES-256-GCM authentication failed (tampered ciphertext, AAD, or wrong key)")]
    AuthenticationFailed,
    #[error("AEAD deterministic nonce sequence counter exhausted (u64::MAX)")]
    NonceOverflow,
    #[error("AEAD key usage limit reached; rekeying required before encrypting more messages")]
    RekeyRequired,
}

/// يبني `Nonce` حتميًا بطول 96-bit على طريقة TLS 1.3 (`static_iv XOR seq_u64`
/// بترتيب Big-Endian على البايتات الثمانية الأخيرة) لمنع تصادم الـ `Nonce` حتى `2^64` رسالة.
pub fn derive_nonce(static_iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *static_iv;
    for (dst, src) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
        *dst ^= src;
    }
    nonce
}

/// مولّد `Nonce` حتمي رتيب (`IV ^ seq_u64`) يفرض حدًّا أقصى لعدد الرسائل قبل إعادة توليد المفتاح
/// (`max_messages`، الافتراضي [`DEFAULT_MAX_MESSAGES`] = `2^23` وفق RFC 9001 §6.6)
/// ويرفض الالتفاف عند استنفاد `u64::MAX`.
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
#[derive(ZeroizeOnDrop)]
pub struct NonceSequence {
    static_iv: SecretKeyBytes<12>,
    #[zeroize(skip)]
    next_seq: Option<u64>,
    #[zeroize(skip)]
    emitted: u64,
    #[zeroize(skip)]
    max_messages: u64,
}

impl fmt::Debug for NonceSequence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonceSequence")
            .field("static_iv", &"[REDACTED]")
            .field("next_seq", &self.next_seq)
            .field("emitted", &self.emitted)
            .field("max_messages", &self.max_messages)
            .finish()
    }
}

impl NonceSequence {
    /// ينشئ مولّد `Nonce` يبدأ من رقم التسلسل `0` فوق `static_iv` فريد لكل جلسة واتجاه
    /// مع سقف إعادة توليد المفتاح الافتراضي [`DEFAULT_MAX_MESSAGES`] (`1 << 23`).
    pub fn new(static_iv: [u8; 12]) -> Self {
        Self::with_limit(static_iv, DEFAULT_MAX_MESSAGES)
    }

    /// ينشئ مولّد `Nonce` يبدأ من `0` مع سقف رسائل مخصّص (`max_messages`) يفرض إعادة توليد المفتاح عند بلوغه.
    pub fn with_limit(static_iv: [u8; 12], max_messages: u64) -> Self {
        Self {
            static_iv: SecretKeyBytes::new(static_iv),
            next_seq: Some(0),
            emitted: 0,
            max_messages,
        }
    }

    /// ينشئ مولّد `Nonce` يبدأ من رقم تسلسل محدد (مفيد لاختبار حدّ `u64::MAX`)
    /// مع الإبقاء على سقف [`DEFAULT_MAX_MESSAGES`].
    pub fn starting_at(static_iv: [u8; 12], start_seq: u64) -> Self {
        Self {
            static_iv: SecretKeyBytes::new(static_iv),
            next_seq: Some(start_seq),
            emitted: 0,
            max_messages: DEFAULT_MAX_MESSAGES,
        }
    }

    /// يعيد الحد الأقصى لعدد الرسائل المسموح بتشفيرها قبل وجوب إعادة توليد المفتاح.
    pub fn max_messages(&self) -> u64 {
        self.max_messages
    }

    /// يعيد عدد قيم `Nonce` الصادرة حتى الآن تحت هذا المفتاح.
    pub fn emitted(&self) -> u64 {
        self.emitted
    }

    /// ينتج `(nonce, seq)` التالي بشكل رتيب؛ ويرجع `Err(AeadError::RekeyRequired)` عند بلوغ `max_messages`
    /// أو `Err(AeadError::NonceOverflow)` بعد استنفاد `u64::MAX`.
    pub fn next_nonce(&mut self) -> Result<([u8; 12], u64), AeadError> {
        if self.emitted >= self.max_messages {
            return Err(AeadError::RekeyRequired);
        }
        let seq = self.next_seq.ok_or(AeadError::NonceOverflow)?;
        self.next_seq = seq.checked_add(1);
        self.emitted += 1;
        Ok((derive_nonce(self.static_iv.as_bytes(), seq), seq))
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

/// يفك تشفير نص مشفّر بـ `AES-256-GCM` ويتحقق من وسم المصادقة والـ `AAD`،
/// ويعيد النص الواضح داخل [`SecretBuffer`] (`ZeroizeOnDrop` مع حجب `Debug`).
///
/// **ملاحظة أمنية للمستدعي:**
/// - للمدخلات غير الموثوقة، افحص طول `ciphertext` مقابل سقف صريح (`MAX_PLAINTEXT + 16`)
///   **قبل** استدعاء فك التشفير لمنع تخصيص ذاكرة غير محدود (OOM DoS).
pub fn open_aes_256_gcm(
    key: &SecretKey,
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretBuffer, AeadError> {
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
        .map(SecretBuffer::new)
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
        assert_eq!(format!("{decrypted:?}"), "SecretBuffer([REDACTED])");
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
            open_aes_256_gcm(&key, &nonce, aad, &ciphertext).unwrap_err(),
            AeadError::AuthenticationFailed
        );
        ciphertext[0] ^= 0x01;

        // 2) تغيير البيانات المرتبطة (AAD) يبطل المصادقة
        assert_eq!(
            open_aes_256_gcm(&key, &nonce, b"session-99", &ciphertext).unwrap_err(),
            AeadError::AuthenticationFailed
        );

        // 3) مفتاح خاطئ يبطل المصادقة
        assert_eq!(
            open_aes_256_gcm(&wrong_key, &nonce, aad, &ciphertext).unwrap_err(),
            AeadError::AuthenticationFailed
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
        let same_key = SecretKey::new([0xDEu8; 32]);
        let diff_key = SecretKey::new([0xDFu8; 32]);
        assert!(bool::from(key.ct_eq(&same_key)));
        assert!(!bool::from(key.ct_eq(&diff_key)));

        let rendered = format!("{key:?}");
        assert_eq!(rendered, "SecretKey([REDACTED])");
        assert!(!rendered.contains("222"));
        assert!(!rendered.contains("DE"));

        key.zeroize();
        assert_eq!(key.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn secret_buffer_and_secret_key_implement_zeroize_on_drop_and_redact_debug() {
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<SecretKey>();
        assert_zeroize_on_drop::<SecretKeyBytes<32>>();
        assert_zeroize_on_drop::<SecretBuffer>();
        assert_zeroize_on_drop::<NonceSequence>();

        let buf = SecretBuffer::new(b"sensitive-aead-plaintext".to_vec());
        let rendered = format!("{buf:?}");
        assert_eq!(rendered, "SecretBuffer([REDACTED])");
        assert!(!rendered.contains("sensitive-aead-plaintext"));
    }

    #[test]
    fn nonce_sequence_implements_zeroize_on_drop_and_redacts_static_iv_in_debug() {
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<NonceSequence>();

        let iv = [
            0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
        ];
        let mut seq = NonceSequence::with_limit(iv, 16);
        let _ = seq.next_nonce().unwrap();

        let rendered = format!("{seq:?}");
        assert!(rendered.contains("NonceSequence"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("emitted: 1"));
        assert!(rendered.contains("max_messages: 16"));
        for byte in iv {
            assert!(
                !rendered.contains(&byte.to_string()),
                "Debug output leaked static_iv byte {byte}: {rendered}"
            );
        }
    }

    #[test]
    fn secret_key_in_place_constructors_populate_and_propagate_errors() {
        let key = SecretKey::from_writer(|out| out.copy_from_slice(&[0x5Au8; 32]));
        assert_eq!(key.as_bytes(), &[0x5Au8; 32]);

        let ok_key: Result<SecretKey, &str> = SecretKey::try_from_writer(|out| {
            out.fill(0xA5);
            Ok(())
        });
        assert_eq!(ok_key.unwrap().as_bytes(), &[0xA5u8; 32]);

        let err_key: Result<SecretKey, &str> = SecretKey::try_from_writer(|out| {
            out[0] = 0xFF;
            Err("kdf failed")
        });
        assert_eq!(err_key.unwrap_err(), "kdf failed");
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

    #[test]
    fn nonce_sequence_enforces_rekeying_limit() {
        let iv = [0xAAu8; 12];

        // السقف الافتراضي مطابق لـ RFC 9001 §6.6 (2^23 رسالة)
        let default_seq = NonceSequence::new(iv);
        assert_eq!(default_seq.max_messages(), DEFAULT_MAX_MESSAGES);
        assert_eq!(default_seq.max_messages(), 1 << 23);
        assert_eq!(default_seq.emitted(), 0);

        // فرض سقف مخصّص عبر with_limit
        let mut limited = NonceSequence::with_limit(iv, 3);
        assert_eq!(limited.next_nonce().unwrap().1, 0);
        assert_eq!(limited.next_nonce().unwrap().1, 1);
        assert_eq!(limited.next_nonce().unwrap().1, 2);
        assert_eq!(limited.emitted(), 3);
        assert_eq!(limited.next_nonce(), Err(AeadError::RekeyRequired));
        assert_eq!(limited.next_nonce(), Err(AeadError::RekeyRequired));

        // سقف صفري يرفض التشفير فورًا ويطلب إعادة توليد المفتاح
        let mut zero_limit = NonceSequence::with_limit(iv, 0);
        assert_eq!(zero_limit.next_nonce(), Err(AeadError::RekeyRequired));
    }
}
