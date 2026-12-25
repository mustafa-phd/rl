//! الدرس 9.2: بدائيات التشفير المصادَق (`SecretKey`، [`AeadError`]، [`NonceSequence`]،
//! واشتقاق `Nonce` الحتمي والمقارنة ثابتة الزمن).

use std::fmt;
use std::num::NonZeroU64;

pub use secret_primitives::{
    AesGcmInboundNonce, AesGcmNonceCounter, AesGcmNonceDomain, AesGcmOutboundNonce, CtDigest32,
    InboundNonce, NonceDomain, OutboundNonce, SecretBuffer, SecretKeyBytes, constant_time_eq,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// طول وسم مصادقة `AES-256-GCM` بالبايتات (128-bit = 16 بايت).
pub const AES_GCM_TAG_LEN: usize = 16;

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

    /// يعير الغلاف الداخلي [`SecretKeyBytes<32>`] لتمريره إلى واجهات اشتقاق المفاتيح المحصَّنة دون نسخ.
    pub const fn as_secret_bytes(&self) -> &SecretKeyBytes<32> {
        &self.0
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

pub(super) const DEFAULT_MAX_MESSAGES_NONZERO: NonZeroU64 =
    NonZeroU64::new(DEFAULT_MAX_MESSAGES).unwrap();

/// أخطاء التشفير وفك التشفير المصادَق (AEAD).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AeadError {
    #[error("AES-256-GCM encryption failed")]
    EncryptionFailed,
    #[error("AES-256-GCM authentication failed (tampered ciphertext, AAD, or wrong key)")]
    AuthenticationFailed,
    #[error(
        "ciphertext length ({ciphertext_len}) is shorter than minimum AES-GCM tag length ({min_ciphertext_len})"
    )]
    CiphertextTooShort {
        ciphertext_len: usize,
        min_ciphertext_len: usize,
    },
    #[error("ciphertext length ({ciphertext_len}) exceeds maximum allowed ({max_ciphertext_len})")]
    CiphertextTooLarge {
        ciphertext_len: usize,
        max_ciphertext_len: usize,
    },
    #[error("AEAD deterministic nonce sequence counter exhausted (u64::MAX)")]
    NonceOverflow,
    #[error("AEAD key usage limit reached; rekeying required before encrypting more messages")]
    RekeyRequired,
    #[error("AEAD frame sequence number rejected by anti-replay window")]
    ReplayDetected,
    #[error("HKDF-SHA256 directional session key derivation failed")]
    KeyDerivationFailed,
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

/// يشتق قيمة `InboundNonce` حتمية بطول 96-bit لفك تشفير إطار وارد برقم تسلسل `seq`.
pub fn derive_inbound_nonce(static_iv: &[u8; 12], seq: u64) -> InboundNonce<AesGcmNonceDomain> {
    InboundNonce::from_bytes(derive_nonce(static_iv, seq))
}

/// مولّد `Nonce` حتمي رتيب (`IV ^ seq_u64`) يفرض حدًّا أقصى لعدد الرسائل قبل إعادة توليد المفتاح
/// (`max_messages`، الافتراضي [`DEFAULT_MAX_MESSAGES`] = `2^23` وفق RFC 9001 §6.6)
/// ويرفض الالتفاف عند استنفاد `u64::MAX`.
///
/// لا يطبّق `Clone` عمدًا؛ لأن نسخ `(static_iv, next_seq)` يسمح بإصدار نفس الـ `Nonce`
/// مرتين تحت نفس المفتاح، وهو ما يكسر سرية ومصادقة `AES-256-GCM`.
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{NonceSequence, SecretKeyBytes};
///
/// let nonces = NonceSequence::new(SecretKeyBytes::new([0x07u8; 12]));
/// // ❌ خطأ ترجمة E0599: `NonceSequence` لا يطبّق `Clone` لمنع تكرار الـ Nonce
/// let _dup = nonces.clone();
/// ```
#[derive(ZeroizeOnDrop)]
pub struct NonceSequence {
    counter: AesGcmNonceCounter,
    #[zeroize(skip)]
    emitted: u64,
    #[zeroize(skip)]
    max_messages: u64,
}

impl fmt::Debug for NonceSequence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonceSequence")
            .field("static_iv", &"[REDACTED]")
            .field("next_seq", &self.counter.next_seq())
            .field("emitted", &self.emitted)
            .field("max_messages", &self.max_messages)
            .finish()
    }
}

impl NonceSequence {
    /// ينشئ مولّد `Nonce` يبدأ من رقم التسلسل `0` فوق `static_iv` محمي بـ [`SecretKeyBytes<12>`]
    /// مع سقف إعادة توليد المفتاح الافتراضي [`DEFAULT_MAX_MESSAGES`] (`1 << 23`).
    pub fn new(static_iv: SecretKeyBytes<12>) -> Self {
        Self::with_limit(static_iv, DEFAULT_MAX_MESSAGES)
    }

    /// ينشئ مولّد `Nonce` يبدأ من `0` فوق `static_iv` محمي بـ [`SecretKeyBytes<12>`]
    /// مع سقف رسائل مخصّص (`max_messages`) يفرض إعادة توليد المفتاح عند بلوغه.
    pub fn with_limit(static_iv: SecretKeyBytes<12>, max_messages: u64) -> Self {
        Self {
            counter: AesGcmNonceCounter::new(*static_iv.as_bytes()),
            emitted: 0,
            max_messages,
        }
    }

    /// ينشئ مولّد `Nonce` يبدأ من رقم تسلسل محدد (مفيد لاختبار حدّ `u64::MAX`)
    /// مع الإبقاء على سقف [`DEFAULT_MAX_MESSAGES`]. محجوب في بناء الإنتاج الافتراضي.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn starting_at(static_iv: SecretKeyBytes<12>, start_seq: u64) -> Self {
        Self {
            counter: AesGcmNonceCounter::starting_at(*static_iv.as_bytes(), start_seq),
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

    /// يعيد رقم التسلسل القادم الذي سيُصدر عند الاستدعاء التالي (أو `None` عند استنفاد `u64::MAX`).
    pub fn next_seq(&self) -> Option<u64> {
        self.counter.next_seq()
    }

    /// ينتج `(nonce, seq)` التالي كقيمة صادرة أفينية أحادية الاستخدام ([`AesGcmOutboundNonce`])؛
    /// ويرجع `Err(AeadError::RekeyRequired)` عند بلوغ `max_messages`
    /// أو `Err(AeadError::NonceOverflow)` بعد استنفاد `u64::MAX`.
    pub fn next_nonce(&mut self) -> Result<(AesGcmOutboundNonce, u64), AeadError> {
        if self.emitted >= self.max_messages {
            return Err(AeadError::RekeyRequired);
        }
        let (nonce, seq) = self.counter.next_nonce().ok_or(AeadError::NonceOverflow)?;
        self.emitted += 1;
        Ok((nonce, seq))
    }
}

#[cfg(test)]
#[path = "primitives_tests.rs"]
mod tests;
