//! الدرس 9.2: بدائيات التشفير المصادَق (`SecretKey`، [`AeadError`]، [`NonceSequence`]،
//! واشتقاق `Nonce` الحتمي والمقارنة ثابتة الزمن).

use std::fmt;
use std::num::NonZeroU64;

pub use secret_primitives::{
    AesGcmInboundNonce, AesGcmNonceCounter, AesGcmNonceDomain, AesGcmOutboundNonce, CtDigest32,
    DomainSecretKey, InboundNonce, NonceDomain, OutboundNonce, SecretBuffer, SecretKeyBytes,
    SecretKeyDomain, constant_time_eq,
};
use zeroize::ZeroizeOnDrop;

/// طول وسم مصادقة `AES-256-GCM` بالبايتات (128-bit = 16 بايت).
pub const AES_GCM_TAG_LEN: usize = 16;

mod sealed_aead_key {
    use super::SecretKeyDomain;

    pub struct AeadSecretKeyDomain(());

    impl SecretKeyDomain for AeadSecretKeyDomain {
        const KEY_DEBUG_NAME: &'static str = "SecretKey";
    }
}

/// مفتاح سري بطول 256-bit يُصفَّر تلقائيًا عند الخروج من النطاق ويخفي قيمته في `Debug`
/// ويُقارن بزمن ثابت عبر [`subtle::ConstantTimeEq`] فقط (دون `PartialEq` قصير الدائرة).
///
/// ```compile_fail,E0369
/// use level_09_crypto_pqc::aead::SecretKey;
///
/// let first_key = SecretKey::new([0x11u8; 32]);
/// let second_key = SecretKey::new([0x11u8; 32]);
/// // ❌ خطأ ترجمة E0369: SecretKey لا يطبّق PartialEq لمنع المقارنة قصيرة الدائرة
/// let _ = first_key == second_key;
/// ```
pub type SecretKey = DomainSecretKey<32, sealed_aead_key::AeadSecretKeyDomain>;

/// السقف الافتراضي لعدد الرسائل المشفَّرة بمفتاح `AES-256-GCM` واحد قبل وجوب إعادة توليد المفتاح
/// (`2^23` رسالة وفق RFC 9001 §6.6 للحد من احتمالية تصادم وسم المصادقة وتآكل حدود أمان GCM).
pub const DEFAULT_MAX_MESSAGES: u64 = 1 << 23;

pub(super) const DEFAULT_MAX_MESSAGES_NONZERO: NonZeroU64 =
    NonZeroU64::new(DEFAULT_MAX_MESSAGES).unwrap();

/// أخطاء التشفير وفك التشفير المصادَق (AEAD).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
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
/// بترتيب Big-Endian على البايتات الثمانية الأخيرة) لمنع تصادم قيم `Nonce` حتى `2^64` رسالة.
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
/// لا يطبّق `Clone` عمدًا؛ لأن نسخ `(static_iv, next_seq)` يسمح بإصدار قيمة `Nonce` نفسها
/// مرتين تحت نفس المفتاح، وهو ما يكسر سرية ومصادقة `AES-256-GCM`.
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{NonceSequence, SecretKeyBytes};
///
/// let nonces = NonceSequence::new(SecretKeyBytes::new([0x07u8; 12]));
/// // ❌ خطأ ترجمة E0599: `NonceSequence` لا يطبّق `Clone` لمنع تكرار قيمة `Nonce`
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
