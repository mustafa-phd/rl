//! الدرس 9.2: التشفير المصادَق (`AES-256-GCM`)، المقارنة ثابتة الزمن (`subtle`)،
//! وتصفير الأسرار تلقائيًا عند التحرير (`zeroize::ZeroizeOnDrop`).

use crate::hkdf::Prk;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, AeadInOut, Buffer, KeyInit, Payload},
};
pub use secret_primitives::{
    AesGcmInboundNonce, AesGcmNonceCounter, AesGcmNonceDomain, AesGcmOutboundNonce, CtDigest32,
    InboundNonce, NonceDomain, OutboundNonce, SecretBuffer, SecretKeyBytes,
};
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

const DEFAULT_MAX_MESSAGES_NONZERO: NonZeroU64 = NonZeroU64::new(DEFAULT_MAX_MESSAGES).unwrap();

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

/// دور الطرف في القناة الثنائية الاتجاه لاشتقاق مفاتيح إرسال واستقبال مستقلة عبر `HKDF-SHA256`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    /// الطرف المبادر بالاتصال (يرسل بمفتاح `i2r` ويستقبل بمفتاح `r2i`).
    Initiator,
    /// الطرف المستجيب للاتصال (يرسل بمفتاح `r2i` ويستقبل بمفتاح `i2r`).
    Responder,
}

const DIRECTIONAL_HKDF_SALT: &[u8] = b"rl-aead-directional-v1";
const LABEL_I2R_KEY: &[u8] = b"rl-aead-i2r-key-v1";
const LABEL_I2R_IV: &[u8] = b"rl-aead-i2r-iv-v1";
const LABEL_R2I_KEY: &[u8] = b"rl-aead-r2i-key-v1";
const LABEL_R2I_IV: &[u8] = b"rl-aead-r2i-iv-v1";

/// يشتق زوج قنوات اتجاهية مستقلة `(AeadSealer<Active>, AeadOpener)` من مفتاح رئيسي [`SecretKey`]
/// ودور الطرف [`PeerRole`] عبر `HKDF-SHA256` بوسوم نطاق مستقلة لكل اتجاه (`i2r` و`r2i`)،
/// مما يمنع تصادم الـ `Nonce` بين الطرفين وانعكاس النص المشفّر (`Reflection`).
pub fn derive_directional_channels(
    master_key: SecretKey,
    role: PeerRole,
) -> Result<(AeadSealer<Active>, AeadOpener), AeadError> {
    derive_directional_channels_with_limit(master_key, role, DEFAULT_MAX_MESSAGES_NONZERO)
}

/// يشتق زوج قنوات اتجاهية مستقلة `(AeadSealer<Active>, AeadOpener)` مع سقف رسائل غير صفري مخصّص (`max_messages`).
pub fn derive_directional_channels_with_limit(
    master_key: SecretKey,
    role: PeerRole,
    max_messages: NonZeroU64,
) -> Result<(AeadSealer<Active>, AeadOpener), AeadError> {
    let prk = Prk::extract(DIRECTIONAL_HKDF_SALT, &[master_key.as_bytes()])
        .map_err(|_| AeadError::KeyDerivationFailed)?;
    drop(master_key);

    let (send_key_label, send_iv_label, recv_key_label, recv_iv_label) = match role {
        PeerRole::Initiator => (LABEL_I2R_KEY, LABEL_I2R_IV, LABEL_R2I_KEY, LABEL_R2I_IV),
        PeerRole::Responder => (LABEL_R2I_KEY, LABEL_R2I_IV, LABEL_I2R_KEY, LABEL_I2R_IV),
    };

    let send_key = SecretKey::try_from_writer(|out| {
        prk.expand_into(&[send_key_label], out)
            .map_err(|_| AeadError::KeyDerivationFailed)
    })?;
    let recv_key = SecretKey::try_from_writer(|out| {
        prk.expand_into(&[recv_key_label], out)
            .map_err(|_| AeadError::KeyDerivationFailed)
    })?;

    let send_iv = SecretKeyBytes::<12>::try_from_writer(|out| {
        prk.expand_truncated_into(&[send_iv_label], out)
            .map_err(|_| AeadError::KeyDerivationFailed)
    })?;
    let recv_iv = SecretKeyBytes::<12>::try_from_writer(|out| {
        prk.expand_truncated_into(&[recv_iv_label], out)
            .map_err(|_| AeadError::KeyDerivationFailed)
    })?;

    let sealer = AeadSealer::with_limit(send_key, send_iv, max_messages);
    let opener = AeadOpener::new(recv_key, recv_iv);
    Ok((sealer, opener))
}

mod sealed {
    pub trait SealedSessionState {}
}

/// سمة مختومة لحالة قناة الختم [`AeadSealer`] تمنع اختلاق حالات خارجية.
///
/// ```compile_fail,E0277
/// use level_09_crypto_pqc::aead::SessionState;
///
/// struct ForgedState;
/// // ❌ خطأ ترجمة E0277: SessionState سمة مختومة لا يمكن تنفيذها من خارج الوحدة
/// impl SessionState for ForgedState {}
/// ```
pub trait SessionState: sealed::SealedSessionState {}

/// حالة قناة ختم نشطة تسمح بالختم (`seal`) — علامة صفرية الحجم غير قابلة للإنشاء خارجيًا.
///
/// ```compile_fail,E0423
/// use level_09_crypto_pqc::aead::Active;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Active(());
/// ```
pub struct Active(());

impl sealed::SealedSessionState for Active {}
impl SessionState for Active {}

/// حالة قناة ختم بلغت حدّ الرسائل وتتطلب تدوير المفتاح (`rekey`) قبل أي تشفير جديد — علامة صفرية الحجم غير قابلة للإنشاء خارجيًا.
///
/// ```compile_fail,E0423
/// use level_09_crypto_pqc::aead::RekeyNeeded;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = RekeyNeeded(());
/// ```
pub struct RekeyNeeded(());

impl sealed::SealedSessionState for RekeyNeeded {}
impl SessionState for RekeyNeeded {}

/// نتيجة خطوة ختم أفينية (`Affine Transition`) من [`AeadSealer<Active>::seal_in_place`]:
/// تعيد [`SealerStep::Active`] طالما بقيت رسائل متاحة تحت المفتاح الحالي، وتنتقل تلقائيًا
/// إلى [`SealerStep::RekeyNeeded`] فور بلوغ `max_messages` أو استنفاد `u64::MAX` بحيث يمنع
/// المترجم أي ختم إضافي قبل استدعاء [`AeadSealer::rekey`].
#[derive(Debug)]
pub enum SealerStep {
    /// القناة لا تزال نشطة ويمكن متابعة الختم بها.
    Active(AeadSealer<Active>),
    /// القناة بلغت حدّ الرسائل أو نهاية عدّاد التسلسل ولا تقبل إلا تدوير المفتاح (`rekey`).
    RekeyNeeded(AeadSealer<RekeyNeeded>),
}

impl ZeroizeOnDrop for SealerStep {}

impl SealerStep {
    /// يعيد `true` إذا انتقلت القناة تلقائيًا إلى حالة [`RekeyNeeded`].
    pub const fn is_rekey_needed(&self) -> bool {
        matches!(self, Self::RekeyNeeded(_))
    }

    /// يستخرج القناة النشطة إن كانت لا تزال في حالة [`Active`]، وإلا يعيد القناة المقفلة في `Err`.
    // كلا المتغيّرين متساويا الحجم بلا تخصيص كومة؛ التغليف بـ `Box` يُضيف تخصيصًا غير مرغوب.
    #[allow(clippy::result_large_err)]
    pub fn into_active(self) -> Result<AeadSealer<Active>, AeadSealer<RekeyNeeded>> {
        match self {
            Self::Active(sealer) => Ok(sealer),
            Self::RekeyNeeded(locked) => Err(locked),
        }
    }

    /// يستخرج القناة المقفلة إن كانت في حالة [`RekeyNeeded`]، وإلا يعيد القناة النشطة في `Err`.
    #[allow(clippy::result_large_err)]
    pub fn into_rekey_needed(self) -> Result<AeadSealer<RekeyNeeded>, AeadSealer<Active>> {
        match self {
            Self::RekeyNeeded(locked) => Ok(locked),
            Self::Active(sealer) => Err(sealer),
        }
    }
}

/// قناة ختم اتجاهية (`AES-256-GCM`) بنمط `Typestate` تمتلك جدول مفتاح الإرسال وعدّاد [`NonceSequence`]
/// الرتيب معًا، وتكشف عمليات الختم الأفيني صفري التخصيص ([`Self::seal_in_place`]) وتدوير المفتاح
/// (`rekey`، `rekey_with_limit`).
///
/// # منع فصل `SecretKey` وإعادة استخدامه مع قناة ثانية وقت الترجمة (`E0382`)
///
/// ```compile_fail,E0382
/// use level_09_crypto_pqc::aead::{AeadSealer, SecretKey, SecretKeyBytes};
///
/// let key = SecretKey::new([0x42u8; 32]);
/// let _s1 = AeadSealer::new(key, SecretKeyBytes::new([0x01u8; 12]));
/// // ❌ خطأ ترجمة E0382: تم نقل ملكية SecretKey إلى القناة الأولى ولا يمكن فصله لإعادة استخدامه
/// let _s2 = AeadSealer::new(key, SecretKeyBytes::new([0x01u8; 12]));
/// ```
///
/// # منع استنساخ `AeadSealer` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{AeadSealer, SecretKey, SecretKeyBytes};
///
/// let sealer = AeadSealer::new(SecretKey::new([0x42u8; 32]), SecretKeyBytes::new([0x01u8; 12]));
/// // ❌ خطأ ترجمة E0599: AeadSealer لا يطبّق Clone لمنع تكرار (Key, Nonce)
/// let _dup = sealer.clone();
/// ```
///
/// # منع استدعاء `seal_in_place` على قناة في حالة `RekeyNeeded` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use std::num::NonZeroU64;
/// use level_09_crypto_pqc::aead::{AeadSealer, SealerStep, SecretKey, SecretKeyBytes};
///
/// let sealer = AeadSealer::with_limit(
///     SecretKey::new([0x42u8; 32]),
///     SecretKeyBytes::new([0x01u8; 12]),
///     NonZeroU64::new(1).unwrap(),
/// );
/// let mut buf = b"msg-1".to_vec();
/// let (_seq, step) = sealer.seal_in_place(b"aad", &mut buf).unwrap();
/// let SealerStep::RekeyNeeded(locked) = step else { unreachable!() };
/// let mut next_buf = b"msg-2".to_vec();
/// // ❌ خطأ ترجمة E0599: AeadSealer<RekeyNeeded> لا يملك دالة seal_in_place قبل استدعاء rekey()
/// let _ = locked.seal_in_place(b"aad", &mut next_buf);
/// ```
///
/// # منع استدعاء `seal` على قناة في حالة `RekeyNeeded` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use std::num::NonZeroU64;
/// use level_09_crypto_pqc::aead::{AeadSealer, SecretKey, SecretKeyBytes};
///
/// let sealer = AeadSealer::with_limit(
///     SecretKey::new([0x42u8; 32]),
///     SecretKeyBytes::new([0x01u8; 12]),
///     NonZeroU64::new(1).unwrap(),
/// );
/// let mut locked = sealer.into_rekey_needed();
/// // ❌ خطأ ترجمة E0599: AeadSealer<RekeyNeeded> لا يملك دالة seal قبل استدعاء rekey()
/// let _ = locked.seal(b"aad", b"plaintext");
/// ```
///
/// # منع تمرير سقف صفري (`0`) إلى `AeadSealer::with_limit` وقت الترجمة (`E0308`)
///
/// ```compile_fail,E0308
/// use level_09_crypto_pqc::aead::{AeadSealer, SecretKey, SecretKeyBytes};
///
/// // ❌ خطأ ترجمة E0308: with_limit يتطلب NonZeroU64 ولا يقبل u64 خامًا (مثل 0)
/// let _ = AeadSealer::with_limit(
///     SecretKey::new([0x42u8; 32]),
///     SecretKeyBytes::new([0x01u8; 12]),
///     0u64,
/// );
/// ```
///
/// # منع استدعاء `open` على قناة الختم `AeadSealer` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{AeadSealer, SecretKey, SecretKeyBytes};
///
/// let mut sealer = AeadSealer::new(SecretKey::new([0x42u8; 32]), SecretKeyBytes::new([0x01u8; 12]));
/// // ❌ خطأ ترجمة E0599: AeadSealer مخصّص للختم فقط ولا يكشف open()
/// let _ = sealer.open(0, b"aad", b"ciphertext");
/// ```
pub struct AeadSealer<S: SessionState = Active> {
    cipher: Aes256Gcm,
    nonces: NonceSequence,
    max_messages: NonZeroU64,
    _state: PhantomData<fn() -> S>,
}

impl<S: SessionState> ZeroizeOnDrop for AeadSealer<S> {}

impl<S: SessionState> fmt::Debug for AeadSealer<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadSealer")
            .field("cipher", &"[REDACTED]")
            .field("nonces", &self.nonces)
            .finish()
    }
}

impl AeadSealer<Active> {
    /// ينشئ قناة ختم `AES-256-GCM` نشطة بامتلاك [`SecretKey`] و[`SecretKeyBytes<12>`]
    /// مع عدّاد يبدأ من `0` وسقف إعادة التوليد الافتراضي [`DEFAULT_MAX_MESSAGES`] (`1 << 23`).
    pub fn new(key: SecretKey, static_iv: SecretKeyBytes<12>) -> Self {
        Self::with_limit(key, static_iv, DEFAULT_MAX_MESSAGES_NONZERO)
    }

    /// ينشئ قناة ختم `AES-256-GCM` نشطة بامتلاك [`SecretKey`] و[`SecretKeyBytes<12>`]
    /// وسقف رسائل غير صفري مخصّص (`max_messages: NonZeroU64`).
    pub fn with_limit(
        key: SecretKey,
        static_iv: SecretKeyBytes<12>,
        max_messages: NonZeroU64,
    ) -> Self {
        let cipher = Aes256Gcm::new(key.as_bytes().into());
        Self {
            cipher,
            nonces: NonceSequence::with_limit(static_iv, max_messages.get()),
            max_messages,
            _state: PhantomData,
        }
    }

    /// ينشئ قناة ختم تبدأ من رقم تسلسل محدد (للاختبارات ومتجهات `u64::MAX` فقط تحت `test-vectors`).
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn starting_at(key: SecretKey, static_iv: SecretKeyBytes<12>, start_seq: u64) -> Self {
        let cipher = Aes256Gcm::new(key.as_bytes().into());
        Self {
            cipher,
            nonces: NonceSequence::starting_at(static_iv, start_seq),
            max_messages: DEFAULT_MAX_MESSAGES_NONZERO,
            _state: PhantomData,
        }
    }

    fn encrypt_in_place_with_nonce(
        &self,
        nonce: AesGcmOutboundNonce,
        aad: &[u8],
        buffer: &mut impl Buffer,
    ) -> Result<(), AeadError> {
        nonce.consume_with(|nonce_bytes| {
            self.cipher
                .encrypt_in_place(&Nonce::from(*nonce_bytes), aad, buffer)
                .map_err(|_| AeadError::EncryptionFailed)
        })
    }

    fn seal_in_place_raw(
        &mut self,
        aad: &[u8],
        buffer: &mut impl Buffer,
    ) -> Result<u64, AeadError> {
        let (nonce, seq) = self.nonces.next_nonce()?;
        self.encrypt_in_place_with_nonce(nonce, aad, buffer)?;
        Ok(seq)
    }

    /// يشفّر الحمولة في الموضع (`In-Place`) داخل مخزن يملكه المستدعي (`buffer`) بصفر تخصيص على الكومة
    /// عندما تكفي السعة الاحتياطية لوسم المصادقة (`+16` بايت)، ويستهلك `self` بالملكية (`Affine Typestate`):
    /// - يعيد `(seq, SealerStep::Active(sealer))` إذا بقيت رسائل مسموحة تحت المفتاح الحالي.
    /// - ينتقل تلقائيًا إلى `(seq, SealerStep::RekeyNeeded(locked))` فور بلوغ `max_messages`
    ///   أو استنفاد عدّاد `u64::MAX`، فيمنع المترجم أي ختم لاحق قبل استدعاء [`Self::rekey`].
    pub fn seal_in_place(
        mut self,
        aad: &[u8],
        buffer: &mut impl Buffer,
    ) -> Result<(u64, SealerStep), AeadError> {
        let seq = self.seal_in_place_raw(aad, buffer)?;
        let step = if self.needs_rekey() || self.nonces.next_seq().is_none() {
            SealerStep::RekeyNeeded(self.into_rekey_needed())
        } else {
            SealerStep::Active(self)
        };
        Ok((seq, step))
    }

    /// غلاف مريح يتحقق من حدود إعادة التوليد وفيضان العداد عبر إصدار `Nonce` أولًا قبل أي تخصيص، ثم يغلّف المخزن الوسيط
    /// بـ [`Zeroizing`] ويُفوّض التشفير للمسار الموضعي (`AeadInOut::encrypt_in_place`) ويعيد `(ciphertext, seq)`.
    /// لمسارات الأداء الحرجة والانتقال الأفيني الإلزامي إلى [`RekeyNeeded`] استخدم [`Self::seal_in_place`].
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, u64), AeadError> {
        let (nonce, seq) = self.nonces.next_nonce()?;
        let mut buf = Zeroizing::new(Vec::with_capacity(
            plaintext.len().saturating_add(AES_GCM_TAG_LEN),
        ));
        buf.extend_from_slice(plaintext);
        self.encrypt_in_place_with_nonce(nonce, aad, &mut *buf)?;
        Ok((std::mem::take(&mut *buf), seq))
    }

    /// ينقل القناة صراحةً إلى حالة [`RekeyNeeded`] التي تمنع الختم وقت الترجمة حتى استدعاء [`Self::rekey`].
    pub fn into_rekey_needed(self) -> AeadSealer<RekeyNeeded> {
        AeadSealer {
            cipher: self.cipher,
            nonces: self.nonces,
            max_messages: self.max_messages,
            _state: PhantomData,
        }
    }
}

impl<S: SessionState> AeadSealer<S> {
    /// يعيد عدد الرسائل الصادرة حتى الآن تحت مفتاح هذه القناة.
    pub fn emitted(&self) -> u64 {
        self.nonces.emitted()
    }

    /// يعيد الحد الأقصى للرسائل قبل وجوب تدوير المفتاح.
    pub fn max_messages(&self) -> u64 {
        self.nonces.max_messages()
    }

    /// يعيد رقم التسلسل القادم المتوقع عند الختم التالي.
    pub fn next_seq(&self) -> Option<u64> {
        self.nonces.next_seq()
    }

    /// يعيد `true` إذا بلغت القناة حدّ `max_messages` وتحتاج إلى [`Self::rekey`].
    pub fn needs_rekey(&self) -> bool {
        self.nonces.emitted() >= self.nonces.max_messages()
    }

    /// ينتقل إلى قناة ختم نشطة جديدة بمفتاح `new_key` و`new_static_iv` محمي بـ [`SecretKeyBytes<12>`]
    /// مع تصفير وإسقاط القناة القديمة وإعادة رقم التسلسل إلى `0` مع **الإبقاء على سقف `max_messages` الحالي**
    /// (لتغيير السقف استخدم [`Self::rekey_with_limit`]).
    pub fn rekey(
        self,
        new_key: SecretKey,
        new_static_iv: SecretKeyBytes<12>,
    ) -> AeadSealer<Active> {
        let max_messages = self.max_messages;
        drop(self);
        AeadSealer::with_limit(new_key, new_static_iv, max_messages)
    }

    /// ينتقل إلى قناة ختم نشطة جديدة بمفتاح `new_key` و`new_static_iv` وسقف رسائل غير صفري مخصّص جديد (`max_messages`).
    pub fn rekey_with_limit(
        self,
        new_key: SecretKey,
        new_static_iv: SecretKeyBytes<12>,
        max_messages: NonZeroU64,
    ) -> AeadSealer<Active> {
        drop(self);
        AeadSealer::with_limit(new_key, new_static_iv, max_messages)
    }
}

/// نافذة منزلقة مضادة لإعادة التشغيل (64-bit bitmap فوق `highest_seq`) لا تتقدّم إلا بعد نجاح مصادقة AEAD.
#[derive(Debug, Default)]
struct ReplayWindow {
    initialized: bool,
    highest_seq: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn check(&self, seq: u64) -> Result<(), AeadError> {
        if !self.initialized || seq > self.highest_seq {
            return Ok(());
        }
        let delta = self.highest_seq - seq;
        if delta >= 64 || (self.bitmap & (1u64 << delta)) != 0 {
            return Err(AeadError::ReplayDetected);
        }
        Ok(())
    }

    fn accept(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1u64;
        } else if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 64 {
                self.bitmap = 1u64;
            } else {
                self.bitmap = (self.bitmap << shift) | 1u64;
            }
            self.highest_seq = seq;
        } else {
            let delta = self.highest_seq - seq;
            debug_assert!(delta < 64);
            self.bitmap |= 1u64 << delta;
        }
    }
}

/// قناة فتح اتجاهية (`AES-256-GCM`) تمتلك مفتاح الاستقبال و`static_iv` ونافذة منزلقة (64 بت)
/// مضادة لإعادة التشغيل، وتكشف فقط `open_in_place` و`open` و`rekey`.
///
/// لا تتقدّم نافذة منع إعادة التشغيل إلا **بعد** نجاح التحقق من وسم `AES-256-GCM`، لمنع المهاجم
/// غير المصادَق من إزاحة النافذة وإسقاط الإطارات الصالحة اللاحقة.
///
/// # منع استدعاء `seal` على قناة الفتح `AeadOpener` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{AeadOpener, SecretKey, SecretKeyBytes};
///
/// let mut opener = AeadOpener::new(SecretKey::new([0x42u8; 32]), SecretKeyBytes::new([0x01u8; 12]));
/// // ❌ خطأ ترجمة E0599: AeadOpener مخصّص للفتح فقط ولا يكشف seal()
/// let _ = opener.seal(b"aad", b"plaintext");
/// ```
///
/// # منع استنساخ `AeadOpener` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{AeadOpener, SecretKey, SecretKeyBytes};
///
/// let opener = AeadOpener::new(SecretKey::new([0x42u8; 32]), SecretKeyBytes::new([0x01u8; 12]));
/// // ❌ خطأ ترجمة E0599: AeadOpener لا يطبّق Clone لمنع ازدواج حالة نافذة منع إعادة التشغيل
/// let _dup = opener.clone();
/// ```
pub struct AeadOpener {
    cipher: Aes256Gcm,
    static_iv: SecretKeyBytes<12>,
    replay_window: ReplayWindow,
}

impl ZeroizeOnDrop for AeadOpener {}

impl fmt::Debug for AeadOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadOpener")
            .field("cipher", &"[REDACTED]")
            .field("static_iv", &"[REDACTED]")
            .field("highest_seq", &self.highest_seq())
            .finish()
    }
}

impl AeadOpener {
    /// ينشئ قناة فتح `AES-256-GCM` بامتلاك [`SecretKey`] و[`SecretKeyBytes<12>`] ونافذة منع إعادة تشغيل فارغة.
    pub fn new(key: SecretKey, static_iv: SecretKeyBytes<12>) -> Self {
        let cipher = Aes256Gcm::new(key.as_bytes().into());
        Self {
            cipher,
            static_iv,
            replay_window: ReplayWindow::default(),
        }
    }

    /// يعيد أعلى رقم تسلسل مُصادَق استُلم حتى الآن، أو `None` قبل استلام أي إطار صالح.
    pub fn highest_seq(&self) -> Option<u64> {
        self.replay_window
            .initialized
            .then_some(self.replay_window.highest_seq)
    }

    /// يفك التشفير ويصادق على `AAD` في الموضع (`In-Place`) داخل مخزن يملكه المستدعي بصفر تخصيص على الكومة؛
    /// يزيل وسم المصادقة (`16` بايت) من ذيل المخزن عند النجاح، ولا تتقدّم نافذة منع إعادة التشغيل إلا بعد نجاح المصادقة.
    pub fn open_in_place(
        &mut self,
        seq: u64,
        aad: &[u8],
        buffer: &mut impl Buffer,
    ) -> Result<(), AeadError> {
        self.replay_window.check(seq)?;
        let inbound = derive_inbound_nonce(self.static_iv.as_bytes(), seq);
        self.cipher
            .decrypt_in_place(&Nonce::from(*inbound.as_bytes()), aad, buffer)
            .map_err(|_| AeadError::AuthenticationFailed)?;
        self.replay_window.accept(seq);
        Ok(())
    }

    /// غلاف مريح يتحقق من نافذة منع إعادة التشغيل ثم يفوّض فك التشفير إلى [`Self::open_in_place`]
    /// ويعيد النص الواضح داخل [`SecretBuffer`].
    pub fn open(
        &mut self,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuffer, AeadError> {
        self.replay_window.check(seq)?;
        let mut buf = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        buf.extend_from_slice(ciphertext);
        self.open_in_place(seq, aad, &mut *buf)?;
        Ok(SecretBuffer::new(std::mem::take(&mut *buf)))
    }

    /// يدوّر مفتاح الاستقبال و`static_iv` المحمي بـ [`SecretKeyBytes<12>`] مع تصفير القناة القديمة
    /// وإعادة تهيئة نافذة منع إعادة التشغيل.
    pub fn rekey(self, new_key: SecretKey, new_static_iv: SecretKeyBytes<12>) -> Self {
        drop(self);
        Self::new(new_key, new_static_iv)
    }
}

/// إعادة تصدير المقارنة ثابتة الزمن القياسية من `secret-primitives` عبر `subtle::ConstantTimeEq`.
///
/// تمنع تسريب البايتات عبر قياس زمن الاستجابة (Timing Side-Channel).
pub use secret_primitives::constant_time_eq;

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
/// **ملاحظة أمنية للمستدعي:**
/// - للمدخلات غير الموثوقة، افحص طول `ciphertext` مقابل سقف صريح (`MAX_PLAINTEXT + 16`)
///   **قبل** استدعاء فك التشفير لمنع تخصيص ذاكرة غير محدود (OOM DoS).
pub fn open_aes_256_gcm(
    key: &SecretKey,
    nonce: &AesGcmInboundNonce,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretBuffer, AeadError> {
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

/// طول وسم مصادقة `AES-256-GCM` بالبايتات (128-bit = 16 بايت).
pub const AES_GCM_TAG_LEN: usize = 16;

/// السقف الأقصى الافتراضي لطول `wrapped_dek` المقبول قبل استدعاء `KMS::unwrap_dek` (1024 بايت).
pub const DEFAULT_MAX_WRAPPED_DEK_LEN: usize = 1024;

/// أخطاء التشفير المغلَّف (`Envelope Encryption`: `DEK` + `KEK` + `AES-256-GCM`).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("OS CSPRNG failed while generating DEK or nonce")]
    RngFailed,
    #[error("KEK provider failed to wrap or unwrap DEK: {0}")]
    KmsFailed(&'static str),
    #[error("envelope slot_id ({envelope_slot}) does not match KEK handle slot ({kek_slot})")]
    SlotIdMismatch { kek_slot: u32, envelope_slot: u32 },
    #[error(
        "envelope key_version ({envelope_version}) does not match KEK handle version ({kek_version})"
    )]
    KeyVersionMismatch {
        kek_version: u32,
        envelope_version: u32,
    },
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
    #[error("envelope wrapped_dek must not be empty")]
    EmptyWrappedDek,
    #[error(
        "wrapped_dek length ({wrapped_dek_len}) exceeds maximum allowed ({max_wrapped_dek_len})"
    )]
    WrappedDekTooLarge {
        wrapped_dek_len: usize,
        max_wrapped_dek_len: usize,
    },
    #[error("envelope AAD total length overflows usize")]
    AadLengthOverflow,
    #[error("envelope AES-256-GCM encryption failed")]
    EncryptionFailed,
    #[error("envelope AES-256-GCM authentication failed (tampered ciphertext, AAD, or wrong DEK)")]
    AuthenticationFailed,
}

/// مقبض معتم لمفتاح `KEK` داخل `HSM` (`cryptoki::ObjectHandle`) أو `TPM 2.0` (`tss_esapi::KeyHandle`).
///
/// لا يحتوي على أي بايتات سرية ولا يطبّق `Clone`/`Copy` عمدًا لفرض ملكية واضحة للمقبض.
#[derive(Debug, PartialEq, Eq)]
pub struct KekHandle {
    pub slot_id: u32,
    pub key_version: u32,
}

impl KekHandle {
    /// ينشئ مقبضًا معتمًا لمفتاح `KEK` مرتبطًا برقم الفتحة (`slot_id`) وإصدار المفتاح (`key_version`).
    pub const fn new(slot_id: u32, key_version: u32) -> Self {
        Self {
            slot_id,
            key_version,
        }
    }
}

/// واجهة مزوّد تغليف المفاتيح (`HSM`/`TPM`/`KMS`) التي تغلّف وتفكّ تغليف `DEK`
/// عبر [`SecretKey`] دون تصدير `KEK` أو تمرير مصفوفات بايتات خام.
pub trait KekProvider {
    fn wrap_dek(&self, kek: &KekHandle, dek: &SecretKey) -> Result<Vec<u8>, &'static str>;
    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, &'static str>;
}

/// مظروف مشفَّر يحتوي على معرّف فتحة `KMS` (`slot_id`) وإصدار `KEK` والـ `Nonce`
/// ووسم الالتزام بالمفتاح `key_commitment` (CMT-4 بطول 32 بايت عبر `HKDF-SHA256`)
/// والـ `DEK` المغلَّف والنص المشفّر المصادَق.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub slot_id: u32,
    pub key_version: u32,
    pub nonce: [u8; 12],
    pub key_commitment: [u8; 32],
    pub wrapped_dek: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

const ENVELOPE_HKDF_SALT_V2: &[u8] = b"rl-envelope-cmt4-v2";
const ENVELOPE_ENC_KEY_LABEL_V2: &[u8] = b"rl-envelope-enc-key-v2";
const ENVELOPE_COMMIT_LABEL_V2: &[u8] = b"rl-envelope-commit-v2";
const ENVELOPE_AAD_DOMAIN_V2: &[u8] = b"rl-envelope-aead-v2";
const ENVELOPE_AAD_STACK_CAP: usize = 256;

/// يشتق مفتاح التشفير الفرعي `enc_key` ([`SecretKey`]) ووسم الالتزام الكامل `key_commitment`
/// ([`CtDigest32`] بطول 32 بايت — **CMT-4 حقيقي** وفق Bellare & Hoang, EUROCRYPT 2022)
/// عبر `HKDF-SHA256` فوق `(dek, nonce)` مع تدفّق مباشر للبيانات الوصفية مسبوقة الطول
/// `(slot_id, key_version, record_id, wrapped_dek)` داخل `Hmac<Sha256>` بصفر تخصيص على الكومة
/// وتصفير تلقائي لكل المواد الوسيطة (`Prk` و`commitment_bytes`) عند الخروج.
fn derive_envelope_keys(
    dek: &SecretKey,
    nonce: &[u8; 12],
    slot_id: u32,
    key_version: u32,
    record_id: &[u8],
    wrapped_dek: &[u8],
) -> Result<(SecretKey, CtDigest32), AeadError> {
    let prk = Prk::extract(ENVELOPE_HKDF_SALT_V2, &[dek.as_bytes(), nonce])
        .map_err(|_| AeadError::KeyDerivationFailed)?;

    let enc_key = SecretKey::try_from_writer(|out| {
        prk.expand_into(&[ENVELOPE_ENC_KEY_LABEL_V2], out)
            .map_err(|_| AeadError::KeyDerivationFailed)
    })?;

    let slot_be = slot_id.to_be_bytes();
    let ver_be = key_version.to_be_bytes();
    let rec_len_be = (record_id.len() as u64).to_be_bytes();
    let wrapped_len_be = (wrapped_dek.len() as u64).to_be_bytes();

    let mut commitment_bytes = Zeroizing::new([0u8; 32]);
    prk.expand_into(
        &[
            ENVELOPE_COMMIT_LABEL_V2,
            &slot_be,
            &ver_be,
            &rec_len_be,
            record_id,
            &wrapped_len_be,
            wrapped_dek,
        ],
        &mut commitment_bytes,
    )
    .map_err(|_| AeadError::KeyDerivationFailed)?;
    Ok((enc_key, CtDigest32::new(*commitment_bytes)))
}

fn write_envelope_aad(
    dst: &mut [u8],
    slot_id: u32,
    key_version: u32,
    key_commitment: &[u8; 32],
    record_id: &[u8],
    wrapped_dek: &[u8],
) {
    let mut pos = 0usize;
    let mut push = |bytes: &[u8]| {
        dst[pos..pos + bytes.len()].copy_from_slice(bytes);
        pos += bytes.len();
    };
    push(ENVELOPE_AAD_DOMAIN_V2);
    push(&slot_id.to_be_bytes());
    push(&key_version.to_be_bytes());
    push(key_commitment);
    push(&(record_id.len() as u64).to_be_bytes());
    push(record_id);
    push(&(wrapped_dek.len() as u64).to_be_bytes());
    push(wrapped_dek);
    debug_assert_eq!(pos, dst.len());
}

fn envelope_aad_len(record_id_len: usize, wrapped_dek_len: usize) -> Result<usize, EnvelopeError> {
    const FIXED_LEN: usize = ENVELOPE_AAD_DOMAIN_V2.len() + 4 + 4 + 32 + 8 + 8;
    FIXED_LEN
        .checked_add(record_id_len)
        .and_then(|n| n.checked_add(wrapped_dek_len))
        .ok_or(EnvelopeError::AadLengthOverflow)
}

/// يبني الـ `AAD` لربط بيانات المظروف (`Wrap-Before-Encrypt`) مع وسم الالتزام `key_commitment`
/// على المكدّس داخل مخزن `[u8; 256]` دون أي تخصيص على الكومة للحالات المعتادة، ولا يلجأ إلى `Vec<u8>`
/// إلا عندما يتجاوز الطول الفعلي للـ `AAD` سقف 256 بايت، مع تمرير كلا المسارين عبر [`write_envelope_aad`]
/// والرفض الآمن (`Fail-Closed`) فور فيضان طول الـ `AAD` (`EnvelopeError::AadLengthOverflow`).
fn with_envelope_aad<R>(
    slot_id: u32,
    key_version: u32,
    key_commitment: &[u8; 32],
    record_id: &[u8],
    wrapped_dek: &[u8],
    f: impl FnOnce(&[u8]) -> R,
) -> Result<R, EnvelopeError> {
    let total_len = envelope_aad_len(record_id.len(), wrapped_dek.len())?;
    if total_len <= ENVELOPE_AAD_STACK_CAP {
        let mut stack_buf = [0u8; ENVELOPE_AAD_STACK_CAP];
        write_envelope_aad(
            &mut stack_buf[..total_len],
            slot_id,
            key_version,
            key_commitment,
            record_id,
            wrapped_dek,
        );
        Ok(f(&stack_buf[..total_len]))
    } else {
        let mut heap_buf = vec![0u8; total_len];
        write_envelope_aad(
            &mut heap_buf,
            slot_id,
            key_version,
            key_commitment,
            record_id,
            wrapped_dek,
        );
        Ok(f(&heap_buf))
    }
}

/// يشفّر سجلًا بنمط التشفير المغلَّف مع ربط البيانات الوصفية (**Wrap-Before-Encrypt**)
/// والالتزام بالمفتاح (**HKDF-SHA256 CMT-4**):
/// 1. يولّد `DEK` عشوائيًا داخل [`SecretKey`] عبر [`SecretKey::try_from_writer`] و[`AesGcmOutboundNonce`] عشوائيًا عبر `getrandom::fill`.
/// 2. يغلّف `DEK` **أولًا** عبر [`KekProvider::wrap_dek`] لإنتاج `wrapped_dek`.
/// 3. يشتق عبر `HKDF-SHA256` فوق `(dek, nonce, domain)` مفتاح تشفير فرعي `enc_key` ووسم التزام بالمفتاح
///    `key_commitment` بطول 32 بايت (`CMT-4`) لمنع هجمات تزوير المفاتيح المتعددة (*Invisible Salamanders*).
/// 4. يبني `AAD` مفصول النطاق (`ENVELOPE_AAD_DOMAIN_V2`) ومسبوق الطول على المكدّس (`[u8; 256]` مع احتياطي `Vec<u8>`)
///    يربط `key_commitment` و`slot_id` و`key_version` و`record_id` و`wrapped_dek`.
/// 5. يستهلك الـ `OutboundNonce` ويشفّر الحمولة محليًا بـ `AES-256-GCM` باستخدام `enc_key` فوق هذا الـ `AAD`.
///    يُصفَّر `DEK` و`prk` و`enc_key` تلقائيًا عند كل مسار خروج أو خطأ.
pub fn seal_record(
    kms: &impl KekProvider,
    kek: &KekHandle,
    record_id: &[u8],
    plaintext: &[u8],
) -> Result<SealedEnvelope, EnvelopeError> {
    let dek = SecretKey::try_from_writer(|out| {
        getrandom::fill(out).map_err(|_| EnvelopeError::RngFailed)
    })?;
    let nonce = AesGcmOutboundNonce::generate().map_err(|_| EnvelopeError::RngFailed)?;

    // تغليف DEK أولًا (Wrap-Before-Encrypt) لربط wrapped_dek داخل وسم مصادقة AEAD
    let wrapped_dek = kms.wrap_dek(kek, &dek).map_err(EnvelopeError::KmsFailed)?;

    nonce.consume_with(|nonce_bytes| {
        let (enc_key, key_commitment) = derive_envelope_keys(
            &dek,
            nonce_bytes,
            kek.slot_id,
            kek.key_version,
            record_id,
            &wrapped_dek,
        )
        .map_err(|_| EnvelopeError::EncryptionFailed)?;
        let commitment_bytes = *key_commitment.as_bytes();
        let cipher = Aes256Gcm::new(enc_key.as_bytes().into());
        let ciphertext = with_envelope_aad(
            kek.slot_id,
            kek.key_version,
            &commitment_bytes,
            record_id,
            &wrapped_dek,
            |aad| {
                cipher
                    .encrypt(
                        &Nonce::from(*nonce_bytes),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| EnvelopeError::EncryptionFailed)
            },
        )??;

        Ok(SealedEnvelope {
            slot_id: kek.slot_id,
            key_version: kek.key_version,
            nonce: *nonce_bytes,
            key_commitment: commitment_bytes,
            wrapped_dek,
            ciphertext,
        })
    })
}

/// يفك تشفير [`SealedEnvelope`] ويعيد النص الواضح داخل [`SecretBuffer`] (`ZeroizeOnDrop` وحجب `Debug`).
///
/// **ضوابط دفاعية قبل استدعاء `KMS` أو فك التشفير:**
/// 1. التحقق من تطابق `kek.slot_id == env.slot_id` لمنع تبديل المظاريف عبر فتحات `KMS`.
/// 2. التحقق من تطابق `kek.key_version == env.key_version` لتجنّب استدعاءات `KMS` مهدورة.
/// 3. التحقق من أن `env.wrapped_dek` غير فارغ ولا يتجاوز [`DEFAULT_MAX_WRAPPED_DEK_LEN`].
/// 4. التحقق من أن `AES_GCM_TAG_LEN <= env.ciphertext.len() <= max_plaintext.saturating_add(16)`
///    لرفض النصوص المبتورة ومنع تخصيص ذاكرة غير محدود (`OOM DoS`) قبل أي نداء `KMS`.
/// 5. اشتقاق `(enc_key, expected_commitment)` عبر `HKDF-SHA256` فوق `(dek, env.nonce, domain)`
///    والتحقق ثابت الزمن من [`CtDigest32`] ضد `env.key_commitment` **قبل** استدعاء `Aes256Gcm::decrypt`.
/// 6. المصادقة على `key_commitment` و`slot_id` و`key_version` و`record_id` و`wrapped_dek` داخل `AAD` مع [`AesGcmInboundNonce`].
pub fn open_record(
    kms: &impl KekProvider,
    kek: &KekHandle,
    record_id: &[u8],
    env: &SealedEnvelope,
    max_plaintext: usize,
) -> Result<SecretBuffer, EnvelopeError> {
    if kek.slot_id != env.slot_id {
        return Err(EnvelopeError::SlotIdMismatch {
            kek_slot: kek.slot_id,
            envelope_slot: env.slot_id,
        });
    }
    if kek.key_version != env.key_version {
        return Err(EnvelopeError::KeyVersionMismatch {
            kek_version: kek.key_version,
            envelope_version: env.key_version,
        });
    }
    if env.wrapped_dek.is_empty() {
        return Err(EnvelopeError::EmptyWrappedDek);
    }
    if env.wrapped_dek.len() > DEFAULT_MAX_WRAPPED_DEK_LEN {
        return Err(EnvelopeError::WrappedDekTooLarge {
            wrapped_dek_len: env.wrapped_dek.len(),
            max_wrapped_dek_len: DEFAULT_MAX_WRAPPED_DEK_LEN,
        });
    }
    if env.ciphertext.len() < AES_GCM_TAG_LEN {
        return Err(EnvelopeError::CiphertextTooShort {
            ciphertext_len: env.ciphertext.len(),
            min_ciphertext_len: AES_GCM_TAG_LEN,
        });
    }
    let max_ciphertext_len = max_plaintext.saturating_add(AES_GCM_TAG_LEN);
    if env.ciphertext.len() > max_ciphertext_len {
        return Err(EnvelopeError::CiphertextTooLarge {
            ciphertext_len: env.ciphertext.len(),
            max_ciphertext_len,
        });
    }

    let dek = kms
        .unwrap_dek(kek, &env.wrapped_dek)
        .map_err(EnvelopeError::KmsFailed)?;
    let inbound_nonce = AesGcmInboundNonce::from_bytes(env.nonce);
    let (enc_key, expected_commitment) = derive_envelope_keys(
        &dek,
        inbound_nonce.as_bytes(),
        env.slot_id,
        env.key_version,
        record_id,
        &env.wrapped_dek,
    )
    .map_err(|_| EnvelopeError::AuthenticationFailed)?;
    let provided_commitment = CtDigest32::new(env.key_commitment);
    if !bool::from(expected_commitment.ct_eq(&provided_commitment)) {
        return Err(EnvelopeError::AuthenticationFailed);
    }

    let cipher = Aes256Gcm::new(enc_key.as_bytes().into());
    let plaintext = with_envelope_aad(
        env.slot_id,
        env.key_version,
        &env.key_commitment,
        record_id,
        &env.wrapped_dek,
        |aad| {
            cipher
                .decrypt(
                    &Nonce::from(*inbound_nonce.as_bytes()),
                    Payload {
                        msg: &env.ciphertext,
                        aad,
                    },
                )
                .map_err(|_| EnvelopeError::AuthenticationFailed)
        },
    )??;
    Ok(SecretBuffer::new(plaintext))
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

        let decrypted = open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext).unwrap();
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
            open_aes_256_gcm(&key, &inbound_nonce, aad, &ciphertext).unwrap_err(),
            AeadError::AuthenticationFailed
        );
        ciphertext[0] ^= 0x01;

        // 2) تغيير البيانات المرتبطة (AAD) يبطل المصادقة
        assert_eq!(
            open_aes_256_gcm(&key, &inbound_nonce, b"session-99", &ciphertext).unwrap_err(),
            AeadError::AuthenticationFailed
        );

        // 3) مفتاح خاطئ يبطل المصادقة
        assert_eq!(
            open_aes_256_gcm(&wrong_key, &inbound_nonce, aad, &ciphertext).unwrap_err(),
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
        assert_zeroize_on_drop::<SecretKeyBytes<12>>();
        assert_zeroize_on_drop::<SecretBuffer>();
        assert_zeroize_on_drop::<NonceSequence>();
        assert_zeroize_on_drop::<AeadSealer<Active>>();
        assert_zeroize_on_drop::<AeadSealer<RekeyNeeded>>();
        assert_zeroize_on_drop::<SealerStep>();
        assert_eq!(std::mem::size_of::<Active>(), 0);
        assert_eq!(std::mem::size_of::<RekeyNeeded>(), 0);
        assert_zeroize_on_drop::<AeadOpener>();
        assert_zeroize_on_drop::<AesGcmOutboundNonce>();
        assert_zeroize_on_drop::<AesGcmInboundNonce>();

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
        let mut seq = NonceSequence::with_limit(SecretKeyBytes::new(iv), 16);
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
        let mut seq_gen = NonceSequence::new(SecretKeyBytes::new(iv));

        let (n0, s0) = seq_gen.next_nonce().unwrap();
        let (n1, s1) = seq_gen.next_nonce().unwrap();
        let n0_bytes = n0.consume_with(|b| *b);
        let n1_bytes = n1.consume_with(|b| *b);
        assert_eq!(s0, 0);
        assert_eq!(s1, 1);
        assert_eq!(&n0_bytes, &iv);
        assert_eq!(&n1_bytes[0..4], &iv[0..4]);
        assert_eq!(n1_bytes[11], 0x0F ^ 0x01);
        assert_ne!(n0_bytes, n1_bytes);
        assert_eq!(derive_nonce(&iv, 1), n1_bytes);

        // عند الوصول إلى u64::MAX يُسمح باستخدامه مرة واحدة ثم يُرفض الالتفاف بـ NonceOverflow
        let mut near_limit = NonceSequence::starting_at(SecretKeyBytes::new(iv), u64::MAX);
        let (n_max, s_max) = near_limit.next_nonce().unwrap();
        assert_eq!(s_max, u64::MAX);
        assert_eq!(n_max.consume_with(|b| *b), derive_nonce(&iv, u64::MAX));
        assert_eq!(
            near_limit.next_nonce().unwrap_err(),
            AeadError::NonceOverflow
        );
    }

    #[test]
    fn directional_sealer_and_opener_enforce_roles_rekey_overflow_and_anti_replay() {
        let master = [0x55u8; 32];
        let (mut init_sealer, mut init_opener) = derive_directional_channels_with_limit(
            SecretKey::new(master),
            PeerRole::Initiator,
            NonZeroU64::new(2).unwrap(),
        )
        .unwrap();
        let (mut resp_sealer, mut resp_opener) = derive_directional_channels_with_limit(
            SecretKey::new(master),
            PeerRole::Responder,
            NonZeroU64::new(2).unwrap(),
        )
        .unwrap();

        assert_eq!(init_sealer.emitted(), 0);
        assert_eq!(init_sealer.max_messages(), 2);
        assert_eq!(init_sealer.next_seq(), Some(0));
        assert!(!init_sealer.needs_rekey());
        assert_eq!(resp_opener.highest_seq(), None);

        let rendered_sealer = format!("{init_sealer:?}");
        assert!(rendered_sealer.contains("AeadSealer"));
        assert!(rendered_sealer.contains("[REDACTED]"));
        let rendered_opener = format!("{resp_opener:?}");
        assert!(rendered_opener.contains("AeadOpener"));
        assert!(rendered_opener.contains("[REDACTED]"));

        // تبادل ثنائي الاتجاه بين المبادر والمستجيب
        let (ct_i0, seq_i0) = init_sealer.seal(b"hdr-i0", b"from-init-0").unwrap();
        let (ct_i1, seq_i1) = init_sealer.seal(b"hdr-i1", b"from-init-1").unwrap();
        assert_eq!((seq_i0, seq_i1), (0, 1));
        assert!(init_sealer.needs_rekey());

        let (ct_r0, seq_r0) = resp_sealer.seal(b"hdr-r0", b"from-resp-0").unwrap();
        assert_eq!(seq_r0, 0);

        // انعكاس النص المشفّر (Reflection) على نفس الطرف يفشل بـ AuthenticationFailed ولا يحرّك النافذة
        assert_eq!(
            init_opener.open(seq_i0, b"hdr-i0", &ct_i0).unwrap_err(),
            AeadError::AuthenticationFailed
        );
        assert_eq!(init_opener.highest_seq(), None);

        // فتح الرسائل الصالحة على الطرف المقابل
        assert_eq!(
            init_opener
                .open(seq_r0, b"hdr-r0", &ct_r0)
                .unwrap()
                .as_slice(),
            b"from-resp-0"
        );
        assert_eq!(init_opener.highest_seq(), Some(0));

        // دعم الاستلام بغير ترتيب داخل نافذة 64 إطارًا (1 ثم 0) مع رفض إعادة التشغيل
        assert_eq!(
            resp_opener
                .open(seq_i1, b"hdr-i1", &ct_i1)
                .unwrap()
                .as_slice(),
            b"from-init-1"
        );
        assert_eq!(resp_opener.highest_seq(), Some(1));
        assert_eq!(
            resp_opener
                .open(seq_i0, b"hdr-i0", &ct_i0)
                .unwrap()
                .as_slice(),
            b"from-init-0"
        );
        assert_eq!(
            resp_opener.open(seq_i0, b"hdr-i0", &ct_i0).unwrap_err(),
            AeadError::ReplayDetected
        );
        assert_eq!(
            resp_opener.open(seq_i1, b"hdr-i1", &ct_i1).unwrap_err(),
            AeadError::ReplayDetected
        );

        // بعد بلوغ max_messages يُرفض الختم بـ RekeyRequired
        assert_eq!(
            init_sealer.seal(b"hdr-i2", b"msg-2").unwrap_err(),
            AeadError::RekeyRequired
        );

        // الانتقال الصريح إلى RekeyNeeded ثم rekey (يحفظ max_messages = 2)
        let locked = init_sealer.into_rekey_needed();
        let mut rotated_sealer = locked.rekey(
            SecretKey::new([0x66u8; 32]),
            SecretKeyBytes::new([0x44u8; 12]),
        );
        assert_eq!(rotated_sealer.emitted(), 0);
        assert_eq!(rotated_sealer.max_messages(), 2);
        assert_eq!(rotated_sealer.next_seq(), Some(0));
        let mut rotated_opener = resp_opener.rekey(
            SecretKey::new([0x66u8; 32]),
            SecretKeyBytes::new([0x44u8; 12]),
        );
        assert_eq!(rotated_opener.highest_seq(), None);

        let (ct_new, seq_new) = rotated_sealer.seal(b"hdr-new", b"fresh-epoch").unwrap();
        assert_eq!(seq_new, 0);
        assert_eq!(
            rotated_opener
                .open(seq_new, b"hdr-new", &ct_new)
                .unwrap()
                .as_slice(),
            b"fresh-epoch"
        );
        // الرسالة القديمة لا تُفك تحت المفتاح الجديد
        assert_eq!(
            rotated_opener.open(1, b"hdr-i1", &ct_i1).unwrap_err(),
            AeadError::AuthenticationFailed
        );

        // rekey_with_limit يغيّر السقف
        let rotated_custom = rotated_sealer.rekey_with_limit(
            SecretKey::new([0x67u8; 32]),
            SecretKeyBytes::new([0x45u8; 12]),
            NonZeroU64::new(10).unwrap(),
        );
        assert_eq!(rotated_custom.max_messages(), 10);

        // رفض فيضان u64::MAX في AeadSealer
        let iv = [0x33u8; 12];
        let mut at_max = AeadSealer::starting_at(
            SecretKey::new([0x77u8; 32]),
            SecretKeyBytes::new(iv),
            u64::MAX,
        );
        let mut at_max_opener =
            AeadOpener::new(SecretKey::new([0x77u8; 32]), SecretKeyBytes::new(iv));
        let (ct_max, s_max) = at_max.seal(b"max", b"last").unwrap();
        assert_eq!(s_max, u64::MAX);
        assert_eq!(
            at_max_opener
                .open(s_max, b"max", &ct_max)
                .unwrap()
                .as_slice(),
            b"last"
        );
        assert_eq!(
            at_max.seal(b"wrap", b"nope").unwrap_err(),
            AeadError::NonceOverflow
        );
    }

    #[test]
    fn affine_seal_in_place_transitions_automatically_to_rekey_needed_and_roundtrips_open_in_place()
    {
        let master = [0x91u8; 32];
        let (sealer, _init_opener) = derive_directional_channels_with_limit(
            SecretKey::new(master),
            PeerRole::Initiator,
            NonZeroU64::new(2).unwrap(),
        )
        .unwrap();
        let (_resp_sealer, mut opener) = derive_directional_channels_with_limit(
            SecretKey::new(master),
            PeerRole::Responder,
            NonZeroU64::new(2).unwrap(),
        )
        .unwrap();

        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(b"frame-zero");
        let (seq0, step0) = sealer.seal_in_place(b"aad-0", &mut buf).unwrap();
        assert_eq!(seq0, 0);
        assert!(!step0.is_rekey_needed());
        opener.open_in_place(seq0, b"aad-0", &mut buf).unwrap();
        assert_eq!(buf.as_slice(), b"frame-zero");

        let sealer = step0.into_active().unwrap();
        buf.clear();
        buf.extend_from_slice(b"frame-one-final");
        let (seq1, step1) = sealer.seal_in_place(b"aad-1", &mut buf).unwrap();
        assert_eq!(seq1, 1);
        assert!(step1.is_rekey_needed());
        let locked = step1.into_rekey_needed().unwrap();
        assert_eq!(locked.emitted(), 2);
        assert!(locked.needs_rekey());

        opener.open_in_place(seq1, b"aad-1", &mut buf).unwrap();
        assert_eq!(buf.as_slice(), b"frame-one-final");
        // إعادة تشغيل نفس رقم التسلسل مرفوضة في open_in_place أيضًا
        assert_eq!(
            opener.open_in_place(seq1, b"aad-1", &mut buf).unwrap_err(),
            AeadError::ReplayDetected
        );

        // تدوير المفتاح يعيد القناة إلى Active مع حفظ max_messages = 2
        let rotated = locked.rekey(
            SecretKey::new([0x92u8; 32]),
            SecretKeyBytes::new([0x21u8; 12]),
        );
        let mut rotated_opener = AeadOpener::new(
            SecretKey::new([0x92u8; 32]),
            SecretKeyBytes::new([0x21u8; 12]),
        );
        buf.clear();
        buf.extend_from_slice(b"post-rekey");
        let (seq_new, step_new) = rotated.seal_in_place(b"aad-new", &mut buf).unwrap();
        assert_eq!(seq_new, 0);
        assert!(!step_new.is_rekey_needed());
        rotated_opener
            .open_in_place(seq_new, b"aad-new", &mut buf)
            .unwrap();
        assert_eq!(buf.as_slice(), b"post-rekey");

        // استنفاد u64::MAX ينقل القناة تلقائيًا إلى SealerStep::RekeyNeeded أيضًا
        let at_max = AeadSealer::starting_at(
            SecretKey::new([0x77u8; 32]),
            SecretKeyBytes::new([0x33u8; 12]),
            u64::MAX,
        );
        buf.clear();
        buf.extend_from_slice(b"u64-max-msg");
        let (seq_max, step_max) = at_max.seal_in_place(b"max", &mut buf).unwrap();
        assert_eq!(seq_max, u64::MAX);
        assert!(step_max.is_rekey_needed());
    }

    #[test]
    fn opener_anti_replay_window_rejects_too_old_and_ignores_unauthenticated_forgeries() {
        let key_bytes = [0x88u8; 32];
        let iv = [0x22u8; 12];
        let mut sealer = AeadSealer::new(SecretKey::new(key_bytes), SecretKeyBytes::new(iv));
        let mut opener = AeadOpener::new(SecretKey::new(key_bytes), SecretKeyBytes::new(iv));

        let mut frames = Vec::new();
        for i in 0..70u64 {
            let (ct, seq) = sealer.seal(b"win", &i.to_be_bytes()).unwrap();
            assert_eq!(seq, i);
            frames.push((seq, ct));
        }

        // إطار مزوّر برقم تسلسل مرتفع جدًا (10_000) يفشل المصادقة ولا يُزيح النافذة
        assert_eq!(
            opener.open(10_000, b"win", &frames[0].1).unwrap_err(),
            AeadError::AuthenticationFailed
        );
        assert_eq!(opener.highest_seq(), None);

        // قبول الإطار 65 يُثبّت النافذة عند [2..=65]
        assert_eq!(
            opener.open(65, b"win", &frames[65].1).unwrap().as_slice(),
            &65u64.to_be_bytes()
        );
        assert_eq!(opener.highest_seq(), Some(65));

        // الإطار 1 خارج نافذة 64 بت (delta = 64) -> ReplayDetected
        assert_eq!(
            opener.open(1, b"win", &frames[1].1).unwrap_err(),
            AeadError::ReplayDetected
        );
        // الإطار 2 عند حافة النافذة بالضبط (delta = 63) -> يُقبل مرة واحدة ثم يُرفض
        assert_eq!(
            opener.open(2, b"win", &frames[2].1).unwrap().as_slice(),
            &2u64.to_be_bytes()
        );
        assert_eq!(
            opener.open(2, b"win", &frames[2].1).unwrap_err(),
            AeadError::ReplayDetected
        );
    }

    #[test]
    fn nonce_sequence_enforces_rekeying_limit() {
        let iv = [0xAAu8; 12];

        // السقف الافتراضي مطابق لـ RFC 9001 §6.6 (2^23 رسالة)
        let default_seq = NonceSequence::new(SecretKeyBytes::new(iv));
        assert_eq!(default_seq.max_messages(), DEFAULT_MAX_MESSAGES);
        assert_eq!(default_seq.max_messages(), 1 << 23);
        assert_eq!(default_seq.emitted(), 0);

        // فرض سقف مخصّص عبر with_limit
        let mut limited = NonceSequence::with_limit(SecretKeyBytes::new(iv), 3);
        assert_eq!(limited.next_nonce().unwrap().1, 0);
        assert_eq!(limited.next_nonce().unwrap().1, 1);
        assert_eq!(limited.next_nonce().unwrap().1, 2);
        assert_eq!(limited.emitted(), 3);
        assert_eq!(limited.next_nonce().unwrap_err(), AeadError::RekeyRequired);
        assert_eq!(limited.next_nonce().unwrap_err(), AeadError::RekeyRequired);

        // سقف صفري يرفض التشفير فورًا ويطلب إعادة توليد المفتاح
        let mut zero_limit = NonceSequence::with_limit(SecretKeyBytes::new(iv), 0);
        assert_eq!(
            zero_limit.next_nonce().unwrap_err(),
            AeadError::RekeyRequired
        );
    }

    struct MockKms {
        wrap_calls: std::cell::Cell<usize>,
        unwrap_calls: std::cell::Cell<usize>,
    }

    impl MockKms {
        fn new() -> Self {
            Self {
                wrap_calls: std::cell::Cell::new(0),
                unwrap_calls: std::cell::Cell::new(0),
            }
        }

        fn mask_byte(kek: &KekHandle, idx: usize) -> u8 {
            ((kek.slot_id as u8).wrapping_mul(31))
                ^ ((kek.key_version as u8).wrapping_mul(17))
                ^ (idx as u8)
        }
    }

    impl KekProvider for MockKms {
        fn wrap_dek(&self, kek: &KekHandle, dek: &SecretKey) -> Result<Vec<u8>, &'static str> {
            self.wrap_calls.set(self.wrap_calls.get() + 1);
            Ok(dek
                .as_bytes()
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ Self::mask_byte(kek, i))
                .collect())
        }

        fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, &'static str> {
            self.unwrap_calls.set(self.unwrap_calls.get() + 1);
            if wrapped.len() != 32 {
                return Err("invalid wrapped DEK length");
            }
            Ok(SecretKey::from_writer(|dek| {
                for (i, dst) in dek.iter_mut().enumerate() {
                    *dst = wrapped[i] ^ Self::mask_byte(kek, i);
                }
            }))
        }
    }

    #[test]
    fn envelope_seal_and_open_roundtrip_succeeds() {
        let kms = MockKms::new();
        let kek = KekHandle::new(1, 7);
        let record_id = b"tenant-9/invoice-42";
        let plaintext = b"envelope-protected billing secret";

        let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();
        assert_eq!(env.slot_id, 1);
        assert_eq!(env.key_version, 7);
        assert_eq!(env.ciphertext.len(), plaintext.len() + 16);
        assert_ne!(env.ciphertext.as_slice(), plaintext);
        assert_eq!(kms.wrap_calls.get(), 1);
        assert_eq!(kms.unwrap_calls.get(), 0);

        let opened = open_record(&kms, &kek, record_id, &env, plaintext.len()).unwrap();
        assert_eq!(opened.as_slice(), plaintext);
        assert_eq!(format!("{opened:?}"), "SecretBuffer([REDACTED])");
        assert_eq!(kms.unwrap_calls.get(), 1);

        // ختم نفس السجل مرتين يولّد Nonce ونصًا مشفّرًا مختلفين
        let env2 = seal_record(&kms, &kek, record_id, plaintext).unwrap();
        assert_ne!(env.nonce, env2.nonce);
        assert_ne!(env.ciphertext, env2.ciphertext);
    }

    #[test]
    fn envelope_open_rejects_key_version_mismatch_without_calling_kms() {
        let kms = MockKms::new();
        let kek_v1 = KekHandle::new(1, 1);
        let kek_v2 = KekHandle::new(1, 2);

        let env = seal_record(&kms, &kek_v1, b"rec-1", b"payload").unwrap();
        let err = open_record(&kms, &kek_v2, b"rec-1", &env, 64).unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::KeyVersionMismatch {
                kek_version: 2,
                envelope_version: 1,
            }
        );
        assert_eq!(kms.unwrap_calls.get(), 0);
    }

    #[test]
    fn envelope_open_rejects_ciphertext_over_max_plaintext_without_calling_kms() {
        let kms = MockKms::new();
        let kek = KekHandle::new(2, 3);
        let plaintext = [0xABu8; 32];

        let env = seal_record(&kms, &kek, b"rec-size", &plaintext).unwrap();
        assert_eq!(env.ciphertext.len(), 48);

        let err = open_record(&kms, &kek, b"rec-size", &env, 31).unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::CiphertextTooLarge {
                ciphertext_len: 48,
                max_ciphertext_len: 47,
            }
        );
        assert_eq!(kms.unwrap_calls.get(), 0);

        // max_plaintext = usize::MAX لا يسبب فيضانًا حسابيًا بفضل saturating_add(16)
        let opened = open_record(&kms, &kek, b"rec-size", &env, usize::MAX).unwrap();
        assert_eq!(opened.as_slice(), &plaintext);
        assert_eq!(kms.unwrap_calls.get(), 1);
    }

    #[test]
    fn envelope_open_rejects_truncated_ciphertext_and_invalid_wrapped_dek_without_calling_kms() {
        let kms = MockKms::new();
        let kek = KekHandle::new(2, 4);
        let check = |mutate: &dyn Fn(&mut SealedEnvelope), expected: EnvelopeError| {
            let mut env = seal_record(&kms, &kek, b"rec-bounds", b"hello").unwrap();
            mutate(&mut env);
            assert_eq!(
                open_record(&kms, &kek, b"rec-bounds", &env, 64).unwrap_err(),
                expected
            );
            assert_eq!(kms.unwrap_calls.get(), 0);
        };

        // 1) نص مشفّر مبتور أقصر من وسم GCM (0 و 15 بايت) -> 0 نداءات KMS
        for bad_len in [0usize, 15] {
            check(
                &|env| env.ciphertext.truncate(bad_len),
                EnvelopeError::CiphertextTooShort {
                    ciphertext_len: bad_len,
                    min_ciphertext_len: AES_GCM_TAG_LEN,
                },
            );
        }

        // 2) wrapped_dek فارغ -> 0 نداءات KMS
        check(
            &|env| env.wrapped_dek.clear(),
            EnvelopeError::EmptyWrappedDek,
        );

        // 3) wrapped_dek يتجاوز DEFAULT_MAX_WRAPPED_DEK_LEN -> 0 نداءات KMS
        check(
            &|env| env.wrapped_dek = vec![0xAAu8; DEFAULT_MAX_WRAPPED_DEK_LEN + 1],
            EnvelopeError::WrappedDekTooLarge {
                wrapped_dek_len: DEFAULT_MAX_WRAPPED_DEK_LEN + 1,
                max_wrapped_dek_len: DEFAULT_MAX_WRAPPED_DEK_LEN,
            },
        );
    }

    #[test]
    fn envelope_open_rejects_tampered_aad_ciphertext_nonce_and_wrapped_dek() {
        let kms = MockKms::new();
        let kek = KekHandle::new(3, 5);
        let record_id = b"acct-100";
        let plaintext = b"wire-transfer-order";

        // 1) تغيير record_id (AAD) يبطل المصادقة
        let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();
        assert_eq!(
            open_record(&kms, &kek, b"acct-999", &env, 128).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );

        // 2-4) العبث بالنص المشفّر أو الـ Nonce أو الـ wrapped_dek يبطل المصادقة
        let mutators: [fn(&mut SealedEnvelope); 3] = [
            |e| e.ciphertext[0] ^= 0x01,
            |e| e.nonce[0] ^= 0x80,
            |e| e.wrapped_dek[0] ^= 0x01,
        ];
        for mutate in mutators {
            let mut tampered = seal_record(&kms, &kek, record_id, plaintext).unwrap();
            mutate(&mut tampered);
            assert_eq!(
                open_record(&kms, &kek, record_id, &tampered, 128).unwrap_err(),
                EnvelopeError::AuthenticationFailed
            );
        }
    }

    #[test]
    fn envelope_open_rejects_cross_slot_swap_without_calling_kms() {
        let kms = MockKms::new();
        let kek_slot_1 = KekHandle::new(1, 7);
        let kek_slot_2 = KekHandle::new(2, 7);

        let env = seal_record(&kms, &kek_slot_1, b"rec-slot", b"tenant-secret").unwrap();
        let err = open_record(&kms, &kek_slot_2, b"rec-slot", &env, 64).unwrap_err();
        assert_eq!(
            err,
            EnvelopeError::SlotIdMismatch {
                kek_slot: 2,
                envelope_slot: 1,
            }
        );
        assert_eq!(kms.unwrap_calls.get(), 0);
    }

    #[test]
    fn envelope_aad_authenticates_slot_id_key_version_and_wrapped_dek_even_with_permissive_kms() {
        /// مزوّد KMS متساهل يُعيد نفس DEK بغض النظر عن slot_id أو key_version أو البايتات الزائدة
        /// في wrapped_dek، لإثبات أن AAD (Wrap-Before-Encrypt) يرفض العبث مستقلًا عن KMS.
        struct PermissiveKms;

        impl KekProvider for PermissiveKms {
            fn wrap_dek(&self, _kek: &KekHandle, dek: &SecretKey) -> Result<Vec<u8>, &'static str> {
                Ok(dek.as_bytes().to_vec())
            }

            fn unwrap_dek(
                &self,
                _kek: &KekHandle,
                wrapped: &[u8],
            ) -> Result<SecretKey, &'static str> {
                if wrapped.len() < 32 {
                    return Err("too short");
                }
                Ok(SecretKey::from_writer(|dek| {
                    dek.copy_from_slice(&wrapped[..32]);
                }))
            }
        }

        let kms = PermissiveKms;
        let kek_slot_1 = KekHandle::new(1, 5);
        let kek_slot_2 = KekHandle::new(2, 5);
        let kek_ver_6 = KekHandle::new(1, 6);
        let record_id = b"tenant-a/doc-1";

        // 1-3) تزوير slot_id أو key_version أو إلحاق بايتات بـ wrapped_dek يفشل في مصادقة AAD
        type EnvelopeMutator = fn(&mut SealedEnvelope);
        let cases: [(&KekHandle, EnvelopeMutator); 3] = [
            (&kek_slot_2, |e| e.slot_id = 2),
            (&kek_ver_6, |e| e.key_version = 6),
            (&kek_slot_1, |e| e.wrapped_dek.push(0x99)),
        ];
        for (open_kek, mutate) in cases {
            let mut env = seal_record(&kms, &kek_slot_1, record_id, b"sensitive-doc").unwrap();
            mutate(&mut env);
            assert_eq!(
                open_record(&kms, open_kek, record_id, &env, 64).unwrap_err(),
                EnvelopeError::AuthenticationFailed
            );
        }
    }

    #[test]
    fn envelope_aad_stack_boundary_and_oversized_record_id_fallback_match_wire_format() {
        let kms = MockKms::new();
        let kek = KekHandle::new(4, 9);
        let plaintext = b"oversized-aad-fallback-payload";

        // 75 ثابتة (domain 19 + slot 4 + ver 4 + key_commitment 32 + rec_len 8 + wrapped_len 8) + wrapped_dek 32 = 107
        // => record_id بطول 149 يملأ 256 بايت على المكدّس بالضبط، و150 و512 يعبران إلى مسار Vec<u8>.
        for record_len in [0usize, 32, 149, 150, 512] {
            let mut record_id: Vec<u8> = (0..record_len).map(|i| (i % 251) as u8).collect();
            let env = seal_record(&kms, &kek, &record_id, plaintext).unwrap();

            // التحقق من تطابق بايتات with_envelope_aad مع الصيغة السلكية القياسية v2 (CMT-4)
            let mut expected_aad = Vec::new();
            expected_aad.extend_from_slice(ENVELOPE_AAD_DOMAIN_V2);
            expected_aad.extend_from_slice(&env.slot_id.to_be_bytes());
            expected_aad.extend_from_slice(&env.key_version.to_be_bytes());
            expected_aad.extend_from_slice(&env.key_commitment);
            expected_aad.extend_from_slice(&(record_id.len() as u64).to_be_bytes());
            expected_aad.extend_from_slice(&record_id);
            expected_aad.extend_from_slice(&(env.wrapped_dek.len() as u64).to_be_bytes());
            expected_aad.extend_from_slice(&env.wrapped_dek);

            let actual_aad = with_envelope_aad(
                env.slot_id,
                env.key_version,
                &env.key_commitment,
                &record_id,
                &env.wrapped_dek,
                |aad| aad.to_vec(),
            )
            .unwrap();
            assert_eq!(actual_aad, expected_aad);

            let opened = open_record(&kms, &kek, &record_id, &env, plaintext.len()).unwrap();
            assert_eq!(opened.as_slice(), plaintext);

            // تعديل بايت واحد في record_id الطويل (بعد الحد 256) يجب أن يُفشل المصادقة
            if let Some(last) = record_id.last_mut() {
                *last ^= 0x01;
            } else {
                record_id.push(0x01);
            }
            assert_eq!(
                open_record(&kms, &kek, &record_id, &env, plaintext.len()).unwrap_err(),
                EnvelopeError::AuthenticationFailed
            );
        }
    }

    #[test]
    fn envelope_open_rejects_tampered_key_commitment() {
        let kms = MockKms::new();
        let kek = KekHandle::new(5, 2);
        let record_id = b"tenant-cmt4/rec-1";
        let plaintext = b"cmt4-commitment-tamper-payload";

        let mut env = seal_record(&kms, &kek, record_id, plaintext).unwrap();

        for byte_idx in [0usize, 15, 31] {
            env.key_commitment[byte_idx] ^= 0x01;
            assert_eq!(
                open_record(&kms, &kek, record_id, &env, plaintext.len()).unwrap_err(),
                EnvelopeError::AuthenticationFailed
            );
            env.key_commitment[byte_idx] ^= 0x01;
        }
    }

    #[test]
    fn envelope_cmt4_rejects_multi_key_swap_under_permissive_kms() {
        /// مزوّد KMS متساهل يسمح بتبديل الـ DEK المُعاد عند `unwrap_dek` إلى مفتاح مختلف
        /// (يحاكي محاولة فك نفس المظروف تحت مفتاح ثانٍ كما في هجمات Invisible Salamanders).
        struct SwappingKms {
            override_dek: std::cell::Cell<Option<[u8; 32]>>,
        }

        impl KekProvider for SwappingKms {
            fn wrap_dek(&self, _kek: &KekHandle, dek: &SecretKey) -> Result<Vec<u8>, &'static str> {
                Ok(dek.as_bytes().to_vec())
            }

            fn unwrap_dek(
                &self,
                _kek: &KekHandle,
                wrapped: &[u8],
            ) -> Result<SecretKey, &'static str> {
                if let Some(other) = self.override_dek.get() {
                    return Ok(SecretKey::new(other));
                }
                if wrapped.len() != 32 {
                    return Err("invalid wrapped DEK length");
                }
                Ok(SecretKey::from_writer(|dek| dek.copy_from_slice(wrapped)))
            }
        }

        let kms = SwappingKms {
            override_dek: std::cell::Cell::new(None),
        };
        let kek = KekHandle::new(6, 1);
        let record_id = b"tenant-multi-key/doc-7";
        let plaintext = b"must-commit-to-single-dek";

        let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();
        assert_eq!(
            open_record(&kms, &kek, record_id, &env, plaintext.len())
                .unwrap()
                .as_slice(),
            plaintext
        );

        // تبديل DEK بمفتاح مختلف يُرفض فورًا عند مقارنة key_commitment بزمن ثابت قبل فك التشفير
        let mut alternate_dek: [u8; 32] = env.wrapped_dek.as_slice().try_into().unwrap();
        alternate_dek[0] ^= 0xFF;
        kms.override_dek.set(Some(alternate_dek));
        assert_eq!(
            open_record(&kms, &kek, record_id, &env, plaintext.len()).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
    }

    #[test]
    fn envelope_hkdf_cmt4_domain_separates_encryption_key_and_commits_all_aad_fields() {
        let dek = SecretKey::new([0x3Au8; 32]);
        let nonce_a = [0x11u8; 12];
        let nonce_b = [0x12u8; 12];
        let dek_other = SecretKey::new([0x3Bu8; 32]);
        let record_id = b"tenant-a/rec-1";
        let wrapped_dek = [0x7Cu8; 32];

        let (enc_a, commit_a) =
            derive_envelope_keys(&dek, &nonce_a, 1, 1, record_id, &wrapped_dek).unwrap();
        let (enc_a_repeat, commit_a_repeat) =
            derive_envelope_keys(&dek, &nonce_a, 1, 1, record_id, &wrapped_dek).unwrap();
        let (enc_b, commit_b) =
            derive_envelope_keys(&dek, &nonce_b, 1, 1, record_id, &wrapped_dek).unwrap();
        let (enc_other, commit_other) =
            derive_envelope_keys(&dek_other, &nonce_a, 1, 1, record_id, &wrapped_dek).unwrap();

        // الاشتقاق حتمي لنفس (dek, nonce, slot_id, key_version, record_id, wrapped_dek)
        assert!(bool::from(enc_a.ct_eq(&enc_a_repeat)));
        assert_eq!(commit_a, commit_a_repeat);

        // فصل النطاق: enc_key يختلف عن raw dek وعن key_commitment
        assert!(!bool::from(enc_a.ct_eq(&dek)));
        assert_ne!(enc_a.as_bytes(), commit_a.as_bytes());
        assert_ne!(dek.as_bytes(), commit_a.as_bytes());

        // تغيير الـ nonce أو الـ dek يغيّر كلا المشتقين (enc_key و key_commitment)
        assert!(!bool::from(enc_a.ct_eq(&enc_b)));
        assert_ne!(commit_a, commit_b);
        assert!(!bool::from(enc_a.ct_eq(&enc_other)));
        assert_ne!(commit_a, commit_other);

        // CMT-4: تغيير بت واحد في أي من slot_id أو key_version أو record_id أو wrapped_dek
        // يغيّر key_commitment حتميًا (بينما يبقى enc_key مشتقًا من (dek, nonce) فقط).
        let (enc_diff_slot, commit_diff_slot) =
            derive_envelope_keys(&dek, &nonce_a, 2, 1, record_id, &wrapped_dek).unwrap();
        let (enc_diff_ver, commit_diff_ver) =
            derive_envelope_keys(&dek, &nonce_a, 1, 2, record_id, &wrapped_dek).unwrap();
        let (enc_diff_rec, commit_diff_rec) =
            derive_envelope_keys(&dek, &nonce_a, 1, 1, b"tenant-a/rec-2", &wrapped_dek).unwrap();
        let mut alt_wrapped = wrapped_dek;
        alt_wrapped[31] ^= 0x01;
        let (enc_diff_wrapped, commit_diff_wrapped) =
            derive_envelope_keys(&dek, &nonce_a, 1, 1, record_id, &alt_wrapped).unwrap();

        assert!(bool::from(enc_a.ct_eq(&enc_diff_slot)));
        assert!(bool::from(enc_a.ct_eq(&enc_diff_ver)));
        assert!(bool::from(enc_a.ct_eq(&enc_diff_rec)));
        assert!(bool::from(enc_a.ct_eq(&enc_diff_wrapped)));
        assert_ne!(commit_a, commit_diff_slot);
        assert_ne!(commit_a, commit_diff_ver);
        assert_ne!(commit_a, commit_diff_rec);
        assert_ne!(commit_a, commit_diff_wrapped);
    }

    /// ضرب في الحقل المنتهي `GF(2^128)` وفق خوارزمية NIST SP 800-38D Algorithm 1
    /// (`x^128 + x^7 + x^2 + x + 1`، القيمة العكسية `R = 0xE1 << 120`).
    fn gf128_mul(x: u128, y: u128) -> u128 {
        const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
        let mut z = 0u128;
        let mut v = y;
        for i in 0..128 {
            if ((x >> (127 - i)) & 1) == 1 {
                z ^= v;
            }
            let lsb = v & 1;
            v >>= 1;
            if lsb == 1 {
                v ^= R;
            }
        }
        z
    }

    /// اختبار تراجع حتمي لهجوم تصادم `GHASH` فوق `GF(2^128)` (CMT-1 مقابل CMT-4):
    /// 1. يشتق `enc_key` ويحسب مفتاح `GHASH` الفرعي الحقيقي `H = AES-256(enc_key, 0^128)`.
    /// 2. يبني معرّفَي سجل متساويَي الطول `record_id_1` و`record_id_2` يختلفان في كتلتَي `GHASH`
    ///    متتاليتين بمقدار `Delta_1` و`Delta_2 = Delta_1 * H` فوق `GF(2^128)`.
    /// 3. يُثبت أن `Aes256Gcm` الخام (وكذلك أي التزام CMT-1 يقتصر على `(dek, nonce)`) يقبل
    ///    كلا المعرّفين تحت نفس وسم المصادقة تمامًا.
    /// 4. يُثبت أن `open_record` يرفض `record_id_2` فورًا عند فحص `key_commitment` ثابت الزمن
    ///    بفضل التزام `CMT-4` الحقيقي الذي يبثّ البيانات الوصفية داخل `Hmac<Sha256>`.
    #[test]
    fn envelope_cmt4_rejects_gf128_ghash_record_id_collision_that_raw_aes_gcm_accepts() {
        use aes_gcm::aes::{Aes256, cipher::BlockCipherEncrypt};

        let kms = MockKms::new();
        let kek = KekHandle::new(9, 4);
        let plaintext = b"cmt4-blocks-linear-ghash-aad-collision";

        // يبدأ حقل `record_id` في `with_envelope_aad` عند الإزاحة 67 بايت:
        // domain(19) + slot(4) + ver(4) + key_commitment(32) + record_id_len(8) = 67.
        // 67 + 13 = 80 (= 5 * 16)، لذا تشغل البايتات [13..29] و[29..45] كتلتَي GHASH متتاليتين تمامًا!
        let record_id_1 = [0x41u8; 45];
        let env = seal_record(&kms, &kek, &record_id_1, plaintext).unwrap();

        // استرجاع DEK واشتقاق enc_key لحساب مفتاح GHASH الحقيقي H = AES-256(enc_key, 0^128).
        let dek = kms.unwrap_dek(&kek, &env.wrapped_dek).unwrap();
        let (enc_key, commit_1) = derive_envelope_keys(
            &dek,
            &env.nonce,
            env.slot_id,
            env.key_version,
            &record_id_1,
            &env.wrapped_dek,
        )
        .unwrap();
        assert_eq!(commit_1.as_bytes(), &env.key_commitment);

        let aes = Aes256::new(enc_key.as_bytes().into());
        let mut h_block = [0u8; 16].into();
        aes.encrypt_block(&mut h_block);
        let h = u128::from_be_bytes(h_block.into());

        // بناء تصادم GHASH: (Delta_1 * H) XOR Delta_2 = 0 في GF(2^128) => نفس وسم GCM بالضبط!
        let delta_1: u128 = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210;
        let delta_2: u128 = gf128_mul(delta_1, h);
        let d1_bytes = delta_1.to_be_bytes();
        let d2_bytes = delta_2.to_be_bytes();

        let mut record_id_2 = record_id_1;
        for i in 0..16 {
            record_id_2[13 + i] ^= d1_bytes[i];
            record_id_2[29 + i] ^= d2_bytes[i];
        }
        assert_ne!(record_id_1, record_id_2);

        // 1) إثبات أن Aes256Gcm الخام يقبل record_id_2 المزوّر تحت نفس النص المشفّر والوسم تمامًا!
        let raw_cipher = Aes256Gcm::new(enc_key.as_bytes().into());
        let raw_pt_1 = with_envelope_aad(
            env.slot_id,
            env.key_version,
            &env.key_commitment,
            &record_id_1,
            &env.wrapped_dek,
            |aad| {
                raw_cipher
                    .decrypt(
                        &Nonce::from(env.nonce),
                        Payload {
                            msg: &env.ciphertext,
                            aad,
                        },
                    )
                    .expect("raw Aes256Gcm must accept original record_id_1")
            },
        )
        .unwrap();
        let raw_pt_2 = with_envelope_aad(
            env.slot_id,
            env.key_version,
            &env.key_commitment,
            &record_id_2,
            &env.wrapped_dek,
            |aad| {
                raw_cipher
                    .decrypt(
                        &Nonce::from(env.nonce),
                        Payload {
                            msg: &env.ciphertext,
                            aad,
                        },
                    )
                    .expect("raw Aes256Gcm MUST collide and accept forged GF(2^128) record_id_2")
            },
        )
        .unwrap();
        assert_eq!(raw_pt_1.as_slice(), plaintext);
        assert_eq!(raw_pt_2.as_slice(), plaintext);

        // 2) إثبات أن التزام CMT-4 الحقيقي يختلف لـ record_id_2 وأن open_record يرفضه فورًا
        //    عند مقارنة key_commitment ثابتة الزمن قبل الوصول إلى Aes256Gcm::decrypt.
        let (_enc_key_2, commit_2) = derive_envelope_keys(
            &dek,
            &env.nonce,
            env.slot_id,
            env.key_version,
            &record_id_2,
            &env.wrapped_dek,
        )
        .unwrap();
        assert_ne!(commit_1, commit_2);
        assert_eq!(
            open_record(&kms, &kek, &record_id_2, &env, plaintext.len()).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
    }

    #[test]
    fn envelope_aad_len_fails_closed_on_usize_overflow() {
        const FIXED_LEN: usize = ENVELOPE_AAD_DOMAIN_V2.len() + 4 + 4 + 32 + 8 + 8;
        assert_eq!(envelope_aad_len(0, 0), Ok(FIXED_LEN));
        assert_eq!(envelope_aad_len(usize::MAX - FIXED_LEN, 0), Ok(usize::MAX));
        assert_eq!(
            envelope_aad_len(usize::MAX - FIXED_LEN + 1, 0),
            Err(EnvelopeError::AadLengthOverflow)
        );
        assert_eq!(
            envelope_aad_len(usize::MAX - FIXED_LEN, 1),
            Err(EnvelopeError::AadLengthOverflow)
        );
        assert_eq!(
            envelope_aad_len(usize::MAX, 0),
            Err(EnvelopeError::AadLengthOverflow)
        );
        assert_eq!(
            envelope_aad_len(0, usize::MAX),
            Err(EnvelopeError::AadLengthOverflow)
        );
    }
}
