//! الدرس 9.2: التشفير المصادَق (`AES-256-GCM`)، المقارنة ثابتة الزمن (`subtle`)،
//! وتصفير الأسرار تلقائيًا عند التحرير (`zeroize::ZeroizeOnDrop`).

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
pub use secret_primitives::{
    AesGcmInboundNonce, AesGcmNonceDomain, AesGcmOutboundNonce, CtDigest32, InboundNonce,
    NonceDomain, OutboundNonce, SecretBuffer, SecretKeyBytes,
};
use std::convert::Infallible;
use std::fmt;
use std::marker::PhantomData;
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
    /// مع الإبقاء على سقف [`DEFAULT_MAX_MESSAGES`]. محجوب في بناء الإنتاج الافتراضي.
    #[cfg(any(test, feature = "test-vectors"))]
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

    /// يعيد رقم التسلسل القادم الذي سيُصدر عند الاستدعاء التالي (أو `None` عند استنفاد `u64::MAX`).
    pub fn next_seq(&self) -> Option<u64> {
        self.next_seq
    }

    /// ينتج `(nonce, seq)` التالي كقيمة صادرة أفينية أحادية الاستخدام ([`AesGcmOutboundNonce`])؛
    /// ويرجع `Err(AeadError::RekeyRequired)` عند بلوغ `max_messages`
    /// أو `Err(AeadError::NonceOverflow)` بعد استنفاد `u64::MAX`.
    pub fn next_nonce(&mut self) -> Result<(AesGcmOutboundNonce, u64), AeadError> {
        if self.emitted >= self.max_messages {
            return Err(AeadError::RekeyRequired);
        }
        let seq = self.next_seq.ok_or(AeadError::NonceOverflow)?;
        self.next_seq = seq.checked_add(1);
        self.emitted += 1;
        let derived = derive_nonce(self.static_iv.as_bytes(), seq);
        let Ok(nonce) = OutboundNonce::<AesGcmNonceDomain>::try_from_writer(|out| {
            *out = derived;
            Ok::<(), Infallible>(())
        });
        Ok((nonce, seq))
    }
}

mod sealed {
    pub trait SealedSessionState {}
}

/// سمة مختومة لحالة جلسة [`AeadSession`] تمنع اختلاق حالات خارجية.
pub trait SessionState: sealed::SealedSessionState {}

/// حالة جلسة نشطة تسمح بالختم (`seal`) وفك التشفير (`open`).
pub struct Active;

impl sealed::SealedSessionState for Active {}
impl SessionState for Active {}

/// حالة جلسة بلغت حدّ الرسائل وتتطلب تدوير المفتاح (`rekey`) قبل أي تشفير جديد.
pub struct RekeyNeeded;

impl sealed::SealedSessionState for RekeyNeeded {}
impl SessionState for RekeyNeeded {}

/// جلسة `AES-256-GCM` مربوطة بالمفتاح بنمط `Typestate` تمتلك جدول مفتاح التشفير
/// وحالة عدّاد [`NonceSequence`] الرتيب معًا، فلا يمكن فصل المفتاح عن عدّاده أو إعادة
/// استخدامه مع عدّاد ثانٍ وقت الترجمة:
///
/// - `AeadSession<Active>::seal`: يشتق ويستهلك [`AesGcmOutboundNonce`] داخليًا ويعيد
///   `(ciphertext, seq)`، ويرفض التشفير بعد `max_messages` بـ [`AeadError::RekeyRequired`]
///   وبعد `u64::MAX` بـ [`AeadError::NonceOverflow`].
/// - `AeadSession::open`: يتحقق ويفك التشفير باستخدام [`AesGcmInboundNonce`] الوارد فقط.
/// - `into_rekey_needed` / `rekey`: انتقال حالة صريح يمنع `seal` وقت الترجمة على
///   `AeadSession<RekeyNeeded>` حتى تزويد مفتاح جديد و`static_iv` جديد.
///
/// # منع فصل `SecretKey` وإعادة استخدامه مع جلسة ثانية وقت الترجمة (`E0382`)
///
/// ```compile_fail,E0382
/// use level_09_crypto_pqc::aead::{AeadSession, SecretKey};
///
/// let key = SecretKey::new([0x42u8; 32]);
/// let _s1 = AeadSession::new(key, [0x01u8; 12]);
/// // ❌ خطأ ترجمة E0382: تم نقل ملكية SecretKey إلى الجلسة الأولى ولا يمكن فصله لإعادة استخدامه
/// let _s2 = AeadSession::new(key, [0x01u8; 12]);
/// ```
///
/// # منع استنساخ `AeadSession` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{AeadSession, SecretKey};
///
/// let session = AeadSession::new(SecretKey::new([0x42u8; 32]), [0x01u8; 12]);
/// // ❌ خطأ ترجمة E0599: AeadSession لا يطبّق Clone لمنع تكرار (Key, Nonce)
/// let _dup = session.clone();
/// ```
///
/// # منع استدعاء `seal` على جلسة في حالة `RekeyNeeded` وقت الترجمة (`E0599`)
///
/// ```compile_fail,E0599
/// use level_09_crypto_pqc::aead::{AeadSession, SecretKey};
///
/// let session = AeadSession::with_limit(SecretKey::new([0x42u8; 32]), [0x01u8; 12], 1);
/// let mut locked = session.into_rekey_needed();
/// // ❌ خطأ ترجمة E0599: AeadSession<RekeyNeeded> لا يملك دالة seal قبل استدعاء rekey()
/// let _ = locked.seal(b"aad", b"plaintext");
/// ```
pub struct AeadSession<S: SessionState = Active> {
    cipher: Aes256Gcm,
    nonces: NonceSequence,
    _state: PhantomData<fn() -> S>,
}

impl<S: SessionState> ZeroizeOnDrop for AeadSession<S> {}

impl<S: SessionState> fmt::Debug for AeadSession<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadSession")
            .field("cipher", &"[REDACTED]")
            .field("nonces", &self.nonces)
            .finish()
    }
}

impl AeadSession<Active> {
    /// ينشئ جلسة `AES-256-GCM` نشطة بامتلاك [`SecretKey`] مع عدّاد يبدأ من `0`
    /// وسقف إعادة التوليد الافتراضي [`DEFAULT_MAX_MESSAGES`] (`1 << 23`).
    pub fn new(key: SecretKey, static_iv: [u8; 12]) -> Self {
        Self::with_limit(key, static_iv, DEFAULT_MAX_MESSAGES)
    }

    /// ينشئ جلسة `AES-256-GCM` نشطة بامتلاك [`SecretKey`] وسقف رسائل مخصّص (`max_messages`).
    pub fn with_limit(key: SecretKey, static_iv: [u8; 12], max_messages: u64) -> Self {
        let cipher = Aes256Gcm::new(key.as_bytes().into());
        Self {
            cipher,
            nonces: NonceSequence::with_limit(static_iv, max_messages),
            _state: PhantomData,
        }
    }

    /// ينشئ جلسة تبدأ من رقم تسلسل محدد (للاختبارات ومتجهات `u64::MAX` فقط تحت `test-vectors`).
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn starting_at(key: SecretKey, static_iv: [u8; 12], start_seq: u64) -> Self {
        let cipher = Aes256Gcm::new(key.as_bytes().into());
        Self {
            cipher,
            nonces: NonceSequence::starting_at(static_iv, start_seq),
            _state: PhantomData,
        }
    }

    /// يشفّر حمولة ويصادق عليها مع `AAD` عبر توليد واستهلاك [`AesGcmOutboundNonce`] داخليًا،
    /// ويعيد `(ciphertext, seq)`.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, u64), AeadError> {
        let (nonce, seq) = self.nonces.next_nonce()?;
        let nonce_bytes = nonce.consume();
        let ciphertext = self
            .cipher
            .encrypt(
                &Nonce::from(*nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AeadError::EncryptionFailed)?;
        Ok((ciphertext, seq))
    }

    /// ينقل الجلسة صراحةً إلى حالة [`RekeyNeeded`] التي تمنع `seal` وقت الترجمة حتى استدعاء [`Self::rekey`].
    pub fn into_rekey_needed(self) -> AeadSession<RekeyNeeded> {
        AeadSession {
            cipher: self.cipher,
            nonces: self.nonces,
            _state: PhantomData,
        }
    }
}

impl<S: SessionState> AeadSession<S> {
    /// يفك تشفير نص مشفّر باستخدام [`AesGcmInboundNonce`] وارد من السلك ويتحقق من وسم المصادقة والـ `AAD`.
    pub fn open(
        &self,
        nonce: &InboundNonce<AesGcmNonceDomain>,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuffer, AeadError> {
        self.cipher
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

    /// يشتق [`AesGcmInboundNonce`] مطابقًا لرقم التسلسل `seq` باستخدام `static_iv` المملوك للجلسة.
    pub fn derive_inbound_nonce(&self, seq: u64) -> InboundNonce<AesGcmNonceDomain> {
        derive_inbound_nonce(self.nonces.static_iv.as_bytes(), seq)
    }

    /// يعيد عدد الرسائل الصادرة حتى الآن تحت مفتاح هذه الجلسة.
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

    /// يعيد `true` إذا بلغت الجلسة حدّ `max_messages` وتحتاج إلى [`Self::rekey`].
    pub fn needs_rekey(&self) -> bool {
        self.nonces.emitted() >= self.nonces.max_messages()
    }

    /// ينتقل إلى جلسة نشطة جديدة بمفتاح `new_key` و`new_static_iv` مع تصفير وإسقاط الجلسة القديمة
    /// والعودة إلى رقم التسلسل `0` بسقف [`DEFAULT_MAX_MESSAGES`].
    pub fn rekey(self, new_key: SecretKey, new_static_iv: [u8; 12]) -> AeadSession<Active> {
        let max_messages = self.nonces.max_messages();
        drop(self);
        AeadSession::with_limit(new_key, new_static_iv, max_messages)
    }

    /// ينتقل إلى جلسة نشطة جديدة بمفتاح `new_key` و`new_static_iv` وسقف رسائل مخصّص.
    pub fn rekey_with_limit(
        self,
        new_key: SecretKey,
        new_static_iv: [u8; 12],
        max_messages: u64,
    ) -> AeadSession<Active> {
        drop(self);
        AeadSession::with_limit(new_key, new_static_iv, max_messages)
    }
}

/// إعادة تصدير المقارنة ثابتة الزمن القياسية من `secret-primitives` عبر `subtle::ConstantTimeEq`.
///
/// تمنع تسريب البايتات عبر قياس زمن الاستجابة (Timing Side-Channel).
pub use secret_primitives::constant_time_eq;

/// يشفّر رسالة ويصادق عليها مع بيانات مرتبطة (`AAD`) باستخدام `AES-256-GCM`.
///
/// **قاعدة أمنية:** للجلسات المتدفقة استخدم [`AeadSession`] لربط المفتاح بالعدّاد الرتيب.
/// تستهلك هذه الدالة [`AesGcmOutboundNonce`] بالملكية (`move`) لمنع إعادة استخدام
/// نفس الـ `nonce` (12 بايت) مرتين تحت نفس المفتاح وقت الترجمة:
///
/// ```compile_fail,E0382
/// use level_09_crypto_pqc::aead::{NonceSequence, SecretKey, seal_aes_256_gcm};
///
/// let key = SecretKey::new([0x42u8; 32]);
/// let mut seq = NonceSequence::new([0x01u8; 12]);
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
    let nonce_bytes = nonce.consume();
    cipher
        .encrypt(
            &Nonce::from(*nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AeadError::EncryptionFailed)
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
    #[error("ciphertext length ({ciphertext_len}) exceeds maximum allowed ({max_ciphertext_len})")]
    CiphertextTooLarge {
        ciphertext_len: usize,
        max_ciphertext_len: usize,
    },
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
/// والـ `DEK` المغلَّف والنص المشفّر المصادَق.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub slot_id: u32,
    pub key_version: u32,
    pub nonce: [u8; 12],
    pub wrapped_dek: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

const ENVELOPE_AAD_DOMAIN_V1: &[u8] = b"rl-envelope-aead-v1";
const ENVELOPE_AAD_STACK_CAP: usize = 256;

fn write_envelope_aad(
    dst: &mut [u8],
    slot_id: u32,
    key_version: u32,
    record_id: &[u8],
    wrapped_dek: &[u8],
) {
    let mut pos = 0usize;
    let mut push = |bytes: &[u8]| {
        dst[pos..pos + bytes.len()].copy_from_slice(bytes);
        pos += bytes.len();
    };
    push(ENVELOPE_AAD_DOMAIN_V1);
    push(&slot_id.to_be_bytes());
    push(&key_version.to_be_bytes());
    push(&(record_id.len() as u64).to_be_bytes());
    push(record_id);
    push(&(wrapped_dek.len() as u64).to_be_bytes());
    push(wrapped_dek);
    debug_assert_eq!(pos, dst.len());
}

/// يبني الـ `AAD` الملتزم بالمفتاح (`Wrap-Before-Encrypt`) على المكدّس داخل مخزن `[u8; 256]`
/// دون أي تخصيص على الكومة للحالات المعتادة، ولا يلجأ إلى `Vec<u8>` إلا عندما يتجاوز الطول
/// الفعلي للـ `AAD` سقف 256 بايت، مع الحفاظ على الصيغة السلكية الدقيقة بايتًا ببايت.
fn with_envelope_aad<R>(
    slot_id: u32,
    key_version: u32,
    record_id: &[u8],
    wrapped_dek: &[u8],
    f: impl FnOnce(&[u8]) -> R,
) -> R {
    let fixed_len = ENVELOPE_AAD_DOMAIN_V1.len() + 4 + 4 + 8 + 8;
    let total_len = fixed_len
        .checked_add(record_id.len())
        .and_then(|n| n.checked_add(wrapped_dek.len()));
    if let Some(len) = total_len
        && len <= ENVELOPE_AAD_STACK_CAP
    {
        let mut stack_buf = [0u8; ENVELOPE_AAD_STACK_CAP];
        write_envelope_aad(
            &mut stack_buf[..len],
            slot_id,
            key_version,
            record_id,
            wrapped_dek,
        );
        f(&stack_buf[..len])
    } else {
        let mut heap_buf = Vec::with_capacity(total_len.unwrap_or(0));
        heap_buf.extend_from_slice(ENVELOPE_AAD_DOMAIN_V1);
        heap_buf.extend_from_slice(&slot_id.to_be_bytes());
        heap_buf.extend_from_slice(&key_version.to_be_bytes());
        heap_buf.extend_from_slice(&(record_id.len() as u64).to_be_bytes());
        heap_buf.extend_from_slice(record_id);
        heap_buf.extend_from_slice(&(wrapped_dek.len() as u64).to_be_bytes());
        heap_buf.extend_from_slice(wrapped_dek);
        f(&heap_buf)
    }
}

/// يشفّر سجلًا بنمط التشفير المغلَّف الملتزم بالمفتاح (**Wrap-Before-Encrypt**):
/// 1. يولّد `DEK` عشوائيًا داخل [`SecretKey`] عبر [`SecretKey::try_from_writer`] و[`AesGcmOutboundNonce`] عشوائيًا عبر `getrandom::fill`.
/// 2. يغلّف `DEK` **أولًا** عبر [`KekProvider::wrap_dek`] لإنتاج `wrapped_dek`.
/// 3. يبني `AAD` مفصول النطاق ومسبوق الطول على المكدّس (`[u8; 256]` مع احتياطي `Vec<u8>`) يربط `slot_id` و`key_version` و`record_id` و`wrapped_dek`.
/// 4. يستهلك الـ `OutboundNonce` ويشفّر الحمولة محليًا بـ `AES-256-GCM` فوق هذا الـ `AAD`.
///    يُصفَّر `DEK` تلقائيًا عند كل مسار خروج أو خطأ.
pub fn seal_record(
    kms: &impl KekProvider,
    kek: &KekHandle,
    record_id: &[u8],
    plaintext: &[u8],
) -> Result<SealedEnvelope, EnvelopeError> {
    let dek = SecretKey::try_from_writer(|out| {
        getrandom::fill(out).map_err(|_| EnvelopeError::RngFailed)
    })?;
    let nonce = AesGcmOutboundNonce::try_from_writer(|out| {
        getrandom::fill(out).map_err(|_| EnvelopeError::RngFailed)
    })?;

    // تغليف DEK أولًا (Wrap-Before-Encrypt) لربط wrapped_dek داخل وسم مصادقة AEAD
    let wrapped_dek = kms.wrap_dek(kek, &dek).map_err(EnvelopeError::KmsFailed)?;
    let nonce_bytes = nonce.consume();

    let cipher = Aes256Gcm::new(dek.as_bytes().into());
    let ciphertext = with_envelope_aad(
        kek.slot_id,
        kek.key_version,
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
    )?;

    Ok(SealedEnvelope {
        slot_id: kek.slot_id,
        key_version: kek.key_version,
        nonce: *nonce_bytes,
        wrapped_dek,
        ciphertext,
    })
}

/// يفك تشفير [`SealedEnvelope`] ويعيد النص الواضح داخل [`SecretBuffer`] (`ZeroizeOnDrop` وحجب `Debug`).
///
/// **ضوابط دفاعية قبل استدعاء `KMS` أو فك التشفير:**
/// 1. التحقق من تطابق `kek.slot_id == env.slot_id` لمنع تبديل المظاريف عبر فتحات `KMS`.
/// 2. التحقق من تطابق `kek.key_version == env.key_version` لتجنّب استدعاءات `KMS` مهدورة.
/// 3. التحقق من أن `env.ciphertext.len() <= max_plaintext.saturating_add(16)` لمنع تخصيص ذاكرة غير محدود (`OOM DoS`).
/// 4. المصادقة على `slot_id` و`key_version` و`record_id` و`wrapped_dek` داخل `AAD` مع [`AesGcmInboundNonce`].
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
    let max_ciphertext_len = max_plaintext.saturating_add(16);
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
    let cipher = Aes256Gcm::new(dek.as_bytes().into());
    let plaintext = with_envelope_aad(
        env.slot_id,
        env.key_version,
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
    )?;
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
        assert_zeroize_on_drop::<SecretBuffer>();
        assert_zeroize_on_drop::<NonceSequence>();
        assert_zeroize_on_drop::<AeadSession<Active>>();
        assert_zeroize_on_drop::<AeadSession<RekeyNeeded>>();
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
        let n0_bytes = n0.consume();
        let n1_bytes = n1.consume();
        assert_eq!(s0, 0);
        assert_eq!(s1, 1);
        assert_eq!(&*n0_bytes, &iv);
        assert_eq!(&n1_bytes[0..4], &iv[0..4]);
        assert_eq!(n1_bytes[11], 0x0F ^ 0x01);
        assert_ne!(&*n0_bytes, &*n1_bytes);
        assert_eq!(&derive_nonce(&iv, 1), &*n1_bytes);

        // عند الوصول إلى u64::MAX يُسمح باستخدامه مرة واحدة ثم يُرفض الالتفاف بـ NonceOverflow
        let mut near_limit = NonceSequence::starting_at(iv, u64::MAX);
        let (n_max, s_max) = near_limit.next_nonce().unwrap();
        assert_eq!(s_max, u64::MAX);
        assert_eq!(&*n_max.consume(), &derive_nonce(&iv, u64::MAX));
        assert_eq!(
            near_limit.next_nonce().unwrap_err(),
            AeadError::NonceOverflow
        );
    }

    #[test]
    fn aead_session_seals_opens_enforces_rekey_overflow_and_transitions() {
        let iv = [0x33u8; 12];
        let mut session = AeadSession::with_limit(SecretKey::new([0x55u8; 32]), iv, 2);
        assert_eq!(session.emitted(), 0);
        assert_eq!(session.max_messages(), 2);
        assert_eq!(session.next_seq(), Some(0));
        assert!(!session.needs_rekey());

        let rendered = format!("{session:?}");
        assert!(rendered.contains("AeadSession"));
        assert!(rendered.contains("[REDACTED]"));

        let (ct0, seq0) = session.seal(b"hdr-0", b"msg-0").unwrap();
        let (ct1, seq1) = session.seal(b"hdr-1", b"msg-1").unwrap();
        assert_eq!((seq0, seq1), (0, 1));
        assert!(session.needs_rekey());

        // التحقق بفك التشفير عبر InboundNonce
        let in0 = session.derive_inbound_nonce(seq0);
        let in1 = derive_inbound_nonce(&iv, seq1);
        assert_eq!(
            session.open(&in0, b"hdr-0", &ct0).unwrap().as_slice(),
            b"msg-0"
        );
        assert_eq!(
            session.open(&in1, b"hdr-1", &ct1).unwrap().as_slice(),
            b"msg-1"
        );

        // بعد بلوغ max_messages يُرفض الختم بـ RekeyRequired
        assert_eq!(
            session.seal(b"hdr-2", b"msg-2").unwrap_err(),
            AeadError::RekeyRequired
        );

        // الانتقال الصريح إلى RekeyNeeded يسمح بـ open لكنه يمنع seal حتى استدعاء rekey
        let locked = session.into_rekey_needed();
        assert_eq!(
            locked.open(&in0, b"hdr-0", &ct0).unwrap().as_slice(),
            b"msg-0"
        );

        let mut rotated = locked.rekey(SecretKey::new([0x66u8; 32]), [0x44u8; 12]);
        assert_eq!(rotated.emitted(), 0);
        assert_eq!(rotated.next_seq(), Some(0));
        let (ct_new, seq_new) = rotated.seal(b"hdr-new", b"fresh-epoch").unwrap();
        assert_eq!(seq_new, 0);
        let in_new = rotated.derive_inbound_nonce(seq_new);
        assert_eq!(
            rotated
                .open(&in_new, b"hdr-new", &ct_new)
                .unwrap()
                .as_slice(),
            b"fresh-epoch"
        );
        // الرسالة القديمة لا تُفك تحت المفتاح الجديد
        assert_eq!(
            rotated.open(&in0, b"hdr-0", &ct0).unwrap_err(),
            AeadError::AuthenticationFailed
        );

        // رفض فيضان u64::MAX في AeadSession
        let mut at_max = AeadSession::starting_at(SecretKey::new([0x77u8; 32]), iv, u64::MAX);
        let (ct_max, s_max) = at_max.seal(b"max", b"last").unwrap();
        assert_eq!(s_max, u64::MAX);
        assert_eq!(
            at_max
                .open(&at_max.derive_inbound_nonce(s_max), b"max", &ct_max)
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
        assert_eq!(limited.next_nonce().unwrap_err(), AeadError::RekeyRequired);
        assert_eq!(limited.next_nonce().unwrap_err(), AeadError::RekeyRequired);

        // سقف صفري يرفض التشفير فورًا ويطلب إعادة توليد المفتاح
        let mut zero_limit = NonceSequence::with_limit(iv, 0);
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
    fn envelope_open_rejects_tampered_aad_ciphertext_nonce_and_wrapped_dek() {
        let kms = MockKms::new();
        let kek = KekHandle::new(3, 5);
        let record_id = b"acct-100";
        let plaintext = b"wire-transfer-order";

        let env = seal_record(&kms, &kek, record_id, plaintext).unwrap();

        // 1) تغيير record_id (AAD) يبطل المصادقة
        assert_eq!(
            open_record(&kms, &kek, b"acct-999", &env, 128).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );

        // 2) تغيير بت واحد في النص المشفّر يبطل المصادقة
        let mut bad_ct = env.clone();
        bad_ct.ciphertext[0] ^= 0x01;
        assert_eq!(
            open_record(&kms, &kek, record_id, &bad_ct, 128).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );

        // 3) تغيير بت واحد في الـ Nonce يبطل المصادقة
        let mut bad_nonce = env.clone();
        bad_nonce.nonce[0] ^= 0x80;
        assert_eq!(
            open_record(&kms, &kek, record_id, &bad_nonce, 128).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );

        // 4) التلاعب بالـ wrapped_dek ينتج DEK خاطئًا ويفشل المصادقة
        let mut bad_wrapped = env.clone();
        bad_wrapped.wrapped_dek[0] ^= 0x01;
        assert_eq!(
            open_record(&kms, &kek, record_id, &bad_wrapped, 128).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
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

        let env = seal_record(&kms, &kek_slot_1, record_id, b"sensitive-doc").unwrap();

        // 1) تزوير slot_id في المظروف ليطابق kek_slot_2 يفشل في مصادقة AAD
        let mut forged_slot = env.clone();
        forged_slot.slot_id = 2;
        assert_eq!(
            open_record(&kms, &kek_slot_2, record_id, &forged_slot, 64).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );

        // 2) تزوير key_version في المظروف ليطابق kek_ver_6 يفشل في مصادقة AAD
        let mut forged_version = env.clone();
        forged_version.key_version = 6;
        assert_eq!(
            open_record(&kms, &kek_ver_6, record_id, &forged_version, 64).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );

        // 3) إلحاق بايتات بـ wrapped_dek (تتجاهلها PermissiveKms) يفشل في مصادقة AAD
        let mut tampered_wrapped = env.clone();
        tampered_wrapped.wrapped_dek.push(0x99);
        assert_eq!(
            open_record(&kms, &kek_slot_1, record_id, &tampered_wrapped, 64).unwrap_err(),
            EnvelopeError::AuthenticationFailed
        );
    }

    #[test]
    fn envelope_aad_stack_boundary_and_oversized_record_id_fallback_match_wire_format() {
        let kms = MockKms::new();
        let kek = KekHandle::new(4, 9);
        let plaintext = b"oversized-aad-fallback-payload";

        // 43 ثابتة (domain 19 + slot 4 + ver 4 + rec_len 8 + wrapped_len 8) + wrapped_dek 32 = 75
        // => record_id بطول 181 يملأ 256 بايت على المكدّس بالضبط، و182 و512 يعبران إلى مسار Vec<u8>.
        for record_len in [0usize, 32, 181, 182, 512] {
            let record_id: Vec<u8> = (0..record_len).map(|i| (i % 251) as u8).collect();
            let env = seal_record(&kms, &kek, &record_id, plaintext).unwrap();

            // التحقق من تطابق بايتات with_envelope_aad مع الصيغة السلكية القياسية لـ PR #619
            let mut expected_aad = Vec::new();
            expected_aad.extend_from_slice(ENVELOPE_AAD_DOMAIN_V1);
            expected_aad.extend_from_slice(&env.slot_id.to_be_bytes());
            expected_aad.extend_from_slice(&env.key_version.to_be_bytes());
            expected_aad.extend_from_slice(&(record_id.len() as u64).to_be_bytes());
            expected_aad.extend_from_slice(&record_id);
            expected_aad.extend_from_slice(&(env.wrapped_dek.len() as u64).to_be_bytes());
            expected_aad.extend_from_slice(&env.wrapped_dek);

            let actual_aad = with_envelope_aad(
                env.slot_id,
                env.key_version,
                &record_id,
                &env.wrapped_dek,
                |aad| aad.to_vec(),
            );
            assert_eq!(actual_aad, expected_aad);

            let opened = open_record(&kms, &kek, &record_id, &env, plaintext.len()).unwrap();
            assert_eq!(opened.as_slice(), plaintext);

            // تعديل بايت واحد في record_id الطويل (بعد الحد 256) يجب أن يُفشل المصادقة
            let mut tampered_id = record_id.clone();
            if let Some(last) = tampered_id.last_mut() {
                *last ^= 0x01;
            } else {
                tampered_id.push(0x01);
            }
            assert_eq!(
                open_record(&kms, &kek, &tampered_id, &env, plaintext.len()).unwrap_err(),
                EnvelopeError::AuthenticationFailed
            );
        }
    }
}
