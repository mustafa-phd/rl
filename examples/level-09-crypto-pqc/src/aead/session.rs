//! الدرس 9.2: قنوات التشفير الاتجاهية (`AeadSealer<S>` و[`AeadOpener`]) بنمط `Typestate`
//! واشتقاق المفاتيح الاتجاهية عبر `HKDF-SHA256` مع نافذة منع إعادة التشغيل (64-bit).

use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{AeadInOut, Buffer, KeyInit},
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::hkdf::Prk;

use super::primitives::{
    AES_GCM_TAG_LEN, AeadError, AesGcmOutboundNonce, DEFAULT_MAX_MESSAGES_NONZERO, NonceSequence,
    SecretBuffer, SecretKey, SecretKeyBytes, derive_inbound_nonce,
};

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
    /// مع عدّاد يبدأ من `0` وسقف إعادة التوليد الافتراضي [`crate::aead::DEFAULT_MAX_MESSAGES`] (`1 << 23`).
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
