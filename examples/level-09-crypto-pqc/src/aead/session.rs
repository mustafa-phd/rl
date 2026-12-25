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

/// السقف الافتراضي لطول النص الواضح المقبول في [`AeadOpener::open`] (`64 KiB`)
/// لرفض الحمولات المتضخمة **قبل** أي تخصيص على الكومة (`OOM DoS`) بضبط مغلق على الفشل (`Fail-Closed`).
pub const DEFAULT_MAX_PLAINTEXT_LEN: usize = 64 * 1024;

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

/// نتيجة خطوة ختم أفينية (`Affine Transition`) من [`AeadSealer<Active>::seal_in_place`]
/// و[`AeadSealer<Active>::seal`]: تعيد [`SealerStep::Active`] طالما بقيت رسائل متاحة تحت
/// المفتاح الحالي، وتنتقل تلقائيًا إلى [`SealerStep::RekeyNeeded`] فور بلوغ `max_messages`
/// أو استنفاد `u64::MAX` بحيث يمنع المترجم أي ختم إضافي قبل استدعاء [`AeadSealer::rekey`].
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
/// use level_09_crypto_pqc::aead::{AeadSealer, SealerStep, SecretKey, SecretKeyBytes};
///
/// let sealer = AeadSealer::with_limit(
///     SecretKey::new([0x42u8; 32]),
///     SecretKeyBytes::new([0x01u8; 12]),
///     NonZeroU64::new(1).unwrap(),
/// );
/// let (_ct, _seq, step) = sealer.seal(b"aad", b"msg-1").unwrap();
/// let SealerStep::RekeyNeeded(locked) = step else { unreachable!() };
/// // ❌ خطأ ترجمة E0599: AeadSealer<RekeyNeeded> لا يملك دالة seal قبل استدعاء rekey()
/// let _ = locked.seal(b"aad", b"msg-2");
/// ```
///
/// # منع إعادة استخدام `AeadSealer` بعد استهلاكه في `seal` وقت الترجمة (`E0382`)
///
/// ```compile_fail,E0382
/// use level_09_crypto_pqc::aead::{AeadSealer, SecretKey, SecretKeyBytes};
///
/// let sealer = AeadSealer::new(SecretKey::new([0x42u8; 32]), SecretKeyBytes::new([0x01u8; 12]));
/// let _ = sealer.seal(b"aad", b"msg-1").unwrap();
/// // ❌ خطأ ترجمة E0382: استُهلك sealer بالملكية في seal() ويجب مطابقة SealerStep لإكمال الختم
/// let _ = sealer.seal(b"aad", b"msg-2");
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

    fn encrypt_in_place_reserved(
        &self,
        nonce: AesGcmOutboundNonce,
        aad: &[u8],
        plaintext_len: usize,
        buffer: &mut impl Buffer,
    ) -> Result<(), AeadError> {
        super::oneshot::encrypt_in_place_reserved(&self.cipher, nonce, aad, plaintext_len, buffer)
    }

    fn seal_in_place_raw(
        &mut self,
        aad: &[u8],
        buffer: &mut impl Buffer,
    ) -> Result<u64, AeadError> {
        let plaintext_len = buffer.len();
        buffer
            .extend_from_slice(&[0u8; AES_GCM_TAG_LEN])
            .map_err(|_| AeadError::EncryptionFailed)?;
        let (nonce, seq) = match self.nonces.next_nonce() {
            Ok(pair) => pair,
            Err(err) => {
                buffer.truncate(plaintext_len);
                return Err(err);
            }
        };
        self.encrypt_in_place_reserved(nonce, aad, plaintext_len, buffer)?;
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

    /// غلاف مريح أفيني (`Affine Typestate`) يتحقق من حدود إعادة التوليد وفيضان العداد عبر إصدار `Nonce` أولًا قبل أي تخصيص،
    /// ثم يغلّف المخزن الوسيط بـ [`Zeroizing`] ويُفوّض التشفير للمسار الموضعي (`AeadInOut::encrypt_inout_detached`)،
    /// ويعيد `(ciphertext, seq, SealerStep)` بحيث يُجبر المترجم المستدعي على مطابقة [`SealerStep::Active`]
    /// أو [`SealerStep::RekeyNeeded`] بعد كل عملية ختم تمامًا مثل [`Self::seal_in_place`].
    pub fn seal(
        mut self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, u64, SealerStep), AeadError> {
        let (nonce, seq) = self.nonces.next_nonce()?;
        let mut buf = Zeroizing::new(Vec::with_capacity(
            plaintext.len().saturating_add(AES_GCM_TAG_LEN),
        ));
        buf.extend_from_slice(plaintext);
        buf.extend_from_slice(&[0u8; AES_GCM_TAG_LEN]);
        self.encrypt_in_place_reserved(nonce, aad, plaintext.len(), &mut *buf)?;
        let step = if self.needs_rekey() || self.nonces.next_seq().is_none() {
            SealerStep::RekeyNeeded(self.into_rekey_needed())
        } else {
            SealerStep::Active(self)
        };
        Ok((std::mem::take(&mut *buf), seq, step))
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
enum ReplayWindow {
    #[default]
    Empty,
    Active {
        highest_seq: u64,
        bitmap: u64,
    },
}

impl ReplayWindow {
    fn check(&self, seq: u64) -> Result<(), AeadError> {
        let Self::Active {
            highest_seq,
            bitmap,
        } = *self
        else {
            return Ok(());
        };
        if seq > highest_seq {
            return Ok(());
        }
        let delta = highest_seq - seq;
        if delta >= 64 || (bitmap & (1u64 << delta)) != 0 {
            return Err(AeadError::ReplayDetected);
        }
        Ok(())
    }

    fn accept(&mut self, seq: u64) {
        match self {
            Self::Empty => {
                *self = Self::Active {
                    highest_seq: seq,
                    bitmap: 1u64,
                };
            }
            Self::Active {
                highest_seq,
                bitmap,
            } => {
                if seq > *highest_seq {
                    let shift = seq - *highest_seq;
                    if shift >= 64 {
                        *bitmap = 1u64;
                    } else {
                        *bitmap = (*bitmap << shift) | 1u64;
                    }
                    *highest_seq = seq;
                } else {
                    let delta = *highest_seq - seq;
                    debug_assert!(delta < 64);
                    *bitmap |= 1u64 << delta;
                }
            }
        }
    }
}

/// قناة فتح اتجاهية (`AES-256-GCM`) تمتلك مفتاح الاستقبال و`static_iv` ونافذة منزلقة (64 بت)
/// مضادة لإعادة التشغيل، وتكشف فقط `open_in_place` و`open_bounded` و`open` و`rekey`.
///
/// تفرض القناة ضبطًا دفاعيًا مغلقًا على الفشل (`Fail-Closed`) **قبل** أي تخصيص على الكومة:
/// - تتحقق `open_in_place` من نافذة منع إعادة التشغيل ومن أن `buffer.len() >= AES_GCM_TAG_LEN`
///   قبل اشتقاق الـ `Nonce` وفك التشفير.
/// - تتحقق `open_bounded` من نافذة منع إعادة التشغيل ومن أن
///   `AES_GCM_TAG_LEN <= ciphertext.len() <= max_plaintext.saturating_add(AES_GCM_TAG_LEN)`
///   قبل حجز مخزن فك التشفير، بينما تفوّض `open` إليها بسقف افتراضي [`DEFAULT_MAX_PLAINTEXT_LEN`].
/// - لا تتقدّم نافذة منع إعادة التشغيل إلا **بعد** نجاح التحقق من وسم `AES-256-GCM`، لمنع المهاجم
///   غير المصادَق من إزاحة النافذة وإسقاط الإطارات الصالحة اللاحقة.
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
        match self.replay_window {
            ReplayWindow::Empty => None,
            ReplayWindow::Active { highest_seq, .. } => Some(highest_seq),
        }
    }

    /// يفك التشفير ويصادق على `AAD` في الموضع (`In-Place`) داخل مخزن يملكه المستدعي بصفر تخصيص على الكومة؛
    /// يتحقق أولًا من نافذة منع إعادة التشغيل ومن أن `buffer.len() >= AES_GCM_TAG_LEN`
    /// (`AeadError::CiphertextTooShort`) قبل اشتقاق الـ `Nonce` وفك التشفير،
    /// ويزيل وسم المصادقة (`16` بايت) من ذيل المخزن عند النجاح، ولا تتقدّم النافذة إلا بعد نجاح المصادقة.
    pub fn open_in_place(
        &mut self,
        seq: u64,
        aad: &[u8],
        buffer: &mut impl Buffer,
    ) -> Result<(), AeadError> {
        self.replay_window.check(seq)?;
        if buffer.len() < AES_GCM_TAG_LEN {
            return Err(AeadError::CiphertextTooShort {
                ciphertext_len: buffer.len(),
                min_ciphertext_len: AES_GCM_TAG_LEN,
            });
        }
        let inbound = derive_inbound_nonce(self.static_iv.as_bytes(), seq);
        self.cipher
            .decrypt_in_place(&Nonce::from(*inbound.as_bytes()), aad, buffer)
            .map_err(|_| AeadError::AuthenticationFailed)?;
        self.replay_window.accept(seq);
        Ok(())
    }

    /// يفك التشفير ويصادق على `AAD` بسقف صريح لطول النص الواضح (`max_plaintext`) ويعيد الناتج داخل [`SecretBuffer`].
    ///
    /// **ضبط دفاعي مغلق على الفشل (`Fail-Closed`) قبل تخصيص الذاكرة:**
    /// يتحقق بالترتيب من نافذة منع إعادة التشغيل، ثم من أن
    /// `AES_GCM_TAG_LEN <= ciphertext.len() <= max_plaintext.saturating_add(AES_GCM_TAG_LEN)`
    /// بإرجاع [`AeadError::CiphertextTooShort`] أو [`AeadError::CiphertextTooLarge`]
    /// **قبل** أي حجز عبر `Vec::with_capacity`، ولا تتقدّم نافذة منع إعادة التشغيل إلا بعد نجاح المصادقة.
    pub fn open_bounded(
        &mut self,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
        max_plaintext: usize,
    ) -> Result<SecretBuffer, AeadError> {
        self.replay_window.check(seq)?;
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
        let mut buf = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        buf.extend_from_slice(ciphertext);
        self.open_in_place(seq, aad, &mut *buf)?;
        Ok(SecretBuffer::new(std::mem::take(&mut *buf)))
    }

    /// غلاف مريح مغلق على الفشل يفوّض إلى [`Self::open_bounded`] بسقف افتراضي [`DEFAULT_MAX_PLAINTEXT_LEN`]
    /// (`64 KiB`) ويعيد النص الواضح داخل [`SecretBuffer`].
    pub fn open(
        &mut self,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBuffer, AeadError> {
        self.open_bounded(seq, aad, ciphertext, DEFAULT_MAX_PLAINTEXT_LEN)
    }

    /// يدوّر مفتاح الاستقبال و`static_iv` المحمي بـ [`SecretKeyBytes<12>`] مع تصفير القناة القديمة
    /// وإعادة تهيئة نافذة منع إعادة التشغيل.
    pub fn rekey(self, new_key: SecretKey, new_static_iv: SecretKeyBytes<12>) -> Self {
        drop(self);
        Self::new(new_key, new_static_iv)
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
