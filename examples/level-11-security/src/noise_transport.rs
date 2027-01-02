//! الدرس 11.3: النقل الآمن ببروتوكول Noise (`Noise_XX_25519_ChaChaPoly_SHA256`) عبر `snow`.
//!
//! **تنبيهات الإنتاج عند استخدام النقل فوق الشبكة:**
//! - **تأطير الطول عبر TCP:** رسائل Noise هي حزم محدّدة الطول (بحدّ أقصى 65,535 بايت) وليست دفق بايتات؛
//!   اقرن كل `Vec<u8>` ناتج بترويسة طول `u16` بترتيب **Big-Endian** (كما في الدرس `9.1`) قبل الإرسال عبر TCP.
//! - **تصفير النص الصريح الحساس:** تُعيد [`NoiseSession::decrypt`] النص الواضح داخل [`SecretBuffer`]
//!   (`ZeroizeOnDrop` مع حجب `Debug`) لضمان مسح الذاكرة تلقائيًا عند `Drop`.
//! - **تثبيت الهوية بعد المصافحة:** فور اكتمال مصافحة `Noise_XX` وقبل الوثوق بأي رسالة، تحقّق من
//!   [`NoiseSession::remote_static_public_key`] بزمن ثابت عبر `subtle::ConstantTimeEq`
//!   (كما في [`crate::hardening::verify_pinned_fingerprint`]).

pub use secret_primitives::SecretBuffer;
use std::marker::PhantomData;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

/// نمط مصافحة Noise المتبادلة المصادقة (3 رسائل: `-> e`, `<- e, ee, s, es`, `-> s, se`).
pub const NOISE_XX_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";

/// الحد الأقصى لحجم رسالة Noise وفق المواصفة (65535 بايت).
pub const MAX_NOISE_MESSAGE_LEN: usize = 65_535;
const AEAD_TAG_LEN: usize = 16;

/// أخطاء مصافحة أو نقل جلسة Noise.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NoiseError {
    #[error("payload exceeds Noise maximum plaintext length ({max} bytes)")]
    PayloadTooLarge { max: usize },
    #[error("ciphertext exceeds Noise maximum wire message length ({max} bytes)")]
    MessageTooLarge { max: usize },
    #[error("output buffer too small: required {required} bytes, provided {provided} bytes")]
    OutputBufferTooSmall { required: usize, provided: usize },
    #[error("remote static public key is missing after Noise handshake")]
    MissingRemoteStaticKey,
    #[error("remote static public key does not match pinned key")]
    RemoteKeyMismatch,
    #[error("snow protocol error: {0}")]
    Snow(#[from] snow::Error),
}

mod sealed {
    /// سمة داخلية خاصة تمنع أي وحدة خارجية من اختراع حالة تثبيت مفتاح مزوّرة.
    pub trait Sealed {}
}

/// سمة مختومة تحصر حالات تثبيت المفتاح العام لجلسة [`NoiseSession`].
pub trait PinState: sealed::Sealed {}

/// حالة جلسة Noise بعد اكتمال المصافحة وقبل تثبيت المفتاح العام الثابت للطرف المقابل.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unpinned(());

/// حالة جلسة Noise بعد التحقق ثابت الزمن من المفتاح العام الثابت للطرف المقابل.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pinned(());

impl sealed::Sealed for Unpinned {}
impl sealed::Sealed for Pinned {}
impl PinState for Unpinned {}
impl PinState for Pinned {}

/// جلسة نقل مشفّرة ومصادَق عليها بعد اكتمال مصافحة Noise بآلة حالة مختومة لتثبيت مفتاح النظير.
///
/// يمنع استدعاء `encrypt` أو `decrypt` على جلسة غير مثبَّتة (`NoiseSession<Unpinned>`):
///
/// ```compile_fail,E0599
/// use level_11_security::noise_transport::establish_xx_session_pair;
///
/// let (mut initiator, _responder) = establish_xx_session_pair().unwrap();
/// // ❌ لا يُترجم: encrypt متاحة فقط على NoiseSession<Pinned>
/// let _ = initiator.encrypt(b"unpinned");
/// ```
///
/// ```compile_fail,E0599
/// use level_11_security::noise_transport::establish_xx_session_pair;
///
/// let (_initiator, mut responder) = establish_xx_session_pair().unwrap();
/// // ❌ لا يُترجم: decrypt متاحة فقط على NoiseSession<Pinned>
/// let _ = responder.decrypt(b"unpinned");
/// ```
pub struct NoiseSession<State: PinState> {
    transport: snow::TransportState,
    _state: PhantomData<fn() -> State>,
}

impl<State: PinState> NoiseSession<State> {
    /// المفتاح العام الثابت للطرف المقابل بعد إتمام المصافحة.
    pub fn remote_static_public_key(&self) -> Option<&[u8]> {
        self.transport.get_remote_static()
    }
}

impl NoiseSession<Unpinned> {
    /// يثبّت المفتاح العام الثابت للطرف المقابل بمقارنة ثابتة الزمن عبر `subtle::ConstantTimeEq`
    /// قبل ترقية الجلسة إلى [`NoiseSession<Pinned>`] وإتاحة `encrypt`/`decrypt`.
    pub fn pin_remote_static(
        self,
        expected: &[u8; 32],
    ) -> Result<NoiseSession<Pinned>, NoiseError> {
        let Some(remote) = self.transport.get_remote_static() else {
            return Err(NoiseError::MissingRemoteStaticKey);
        };
        let matched: bool = remote.ct_eq(expected.as_slice()).into();
        if !matched {
            return Err(NoiseError::RemoteKeyMismatch);
        }
        Ok(NoiseSession {
            transport: self.transport,
            _state: PhantomData,
        })
    }
}

impl NoiseSession<Pinned> {
    /// تشفير رسالة صريحة داخل مخزن مملوك للمستدعي دون أي تخصيص على الكومة، مع إرجاع عدد البايتات المكتوبة.
    pub fn encrypt_into(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, NoiseError> {
        let max_plaintext = MAX_NOISE_MESSAGE_LEN - AEAD_TAG_LEN;
        if plaintext.len() > max_plaintext {
            return Err(NoiseError::PayloadTooLarge { max: max_plaintext });
        }
        let required = plaintext.len() + AEAD_TAG_LEN;
        let provided = out.len();
        let dst = out
            .get_mut(..required)
            .ok_or(NoiseError::OutputBufferTooSmall { required, provided })?;
        let written = self.transport.write_message(plaintext, dst)?;
        Ok(written)
    }

    /// فك تشفير والتحقق من سلامة رسالة مشفّرة داخل مخزن مملوك للمستدعي دون تخصيص كومة.
    ///
    /// عند فشل التحقق أو فك التشفير يُصفَّر `out` بالكامل تلقائيًا قبل إرجاع الخطأ.
    pub fn decrypt_into(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, NoiseError> {
        if ciphertext.len() > MAX_NOISE_MESSAGE_LEN {
            return Err(NoiseError::MessageTooLarge {
                max: MAX_NOISE_MESSAGE_LEN,
            });
        }
        let required = ciphertext.len().saturating_sub(AEAD_TAG_LEN);
        if out.len() < required {
            return Err(NoiseError::OutputBufferTooSmall {
                required,
                provided: out.len(),
            });
        }
        match self.transport.read_message(ciphertext, out) {
            Ok(written) => Ok(written),
            Err(err) => {
                out.zeroize();
                Err(NoiseError::Snow(err))
            }
        }
    }

    /// تشفير رسالة صريحة وإرجاع النص المشفّر مع وسم المصادقة (ChaCha20-Poly1305).
    ///
    /// **تأطير TCP:** أرسل طول المتجه `Vec<u8>` المُعاد كبادئة `u16` بترتيب Big-Endian (الدرس `9.1`)
    /// قبل كتابة النص المشفّر على دفق TCP.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let max_plaintext = MAX_NOISE_MESSAGE_LEN - AEAD_TAG_LEN;
        if plaintext.len() > max_plaintext {
            return Err(NoiseError::PayloadTooLarge { max: max_plaintext });
        }
        let mut buf = vec![0u8; plaintext.len() + AEAD_TAG_LEN];
        let written = self.encrypt_into(plaintext, &mut buf)?;
        buf.truncate(written);
        Ok(buf)
    }

    /// فك تشفير والتحقق من سلامة رسالة مشفّرة واردة من الطرف الآخر، وإرجاع النص الصريح
    /// داخل [`SecretBuffer`] (`ZeroizeOnDrop` مع حجب `Debug`).
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<SecretBuffer, NoiseError> {
        if ciphertext.len() > MAX_NOISE_MESSAGE_LEN {
            return Err(NoiseError::MessageTooLarge {
                max: MAX_NOISE_MESSAGE_LEN,
            });
        }
        let mut buf = Zeroizing::new(vec![0u8; ciphertext.len().saturating_sub(AEAD_TAG_LEN)]);
        let read = self.decrypt_into(ciphertext, &mut buf)?;
        buf.truncate(read);
        Ok(SecretBuffer::new(std::mem::take(&mut *buf)))
    }
}

/// تنفيذ مصافحة `Noise_XX_25519_ChaChaPoly_SHA256` كاملة في الذاكرة بين المبادر والمستجيب
/// وإرجاع زوج جلستي [`NoiseSession<Unpinned>`] يتطلبان تثبيت مفتاح النظير عبر
/// [`NoiseSession::pin_remote_static`] قبل النقل المشفّر.
pub fn establish_xx_session_pair()
-> Result<(NoiseSession<Unpinned>, NoiseSession<Unpinned>), NoiseError> {
    let params: snow::params::NoiseParams = NOISE_XX_PATTERN.parse()?;

    let builder_i = snow::Builder::new(params.clone());
    let static_i = builder_i.generate_keypair()?;
    let static_i_private = Zeroizing::new(static_i.private);
    let mut initiator = builder_i
        .local_private_key(&static_i_private)
        .build_initiator()?;

    let builder_r = snow::Builder::new(params);
    let static_r = builder_r.generate_keypair()?;
    let static_r_private = Zeroizing::new(static_r.private);
    let mut responder = builder_r
        .local_private_key(&static_r_private)
        .build_responder()?;

    let mut msg = Zeroizing::new([0u8; 1024]);
    let mut scratch = Zeroizing::new([0u8; 1024]);

    // الرسالة 1: Initiator -> Responder (e)
    let len = initiator.write_message(&[], msg.as_mut_slice())?;
    let frame = msg
        .get(..len)
        .ok_or(NoiseError::MessageTooLarge { max: msg.len() })?;
    responder.read_message(frame, scratch.as_mut_slice())?;

    // الرسالة 2: Responder -> Initiator (e, ee, s, es)
    let len = responder.write_message(&[], msg.as_mut_slice())?;
    let frame = msg
        .get(..len)
        .ok_or(NoiseError::MessageTooLarge { max: msg.len() })?;
    initiator.read_message(frame, scratch.as_mut_slice())?;

    // الرسالة 3: Initiator -> Responder (s, se)
    let len = initiator.write_message(&[], msg.as_mut_slice())?;
    let frame = msg
        .get(..len)
        .ok_or(NoiseError::MessageTooLarge { max: msg.len() })?;
    responder.read_message(frame, scratch.as_mut_slice())?;

    let initiator_transport = initiator.into_transport_mode()?;
    let responder_transport = responder.into_transport_mode()?;

    Ok((
        NoiseSession {
            transport: initiator_transport,
            _state: PhantomData,
        },
        NoiseSession {
            transport: responder_transport,
            _state: PhantomData,
        },
    ))
}
