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
use zeroize::Zeroizing;

/// نمط مصافحة Noise المتبادلة المصادقة (3 رسائل: `-> e`, `<- e, ee, s, es`, `-> s, se`).
pub const NOISE_XX_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";

/// الحد الأقصى لحجم رسالة Noise وفق المواصفة (65535 بايت).
pub const MAX_NOISE_MESSAGE_LEN: usize = 65_535;
const AEAD_TAG_LEN: usize = 16;

/// أخطاء مصافحة أو نقل جلسة Noise.
#[derive(Debug, Error)]
pub enum NoiseError {
    #[error("payload exceeds Noise maximum plaintext length ({max} bytes)")]
    PayloadTooLarge { max: usize },
    #[error("ciphertext exceeds Noise maximum wire message length ({max} bytes)")]
    MessageTooLarge { max: usize },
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
    /// تشفير رسالة صريحة وإرجاع النص المشفّر مع وسم المصادقة (ChaCha20-Poly1305).
    ///
    /// **تأطير TCP:** أرسل طول الـ `Vec<u8>` المُعاد كبادئة `u16` بترتيب Big-Endian (الدرس `9.1`)
    /// قبل كتابة النص المشفّر على دفق TCP.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let max_plaintext = MAX_NOISE_MESSAGE_LEN - AEAD_TAG_LEN;
        if plaintext.len() > max_plaintext {
            return Err(NoiseError::PayloadTooLarge { max: max_plaintext });
        }
        let mut buf = vec![0u8; plaintext.len() + AEAD_TAG_LEN];
        let written = self.transport.write_message(plaintext, &mut buf)?;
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
        let mut buf = Zeroizing::new(vec![0u8; ciphertext.len()]);
        let read = self.transport.read_message(ciphertext, &mut buf)?;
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

    let mut msg = Zeroizing::new(vec![0u8; 1024]);
    let mut scratch = Zeroizing::new(vec![0u8; 1024]);

    // الرسالة 1: Initiator -> Responder (e)
    let len = initiator.write_message(&[], &mut msg)?;
    responder.read_message(&msg[..len], &mut scratch)?;

    // الرسالة 2: Responder -> Initiator (e, ee, s, es)
    let len = responder.write_message(&[], &mut msg)?;
    initiator.read_message(&msg[..len], &mut scratch)?;

    // الرسالة 3: Initiator -> Responder (s, se)
    let len = initiator.write_message(&[], &mut msg)?;
    responder.read_message(&msg[..len], &mut scratch)?;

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

#[cfg(test)]
mod tests {
    use super::*;

    fn pin_pair(
        initiator: NoiseSession<Unpinned>,
        responder: NoiseSession<Unpinned>,
    ) -> (NoiseSession<Pinned>, NoiseSession<Pinned>) {
        let responder_pub: [u8; 32] = initiator
            .remote_static_public_key()
            .unwrap()
            .try_into()
            .unwrap();
        let initiator_pub: [u8; 32] = responder
            .remote_static_public_key()
            .unwrap()
            .try_into()
            .unwrap();
        (
            initiator.pin_remote_static(&responder_pub).unwrap(),
            responder.pin_remote_static(&initiator_pub).unwrap(),
        )
    }

    #[test]
    fn noise_xx_handshake_and_bidirectional_roundtrip() {
        let (initiator, responder) = establish_xx_session_pair().unwrap();

        // كلا الطرفين تعرّف على المفتاح العام الثابت للطرف المقابل (32 بايت X25519)
        assert_eq!(
            initiator.remote_static_public_key().map(<[u8]>::len),
            Some(32)
        );
        assert_eq!(
            responder.remote_static_public_key().map(<[u8]>::len),
            Some(32)
        );
        assert_ne!(
            initiator.remote_static_public_key(),
            responder.remote_static_public_key()
        );

        let (mut initiator, mut responder) = pin_pair(initiator, responder);

        // إرسال من المبادر إلى المستجيب
        let ct1 = initiator.encrypt(b"ping over Noise_XX").unwrap();
        assert_ne!(ct1, b"ping over Noise_XX");
        let pt1 = responder.decrypt(&ct1).unwrap();
        assert_eq!(pt1.as_slice(), b"ping over Noise_XX");
        assert_eq!(format!("{pt1:?}"), "SecretBuffer([REDACTED])");

        // رد من المستجيب إلى المبادر
        let ct2 = responder.encrypt(b"pong authenticated").unwrap();
        let pt2 = initiator.decrypt(&ct2).unwrap();
        assert_eq!(pt2.as_slice(), b"pong authenticated");
    }

    #[test]
    fn noise_pin_remote_static_rejects_mismatched_key() {
        let (initiator, _responder) = establish_xx_session_pair().unwrap();
        let mut wrong_key: [u8; 32] = initiator
            .remote_static_public_key()
            .unwrap()
            .try_into()
            .unwrap();
        wrong_key[31] ^= 0x01;

        let err = initiator.pin_remote_static(&wrong_key).err().unwrap();
        assert!(matches!(err, NoiseError::RemoteKeyMismatch));
    }

    #[test]
    fn noise_rejects_tampered_ciphertext() {
        let (initiator, responder) = establish_xx_session_pair().unwrap();
        let (mut initiator, mut responder) = pin_pair(initiator, responder);
        let mut ct = initiator.encrypt(b"integrity-protected").unwrap();
        ct[0] ^= 0xFF;

        assert!(responder.decrypt(&ct).is_err());
    }

    #[test]
    fn noise_rejects_oversized_plaintext_with_payload_too_large() {
        let (initiator, responder) = establish_xx_session_pair().unwrap();
        let (mut initiator, _responder) = pin_pair(initiator, responder);
        let oversized_plaintext = vec![0xAB; MAX_NOISE_MESSAGE_LEN - AEAD_TAG_LEN + 1];

        let err = initiator.encrypt(&oversized_plaintext).unwrap_err();
        assert!(matches!(err, NoiseError::PayloadTooLarge { max: 65_519 }));
        assert_eq!(
            err.to_string(),
            "payload exceeds Noise maximum plaintext length (65519 bytes)"
        );
    }

    #[test]
    fn noise_rejects_oversized_ciphertext_with_message_too_large() {
        let (initiator, responder) = establish_xx_session_pair().unwrap();
        let (_initiator, mut responder) = pin_pair(initiator, responder);
        let oversized_ciphertext = vec![0xCD; MAX_NOISE_MESSAGE_LEN + 1];

        let err = responder.decrypt(&oversized_ciphertext).unwrap_err();
        assert!(matches!(err, NoiseError::MessageTooLarge { max: 65_535 }));
        assert_eq!(
            err.to_string(),
            "ciphertext exceeds Noise maximum wire message length (65535 bytes)"
        );
    }

    #[test]
    fn noise_accepts_exact_maximum_plaintext_and_wire_message_lengths() {
        let (initiator, responder) = establish_xx_session_pair().unwrap();
        let (mut initiator, mut responder) = pin_pair(initiator, responder);
        let max_plaintext = vec![0x42; MAX_NOISE_MESSAGE_LEN - AEAD_TAG_LEN];

        let ct = initiator.encrypt(&max_plaintext).unwrap();
        assert_eq!(ct.len(), MAX_NOISE_MESSAGE_LEN);
        let pt = responder.decrypt(&ct).unwrap();
        assert_eq!(pt.as_slice(), max_plaintext.as_slice());
    }
}
