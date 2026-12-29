#![forbid(unsafe_code)]

//! التطبيق العملي الموحّد للمستوى 9: الشبكات الثنائية، التشفير المصادَق،
//! التشفير ما بعد الكمّي (PQC)، ومحلّل الصيغة الثنائية المحصَّن (`ELF64`)
//! وآلة الشيفرة الوسيطة المحدودة (بينما تستقل أهداف الاختبار العشوائي في حزمة `level-09-fuzz`).
//!
//! - [`framing`] (الدرس 9.1): تحليل إطارات ثنائية صفري النسخ بحدود صارمة، تأطير TCP محلي،
//!   وآلة حالة تراكمية [`framing::FrameDecoder`] للتدفّقات المجزَّأة.
//! - [`aead`] (الدرس 9.2): تشفير مصادَق `AES-256-GCM`، مولّد `Nonce` حتمي رتيب (`IV ^ seq_u64`)،
//!   مقارنة ثابتة الزمن بـ `subtle`، وتصفير تلقائي للأسرار عبر `zeroize` (`ZeroizeOnDrop`).
//! - [`pqc`] (الدرس 9.3): تغليف المفاتيح بـ `ML-KEM-768` (FIPS 203)، اشتقاق هجين بـ `HKDF-SHA256`
//!   مع ربط [`pqc::SuiteId`] والنص المغلّف ([`MlKem768Ciphertext`] بطول `1088` بايت) وربط الأدوار القياسي (`ct_X || pk_X`) عبر
//!   [`HybridKeyBinding`] و [`SecP256r1PublicKey`] و [`derive_hybrid_session_key_with_roles`]،
//!   والتوقيع الرقمي ما بعد الكمّي بـ `ML-DSA-65` (FIPS 204).
//! - **أهداف الاختبار العشوائي (`level-09-fuzz` — الدرس 9.4):** فُصلت جميع أهداف الاختبار
//!   العشوائي الخام والواعية بالبنية (`#[derive(Arbitrary)]`) والاختبار التفاضلي (`Differential Oracle`)
//!   واختبارات التراجع الحتمية في حزمة مستقلة [`examples/level-09-fuzz`](../level-09-fuzz/)
//!   لإبقاء `level-09-crypto-pqc` خاليةً من تبعية `arbitrary` في بناء الإنتاج.
//! - [`binary_vm`] (الدرس 9.5): محلّل `ELF64` (`Program Headers`) صفري النسخ بـ `std` فقط
//!   وآلة شيفرة وسيطة محصَّنة بسقف الوقود (`fuel`) والمكدس (`MAX_STACK`) والذاكرة الخطية (`MAX_MEM`)
//!   واستدعاءات المضيف المقيَّدة بالصلاحيات (`CAP_EMIT`).
//! - [`tokens`] (الدرس 9.2ب — المرجع القياسي لبدائيات أمن الرموز): يُعيد تصدير البدائيات
//!   السلكية المشتركة من حزمة `token-primitives` (ترميز `PAE`، و`PASETO v4.local` المتوافق سلكيًا
//!   بـ `nonce` طوله 32 بايت مع اشتقاق `BLAKE2b` المفتاحي و`XChaCha20` ووسم `BLAKE2b-256`،
//!   و`PASETO v4.public` بـ `Ed25519`، و`PKCE S256`، و`HMAC-SHA256` و`Base64url`، والتحقق الصارم من
//!   `JWS HS256` و`EdDSA` عبر `verify_strict` و[`tokens::ValidatedJwtHeader`] مع رفض `alg: none` وتثبيت `kid`).
//!
//! ```
//! use level_09_crypto_pqc::{
//!     HybridKeyBinding, MlKem768Ciphertext, SecretKeyBytes, X25519PublicKey, aead,
//!     derive_hybrid_session_key_with_roles, framing, pqc,
//! };
//!
//! // 1) تغليف مفتاح كمي بـ ML-KEM-768 واشتقاق مفتاح جلسة هجين مربوط بـ HybridKeyBinding والأدوار
//! let (pqc_ss, kem_ct) = pqc::ml_kem_768_roundtrip().unwrap();
//! let classical_ss = SecretKeyBytes::new([0x11u8; 32]);
//! let init_pk_raw = [0xA1u8; 32];
//! let resp_pk_raw = [0xB2u8; 32];
//! let session_key = derive_hybrid_session_key_with_roles(
//!     &classical_ss,
//!     pqc_ss.as_secret_bytes(),
//!     b"X25519-MLKEM768-v1",
//!     HybridKeyBinding::X25519MlKem768 {
//!         initiator_public: X25519PublicKey::try_from_array(&init_pk_raw).unwrap(),
//!         responder_public: X25519PublicKey::try_from_array(&resp_pk_raw).unwrap(),
//!         kem_ciphertext: MlKem768Ciphertext::try_from_bytes(&kem_ct).unwrap(),
//!         transcript_context: b"session-key",
//!     },
//! )
//! .unwrap();
//!
//! // 2) اشتقاق قنوات اتجاهية مستقلة (AeadSealer و AeadOpener) عبر HKDF-SHA256 لكل طرف
//! let responder_key = aead::SecretKey::new(*session_key.as_bytes());
//! let (init_sealer, _init_opener) =
//!     aead::derive_directional_channels(session_key, aead::PeerRole::Initiator).unwrap();
//! let (_resp_sealer, mut resp_opener) =
//!     aead::derive_directional_channels(responder_key, aead::PeerRole::Responder).unwrap();
//! let mut buf = Vec::with_capacity(64);
//! buf.extend_from_slice(b"hello pqc");
//! let (seq, _step) = init_sealer.seal_in_place(b"hdr-v1", &mut buf).unwrap();
//! let wire = framing::encode_frame(1, 0x01, &buf).unwrap();
//! let (frame, rest) = framing::parse_frame(&wire).unwrap();
//! assert!(rest.is_empty());
//! buf.clear();
//! buf.extend_from_slice(frame.payload);
//! resp_opener.open_in_place(seq, b"hdr-v1", &mut buf).unwrap();
//! assert_eq!(buf.as_slice(), b"hello pqc");
//! ```

pub mod aead;
pub mod binary_vm;
pub mod framing;
#[cfg(not(feature = "test-vectors"))]
mod hkdf;

#[cfg(feature = "test-vectors")]
#[path = "hkdf.rs"]
mod hkdf_inner;

#[cfg(feature = "test-vectors")]
pub mod hkdf {
    //! تصدير محصور بميزة `test-vectors` لاختبار وتغطية `HKDF-SHA256` (RFC 5869) عشوائيًا.

    use crate::hkdf_inner::{HkdfError as InnerHkdfError, Prk as InnerPrk};

    /// خطأ في عمليات استخلاص أو توسعة `HKDF-SHA256` (مصدَّر تحت ميزة `test-vectors` فقط).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HkdfError;

    /// غلاف عام لمفتاح `PRK` (`HKDF-SHA256` وفق RFC 5869) مصدَّر تحت ميزة `test-vectors` فقط.
    pub struct Prk(InnerPrk);

    impl Prk {
        /// ينفّذ مرحلة `HKDF-Extract` (`PRK = HMAC-SHA256(salt, ikm_chunks...)`).
        pub fn extract(salt: &[u8], ikm_chunks: &[&[u8]]) -> Result<Self, HkdfError> {
            InnerPrk::extract(salt, ikm_chunks)
                .map(Self)
                .map_err(|InnerHkdfError| HkdfError)
        }

        /// ينفّذ مرحلة `HKDF-Expand` لكتلة واحدة (`T(1)` بطول 32 بايت وفق RFC 5869).
        pub fn expand_into(
            &self,
            info_chunks: &[&[u8]],
            out: &mut [u8; 32],
        ) -> Result<(), HkdfError> {
            self.0
                .expand_into(info_chunks, out)
                .map_err(|InnerHkdfError| HkdfError)
        }

        /// ينفّذ `HKDF-Expand` لكتلة واحدة ويقتطع أول `N` بايت (`N <= 32`) إلى `out`.
        pub fn expand_truncated_into<const N: usize>(
            &self,
            info_chunks: &[&[u8]],
            out: &mut [u8; N],
        ) -> Result<(), HkdfError> {
            self.0
                .expand_truncated_into(info_chunks, out)
                .map_err(|InnerHkdfError| HkdfError)
        }
    }
}
pub mod pqc;
pub mod tokens;

pub use aead::SealerStep;
pub use pqc::{
    HybridKeyBinding, ML_KEM_768_CIPHERTEXT_LEN, MlKem768Ciphertext, SecP256r1PublicKey,
    X25519PublicKey, derive_hybrid_session_key_with_roles,
};
pub use secret_primitives::{
    AesGcmInboundNonce, AesGcmOutboundNonce, CtDigest32, InboundNonce, OutboundNonce, SecretBuffer,
    SecretKeyBytes,
};
