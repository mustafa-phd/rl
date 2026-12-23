#![forbid(unsafe_code)]

//! التطبيق العملي الموحّد للمستوى 9: الشبكات الثنائية، التشفير المصادَق،
//! التشفير ما بعد الكمّي (PQC)، الاختبار العشوائي الواعي بالبنية،
//! ومحلّلات الصيغ الثنائية المحصَّنة (`ELF64`/`PE`) وآلة البايت كود المحدودة.
//!
//! - [`framing`] (الدرس 9.1): تحليل إطارات ثنائية صفري النسخ بحدود صارمة، تأطير TCP محلي،
//!   وآلة حالة تراكمية [`framing::FrameDecoder`] للتدفّقات المجزَّأة.
//! - [`aead`] (الدرس 9.2): تشفير مصادَق `AES-256-GCM`، مولّد `Nonce` حتمي رتيب (`IV ^ seq_u64`)،
//!   مقارنة ثابتة الزمن بـ `subtle`، وتصفير تلقائي للأسرار عبر `zeroize` (`ZeroizeOnDrop`).
//! - [`pqc`] (الدرس 9.3): تغليف المفاتيح بـ `ML-KEM-768` (FIPS 203)، اشتقاق هجين بـ `HKDF-SHA256`
//!   مع ربط [`pqc::SuiteId`] والنص المغلّف ([`MlKem768Ciphertext`] بطول `1088` بايت) وربط الأدوار القياسي (`ct_X || pk_X`) عبر
//!   [`HybridKeyBinding`] و [`SecP256r1PublicKey`] و [`derive_hybrid_session_key_with_roles`]،
//!   والتوقيع الرقمي ما بعد الكمّي بـ `ML-DSA-65` (FIPS 204).
//! - [`fuzz_targets`] (الدرس 9.4): أهداف اختبار عشوائي خام وواعية بالبنية (`#[derive(Arbitrary)]`)
//!   مع اختبار تفاضلي (`Differential Oracle`) واختبارات تراجع حتمية تحت `cargo test`.
//! - [`binary_vm`] (الدرس 9.5): محلّلات `ELF64` (`Program Headers`) و `PE/COFF` صفرية النسخ بـ `std` فقط
//!   وآلة بايت كود محصَّنة بسقف الوقود (`fuel`) والمكدس (`MAX_STACK`) والذاكرة الخطية (`MAX_MEM`)
//!   واستدعاءات المضيف المقيَّدة بالصلاحيات (`CAP_EMIT`).
//! - [`tokens`] (الدرس 9.2ب — المرجع القياسي لبدائيات أمن الرموز): يُعيد تصدير البدائيات
//!   السلكية المشتركة من حزمة `token-primitives` (ترميز `PAE`، و`PASETO v4.local` المتوافق سلكيًا
//!   بـ `nonce` طوله 32 بايت مع اشتقاق `BLAKE2b` المفتاحي و`XChaCha20` ووسم `BLAKE2b-256`،
//!   و`PKCE S256`، و`HMAC-SHA256` و`Base64url`) ويضيف فوقها التحقق الصارم من `JWS HS256` (رفض `alg: none` وتثبيت `kid`).
//!
//! ```
//! use level_09_crypto_pqc::{aead, framing, pqc};
//!
//! // 1) تغليف مفتاح كمي بـ ML-KEM-768 واشتقاق مفتاح جلسة هجين مربوط بـ SuiteId والنص المغلّف
//! let (pqc_ss, kem_ct) = pqc::ml_kem_768_roundtrip().unwrap();
//! let classical_ss = [0x11u8; 32];
//! let session_key = pqc::derive_hybrid_session_key(
//!     pqc::SuiteId::X25519MlKem768,
//!     &classical_ss,
//!     pqc_ss.as_bytes(),
//!     &kem_ct,
//!     b"X25519-MLKEM768-v1",
//!     b"session-key",
//! )
//! .unwrap();
//!
//! // 2) بناء Nonce حتمي (IV ^ seq_u64) ثم تشفير الحمولة بـ AES-256-GCM وتأطيرها
//! let static_iv = [0x24u8; 12];
//! let mut nonces = aead::NonceSequence::new(static_iv);
//! let (nonce, seq) = nonces.next_nonce().unwrap();
//! let ct = aead::seal_aes_256_gcm(&session_key, nonce, b"hdr-v1", b"hello pqc").unwrap();
//! let wire = framing::encode_frame(1, 0x01, &ct).unwrap();
//! let (frame, rest) = framing::parse_frame(&wire).unwrap();
//! assert!(rest.is_empty());
//! let recv_nonce = aead::derive_nonce(&static_iv, seq);
//! let pt = aead::open_aes_256_gcm(&session_key, &recv_nonce, b"hdr-v1", frame.payload).unwrap();
//! assert_eq!(pt.as_slice(), b"hello pqc");
//! ```

pub mod aead;
pub mod binary_vm;
pub mod framing;
pub mod fuzz_targets;
pub mod pqc;
pub mod tokens;

pub use pqc::{
    HybridKeyBinding, ML_KEM_768_CIPHERTEXT_LEN, MlKem768Ciphertext, SecP256r1PublicKey,
    derive_hybrid_session_key_with_roles,
};
pub use secret_primitives::{AesGcmNonce, CtDigest32, OneTimeNonce, SecretBuffer, SecretKeyBytes};
