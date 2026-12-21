#![forbid(unsafe_code)]

//! التطبيق العملي الموحّد للمستوى 8: الشبكات الثنائية، التشفير المصادَق،
//! التشفير ما بعد الكمّي (PQC)، الاختبار العشوائي الواعي بالبنية،
//! ومحلّلات الصيغ الثنائية المحصَّنة (`ELF64`/`PE`) وآلة البايت كود المحدودة.
//!
//! - [`framing`] (الدرس 8.1): تحليل إطارات ثنائية صفري النسخ بحدود صارمة وتأطير TCP محلي.
//! - [`aead`] (الدرس 8.2): تشفير مصادَق `AES-256-GCM`، مقارنة ثابتة الزمن بـ `subtle`،
//!   وتصفير تلقائي للأسرار عبر `zeroize` (`ZeroizeOnDrop`).
//! - [`pqc`] (الدرس 8.3): تغليف المفاتيح بـ `ML-KEM-768` (FIPS 203)، اشتقاق هجين بـ `HKDF-SHA256`،
//!   والتوقيع الرقمي ما بعد الكمّي بـ `ML-DSA-65` (FIPS 204).
//! - [`fuzz_targets`] (الدرس 8.4): أهداف اختبار عشوائي خام وواعية بالبنية (`#[derive(Arbitrary)]`)
//!   مع اختبارات تراجع حتمية تعمل تحت `cargo test` على Rust المستقر.
//! - [`binary_vm`] (الدرس 8.5): محلّلات `ELF64`/`PE` صفرية النسخ بـ `std` فقط
//!   وآلة بايت كود محصَّنة بسقف الوقود (`fuel`) وسقف المكدس (`MAX_STACK`) والحسابات المحمية (`checked_*`).
//!
//! ```
//! use level_08_crypto_pqc::{aead, framing, pqc};
//!
//! // 1) تغليف مفتاح كمي بـ ML-KEM-768 واشتقاق مفتاح جلسة هجين
//! let (pqc_ss, _) = pqc::ml_kem_768_roundtrip().unwrap();
//! let classical_ss = [0x11u8; 32];
//! let session_key = pqc::derive_hybrid_session_key(
//!     &classical_ss,
//!     pqc_ss.as_bytes(),
//!     b"X25519-MLKEM768-v1",
//!     b"session-key",
//! )
//! .unwrap();
//!
//! // 2) تشفير الحمولة بـ AES-256-GCM ثم تأطيرها وتحليلها صفري النسخ
//! let nonce = [0x24u8; 12];
//! let ct = aead::seal_aes_256_gcm(&session_key, &nonce, b"hdr-v1", b"hello pqc").unwrap();
//! let wire = framing::encode_frame(1, 0x01, &ct).unwrap();
//! let (frame, rest) = framing::parse_frame(&wire).unwrap();
//! assert!(rest.is_empty());
//! let pt = aead::open_aes_256_gcm(&session_key, &nonce, b"hdr-v1", frame.payload).unwrap();
//! assert_eq!(pt, b"hello pqc");
//! ```

pub mod aead;
pub mod binary_vm;
pub mod framing;
pub mod fuzz_targets;
pub mod pqc;
