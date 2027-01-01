//! الدرس 9.3: التشفير ما بعد الكمّي (PQC) وفق معايير NIST الرسمية:
//! - `ML-KEM-768` (FIPS 203) لتغليف المفاتيح.
//! - `HKDF-SHA256` لدمج السرّ الكلاسيكي وما بعد الكمّي مع فصل النطاق (`Domain Separation`).
//! - `ML-DSA-65` (FIPS 204) للتوقيع الرقمي ما بعد الكمّي مع ربط السياق.
//!
//! مقسَّمة إلى ثلاث وحدات فرعية متخصّصة وفق بنية Rust 2024:
//! - `p256_field`: حسابات حقل ومنحنى `NIST P-256` ثابتة الزمن بتمثيل 4 أطراف `u64` واختزال Solinas.
//! - [`kem_hybrid`]: تغليف `ML-KEM-768` واشتقاق مفاتيح الجلسة الهجينة ([`HybridKeyBinding`]، [`SecP256r1PublicKey`]).
//! - [`ml_dsa`]: التوقيع الرقمي ما بعد الكمّي بـ `ML-DSA-65` ([`MlDsa65Signer`]، [`verify_ml_dsa_65`]).

pub mod kem_hybrid;
pub mod ml_dsa;
mod p256_field;

pub use kem_hybrid::{
    HybridKeyBinding, ML_KEM_768_CIPHERTEXT_LEN, MlKem768Ciphertext, MlKem768DecapsulationKey,
    MlKem768EncapsulationKey, PqcError, SecP256r1PublicKey, SuiteId, X25519_LOW_ORDER_POINTS,
    X25519PublicKey, derive_hybrid_session_key_with_roles, ml_kem_768_decapsulate,
    ml_kem_768_encapsulate, ml_kem_768_generate_keypair, ml_kem_768_roundtrip,
};
pub use ml_dsa::{EncodedSignature, MlDsa65, MlDsa65Signer, Signature, verify_ml_dsa_65};
