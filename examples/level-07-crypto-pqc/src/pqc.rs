//! الدرس 7.3: التشفير ما بعد الكمّي (PQC) وفق معايير NIST الرسمية:
//! - `ML-KEM-768` (FIPS 203) لتغليف المفاتيح.
//! - `HKDF-SHA256` لدمج السرّ الكلاسيكي وما بعد الكمّي مع فصل النطاق (`Domain Separation`).
//! - `ML-DSA-65` (FIPS 204) للتوقيع الرقمي ما بعد الكمّي مع ربط السياق.

use crate::aead::{constant_time_eq, SecretKey};
use hkdf::Hkdf;
use ml_dsa::{ExpandedSigningKey, Generate, MlDsa65, Signature, SigningKey, VerifyingKey};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem},
    MlKem768,
};
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

/// أخطاء عمليات PQC واشتقاق المفاتيح الهجينة.
#[derive(Debug, PartialEq, Eq)]
pub enum PqcError {
    EmptyDomainLabel,
    InvalidContextLength,
    SharedSecretMismatch,
    HkdfExpandFailed,
}

impl fmt::Display for PqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDomainLabel => f.write_str("HKDF domain separation label must not be empty"),
            Self::InvalidContextLength => f.write_str("ML-DSA context must be at most 255 bytes"),
            Self::SharedSecretMismatch => f.write_str("ML-KEM shared secret mismatch"),
            Self::HkdfExpandFailed => f.write_str("HKDF-SHA256 expansion failed"),
        }
    }
}

impl std::error::Error for PqcError {}

/// يُجري دورة تغليف وفك تغليف كاملة بـ `ML-KEM-768` (FIPS 203) ويتحقق بمقارنة ثابتة الزمن
/// من تطابق السرّ المشترك بين المُرسِل والمستقبِل، ويعيد `(shared_secret, ciphertext_len)`.
pub fn ml_kem_768_roundtrip() -> Result<(SecretKey, usize), PqcError> {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, sender_ss) = ek.encapsulate();
    let receiver_ss = dk.decapsulate(&ct);

    if !constant_time_eq(sender_ss.as_slice(), receiver_ss.as_slice()) {
        return Err(PqcError::SharedSecretMismatch);
    }

    let mut shared = [0u8; 32];
    shared.copy_from_slice(sender_ss.as_slice());
    Ok((SecretKey::new(shared), ct.len()))
}

/// يشتق مفتاح جلسة هجين (256-bit) عبر `HKDF-SHA256` بدمج السرّ الكلاسيكي وسرّ `ML-KEM-768`
/// مع وسم فصل نطاق (`domain_label`) وسياق توسعة (`info`)، مع تصفير `IKM` تلقائيًا.
pub fn derive_hybrid_session_key(
    classical_shared: &[u8; 32],
    pqc_shared: &[u8; 32],
    domain_label: &[u8],
    info: &[u8],
) -> Result<SecretKey, PqcError> {
    if domain_label.is_empty() {
        return Err(PqcError::EmptyDomainLabel);
    }

    // Zeroizing يضمن تصفير مادة المفتاح المدمجة فور انتهاء الدالة حتى في حال الخطأ.
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(classical_shared);
    ikm[32..].copy_from_slice(pqc_shared);

    let hk = Hkdf::<Sha256>::new(Some(domain_label), &ikm[..]);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| PqcError::HkdfExpandFailed)?;
    Ok(SecretKey::new(okm))
}

/// حزمة توقيع رقمي ما بعد كمّي بـ `ML-DSA-65` (FIPS 204).
pub struct MlDsa65Signer {
    expanded: ExpandedSigningKey<MlDsa65>,
}

impl MlDsa65Signer {
    /// يولّد مفتاح توقيع `ML-DSA-65` جديدًا باستخدام عشوائية نظام التشغيل (`getrandom`).
    pub fn generate() -> Self {
        let sk = SigningKey::<MlDsa65>::generate();
        let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(sk.as_seed());
        Self { expanded }
    }

    /// يعيد المفتاح العام للتحقق من التوقيعات.
    pub fn verifying_key(&self) -> VerifyingKey<MlDsa65> {
        self.expanded.verifying_key().clone()
    }

    /// يوقّع رسالة مع سياق فصل نطاق (FIPS 204 Context بحد أقصى 255 بايت).
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature<MlDsa65>, PqcError> {
        self.expanded
            .sign_deterministic(message, context)
            .map_err(|_| PqcError::InvalidContextLength)
    }
}

/// يتحقق من توقيع `ML-DSA-65` لنفس الرسالة وسياق فصل النطاق.
pub fn verify_ml_dsa_65(
    vk: &VerifyingKey<MlDsa65>,
    message: &[u8],
    context: &[u8],
    signature: &Signature<MlDsa65>,
) -> bool {
    vk.verify_with_context(message, context, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_768_encapsulation_roundtrip_matches_fips203_sizes() {
        let (shared, ct_len) = ml_kem_768_roundtrip().unwrap();
        assert_eq!(ct_len, 1088); // حجم النص المغلّف القياسي في FIPS 203 لـ ML-KEM-768
        assert_eq!(shared.as_bytes().len(), 32);
    }

    #[test]
    fn hybrid_hkdf_enforces_domain_separation() {
        let classical = [0x11u8; 32];
        let (pqc_ss, _) = ml_kem_768_roundtrip().unwrap();

        let k1 = derive_hybrid_session_key(
            &classical,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k1_repeat = derive_hybrid_session_key(
            &classical,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k_other_domain = derive_hybrid_session_key(
            &classical,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v2",
            b"session-key",
        )
        .unwrap();
        let k_other_info = derive_hybrid_session_key(
            &classical,
            pqc_ss.as_bytes(),
            b"X25519-MLKEM768-v1",
            b"exporter-key",
        )
        .unwrap();

        assert!(constant_time_eq(k1.as_bytes(), k1_repeat.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_domain.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_info.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), &classical));
        assert!(!constant_time_eq(k1.as_bytes(), pqc_ss.as_bytes()));

        assert_eq!(
            derive_hybrid_session_key(&classical, pqc_ss.as_bytes(), b"", b"session-key")
                .unwrap_err(),
            PqcError::EmptyDomainLabel
        );
    }

    #[test]
    fn ml_dsa_65_signs_and_verifies_with_context_isolation() {
        let signer = MlDsa65Signer::generate();
        let vk = signer.verifying_key();

        let msg = b"release-manifest-v1";
        let ctx = b"firmware-sign-v1";
        let sig = signer.sign_with_context(msg, ctx).unwrap();

        assert!(verify_ml_dsa_65(&vk, msg, ctx, &sig));
        assert!(!verify_ml_dsa_65(&vk, b"release-manifest-v2", ctx, &sig));
        assert!(!verify_ml_dsa_65(&vk, msg, b"other-context", &sig));

        let too_long_ctx = [0xAAu8; 256];
        assert_eq!(
            signer.sign_with_context(msg, &too_long_ctx).unwrap_err(),
            PqcError::InvalidContextLength
        );
    }
}
