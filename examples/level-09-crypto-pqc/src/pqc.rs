//! الدرس 9.3: التشفير ما بعد الكمّي (PQC) وفق معايير NIST الرسمية:
//! - `ML-KEM-768` (FIPS 203) لتغليف المفاتيح.
//! - `HKDF-SHA256` لدمج السرّ الكلاسيكي وما بعد الكمّي مع فصل النطاق (`Domain Separation`).
//! - `ML-DSA-65` (FIPS 204) للتوقيع الرقمي ما بعد الكمّي مع ربط السياق.

use crate::aead::{constant_time_eq, SecretKey};
use hkdf::Hkdf;
use ml_dsa::{
    common::getrandom::SysRng, ExpandedSigningKey, Generate, MlDsa65, Signature, SigningKey,
    VerifyingKey,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem},
    MlKem768,
};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

/// معرّف مجموعة التشفير الهجين (`Crypto-Agility`) يُربط داخل `HKDF` لمنع هجمات التخفيض والخلط.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum SuiteId {
    /// `X25519 + ML-KEM-768` (المعرّف القياسي `0x11EC` في TLS 1.3).
    X25519MlKem768 = 0x11EC,
    /// `SecP256r1 + ML-KEM-768` (المعرّف القياسي `0x11EB` في TLS 1.3).
    SecP256r1MlKem768 = 0x11EB,
}

/// أخطاء عمليات PQC واشتقاق المفاتيح الهجينة.
#[derive(Debug, PartialEq, Eq)]
pub enum PqcError {
    EmptyDomainLabel,
    EmptyCiphertext,
    InvalidContextLength,
    SharedSecretMismatch,
    HkdfExpandFailed,
    SigningFailed,
}

impl fmt::Display for PqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDomainLabel => f.write_str("HKDF domain separation label must not be empty"),
            Self::EmptyCiphertext => f.write_str("ML-KEM ciphertext binding must not be empty"),
            Self::InvalidContextLength => f.write_str("ML-DSA context must be at most 255 bytes"),
            Self::SharedSecretMismatch => f.write_str("ML-KEM shared secret mismatch"),
            Self::HkdfExpandFailed => f.write_str("HKDF-SHA256 expansion failed"),
            Self::SigningFailed => f.write_str("ML-DSA-65 signing failed"),
        }
    }
}

impl std::error::Error for PqcError {}

/// يُجري دورة تغليف وفك تغليف كاملة بـ `ML-KEM-768` (FIPS 203) ويتحقق بمقارنة ثابتة الزمن
/// من تطابق السرّ المشترك بين المُرسِل والمستقبِل، ويعيد `(shared_secret, ciphertext_bytes)`.
pub fn ml_kem_768_roundtrip() -> Result<(SecretKey, Vec<u8>), PqcError> {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, sender_ss) = ek.encapsulate();
    let sender_ss = Zeroizing::new(sender_ss);
    let receiver_ss = Zeroizing::new(dk.decapsulate(&ct));

    if !constant_time_eq(sender_ss.as_slice(), receiver_ss.as_slice()) {
        return Err(PqcError::SharedSecretMismatch);
    }

    let mut shared = Zeroizing::new([0u8; 32]);
    shared.copy_from_slice(sender_ss.as_slice());
    Ok((SecretKey::new(*shared), ct.as_slice().to_vec()))
}

/// يشتق مفتاح جلسة هجين (256-bit) عبر `HKDF-SHA256` بدمج السرّ الكلاسيكي وسرّ `ML-KEM-768`
/// مع ربط معرّف المجموعة (`SuiteId`) والنص المغلّف (`kem_ciphertext`) ووسم فصل النطاق (`domain_label`)
/// وسياق التوسعة (`info`)، مع تصفير `IKM` و `OKM` المؤقت تلقائيًا عبر `Zeroizing`.
///
/// **مطلب أمني حرج (التوافق مع `X-Wing`):**
/// يجب على المستدعي تضمين المفتاحين العامّين لـ `X25519` لكلا الطرفين (`pk_X` و `ct_X`)
/// أو بصمة سجل المصافحة الكامل (`transcript_hash`) داخل المعامل `info` لمنع هجمات استبدال
/// المفتاح العام وإعادة التغليف، بما يتوافق مع مُجمِّع `X-Wing` الهجين.
pub fn derive_hybrid_session_key(
    suite: SuiteId,
    classical_shared: &[u8; 32],
    pqc_shared: &[u8; 32],
    kem_ciphertext: &[u8],
    domain_label: &[u8],
    info: &[u8],
) -> Result<SecretKey, PqcError> {
    if domain_label.is_empty() {
        return Err(PqcError::EmptyDomainLabel);
    }
    if kem_ciphertext.is_empty() {
        return Err(PqcError::EmptyCiphertext);
    }

    // Zeroizing يضمن تصفير مادة المفتاح المدمجة فور انتهاء الدالة حتى في حال الخطأ.
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(classical_shared);
    ikm[32..].copy_from_slice(pqc_shared);

    let hk = Hkdf::<Sha256>::new(Some(domain_label), &ikm[..]);
    let suite_be = (suite as u16).to_be_bytes();
    let info_len_be = (info.len() as u64).to_be_bytes();
    let ct_len_be = (kem_ciphertext.len() as u64).to_be_bytes();

    // تصفير المخزن الوسيط `okm` تلقائيًا عند انتهاء الدالة حتى بعد نسخه إلى `SecretKey`.
    // للتوافق مع X-Wing يجب أن يتضمن `info` كلا المفتاحين العامّين لـ X25519 (pk_X/ct_X) أو transcript_hash.
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(
        &[&suite_be, &info_len_be, info, &ct_len_be, kem_ciphertext],
        &mut *okm,
    )
    .map_err(|_| PqcError::HkdfExpandFailed)?;
    Ok(SecretKey::new(*okm))
}

/// مُجمِّع هجين حتمي بـ `SHA-256` (FIPS 180-4) مطابق لمثال الدرس 9.3: يربط معرّف المجموعة
/// (`SuiteId`) والسياق (`context`) والنص المغلّف (`kem_ciphertext`) بالأطوال الصريحة
/// ويصفّر المخزن الوسيط تلقائيًا عبر `Zeroizing`. يُفضَّل في الإنتاج استخدام `HKDF-SHA256`
/// عبر [`derive_hybrid_session_key`].
pub fn combine_hybrid_sha256(
    suite: SuiteId,
    classical_shared: &[u8; 32],
    pqc_shared: &[u8; 32],
    kem_ciphertext: &[u8],
    context: &[u8],
) -> Result<SecretKey, PqcError> {
    if context.is_empty() {
        return Err(PqcError::EmptyDomainLabel);
    }
    if kem_ciphertext.is_empty() {
        return Err(PqcError::EmptyCiphertext);
    }

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(classical_shared);
    ikm[32..].copy_from_slice(pqc_shared);

    let mut hasher = Sha256::new();
    hasher.update(b"hybrid-kdf-sha256-v1");
    hasher.update((suite as u16).to_be_bytes());
    hasher.update((context.len() as u64).to_be_bytes());
    hasher.update(context);
    hasher.update((kem_ciphertext.len() as u64).to_be_bytes());
    hasher.update(kem_ciphertext);
    hasher.update((classical_shared.len() as u64).to_be_bytes());
    hasher.update(&ikm[..32]);
    hasher.update((pqc_shared.len() as u64).to_be_bytes());
    hasher.update(&ikm[32..]);

    let digest = Zeroizing::new(hasher.finalize());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(digest.as_slice());
    Ok(SecretKey::new(*out))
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

    /// يوقّع رسالة بالوضع المُحصَّن (`FIPS 204 Hedged Mode`) عبر `SysRng` مع سياق فصل نطاق
    /// (`FIPS 204 Context` بحد أقصى 255 بايت).
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature<MlDsa65>, PqcError> {
        if context.len() > 255 {
            return Err(PqcError::InvalidContextLength);
        }
        self.expanded
            .sign_randomized(message, context, &mut SysRng)
            .map_err(|_| PqcError::SigningFailed)
    }

    /// يوقّع رسالة بالوضع الحتمي (`Deterministic Mode`) للاستخدام في متجهات الاختبار المتكررة (`KATs`)
    /// أو البيئات عديمة `RNG` مع سياق فصل نطاق بحد أقصى 255 بايت.
    pub fn sign_deterministic_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature<MlDsa65>, PqcError> {
        if context.len() > 255 {
            return Err(PqcError::InvalidContextLength);
        }
        self.expanded
            .sign_deterministic(message, context)
            .map_err(|_| PqcError::SigningFailed)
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
        let (shared, ct) = ml_kem_768_roundtrip().unwrap();
        assert_eq!(ct.len(), 1088); // حجم النص المغلّف القياسي في FIPS 203 لـ ML-KEM-768
        assert_eq!(shared.as_bytes().len(), 32);
    }

    #[test]
    fn ml_kem_768_tampered_ciphertext_triggers_deterministic_implicit_rejection() {
        let (dk, ek) = MlKem768::generate_keypair();
        let (mut ct, sender_ss) = ek.encapsulate();
        let sender_ss = Zeroizing::new(sender_ss);

        // تعديل بت واحد في النص المغلّف يفعّل الرفض الضمني (Fujisaki-Okamoto):
        // يعيد سرًّا زائفًا حتميًا بطول 32 بايت يختلف عن سرّ المُرسِل دون كشف أوراكل خطأ.
        ct[0] ^= 0x01;
        let rejected_1 = Zeroizing::new(dk.decapsulate(&ct));
        let rejected_2 = Zeroizing::new(dk.decapsulate(&ct));

        assert_eq!(rejected_1.as_slice().len(), 32);
        assert!(!constant_time_eq(
            sender_ss.as_slice(),
            rejected_1.as_slice()
        ));
        assert!(constant_time_eq(
            rejected_1.as_slice(),
            rejected_2.as_slice()
        ));
    }

    #[test]
    fn hybrid_hkdf_enforces_domain_suite_and_ciphertext_binding() {
        let classical = [0x11u8; 32];
        let (pqc_ss, kem_ct) = ml_kem_768_roundtrip().unwrap();
        let mut altered_ct = kem_ct.clone();
        altered_ct[0] ^= 0xFF;

        let k1 = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k1_repeat = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k_other_suite = derive_hybrid_session_key(
            SuiteId::SecP256r1MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k_other_ct = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &altered_ct,
            b"X25519-MLKEM768-v1",
            b"session-key",
        )
        .unwrap();
        let k_other_domain = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v2",
            b"session-key",
        )
        .unwrap();
        let k_other_info = derive_hybrid_session_key(
            SuiteId::X25519MlKem768,
            &classical,
            pqc_ss.as_bytes(),
            &kem_ct,
            b"X25519-MLKEM768-v1",
            b"exporter-key",
        )
        .unwrap();

        assert!(constant_time_eq(k1.as_bytes(), k1_repeat.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_suite.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_ct.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_domain.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_info.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), &classical));
        assert!(!constant_time_eq(k1.as_bytes(), pqc_ss.as_bytes()));

        assert_eq!(
            derive_hybrid_session_key(
                SuiteId::X25519MlKem768,
                &classical,
                pqc_ss.as_bytes(),
                &kem_ct,
                b"",
                b"session-key"
            )
            .unwrap_err(),
            PqcError::EmptyDomainLabel
        );
        assert_eq!(
            derive_hybrid_session_key(
                SuiteId::X25519MlKem768,
                &classical,
                pqc_ss.as_bytes(),
                b"",
                b"X25519-MLKEM768-v1",
                b"session-key"
            )
            .unwrap_err(),
            PqcError::EmptyCiphertext
        );
    }

    #[test]
    fn ml_dsa_65_signs_and_verifies_with_context_isolation() {
        let signer = MlDsa65Signer::generate();
        let vk = signer.verifying_key();

        let msg = b"release-manifest-v1";
        let ctx = b"firmware-sign-v1";
        let sig1 = signer.sign_with_context(msg, ctx).unwrap();
        let sig2 = signer.sign_with_context(msg, ctx).unwrap();

        assert!(verify_ml_dsa_65(&vk, msg, ctx, &sig1));
        assert!(verify_ml_dsa_65(&vk, msg, ctx, &sig2));
        assert_ne!(sig1.encode(), sig2.encode());
        assert!(!verify_ml_dsa_65(&vk, b"release-manifest-v2", ctx, &sig1));
        assert!(!verify_ml_dsa_65(&vk, msg, b"other-context", &sig1));

        let det1 = signer.sign_deterministic_with_context(msg, ctx).unwrap();
        let det2 = signer.sign_deterministic_with_context(msg, ctx).unwrap();
        assert!(verify_ml_dsa_65(&vk, msg, ctx, &det1));
        assert_eq!(det1.encode(), det2.encode());

        let too_long_ctx = [0xAAu8; 256];
        assert_eq!(
            signer.sign_with_context(msg, &too_long_ctx).unwrap_err(),
            PqcError::InvalidContextLength
        );
        assert_eq!(
            signer
                .sign_deterministic_with_context(msg, &too_long_ctx)
                .unwrap_err(),
            PqcError::InvalidContextLength
        );
    }

    #[test]
    fn hybrid_sha256_combiner_is_deterministic_and_binds_context_and_ciphertext() {
        let classical = [0x11u8; 32];
        let pqc = [0x22u8; 32];
        let ct_a = b"mlkem768-ct-session-a";
        let ct_b = b"mlkem768-ct-session-b";

        let k1 = combine_hybrid_sha256(
            SuiteId::X25519MlKem768,
            &classical,
            &pqc,
            ct_a,
            b"tls13-hybrid-v1",
        )
        .unwrap();
        let k1_repeat = combine_hybrid_sha256(
            SuiteId::X25519MlKem768,
            &classical,
            &pqc,
            ct_a,
            b"tls13-hybrid-v1",
        )
        .unwrap();
        let k_other_ctx = combine_hybrid_sha256(
            SuiteId::X25519MlKem768,
            &classical,
            &pqc,
            ct_a,
            b"tls13-hybrid-v2",
        )
        .unwrap();
        let k_other_ct = combine_hybrid_sha256(
            SuiteId::X25519MlKem768,
            &classical,
            &pqc,
            ct_b,
            b"tls13-hybrid-v1",
        )
        .unwrap();

        assert!(constant_time_eq(k1.as_bytes(), k1_repeat.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_ctx.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), k_other_ct.as_bytes()));
        assert!(!constant_time_eq(k1.as_bytes(), &classical));
        assert!(!constant_time_eq(k1.as_bytes(), &pqc));
        assert_eq!(
            combine_hybrid_sha256(SuiteId::X25519MlKem768, &classical, &pqc, b"", b"ctx")
                .unwrap_err(),
            PqcError::EmptyCiphertext
        );
        assert_eq!(
            combine_hybrid_sha256(SuiteId::X25519MlKem768, &classical, &pqc, ct_a, b"")
                .unwrap_err(),
            PqcError::EmptyDomainLabel
        );
    }
}
