//! أهداف الاختبار العشوائي للتشفير ما بعد الكمّي (`ML-KEM-768`، `HKDF-SHA256`، و`ML-DSA-65`).

use crate::take_bounded_bytes;
use arbitrary::Unstructured;
use hmac::{Hmac, KeyInit, Mac};
use level_09_crypto_pqc::{aead, hkdf, pqc};
use secret_primitives::hmac_framing;
use sha2::Sha256;
use std::sync::OnceLock;

/// العدد الأولي لحقل `NIST P-256` (`p = 2^256 - 2^224 + 2^192 + 2^96 - 1`) بترتيب Big-Endian.
const P256_PRIME_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];
/// `p - 1` بترتيب Big-Endian.
const P256_PRIME_MINUS_1: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
];
/// `p + 1` بترتيب Big-Endian.
const P256_PRIME_PLUS_1: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
/// إحداثي `x` لنقطة المولّد القياسية `G` على منحنى `NIST P-256` (FIPS 186-4).
const P256_GX: [u8; 32] = [
    0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
    0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
];
/// إحداثي `y` لنقطة المولّد القياسية `G` على منحنى `NIST P-256` (FIPS 186-4).
const P256_GY: [u8; 32] = [
    0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
    0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
];
/// إحداثي `x` لنقطة `2G` على منحنى `NIST P-256`.
const P256_2GX: [u8; 32] = [
    0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E, 0x8A, 0x52, 0x38, 0x03, 0x04, 0xB5, 0x1A, 0xC3,
    0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35, 0xA6, 0x0B, 0x48, 0xFC, 0x47, 0x66, 0x99, 0x78,
];
/// إحداثي `y` لنقطة `2G` على منحنى `NIST P-256`.
const P256_2GY: [u8; 32] = [
    0x07, 0x77, 0x55, 0x10, 0xDB, 0x8E, 0xD0, 0x40, 0x29, 0x3D, 0x9A, 0xC6, 0x9F, 0x74, 0x30, 0xDB,
    0xBA, 0x7D, 0xAD, 0xE6, 0x3C, 0xE9, 0x82, 0x29, 0x9E, 0x04, 0xB7, 0x9D, 0x22, 0x78, 0x73, 0xD1,
];

fn assert_sec1_invariant(candidate: &[u8]) {
    match pqc::SecP256r1PublicKey::try_from_sec1_bytes(candidate) {
        Ok(pk) => {
            let bytes = pk.as_bytes();
            assert!(
                (bytes.len() == 33 && matches!(bytes[0], 0x02 | 0x03))
                    || (bytes.len() == 65 && bytes[0] == 0x04)
            );
        }
        Err(err) => {
            assert_eq!(err, pqc::PqcError::InvalidSecP256r1PublicKey);
        }
    }
}

/// مولّد طفرات واعي بالبنية حول حدود حقل ومنحنى `NIST P-256` (`p`، `p - 1`، `p + 1`، `x = 0`،
/// نقطة اللانهاية، وإحداثيات المولّد `G` الصالحة والمعدَّلة) لضمان الوصول الحتمي لحسابات الحقل
/// بدل انتظار تصادم عشوائي باحتمال `2^-256`.
fn fuzz_secp256r1_boundary_mutator(u: &mut Unstructured<'_>) {
    let selector = u.arbitrary::<u8>().unwrap_or(0) % 8;
    let prefix_bit = u.arbitrary::<bool>().unwrap_or(false);
    let prefix = if prefix_bit { 0x03u8 } else { 0x02u8 };
    let flip_idx = usize::from(u.arbitrary::<u8>().unwrap_or(31)) % 32;
    let flip_mask = u.arbitrary::<u8>().unwrap_or(1) | 1;

    let mut compressed = [0u8; 33];
    compressed[0] = prefix;
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;

    match selector {
        0 => {
            // x = p (>= p) مرفوض دائمًا سواء مضغوطًا أو غير مضغوط
            compressed[1..].copy_from_slice(&P256_PRIME_P);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&compressed).unwrap_err(),
                pqc::PqcError::InvalidSecP256r1PublicKey
            );
            uncompressed[1..33].copy_from_slice(&P256_PRIME_P);
            uncompressed[33..].copy_from_slice(&P256_GY);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed).unwrap_err(),
                pqc::PqcError::InvalidSecP256r1PublicKey
            );
            // طفرة قريبة من p
            compressed[1 + flip_idx] ^= flip_mask;
            assert_sec1_invariant(&compressed);
        }
        1 => {
            // x = p - 1 (أكبر عنصر صالح في F_p) وطفرة حوله
            compressed[1..].copy_from_slice(&P256_PRIME_MINUS_1);
            assert_sec1_invariant(&compressed);
            uncompressed[1..33].copy_from_slice(&P256_PRIME_MINUS_1);
            uncompressed[33..].copy_from_slice(&P256_PRIME_MINUS_1);
            assert_sec1_invariant(&uncompressed);
            compressed[1 + flip_idx] ^= flip_mask;
            assert_sec1_invariant(&compressed);
        }
        2 => {
            // x = p + 1 (> p) مرفوض دائمًا، وكذلك y = p + 1 مع x = GX
            compressed[1..].copy_from_slice(&P256_PRIME_PLUS_1);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&compressed).unwrap_err(),
                pqc::PqcError::InvalidSecP256r1PublicKey
            );
            uncompressed[1..33].copy_from_slice(&P256_GX);
            uncompressed[33..].copy_from_slice(&P256_PRIME_PLUS_1);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed).unwrap_err(),
                pqc::PqcError::InvalidSecP256r1PublicKey
            );
            uncompressed[1 + flip_idx] ^= flip_mask;
            assert_sec1_invariant(&uncompressed);
        }
        3 => {
            // x = 0: النقطة (0, 0) ليست على المنحنى (0 != b mod p)، وفحص المضغوط عند x = 0
            assert_sec1_invariant(&compressed);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed).unwrap_err(),
                pqc::PqcError::InvalidSecP256r1PublicKey
            );
        }
        4 => {
            // نقطة اللانهاية SEC1 (0x00) بأطوال مختلفة مرفوضة دائمًا
            for inf in [&[0x00u8][..], &[0x00u8; 33][..], &[0x00u8; 65][..]] {
                assert_eq!(
                    pqc::SecP256r1PublicKey::try_from_sec1_bytes(inf).unwrap_err(),
                    pqc::PqcError::InvalidSecP256r1PublicKey
                );
            }
        }
        5 => {
            // إحداثيات المولّد G الصالحة (مضغوطة وغير مضغوطة) مقبولة دائمًا
            compressed[1..].copy_from_slice(&P256_GX);
            assert!(pqc::SecP256r1PublicKey::try_from_sec1_bytes(&compressed).is_ok());
            uncompressed[1..33].copy_from_slice(&P256_GX);
            uncompressed[33..].copy_from_slice(&P256_GY);
            assert!(pqc::SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed).is_ok());
        }
        6 => {
            // طفرة على إحداثي y للمولّد G (غير مضغوط) يجب أن تكسر معادلة المنحنى
            uncompressed[1..33].copy_from_slice(&P256_GX);
            uncompressed[33..].copy_from_slice(&P256_GY);
            uncompressed[33 + flip_idx] ^= flip_mask;
            assert_sec1_invariant(&uncompressed);
        }
        _ => {
            // طفرة على إحداثي x للمولّد G (مضغوط) وعلى البادئة
            compressed[1..].copy_from_slice(&P256_GX);
            compressed[1 + flip_idx] ^= flip_mask;
            assert_sec1_invariant(&compressed);
            compressed[0] = u.arbitrary::<u8>().unwrap_or(0x05);
            assert_sec1_invariant(&compressed);
        }
    }
}

fn assert_ml_kem_ciphertext_invariant(kem_ciphertext: &[u8]) {
    // فحص ثوابت طول النص المغلّف لـ ML-KEM-768 (1088 بايت بالضبط) على مدخلات عشوائية غير موثوقة.
    match pqc::MlKem768Ciphertext::try_from_bytes(kem_ciphertext) {
        Ok(ct) => {
            assert_eq!(kem_ciphertext.len(), pqc::ML_KEM_768_CIPHERTEXT_LEN);
            assert_eq!(ct.as_bytes().as_slice(), kem_ciphertext);
        }
        Err(err) => {
            assert_ne!(kem_ciphertext.len(), pqc::ML_KEM_768_CIPHERTEXT_LEN);
            assert_eq!(
                err,
                pqc::PqcError::InvalidCiphertextLength {
                    expected: pqc::ML_KEM_768_CIPHERTEXT_LEN,
                    actual: kem_ciphertext.len(),
                }
            );
        }
    }
}

fn build_valid_kem_ciphertext(
    kem_ciphertext: &[u8],
    classical_shared_raw: &[u8; 32],
    pqc_shared_raw: &[u8; 32],
) -> [u8; pqc::ML_KEM_768_CIPHERTEXT_LEN] {
    // بناء نص مغلّف صالح بطول 1088 بايت لتمرين مسارات الاشتقاق الحقيقية دائمًا.
    let mut valid_kem_ct = [0u8; pqc::ML_KEM_768_CIPHERTEXT_LEN];
    if kem_ciphertext.len() == pqc::ML_KEM_768_CIPHERTEXT_LEN {
        valid_kem_ct.copy_from_slice(kem_ciphertext);
    } else {
        for (idx, dst) in valid_kem_ct.iter_mut().enumerate() {
            *dst = kem_ciphertext
                .get(idx)
                .copied()
                .unwrap_or_else(|| classical_shared_raw[idx % 32] ^ pqc_shared_raw[(idx + 7) % 32]);
        }
    }
    valid_kem_ct
}

fn parse_x25519_or_fallback<'a>(
    raw: &'a [u8; 32],
    fallback: &'a [u8; 32],
) -> pqc::X25519PublicKey<'a> {
    match pqc::X25519PublicKey::try_from_array(raw) {
        Ok(pk) => pk,
        Err(err) => {
            assert_eq!(err, pqc::PqcError::InvalidX25519PublicKey);
            pqc::X25519PublicKey::try_from_array(fallback)
                .expect("non-low-order fallback X25519 key must be accepted")
        }
    }
}

fn build_p256_key_buffers(suite_bit: bool) -> ([u8; 33], [u8; 65]) {
    // نقاط قياسية صالحة على منحنى NIST P-256 (المولّد G و 2G) لتمرير فحص عضوية المنحنى.
    let mut p256_init_buf = [0u8; 33];
    p256_init_buf[0] = if suite_bit { 0x02 } else { 0x03 };
    p256_init_buf[1..].copy_from_slice(&P256_GX);
    let mut p256_resp_buf = [0u8; 65];
    p256_resp_buf[0] = 0x04;
    p256_resp_buf[1..33].copy_from_slice(&P256_2GX);
    p256_resp_buf[33..].copy_from_slice(&P256_2GY);
    (p256_init_buf, p256_resp_buf)
}

fn assert_hybrid_kdf_invariants(
    classical_shared: &aead::SecretKeyBytes<32>,
    pqc_shared: &aead::SecretKeyBytes<32>,
    any_zero_secret: bool,
    domain_label: &[u8],
    x25519_binding: pqc::HybridKeyBinding<'_>,
    p256_binding: pqc::HybridKeyBinding<'_>,
) {
    let role_x25519_res = pqc::derive_hybrid_session_key_with_roles(
        classical_shared,
        pqc_shared,
        domain_label,
        x25519_binding,
    );
    let role_p256_res = pqc::derive_hybrid_session_key_with_roles(
        classical_shared,
        pqc_shared,
        domain_label,
        p256_binding,
    );
    let info_empty = match x25519_binding {
        pqc::HybridKeyBinding::X25519MlKem768 {
            transcript_context, ..
        }
        | pqc::HybridKeyBinding::SecP256r1MlKem768 {
            transcript_context, ..
        } => transcript_context.is_empty(),
    };
    if domain_label.is_empty() {
        assert_eq!(
            role_x25519_res.unwrap_err(),
            pqc::PqcError::EmptyDomainLabel
        );
        assert_eq!(role_p256_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
        return;
    }
    if info_empty {
        assert_eq!(
            role_x25519_res.unwrap_err(),
            pqc::PqcError::EmptyTranscriptContext
        );
        assert_eq!(
            role_p256_res.unwrap_err(),
            pqc::PqcError::EmptyTranscriptContext
        );
        return;
    }
    if any_zero_secret {
        assert_eq!(
            role_x25519_res.unwrap_err(),
            pqc::PqcError::AllZeroSharedSecret
        );
        assert_eq!(
            role_p256_res.unwrap_err(),
            pqc::PqcError::AllZeroSharedSecret
        );
        return;
    }

    let kp1 = role_p256_res.expect("valid SecP256r1 role-pinned derivation must succeed");
    let kp2 = pqc::derive_hybrid_session_key_with_roles(
        classical_shared,
        pqc_shared,
        domain_label,
        p256_binding,
    )
    .expect("repeated SecP256r1 role-pinned derivation must succeed");
    assert!(aead::constant_time_eq(kp1.as_bytes(), kp2.as_bytes()));

    let kx1 = role_x25519_res.expect("valid X25519 role-pinned derivation must succeed");
    let kx2 = pqc::derive_hybrid_session_key_with_roles(
        classical_shared,
        pqc_shared,
        domain_label,
        x25519_binding,
    )
    .expect("repeated X25519 role-pinned derivation must succeed");
    assert!(aead::constant_time_eq(kx1.as_bytes(), kx2.as_bytes()));
    assert!(!aead::constant_time_eq(kx1.as_bytes(), kp1.as_bytes()));
    if let pqc::HybridKeyBinding::X25519MlKem768 {
        initiator_public,
        responder_public,
        kem_ciphertext,
        transcript_context,
    } = x25519_binding
        && initiator_public != responder_public
    {
        let kx_swapped = pqc::derive_hybrid_session_key_with_roles(
            classical_shared,
            pqc_shared,
            domain_label,
            pqc::HybridKeyBinding::X25519MlKem768 {
                initiator_public: responder_public,
                responder_public: initiator_public,
                kem_ciphertext,
                transcript_context,
            },
        )
        .expect("swapped X25519 role-pinned derivation must succeed");
        assert!(!aead::constant_time_eq(
            kx1.as_bytes(),
            kx_swapped.as_bytes()
        ));
    }
}

/// دالة هدف Fuzzing لمشتق المفتاح الهجين ما بعد الكمّي ([`pqc::derive_hybrid_session_key_with_roles`]
/// و [`pqc::MlKem768Ciphertext::try_from_bytes`] و [`pqc::X25519PublicKey::try_from_array`]
/// و [`pqc::SecP256r1PublicKey::try_from_sec1_bytes`]) عبر مدخلات `Unstructured` محدودة السقف.
///
/// تتحقق من أخطاء `EmptyDomainLabel` و `InvalidCiphertextLength` و `InvalidX25519PublicKey`
/// و `InvalidSecP256r1PublicKey` و `AllZeroSharedSecret` الدقيقة، ومن الحتمية عبر `aead::constant_time_eq`،
/// ومن فصل المجموعات (`SuiteId`) وربط الأدوار عند المدخلات الصالحة ذات النص المغلّف القياسي (`1088` بايت).
pub fn fuzz_pqc_kdf(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let (
        Ok(suite_bit),
        Ok(classical_shared_raw),
        Ok(pqc_shared_raw),
        Ok(kem_ciphertext),
        Ok(domain_label),
        Ok(info),
    ) = (
        u.arbitrary::<bool>(),
        u.arbitrary::<[u8; 32]>(),
        u.arbitrary::<[u8; 32]>(),
        take_bounded_bytes(&mut u, 1280),
        take_bounded_bytes(&mut u, 128),
        take_bounded_bytes(&mut u, 256),
    )
    else {
        return;
    };

    assert_ml_kem_ciphertext_invariant(kem_ciphertext);

    // فحص ثوابت تأطير SEC1 على مدخلات عشوائية غير موثوقة وطفرات حدود حقل/منحنى P-256.
    let raw_sec1_candidate = take_bounded_bytes(&mut u, 70).unwrap_or(info);
    assert_sec1_invariant(raw_sec1_candidate);
    fuzz_secp256r1_boundary_mutator(&mut u);

    let classical_shared = aead::SecretKeyBytes::new(classical_shared_raw);
    let pqc_shared = aead::SecretKeyBytes::new(pqc_shared_raw);
    let valid_kem_ct =
        build_valid_kem_ciphertext(kem_ciphertext, &classical_shared_raw, &pqc_shared_raw);
    let typed_kem_ct = pqc::MlKem768Ciphertext::from_array(&valid_kem_ct);

    let initiator_x25519 = u.arbitrary::<[u8; 32]>().unwrap_or(classical_shared_raw);
    let responder_x25519 = u.arbitrary::<[u8; 32]>().unwrap_or(pqc_shared_raw);
    let fallback_init_raw = [0xA1u8; 32];
    let fallback_resp_raw = [0xB2u8; 32];
    let x25519_binding = pqc::HybridKeyBinding::X25519MlKem768 {
        initiator_public: parse_x25519_or_fallback(&initiator_x25519, &fallback_init_raw),
        responder_public: parse_x25519_or_fallback(&responder_x25519, &fallback_resp_raw),
        kem_ciphertext: typed_kem_ct,
        transcript_context: info,
    };
    assert_eq!(x25519_binding.suite_id(), pqc::SuiteId::X25519MlKem768);

    let (p256_init_buf, p256_resp_buf) = build_p256_key_buffers(suite_bit);
    let p256_init_pk = pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_buf)
        .expect("valid on-curve compressed P-256 generator must be accepted");
    let p256_resp_pk = pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_buf)
        .expect("valid on-curve uncompressed P-256 2G point must be accepted");
    let p256_binding = pqc::HybridKeyBinding::SecP256r1MlKem768 {
        initiator_public: p256_init_pk,
        responder_public: p256_resp_pk,
        kem_ciphertext: typed_kem_ct,
        transcript_context: info,
    };
    assert_eq!(p256_binding.suite_id(), pqc::SuiteId::SecP256r1MlKem768);

    let any_zero_secret = classical_shared_raw == [0u8; 32] || pqc_shared_raw == [0u8; 32];
    assert_hybrid_kdf_invariants(
        &classical_shared,
        &pqc_shared,
        any_zero_secret,
        domain_label,
        x25519_binding,
        p256_binding,
    );
}

/// دالة هدف Fuzzing للتوقيع الرقمي ما بعد الكمّي `ML-DSA-65` ([`pqc::MlDsa65Signer`]
/// و [`pqc::verify_ml_dsa_65`]) مع تخزين زوج المفاتيح مؤقتًا في [`OnceLock`] لتسريع التكرارات.
///
/// تتحقق من جولة التوقيع والتحقق في الوضعين المُحصَّن والحتمي، ومن حد السياق القياسي (255 بايت
/// وفق FIPS 204)، ومن رفض العبث بالرسالة أو السياق.
pub fn fuzz_ml_dsa_65(data: &[u8]) {
    static SIGNER: OnceLock<pqc::MlDsa65Signer> = OnceLock::new();
    let signer = SIGNER.get_or_init(pqc::MlDsa65Signer::generate);
    let vk = signer.verifying_key();

    let mut u = Unstructured::new(data);
    let Ok(deterministic) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(message) = take_bounded_bytes(&mut u, 256) else {
        return;
    };
    let Ok(context) = take_bounded_bytes(&mut u, 300) else {
        return;
    };

    let overlong_context = if context.len() > 255 {
        assert_eq!(
            signer.sign_with_context(message, context).unwrap_err(),
            pqc::PqcError::InvalidContextLength
        );
        assert_eq!(
            signer
                .sign_deterministic_with_context(message, context)
                .unwrap_err(),
            pqc::PqcError::InvalidContextLength
        );
        Some(context)
    } else {
        None
    };

    let valid_context = &context[..context.len().min(255)];
    let sig = if deterministic {
        let sig1 = signer
            .sign_deterministic_with_context(message, valid_context)
            .expect("valid ML-DSA-65 deterministic signing must succeed");
        let sig2 = signer
            .sign_deterministic_with_context(message, valid_context)
            .expect("repeated ML-DSA-65 deterministic signing must succeed");
        assert_eq!(sig1.encode(), sig2.encode());
        sig1
    } else {
        signer
            .sign_with_context(message, valid_context)
            .expect("valid ML-DSA-65 hedged signing must succeed")
    };

    if let Some(long_ctx) = overlong_context {
        assert!(
            !pqc::verify_ml_dsa_65(vk, message, long_ctx, &sig),
            "verify_ml_dsa_65 must reject contexts longer than 255 bytes"
        );
    }

    assert!(pqc::verify_ml_dsa_65(vk, message, valid_context, &sig));

    let mut tampered_msg = message.to_vec();
    if let Some(first) = tampered_msg.first_mut() {
        *first ^= 0x01;
    } else {
        tampered_msg.push(0x01);
    }
    assert!(!pqc::verify_ml_dsa_65(
        vk,
        &tampered_msg,
        valid_context,
        &sig
    ));

    let mut tampered_ctx = valid_context.to_vec();
    if tampered_ctx.len() < 255 {
        tampered_ctx.push(0x01);
    } else {
        tampered_ctx[0] ^= 0x01;
    }
    assert!(!pqc::verify_ml_dsa_65(vk, message, &tampered_ctx, &sig));

    // جولة فك ترميز التوقيع الصالح والعبث بترميز التوقيع والبايتات الخام عبر Signature::<MlDsa65>::decode.
    let encoded = sig.encode();
    let decoded_valid = pqc::Signature::<pqc::MlDsa65>::decode(&encoded)
        .expect("valid encoded ML-DSA-65 signature must decode cleanly");
    assert!(pqc::verify_ml_dsa_65(
        vk,
        message,
        valid_context,
        &decoded_valid
    ));

    let mut mutated_encoded = encoded;
    let sig_len = mutated_encoded.len();
    let flip_idx = u.int_in_range(0..=sig_len - 1).unwrap_or(0);
    let raw_mask = u.arbitrary::<u8>().unwrap_or(1);
    let flip_mask = if raw_mask == 0 { 1 } else { raw_mask };
    mutated_encoded[flip_idx] ^= flip_mask;
    if let Some(corrupted_sig) = pqc::Signature::<pqc::MlDsa65>::decode(&mutated_encoded) {
        assert!(
            !pqc::verify_ml_dsa_65(vk, message, valid_context, &corrupted_sig),
            "corrupted decoded ML-DSA-65 signature must fail verification"
        );
    }

    // تمرير بايتات خام غير موثوقة مباشرة إلى Signature::<MlDsa65>::decode بلا panic.
    let mut raw_sig_bytes = vec![0u8; sig_len];
    let fill_seed = u.arbitrary::<u8>().unwrap_or(0xA5);
    let remaining = u.take_rest();
    if remaining.is_empty() {
        raw_sig_bytes.fill(fill_seed);
    } else {
        for (i, dst) in raw_sig_bytes.iter_mut().enumerate() {
            *dst = remaining[i % remaining.len()] ^ fill_seed.wrapping_add(i as u8);
        }
    }
    if let Ok(raw_enc) = pqc::EncodedSignature::<pqc::MlDsa65>::try_from(raw_sig_bytes.as_slice())
        && let Some(decoded_raw) = pqc::Signature::<pqc::MlDsa65>::decode(&raw_enc)
        && raw_enc != encoded
    {
        assert!(
            !pqc::verify_ml_dsa_65(vk, message, valid_context, &decoded_raw),
            "fuzzed raw bytes decoded as ML-DSA-65 signature must not verify"
        );
    }
}

/// دالة هدف Fuzzing لفك تغليف `ML-KEM-768` ([`pqc::ml_kem_768_decapsulate`]) على نصوص مغلّفة
/// عشوائية ومعدَّلة بطول `1088` بايت للتحقق من الرفض الضمني الحتمي (`FIPS 203 Implicit Rejection`)
/// وتطابق جولة التغليف الصالحة دون أي `panic!`.
pub fn fuzz_ml_kem_768_decapsulate(data: &[u8]) {
    static KEYPAIR: OnceLock<(pqc::MlKem768DecapsulationKey, pqc::MlKem768EncapsulationKey)> =
        OnceLock::new();
    let (dk, ek) = KEYPAIR.get_or_init(pqc::ml_kem_768_generate_keypair);

    let mut u = Unstructured::new(data);
    let flip_idx = u
        .int_in_range(0..=pqc::ML_KEM_768_CIPHERTEXT_LEN - 1)
        .unwrap_or(0);
    let flip_mask = u.arbitrary::<u8>().unwrap_or(0x01) | 0x01;

    // 1) جولة تغليف وفك تغليف صالحة ثم عبث ببت واحد للتحقق من الرفض الضمني الحتمي
    let (sender_ss, valid_ct) = pqc::ml_kem_768_encapsulate(ek);
    let receiver_ss =
        pqc::ml_kem_768_decapsulate(dk, pqc::MlKem768Ciphertext::from_array(&valid_ct));
    assert!(aead::constant_time_eq(
        sender_ss.as_bytes(),
        receiver_ss.as_bytes()
    ));

    let mut mutated_ct = valid_ct;
    mutated_ct[flip_idx] ^= flip_mask;
    let rej_a = pqc::ml_kem_768_decapsulate(dk, pqc::MlKem768Ciphertext::from_array(&mutated_ct));
    let rej_b = dk.decapsulate(pqc::MlKem768Ciphertext::from_array(&mutated_ct));
    assert!(!aead::constant_time_eq(
        sender_ss.as_bytes(),
        rej_a.as_bytes()
    ));
    assert!(aead::constant_time_eq(rej_a.as_bytes(), rej_b.as_bytes()));

    // 2) نص مغلّف خام غير موثوق بطول 1088 بايت مبني مباشرةً من مدخلات الاختبار العشوائي
    let mut arbitrary_ct = [0u8; pqc::ML_KEM_768_CIPHERTEXT_LEN];
    let rest = u.take_rest();
    if !rest.is_empty() {
        for (i, dst) in arbitrary_ct.iter_mut().enumerate() {
            *dst = rest[i % rest.len()] ^ flip_mask.wrapping_add(i as u8);
        }
    }
    let arb_ct_typed = pqc::MlKem768Ciphertext::try_from_bytes(&arbitrary_ct)
        .expect("1088-byte array must construct MlKem768Ciphertext");
    let arb_ss_1 = pqc::ml_kem_768_decapsulate(dk, arb_ct_typed);
    let arb_ss_2 = pqc::ml_kem_768_decapsulate(dk, arb_ct_typed);
    assert!(aead::constant_time_eq(
        arb_ss_1.as_bytes(),
        arb_ss_2.as_bytes()
    ));
}

/// دالة هدف Fuzzing تفاضلية لوحدة `level_09_crypto_pqc::hkdf` (RFC 5869 `HKDF-SHA256`)
/// تتحقق من تطابق `Prk::extract` و`expand_into` و`expand_truncated_into` مع أوراكل مرجعي
/// مستقل مبني مباشرة فوق `Hmac<Sha256>`.
pub fn fuzz_hkdf_sha256(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(salt) = take_bounded_bytes(&mut u, 160) else {
        return;
    };
    let ikm_count = u.int_in_range(0..=4usize).unwrap_or(0);
    let mut ikm_chunks: [&[u8]; 4] = [&[]; 4];
    let mut ikm_actual = 0usize;
    for slot in ikm_chunks.iter_mut().take(ikm_count) {
        let Ok(chunk) = take_bounded_bytes(&mut u, 64) else {
            break;
        };
        *slot = chunk;
        ikm_actual += 1;
    }
    let ikm_slice = &ikm_chunks[..ikm_actual];

    let info_count = u.int_in_range(0..=4usize).unwrap_or(0);
    let mut info_chunks: [&[u8]; 4] = [&[]; 4];
    let mut info_actual = 0usize;
    for slot in info_chunks.iter_mut().take(info_count) {
        let Ok(chunk) = take_bounded_bytes(&mut u, 64) else {
            break;
        };
        *slot = chunk;
        info_actual += 1;
    }
    let info_slice = &info_chunks[..info_actual];

    let prk = hkdf::Prk::extract(salt, ikm_slice)
        .expect("HKDF-SHA256 extract must succeed for arbitrary salt and IKM chunks");
    let mut okm = [0u8; 32];
    prk.expand_into(info_slice, &mut okm)
        .expect("HKDF-SHA256 single-block expand must succeed");
    let mut okm_12 = [0u8; 12];
    prk.expand_truncated_into(info_slice, &mut okm_12)
        .expect("HKDF-SHA256 12-byte truncated expand must succeed");
    let mut okm_16 = [0u8; 16];
    prk.expand_truncated_into(info_slice, &mut okm_16)
        .expect("HKDF-SHA256 16-byte truncated expand must succeed");

    // أوراكل مرجعي RFC 5869 مستقل: PRK = HMAC(salt, concat(IKM)), T(1) = HMAC(PRK, concat(info) || 0x01)
    let mut ref_extract =
        Hmac::<Sha256>::new_from_slice(salt).expect("HMAC-SHA256 accepts any salt length");
    for chunk in ikm_slice {
        ref_extract.update(chunk);
    }
    let ref_prk: [u8; 32] = ref_extract.finalize().into_bytes().into();

    let mut ref_expand =
        Hmac::<Sha256>::new_from_slice(&ref_prk).expect("HMAC-SHA256 accepts 32-byte PRK");
    for chunk in info_slice {
        ref_expand.update(chunk);
    }
    ref_expand.update(&[0x01u8]);
    let ref_okm: [u8; 32] = ref_expand.finalize().into_bytes().into();

    assert_eq!(okm, ref_okm);
    assert_eq!(okm_12, ref_okm[..12]);
    assert_eq!(okm_16, ref_okm[..16]);
}

/// دالة هدف Fuzzing تفاضلية لوحدة `secret_primitives::hmac_framing` (RFC 2104 `HMAC-SHA256`
/// والتأطير المسبوق بالطول) تتحقق من تطابقها التام مع أوراكل `Hmac<Sha256>` عبر أطوال مفاتيح
/// اعتباطية (`0..=160` بايت، بما فيها المفاتيح الأكبر من كتلة `64` بايت) ومنع غموض اللصق.
pub fn fuzz_hmac_framing(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(key) = take_bounded_bytes(&mut u, 160) else {
        return;
    };
    let Ok(fixed_prefix) = take_bounded_bytes(&mut u, 64) else {
        return;
    };
    let part_count = u.int_in_range(0..=4usize).unwrap_or(0);
    let mut parts: [&[u8]; 4] = [&[]; 4];
    let mut actual_parts = 0usize;
    for slot in parts.iter_mut().take(part_count) {
        let Ok(part) = take_bounded_bytes(&mut u, 64) else {
            break;
        };
        *slot = part;
        actual_parts += 1;
    }
    let parts_slice = &parts[..actual_parts];

    // 1) تطابق init_hmac_sha256 + finalize_hmac_digest مع RFC 2104 المرجعي
    let mut mac = hmac_framing::init_hmac_sha256(key);
    mac.update(fixed_prefix);
    let actual_raw = hmac_framing::finalize_hmac_digest(mac);

    let mut ref_raw_mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    ref_raw_mac.update(fixed_prefix);
    let expected_raw: [u8; 32] = ref_raw_mac.finalize().into_bytes().into();
    assert_eq!(actual_raw.as_bytes(), &expected_raw);

    // 2) تطابق compute_hs256_mac_length_prefixed مع الصيغة السلكية المسبوقة بـ u64 Big-Endian
    let actual_lp = hmac_framing::compute_hs256_mac_length_prefixed(key, parts_slice);
    let mut ref_lp_mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    for part in parts_slice {
        ref_lp_mac.update(&(part.len() as u64).to_be_bytes());
        ref_lp_mac.update(part);
    }
    let expected_lp: [u8; 32] = ref_lp_mac.finalize().into_bytes().into();
    assert_eq!(actual_lp.as_bytes(), &expected_lp);

    // 3) تطابق compute_hs256_mac_framed مع البادئة الثابتة + الشرائح المسبوقة بالطول
    let actual_framed = hmac_framing::compute_hs256_mac_framed(key, fixed_prefix, parts_slice);
    let mut ref_framed_mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    ref_framed_mac.update(fixed_prefix);
    for part in parts_slice {
        ref_framed_mac.update(&(part.len() as u64).to_be_bytes());
        ref_framed_mac.update(part);
    }
    let expected_framed: [u8; 32] = ref_framed_mac.finalize().into_bytes().into();
    assert_eq!(actual_framed.as_bytes(), &expected_framed);

    // 4) تمرين hmac_framing::DomainHmacVerifier (تطابق compute_tag مع الأوراكل، وقبول/رفض verify_tag)
    const STATIC_DOMAINS: [&[u8]; 4] = [b"tx-v1", b"session-auth-v1", b"webhook-v2", b""];
    let verifier_key: [u8; 32] = u.arbitrary::<[u8; 32]>().unwrap_or_else(|_| {
        let mut fallback = [0u8; 32];
        let copy_len = key.len().min(32);
        fallback[..copy_len].copy_from_slice(&key[..copy_len]);
        fallback
    });
    let domain_idx = usize::from(u.arbitrary::<u8>().unwrap_or(0)) % STATIC_DOMAINS.len();
    let domain = STATIC_DOMAINS[domain_idx];
    let other_domain = STATIC_DOMAINS[(domain_idx + 1) % STATIC_DOMAINS.len()];

    let verifier =
        hmac_framing::DomainHmacVerifier::new(domain, "FuzzDomainVerifier", verifier_key);
    let other_verifier =
        hmac_framing::DomainHmacVerifier::new(other_domain, "FuzzOtherDomain", verifier_key);
    assert_eq!(format!("{verifier:?}"), "FuzzDomainVerifier([REDACTED])");

    let actual_dom_tag = verifier.compute_tag(parts_slice);
    let mut ref_dom_mac = Hmac::<Sha256>::new_from_slice(&verifier_key)
        .expect("HMAC-SHA256 accepts 32-byte verifier key");
    ref_dom_mac.update(&(domain.len() as u64).to_be_bytes());
    ref_dom_mac.update(domain);
    for part in parts_slice {
        ref_dom_mac.update(&(part.len() as u64).to_be_bytes());
        ref_dom_mac.update(part);
    }
    let expected_dom_tag: [u8; 32] = ref_dom_mac.finalize().into_bytes().into();
    assert_eq!(actual_dom_tag.as_slice(), &expected_dom_tag);

    assert!(verifier.verify_tag(parts_slice, actual_dom_tag.as_slice()));

    // رفض وسم مُعبَث به
    let flip_pos = usize::from(u.arbitrary::<u8>().unwrap_or(0)) % 32;
    let flip_mask = u.arbitrary::<u8>().unwrap_or(0) | 1;
    let mut tampered_tag = expected_dom_tag;
    tampered_tag[flip_pos] ^= flip_mask;
    assert!(!verifier.verify_tag(parts_slice, &tampered_tag));

    // رفض أطوال غير صالحة (فارغ، 31 بايت، و33 بايت)
    assert!(!verifier.verify_tag(parts_slice, &[]));
    assert!(!verifier.verify_tag(parts_slice, &expected_dom_tag[..31]));
    let mut oversized_tag = [0u8; 33];
    oversized_tag[..32].copy_from_slice(&expected_dom_tag);
    assert!(!verifier.verify_tag(parts_slice, &oversized_tag));

    // رفض النطاق المخالف (فصل النطاقات)
    assert!(!other_verifier.verify_tag(parts_slice, actual_dom_tag.as_slice()));
}

#[cfg(test)]
#[path = "pqc_tests.rs"]
mod tests;
