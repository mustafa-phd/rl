//! أهداف الاختبار العشوائي للتشفير ما بعد الكمّي (`ML-KEM-768`، `HKDF-SHA256`، و`ML-DSA-65`).

use crate::take_bounded_bytes;
use arbitrary::Unstructured;
use level_09_crypto_pqc::{aead, pqc};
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

/// دالة هدف Fuzzing لاشتقاق المفاتيح الهجينة ما بعد الكمّية ([`pqc::derive_hybrid_session_key`]
/// و [`pqc::derive_hybrid_session_key_with_roles`] و [`pqc::combine_hybrid_sha256`]
/// و [`pqc::MlKem768Ciphertext::try_from_bytes`] و [`pqc::SecP256r1PublicKey::try_from_sec1_bytes`])
/// عبر مدخلات `Unstructured` محدودة السقف.
///
/// تتحقق من أخطاء `EmptyDomainLabel` و `InvalidCiphertextLength` و `InvalidSecP256r1PublicKey`
/// الدقيقة، ومن الحتمية عبر `aead::constant_time_eq`، ومن فصل المجموعات (`SuiteId`) وربط الأدوار
/// عند المدخلات الصالحة ذات النص المغلّف القياسي (`1088` بايت).
pub fn fuzz_pqc_kdf(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(suite_bit) = u.arbitrary::<bool>() else {
        return;
    };
    let (suite, other_suite) = if suite_bit {
        (
            pqc::SuiteId::X25519MlKem768,
            pqc::SuiteId::SecP256r1MlKem768,
        )
    } else {
        (
            pqc::SuiteId::SecP256r1MlKem768,
            pqc::SuiteId::X25519MlKem768,
        )
    };
    let Ok(classical_shared) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(pqc_shared) = u.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(kem_ciphertext) = take_bounded_bytes(&mut u, 1280) else {
        return;
    };
    let Ok(domain_label) = take_bounded_bytes(&mut u, 128) else {
        return;
    };
    let Ok(info) = take_bounded_bytes(&mut u, 256) else {
        return;
    };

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

    // فحص ثوابت تأطير SEC1 على مدخلات عشوائية غير موثوقة وطفرات حدود حقل/منحنى P-256.
    let raw_sec1_candidate = take_bounded_bytes(&mut u, 70).unwrap_or(info);
    assert_sec1_invariant(raw_sec1_candidate);
    fuzz_secp256r1_boundary_mutator(&mut u);

    // التحقق من رفض الطول غير القياسي أو التسمية الفارغة أو السرّ الصفري لـ X25519 في derive_hybrid_session_key.
    let zero_32 = [0u8; 32];
    let raw_hkdf_res = pqc::derive_hybrid_session_key(
        suite,
        &classical_shared,
        &pqc_shared,
        kem_ciphertext,
        domain_label,
        info,
    );
    if domain_label.is_empty() {
        assert_eq!(raw_hkdf_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else if suite == pqc::SuiteId::X25519MlKem768 && classical_shared == zero_32 {
        assert_eq!(raw_hkdf_res.unwrap_err(), pqc::PqcError::AllZeroX25519Input);
    } else if kem_ciphertext.len() != pqc::ML_KEM_768_CIPHERTEXT_LEN {
        assert_eq!(
            raw_hkdf_res.unwrap_err(),
            pqc::PqcError::InvalidCiphertextLength {
                expected: pqc::ML_KEM_768_CIPHERTEXT_LEN,
                actual: kem_ciphertext.len(),
            }
        );
    } else {
        assert!(raw_hkdf_res.is_ok());
    }

    // التحقق من رفض الطول غير القياسي أو السياق الفارغ أو السرّ الصفري لـ X25519 في combine_hybrid_sha256.
    let raw_sha_res = pqc::combine_hybrid_sha256(
        suite,
        &classical_shared,
        &pqc_shared,
        kem_ciphertext,
        domain_label,
    );
    if domain_label.is_empty() {
        assert_eq!(raw_sha_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else if suite == pqc::SuiteId::X25519MlKem768 && classical_shared == zero_32 {
        assert_eq!(raw_sha_res.unwrap_err(), pqc::PqcError::AllZeroX25519Input);
    } else if kem_ciphertext.len() != pqc::ML_KEM_768_CIPHERTEXT_LEN {
        assert_eq!(
            raw_sha_res.unwrap_err(),
            pqc::PqcError::InvalidCiphertextLength {
                expected: pqc::ML_KEM_768_CIPHERTEXT_LEN,
                actual: kem_ciphertext.len(),
            }
        );
    } else {
        assert!(raw_sha_res.is_ok());
    }

    // بناء نص مغلّف صالح بطول 1088 بايت لتمرين مسارات الاشتقاق الحقيقية دائمًا.
    let mut valid_kem_ct = [0u8; pqc::ML_KEM_768_CIPHERTEXT_LEN];
    if kem_ciphertext.len() == pqc::ML_KEM_768_CIPHERTEXT_LEN {
        valid_kem_ct.copy_from_slice(kem_ciphertext);
    } else {
        for (idx, dst) in valid_kem_ct.iter_mut().enumerate() {
            *dst = kem_ciphertext
                .get(idx)
                .copied()
                .unwrap_or_else(|| classical_shared[idx % 32] ^ pqc_shared[(idx + 7) % 32]);
        }
    }
    let typed_kem_ct = pqc::MlKem768Ciphertext::from_array(&valid_kem_ct);

    let hkdf_res = pqc::derive_hybrid_session_key(
        suite,
        &classical_shared,
        &pqc_shared,
        &valid_kem_ct,
        domain_label,
        info,
    );
    let raw_hkdf_pair = if domain_label.is_empty() {
        assert_eq!(hkdf_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
        None
    } else if suite == pqc::SuiteId::X25519MlKem768 && classical_shared == zero_32 {
        assert_eq!(hkdf_res.unwrap_err(), pqc::PqcError::AllZeroX25519Input);
        None
    } else {
        let key1 = hkdf_res.expect("valid 1088-byte HKDF inputs must derive a hybrid session key");
        let key2 = pqc::derive_hybrid_session_key(
            suite,
            &classical_shared,
            &pqc_shared,
            &valid_kem_ct,
            domain_label,
            info,
        )
        .expect("repeated HKDF derivation must succeed");
        assert!(aead::constant_time_eq(key1.as_bytes(), key2.as_bytes()));
        if other_suite == pqc::SuiteId::X25519MlKem768 && classical_shared == zero_32 {
            assert_eq!(
                pqc::derive_hybrid_session_key(
                    other_suite,
                    &classical_shared,
                    &pqc_shared,
                    &valid_kem_ct,
                    domain_label,
                    info,
                )
                .unwrap_err(),
                pqc::PqcError::AllZeroX25519Input
            );
            None
        } else {
            let key_other_suite = pqc::derive_hybrid_session_key(
                other_suite,
                &classical_shared,
                &pqc_shared,
                &valid_kem_ct,
                domain_label,
                info,
            )
            .expect("alternate SuiteId HKDF derivation must succeed");
            assert!(!aead::constant_time_eq(
                key1.as_bytes(),
                key_other_suite.as_bytes()
            ));
            Some(if suite_bit {
                (key1, key_other_suite)
            } else {
                (key_other_suite, key1)
            })
        }
    };

    // تمرين derive_hybrid_session_key_with_roles لكلا المتغيرَين (X25519MlKem768 و SecP256r1MlKem768).
    let initiator_x25519 = u.arbitrary::<[u8; 32]>().unwrap_or(classical_shared);
    let responder_x25519 = u.arbitrary::<[u8; 32]>().unwrap_or(pqc_shared);
    let x25519_binding = pqc::HybridKeyBinding::X25519MlKem768 {
        initiator_public: &initiator_x25519,
        responder_public: &responder_x25519,
        kem_ciphertext: typed_kem_ct,
        transcript_context: info,
    };
    assert_eq!(x25519_binding.suite_id(), pqc::SuiteId::X25519MlKem768);

    // نقاط قياسية صالحة على منحنى NIST P-256 (المولّد G و 2G) لتمرير فحص عضوية المنحنى.
    let mut p256_init_buf = [0u8; 33];
    p256_init_buf[0] = if suite_bit { 0x02 } else { 0x03 };
    p256_init_buf[1..].copy_from_slice(&P256_GX);
    let mut p256_resp_buf = [0u8; 65];
    p256_resp_buf[0] = 0x04;
    p256_resp_buf[1..33].copy_from_slice(&P256_2GX);
    p256_resp_buf[33..].copy_from_slice(&P256_2GY);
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

    let role_x25519_res = pqc::derive_hybrid_session_key_with_roles(
        &classical_shared,
        &pqc_shared,
        domain_label,
        x25519_binding,
    );
    let role_p256_res = pqc::derive_hybrid_session_key_with_roles(
        &classical_shared,
        &pqc_shared,
        domain_label,
        p256_binding,
    );
    let any_zero_x25519 =
        classical_shared == zero_32 || initiator_x25519 == zero_32 || responder_x25519 == zero_32;
    if domain_label.is_empty() {
        assert_eq!(
            role_x25519_res.unwrap_err(),
            pqc::PqcError::EmptyDomainLabel
        );
        assert_eq!(role_p256_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else {
        let kp1 = role_p256_res.expect("valid SecP256r1 role-pinned derivation must succeed");
        let kp2 = pqc::derive_hybrid_session_key_with_roles(
            &classical_shared,
            &pqc_shared,
            domain_label,
            p256_binding,
        )
        .expect("repeated SecP256r1 role-pinned derivation must succeed");
        assert!(aead::constant_time_eq(kp1.as_bytes(), kp2.as_bytes()));
        if let Some((_, ref raw_p256)) = raw_hkdf_pair {
            assert!(!aead::constant_time_eq(kp1.as_bytes(), raw_p256.as_bytes()));
        }

        if any_zero_x25519 {
            assert_eq!(
                role_x25519_res.unwrap_err(),
                pqc::PqcError::AllZeroX25519Input
            );
        } else {
            let kx1 = role_x25519_res.expect("valid X25519 role-pinned derivation must succeed");
            let kx2 = pqc::derive_hybrid_session_key_with_roles(
                &classical_shared,
                &pqc_shared,
                domain_label,
                x25519_binding,
            )
            .expect("repeated X25519 role-pinned derivation must succeed");
            assert!(aead::constant_time_eq(kx1.as_bytes(), kx2.as_bytes()));
            assert!(!aead::constant_time_eq(kx1.as_bytes(), kp1.as_bytes()));
            if let Some((ref raw_x25519, _)) = raw_hkdf_pair {
                assert!(!aead::constant_time_eq(
                    kx1.as_bytes(),
                    raw_x25519.as_bytes()
                ));
            }
            if initiator_x25519 != responder_x25519 {
                let kx_swapped = pqc::derive_hybrid_session_key_with_roles(
                    &classical_shared,
                    &pqc_shared,
                    domain_label,
                    pqc::HybridKeyBinding::X25519MlKem768 {
                        initiator_public: &responder_x25519,
                        responder_public: &initiator_x25519,
                        kem_ciphertext: typed_kem_ct,
                        transcript_context: info,
                    },
                )
                .expect("swapped X25519 role-pinned derivation must succeed");
                assert!(!aead::constant_time_eq(
                    kx1.as_bytes(),
                    kx_swapped.as_bytes()
                ));
            }
        }
    }

    let sha_res = pqc::combine_hybrid_sha256(
        suite,
        &classical_shared,
        &pqc_shared,
        &valid_kem_ct,
        domain_label,
    );
    if domain_label.is_empty() {
        assert_eq!(sha_res.unwrap_err(), pqc::PqcError::EmptyDomainLabel);
    } else if suite == pqc::SuiteId::X25519MlKem768 && classical_shared == zero_32 {
        assert_eq!(sha_res.unwrap_err(), pqc::PqcError::AllZeroX25519Input);
    } else {
        let sha1 = sha_res.expect("valid 1088-byte SHA-256 combiner inputs must derive a key");
        let sha2 = pqc::combine_hybrid_sha256(
            suite,
            &classical_shared,
            &pqc_shared,
            &valid_kem_ct,
            domain_label,
        )
        .expect("repeated SHA-256 hybrid derivation must succeed");
        assert!(aead::constant_time_eq(sha1.as_bytes(), sha2.as_bytes()));
        if other_suite == pqc::SuiteId::X25519MlKem768 && classical_shared == zero_32 {
            assert_eq!(
                pqc::combine_hybrid_sha256(
                    other_suite,
                    &classical_shared,
                    &pqc_shared,
                    &valid_kem_ct,
                    domain_label,
                )
                .unwrap_err(),
                pqc::PqcError::AllZeroX25519Input
            );
        } else {
            let sha_other_suite = pqc::combine_hybrid_sha256(
                other_suite,
                &classical_shared,
                &pqc_shared,
                &valid_kem_ct,
                domain_label,
            )
            .expect("alternate SuiteId SHA-256 derivation must succeed");
            assert!(!aead::constant_time_eq(
                sha1.as_bytes(),
                sha_other_suite.as_bytes()
            ));
        }
    }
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

    if context.len() > 255 {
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
        return;
    }

    let sig = if deterministic {
        let sig1 = signer
            .sign_deterministic_with_context(message, context)
            .expect("valid ML-DSA-65 deterministic signing must succeed");
        let sig2 = signer
            .sign_deterministic_with_context(message, context)
            .expect("repeated ML-DSA-65 deterministic signing must succeed");
        assert_eq!(sig1.encode(), sig2.encode());
        sig1
    } else {
        signer
            .sign_with_context(message, context)
            .expect("valid ML-DSA-65 hedged signing must succeed")
    };

    assert!(pqc::verify_ml_dsa_65(vk, message, context, &sig));

    let mut tampered_msg = message.to_vec();
    if let Some(first) = tampered_msg.first_mut() {
        *first ^= 0x01;
    } else {
        tampered_msg.push(0x01);
    }
    assert!(!pqc::verify_ml_dsa_65(vk, &tampered_msg, context, &sig));

    let mut tampered_ctx = context.to_vec();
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
    assert!(pqc::verify_ml_dsa_65(vk, message, context, &decoded_valid));

    let mut mutated_encoded = encoded;
    let sig_len = mutated_encoded.len();
    let flip_idx = u.int_in_range(0..=sig_len - 1).unwrap_or(0);
    let raw_mask = u.arbitrary::<u8>().unwrap_or(1);
    let flip_mask = if raw_mask == 0 { 1 } else { raw_mask };
    mutated_encoded[flip_idx] ^= flip_mask;
    if let Some(corrupted_sig) = pqc::Signature::<pqc::MlDsa65>::decode(&mutated_encoded) {
        assert!(
            !pqc::verify_ml_dsa_65(vk, message, context, &corrupted_sig),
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
            !pqc::verify_ml_dsa_65(vk, message, context, &decoded_raw),
            "fuzzed raw bytes decoded as ML-DSA-65 signature must not verify"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_pqc_kdf_covers_empty_errors_determinism_and_suite_separation() {
        // 1) مدخل فارغ -> domain_label فارغ -> EmptyDomainLabel
        fuzz_pqc_kdf(&[]);

        // 2) kem_ciphertext فارغ مع domain_label غير فارغ -> InvalidCiphertextLength (actual=0)
        let mut empty_ct = vec![1u8]; // suite_bit = true (X25519MlKem768)
        empty_ct.extend_from_slice(&[0x11u8; 32]); // classical_shared
        empty_ct.extend_from_slice(&[0x22u8; 32]); // pqc_shared
        empty_ct.push(0); // kem_ciphertext len = 0
        empty_ct.push(3); // domain_label len = 3
        empty_ct.extend_from_slice(b"dom");
        fuzz_pqc_kdf(&empty_ct);

        // 3) تمرين أطوال نص مغلّف حدودية (1087، 1088، 1089) بالإضافة إلى شريحة قصيرة
        for ct_len in [8usize, 1087, 1088, 1089] {
            for suite_bit in [0u8, 1u8] {
                for equal_roles in [false, true] {
                    let mut case = vec![suite_bit];
                    case.extend_from_slice(&[0x11u8; 32]); // classical_shared
                    case.extend_from_slice(&[0x22u8; 32]); // pqc_shared
                    if ct_len <= 255 {
                        case.push(ct_len as u8);
                    } else {
                        case.extend_from_slice(&(ct_len as u16).to_le_bytes());
                    }
                    case.extend(std::iter::repeat_n(0xABu8, ct_len));
                    case.push(6); // domain_label len = 6
                    case.extend_from_slice(b"pqc-v1");
                    case.push(4); // info len = 4
                    case.extend_from_slice(b"info");
                    case.push(33); // raw_sec1_candidate len = 33 (compressed SEC1)
                    case.push(0x02);
                    case.extend_from_slice(&[0x33u8; 32]);
                    case.extend_from_slice(&[0x44u8; 32]); // initiator_x25519
                    case.extend_from_slice(if equal_roles {
                        &[0x44u8; 32]
                    } else {
                        &[0x55u8; 32]
                    }); // responder_x25519
                    fuzz_pqc_kdf(&case);
                }
            }
        }
    }

    #[test]
    fn fuzz_ml_dsa_65_covers_hedged_deterministic_context_bounds_and_tamper() {
        // 1) الوضع المُحصَّن (deterministic=false) مع رسالة وسياق صالحَين
        let mut hedged = vec![0u8]; // deterministic = false
        hedged.push(5);
        hedged.extend_from_slice(b"hello");
        hedged.push(4);
        hedged.extend_from_slice(b"ctx1");
        fuzz_ml_dsa_65(&hedged);

        // 2) الوضع الحتمي (deterministic=true) مع رسالة فارغة وسياق بطول 255 بايت (الحد الأقصى القياسي)
        let mut max_ctx = vec![1u8]; // deterministic = true
        max_ctx.extend_from_slice(&0u16.to_le_bytes()); // message len = 0 (bound = 256 -> u16)
        max_ctx.extend_from_slice(&255u16.to_le_bytes()); // context len = 255 (bound = 300 -> u16)
        max_ctx.extend(std::iter::repeat_n(0x5Au8, 255));
        fuzz_ml_dsa_65(&max_ctx);

        // 3) سياق بطول 256 بايت (> 255) يجب أن يرفضه كلا وضعي التوقيع بـ InvalidContextLength
        let mut over_ctx = vec![0u8];
        over_ctx.extend_from_slice(&3u16.to_le_bytes());
        over_ctx.extend_from_slice(b"msg");
        over_ctx.extend_from_slice(&256u16.to_le_bytes());
        over_ctx.extend(std::iter::repeat_n(0xAAu8, 256));
        fuzz_ml_dsa_65(&over_ctx);

        // 4) مدخل فارغ لا يُسبّب panic
        fuzz_ml_dsa_65(&[]);

        // 5) طفرات في مواضع مختلفة من ترميز التوقيع (c_tilde، z، و h) وبايتات خام في Signature::decode
        for (idx, mask, raw_fill) in [
            (0u16, 0x01u8, 0x00u8),
            (64u16, 0x80u8, 0xFFu8),
            (3250u16, 0x55u8, 0xA5u8),
        ] {
            let mut mutated_case = vec![1u8]; // deterministic = true
            mutated_case.extend_from_slice(&4u16.to_le_bytes());
            mutated_case.extend_from_slice(b"data");
            mutated_case.extend_from_slice(&3u16.to_le_bytes());
            mutated_case.extend_from_slice(b"ctx");
            mutated_case.extend_from_slice(&idx.to_le_bytes());
            mutated_case.push(mask);
            mutated_case.push(raw_fill);
            mutated_case.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
            fuzz_ml_dsa_65(&mutated_case);
        }
    }

    #[test]
    fn fuzz_pqc_kdf_covers_all_zero_x25519_combine_sha256_and_all_p256_boundary_mutators() {
        // 1) سرّ X25519 صفري في كلا SuiteId يختبر AllZeroX25519Input في combine_hybrid_sha256
        for suite_bit in [0u8, 1u8] {
            let mut zero_case = vec![suite_bit];
            zero_case.extend_from_slice(&[0u8; 32]); // all-zero classical_shared
            zero_case.extend_from_slice(&[0x22u8; 32]); // pqc_shared
            zero_case.push(4); // kem_ciphertext len = 4
            zero_case.extend_from_slice(&[0xAAu8; 4]);
            zero_case.push(6); // domain_label len = 6
            zero_case.extend_from_slice(b"pqc-v1");
            zero_case.push(4); // info len = 4
            zero_case.extend_from_slice(b"info");
            fuzz_pqc_kdf(&zero_case);
        }

        // 2) تغطية جميع حالات مولّد طفرات حدود منحنى P-256 (p, p-1, p+1, x=0, infinity, G, mutated G)
        for selector in 0u8..8u8 {
            for prefix_bit in [0u8, 1u8] {
                let bytes = [selector, prefix_bit, 15, 0x04, 0x05];
                let mut u = Unstructured::new(&bytes);
                fuzz_secp256r1_boundary_mutator(&mut u);
            }
        }
    }
}
