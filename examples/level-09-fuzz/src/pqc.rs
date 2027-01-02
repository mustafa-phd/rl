//! أهداف الاختبار العشوائي للتشفير ما بعد الكمّي (`ML-KEM-768`، `HKDF-SHA256`، و`ML-DSA-65`).

use crate::{assert_ok, take_bounded_bytes};
use arbitrary::Unstructured;
use level_09_crypto_pqc::{aead, pqc};
use std::sync::OnceLock;

mod dsa_and_kdf;
mod secp256r1;
mod x25519;

pub use dsa_and_kdf::{fuzz_hkdf_sha256, fuzz_hmac_framing, fuzz_ml_dsa_65};
use secp256r1::{
    P256_2GX, P256_2GY, P256_GX, assert_sec1_invariant, fuzz_secp256r1_boundary_mutator,
};
use x25519::{assert_x25519_32_parity, fuzz_x25519_boundary_mutator};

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
            *dst = kem_ciphertext.get(idx).copied().unwrap_or_else(|| {
                classical_shared_raw.get(idx % 32).copied().unwrap_or(0)
                    ^ pqc_shared_raw.get((idx + 7) % 32).copied().unwrap_or(0)
            });
        }
    }
    valid_kem_ct
}

fn parse_x25519_or_fallback<'a>(
    raw: &'a [u8; 32],
    fallback: &'a [u8; 32],
) -> pqc::X25519PublicKey<'a> {
    match assert_x25519_32_parity(raw) {
        Ok(pk) => pk,
        Err(err) => {
            assert_eq!(err, pqc::PqcError::InvalidX25519PublicKey);
            assert_ok(
                assert_x25519_32_parity(fallback),
                "non-low-order fallback X25519 key must be accepted",
            )
        }
    }
}

/// مولّد طفرات حدودي للأسرار المشتركة يحقن سرًّا كلاسيكيًا صفريًا، أو سرّ PQC صفريًا،
/// أو كلاهما صفريًا (لضمان تغطية `PqcError::AllZeroSharedSecret` في زمن ثابت)، بالإضافة
/// إلى سرّ غير صفري ببتّ واحد فقط للتحقق من قبول الحافة الدنيا غير الصفرية.
fn fuzz_shared_secret_boundary_mutator(
    unstructured: &mut Unstructured<'_>,
    classical_seed: &[u8; 32],
    pqc_seed: &[u8; 32],
    domain_label: &[u8],
    x25519_binding: pqc::HybridKeyBinding<'_>,
    p256_binding: pqc::HybridKeyBinding<'_>,
) {
    let selector = unstructured.arbitrary::<u8>().unwrap_or(0) % 4;
    let bit_pos = usize::from(unstructured.arbitrary::<u8>().unwrap_or(0)) % 256;
    let mut nonzero_classical = *classical_seed;
    if nonzero_classical == [0u8; 32] {
        nonzero_classical[0] = 0x11;
    }
    let mut nonzero_pqc = *pqc_seed;
    if nonzero_pqc == [0u8; 32] {
        nonzero_pqc[0] = 0x22;
    }

    let (mut_classical, mut_pqc, expect_zero) = match selector {
        0 => ([0u8; 32], nonzero_pqc, true),
        1 => (nonzero_classical, [0u8; 32], true),
        2 => ([0u8; 32], [0u8; 32], true),
        _ => {
            let mut one_bit_a = [0u8; 32];
            if let Some(byte) = one_bit_a.get_mut(bit_pos / 8) {
                *byte = 1u8 << (bit_pos % 8);
            }
            let mut one_bit_b = [0u8; 32];
            if let Some(byte) = one_bit_b.get_mut((255 - bit_pos) / 8) {
                *byte = 1u8 << ((255 - bit_pos) % 8);
            }
            (one_bit_a, one_bit_b, false)
        }
    };

    let non_empty_domain = if domain_label.is_empty() {
        b"pqc-zero-mut".as_slice()
    } else {
        domain_label
    };
    fn ensure_ctx<'a>(binding: pqc::HybridKeyBinding<'a>) -> pqc::HybridKeyBinding<'a> {
        match binding {
            pqc::HybridKeyBinding::X25519MlKem768 {
                initiator_public,
                responder_public,
                kem_ciphertext,
                transcript_context,
            } => pqc::HybridKeyBinding::X25519MlKem768 {
                initiator_public,
                responder_public,
                kem_ciphertext,
                transcript_context: if transcript_context.is_empty() {
                    b"ctx"
                } else {
                    transcript_context
                },
            },
            pqc::HybridKeyBinding::SecP256r1MlKem768 {
                initiator_public,
                responder_public,
                kem_ciphertext,
                transcript_context,
            } => pqc::HybridKeyBinding::SecP256r1MlKem768 {
                initiator_public,
                responder_public,
                kem_ciphertext,
                transcript_context: if transcript_context.is_empty() {
                    b"ctx"
                } else {
                    transcript_context
                },
            },
        }
    }

    assert_hybrid_kdf_invariants(
        &aead::SecretKeyBytes::new(mut_classical),
        &aead::SecretKeyBytes::new(mut_pqc),
        expect_zero,
        non_empty_domain,
        ensure_ctx(x25519_binding),
        ensure_ctx(p256_binding),
    );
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
        assert_eq!(role_x25519_res.err(), Some(pqc::PqcError::EmptyDomainLabel));
        assert_eq!(role_p256_res.err(), Some(pqc::PqcError::EmptyDomainLabel));
        return;
    }
    if info_empty {
        assert_eq!(
            role_x25519_res.err(),
            Some(pqc::PqcError::EmptyTranscriptContext)
        );
        assert_eq!(
            role_p256_res.err(),
            Some(pqc::PqcError::EmptyTranscriptContext)
        );
        return;
    }
    if any_zero_secret {
        assert_eq!(
            role_x25519_res.err(),
            Some(pqc::PqcError::AllZeroSharedSecret)
        );
        assert_eq!(
            role_p256_res.err(),
            Some(pqc::PqcError::AllZeroSharedSecret)
        );
        return;
    }

    let kp1 = assert_ok(
        role_p256_res,
        "valid SecP256r1 role-pinned derivation must succeed",
    );
    let kp2 = assert_ok(
        pqc::derive_hybrid_session_key_with_roles(
            classical_shared,
            pqc_shared,
            domain_label,
            p256_binding,
        ),
        "repeated SecP256r1 role-pinned derivation must succeed",
    );
    assert!(aead::constant_time_eq(kp1.as_bytes(), kp2.as_bytes()));

    let kx1 = assert_ok(
        role_x25519_res,
        "valid X25519 role-pinned derivation must succeed",
    );
    let kx2 = assert_ok(
        pqc::derive_hybrid_session_key_with_roles(
            classical_shared,
            pqc_shared,
            domain_label,
            x25519_binding,
        ),
        "repeated X25519 role-pinned derivation must succeed",
    );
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
        let kx_swapped = assert_ok(
            pqc::derive_hybrid_session_key_with_roles(
                classical_shared,
                pqc_shared,
                domain_label,
                pqc::HybridKeyBinding::X25519MlKem768 {
                    initiator_public: responder_public,
                    responder_public: initiator_public,
                    kem_ciphertext,
                    transcript_context,
                },
            ),
            "swapped X25519 role-pinned derivation must succeed",
        );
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
    let mut unstructured = Unstructured::new(data);
    let Ok(suite_bit) = unstructured.arbitrary::<bool>() else {
        return;
    };
    let Ok(classical_shared_raw) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(pqc_shared_raw) = unstructured.arbitrary::<[u8; 32]>() else {
        return;
    };
    let Ok(kem_ciphertext) = take_bounded_bytes(&mut unstructured, 1280) else {
        return;
    };
    let Ok(domain_label) = take_bounded_bytes(&mut unstructured, 128) else {
        return;
    };
    let Ok(info) = take_bounded_bytes(&mut unstructured, 256) else {
        return;
    };

    assert_ml_kem_ciphertext_invariant(kem_ciphertext);

    // فحص ثوابت تأطير SEC1 على مدخلات عشوائية غير موثوقة وطفرات حدود حقل/منحنى P-256 و X25519.
    let raw_sec1_candidate = take_bounded_bytes(&mut unstructured, 70).unwrap_or(info);
    assert_sec1_invariant(raw_sec1_candidate);
    fuzz_secp256r1_boundary_mutator(&mut unstructured);
    fuzz_x25519_boundary_mutator(&mut unstructured);

    let classical_shared = aead::SecretKeyBytes::new(classical_shared_raw);
    let pqc_shared = aead::SecretKeyBytes::new(pqc_shared_raw);
    let valid_kem_ct =
        build_valid_kem_ciphertext(kem_ciphertext, &classical_shared_raw, &pqc_shared_raw);
    let typed_kem_ct = pqc::MlKem768Ciphertext::from_array(&valid_kem_ct);

    let initiator_x25519 = unstructured
        .arbitrary::<[u8; 32]>()
        .unwrap_or(classical_shared_raw);
    let responder_x25519 = unstructured
        .arbitrary::<[u8; 32]>()
        .unwrap_or(pqc_shared_raw);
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
    let p256_init_pk = assert_ok(
        pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_buf),
        "valid on-curve compressed P-256 generator must be accepted",
    );
    let p256_resp_pk = assert_ok(
        pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_buf),
        "valid on-curve uncompressed P-256 2G point must be accepted",
    );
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
    fuzz_shared_secret_boundary_mutator(
        &mut unstructured,
        &classical_shared_raw,
        &pqc_shared_raw,
        domain_label,
        x25519_binding,
        p256_binding,
    );
}

/// دالة هدف Fuzzing لفك تغليف `ML-KEM-768` ([`pqc::ml_kem_768_decapsulate`]) على نصوص مغلّفة
/// عشوائية ومعدَّلة بطول `1088` بايت للتحقق من الرفض الضمني الحتمي (`FIPS 203 Implicit Rejection`)
/// وتطابق جولة التغليف الصالحة دون أي `panic!`.
pub fn fuzz_ml_kem_768_decapsulate(data: &[u8]) {
    static KEYPAIR: OnceLock<(pqc::MlKem768DecapsulationKey, pqc::MlKem768EncapsulationKey)> =
        OnceLock::new();
    let (dk, ek) = KEYPAIR.get_or_init(pqc::ml_kem_768_generate_keypair);

    let mut unstructured = Unstructured::new(data);
    let flip_idx = unstructured
        .int_in_range(0..=pqc::ML_KEM_768_CIPHERTEXT_LEN - 1)
        .unwrap_or(0);
    let flip_mask = unstructured.arbitrary::<u8>().unwrap_or(0x01) | 0x01;

    // 1) جولة تغليف وفك تغليف صالحة ثم عبث ببت واحد للتحقق من الرفض الضمني الحتمي
    let (sender_ss, valid_ct) = pqc::ml_kem_768_encapsulate(ek);
    let receiver_ss =
        pqc::ml_kem_768_decapsulate(dk, pqc::MlKem768Ciphertext::from_array(&valid_ct));
    assert!(aead::constant_time_eq(
        sender_ss.as_bytes(),
        receiver_ss.as_bytes()
    ));

    let mut mutated_ct = valid_ct;
    if let Some(byte) = mutated_ct.get_mut(flip_idx) {
        *byte ^= flip_mask;
    }
    let rej_a = pqc::ml_kem_768_decapsulate(dk, pqc::MlKem768Ciphertext::from_array(&mutated_ct));
    let rej_b = dk.decapsulate(pqc::MlKem768Ciphertext::from_array(&mutated_ct));
    assert!(!aead::constant_time_eq(
        sender_ss.as_bytes(),
        rej_a.as_bytes()
    ));
    assert!(aead::constant_time_eq(rej_a.as_bytes(), rej_b.as_bytes()));

    // 2) نص مغلّف خام غير موثوق بطول 1088 بايت مبني مباشرةً من مدخلات الاختبار العشوائي
    let mut arbitrary_ct = [0u8; pqc::ML_KEM_768_CIPHERTEXT_LEN];
    let rest = unstructured.take_rest();
    if !rest.is_empty() {
        for (i, dst) in arbitrary_ct.iter_mut().enumerate() {
            *dst = rest.get(i % rest.len()).copied().unwrap_or(0) ^ flip_mask.wrapping_add(i as u8);
        }
    }
    let arb_ct_typed = assert_ok(
        pqc::MlKem768Ciphertext::try_from_bytes(&arbitrary_ct),
        "1088-byte array must construct MlKem768Ciphertext",
    );
    let arb_ss_1 = pqc::ml_kem_768_decapsulate(dk, arb_ct_typed);
    let arb_ss_2 = pqc::ml_kem_768_decapsulate(dk, arb_ct_typed);
    assert!(aead::constant_time_eq(
        arb_ss_1.as_bytes(),
        arb_ss_2.as_bytes()
    ));
}

#[cfg(test)]
#[path = "pqc_tests.rs"]
mod tests;
