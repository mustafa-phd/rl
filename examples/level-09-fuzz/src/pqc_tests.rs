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
fn fuzz_pqc_kdf_covers_all_zero_x25519_and_all_p256_boundary_mutators() {
    // 1) سرّ X25519 صفري في كلا SuiteId يختبر AllZeroX25519Input في derive_hybrid_session_key_with_roles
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

#[test]
fn fuzz_hkdf_sha256_and_hmac_framing_match_rfc5869_and_rfc2104_oracles() {
    // 1) HKDF-SHA256 على مدخلات فارغة ومتعددة الشرائح وملح أطول من كتلة 64 بايت
    fuzz_hkdf_sha256(&[]);
    let mut hkdf_case = Vec::new();
    hkdf_case.push(80); // salt len = 80 (> 64B HMAC block)
    hkdf_case.extend(std::iter::repeat_n(0x5Au8, 80));
    hkdf_case.push(2); // 2 IKM chunks
    hkdf_case.push(16);
    hkdf_case.extend_from_slice(&[0x11u8; 16]);
    hkdf_case.push(16);
    hkdf_case.extend_from_slice(&[0x22u8; 16]);
    hkdf_case.push(2); // 2 info chunks
    hkdf_case.push(4);
    hkdf_case.extend_from_slice(b"ctx-");
    hkdf_case.push(2);
    hkdf_case.extend_from_slice(b"v1");
    fuzz_hkdf_sha256(&hkdf_case);

    // 2) HMAC framing عبر أطوال مفاتيح حدودية (0، 32، 64، 65، 131 بايت)
    fuzz_hmac_framing(&[]);
    for key_len in [0usize, 32, 64, 65, 131] {
        let mut case = Vec::new();
        case.push(key_len as u8);
        case.extend((0..key_len).map(|i| ((i * 29) & 0xFF) as u8));
        case.push(6); // fixed_prefix len
        case.extend_from_slice(b"domain");
        case.push(2); // 2 parts
        case.push(2);
        case.extend_from_slice(b"ab");
        case.push(1);
        case.extend_from_slice(b"c");
        fuzz_hmac_framing(&case);
    }
}
