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
fn fuzz_pqc_kdf_covers_all_zero_secrets_low_order_x25519_and_all_p256_boundary_mutators() {
    // 1) سرّ كلاسيكي صفري أو سرّ PQC صفري يُرفض بـ AllZeroSharedSecret في كلا المجموعتَين
    for suite_bit in [0u8, 1u8] {
        for (classical, pqc_ss) in [
            ([0u8; 32], [0x22u8; 32]),
            ([0x11u8; 32], [0u8; 32]),
            ([0u8; 32], [0u8; 32]),
        ] {
            let mut zero_case = vec![suite_bit];
            zero_case.extend_from_slice(&classical);
            zero_case.extend_from_slice(&pqc_ss);
            zero_case.push(4); // kem_ciphertext len = 4
            zero_case.extend_from_slice(&[0xAAu8; 4]);
            zero_case.push(6); // domain_label len = 6
            zero_case.extend_from_slice(b"pqc-v1");
            zero_case.push(4); // info len = 4
            zero_case.extend_from_slice(b"info");
            fuzz_pqc_kdf(&zero_case);
        }
    }

    // 2) نقاط الرتبة المنخفضة لـ X25519 (RFC 7748) تُرفض في X25519PublicKey::try_from_array
    let low_order_x25519: [[u8; 32]; 8] = [
        [0u8; 32],
        [
            0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0x80,
        ],
    ];
    for pt in &low_order_x25519 {
        assert_eq!(
            pqc::X25519PublicKey::try_from_array(pt).unwrap_err(),
            pqc::PqcError::InvalidX25519PublicKey
        );
    }

    // 3) تغطية جميع حالات مولّد طفرات حدود منحنى P-256 (p, p-1, p+1, x=0, infinity, G, mutated G)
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

#[test]
fn fuzz_ml_kem_768_decapsulate_covers_valid_mutated_and_arbitrary_1088_byte_ciphertexts() {
    fuzz_ml_kem_768_decapsulate(&[]);
    fuzz_ml_kem_768_decapsulate(&[0x00, 0x00, 0x01, 0x5A, 0xA5]);

    let mut full = Vec::with_capacity(3 + pqc::ML_KEM_768_CIPHERTEXT_LEN);
    full.extend_from_slice(&512u16.to_le_bytes()); // flip_idx
    full.push(0x80); // flip_mask
    full.extend((0..pqc::ML_KEM_768_CIPHERTEXT_LEN).map(|i| (i & 0xFF) as u8));
    fuzz_ml_kem_768_decapsulate(&full);
}

#[test]
fn fuzz_hmac_framing_covers_domain_hmac_verifier_oracle_and_rejections() {
    // تغطية جميع النطاقات الثابتة الأربعة في DomainHmacVerifier (بما في ذلك النطاق الفارغ)
    // مع التحقق من تطابق compute_tag مع Hmac<Sha256> ورفض العبث والأطوال الخاطئة والنطاق المخالف.
    for domain_sel in 0u8..4u8 {
        let mut case = Vec::new();
        case.push(32); // key len
        case.extend_from_slice(&[0x3Cu8; 32]);
        case.push(5); // fixed_prefix len
        case.extend_from_slice(b"hdr-1");
        case.push(2); // part_count
        case.push(5);
        case.extend_from_slice(b"alpha");
        case.push(4);
        case.extend_from_slice(b"beta");
        case.extend_from_slice(&[0xA5u8; 32]); // verifier_key
        case.push(domain_sel); // domain_idx
        case.push(domain_sel * 7); // flip_pos
        case.push(0x80); // flip_mask
        fuzz_hmac_framing(&case);
    }
}

#[test]
fn fuzz_x25519_and_shared_secret_boundary_mutators_cover_all_selectors_and_try_from_bytes() {
    // 1) جميع نقاط الرتبة المنخفضة السبعة في RFC 7748 مع بت 255 صفري ومضبوط، وقلب بت واحد، وأطوال خاطئة
    for selector in 0u8..4u8 {
        for point_idx in 0u8..7u8 {
            for bit_pos in [0u8, 1, 7, 128, 254, 255] {
                let bytes = [selector, point_idx, bit_pos, 1, 5, 1, 2, 3, 4, 5];
                let mut u = Unstructured::new(&bytes);
                x25519::fuzz_x25519_boundary_mutator(&mut u);
            }
        }
    }

    // 2) تطابق X25519PublicKey::try_from_array و try_from_bytes على جميع النقاط الأربع عشرة (`14`) والأطوال الخاطئة
    for pt in &x25519::X25519_LOW_ORDER_POINTS {
        let mut clear = *pt;
        clear[31] &= 0x7F;
        assert_eq!(
            x25519::assert_x25519_32_parity(&clear).unwrap_err(),
            pqc::PqcError::InvalidX25519PublicKey
        );
        let mut set = *pt;
        set[31] |= 0x80;
        assert_eq!(
            x25519::assert_x25519_32_parity(&set).unwrap_err(),
            pqc::PqcError::InvalidX25519PublicKey
        );
    }
    let valid_x25519 = [0x42u8; 32];
    let pk = x25519::assert_x25519_32_parity(&valid_x25519).expect("valid X25519 key");
    assert_eq!(pk.as_bytes(), &valid_x25519);
    for bad_len in [0usize, 1, 31, 33, 64] {
        let buf = vec![0x42u8; bad_len];
        assert_eq!(
            pqc::X25519PublicKey::try_from_bytes(&buf).unwrap_err(),
            pqc::PqcError::InvalidX25519PublicKey
        );
    }

    // 3) جميع فروع مولّد طفرات الأسرار المشتركة (كلاسيكي صفري، PQC صفري، كلاهما صفري، بت واحد غير صفري)
    let valid_ct = [0xABu8; pqc::ML_KEM_768_CIPHERTEXT_LEN];
    let typed_ct = pqc::MlKem768Ciphertext::from_array(&valid_ct);
    let init_x = [0xA1u8; 32];
    let resp_x = [0xB2u8; 32];
    let (p256_init_buf, p256_resp_buf) = build_p256_key_buffers(false);
    let x_binding = pqc::HybridKeyBinding::X25519MlKem768 {
        initiator_public: pqc::X25519PublicKey::try_from_array(&init_x).unwrap(),
        responder_public: pqc::X25519PublicKey::try_from_array(&resp_x).unwrap(),
        kem_ciphertext: typed_ct,
        transcript_context: b"ctx",
    };
    let p_binding = pqc::HybridKeyBinding::SecP256r1MlKem768 {
        initiator_public: pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_buf).unwrap(),
        responder_public: pqc::SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_buf).unwrap(),
        kem_ciphertext: typed_ct,
        transcript_context: b"ctx",
    };
    for selector in 0u8..4u8 {
        let seed = [selector, 17];
        let mut u = Unstructured::new(&seed);
        fuzz_shared_secret_boundary_mutator(
            &mut u,
            &[0x11u8; 32],
            &[0x22u8; 32],
            b"pqc-v1",
            x_binding,
            p_binding,
        );
    }
}
