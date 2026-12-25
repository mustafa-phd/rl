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
fn ml_kem_768_ciphertext_enforces_exact_fips203_length() {
    let valid_arr = [0x5Au8; ML_KEM_768_CIPHERTEXT_LEN];
    let from_arr = MlKem768Ciphertext::from_array(&valid_arr);
    let from_slice = MlKem768Ciphertext::try_from_bytes(&valid_arr).unwrap();
    assert_eq!(from_arr, from_slice);
    assert_eq!(from_slice.as_bytes(), &valid_arr);

    for invalid_len in [
        0usize,
        32,
        ML_KEM_768_CIPHERTEXT_LEN - 1,
        ML_KEM_768_CIPHERTEXT_LEN + 1,
    ] {
        let bad = vec![0x5Au8; invalid_len];
        assert_eq!(
            MlKem768Ciphertext::try_from_bytes(&bad).unwrap_err(),
            PqcError::InvalidCiphertextLength {
                expected: ML_KEM_768_CIPHERTEXT_LEN,
                actual: invalid_len,
            }
        );
    }
}

#[test]
fn hybrid_hkdf_matches_rfc5869_sha256_test_vectors() {
    // RFC 5869 Appendix A.1 (Test Case 1): first 32 bytes of OKM (T(1)).
    let rfc_ikm = [0x0bu8; 22];
    let rfc_salt = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let rfc_info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let expected_rfc_okm: [u8; 32] = [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f,
        0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4,
        0xc5, 0xbf,
    ];

    let prk = Prk::extract(&rfc_salt, &[&rfc_ikm]).unwrap();
    let mut rfc_okm = Zeroizing::new([0u8; 32]);
    prk.expand_into(&[&rfc_info[..]], &mut rfc_okm).unwrap();
    assert!(constant_time_eq(rfc_okm.as_slice(), &expected_rfc_okm));
}

// إحداثيات نقطة المولّد القياسية G لمنحنى NIST P-256 (FIPS 186-4) ونقطة 2G للاختبارات.
const P256_GX: [u8; 32] = [
    0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
    0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
];
const P256_GY: [u8; 32] = [
    0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
    0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
];
const P256_2GX: [u8; 32] = [
    0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E, 0x8A, 0x52, 0x38, 0x03, 0x04, 0xB5, 0x1A, 0xC3,
    0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35, 0xA6, 0x0B, 0x48, 0xFC, 0x47, 0x66, 0x99, 0x78,
];
const P256_2GY: [u8; 32] = [
    0x07, 0x77, 0x55, 0x10, 0xDB, 0x8E, 0xD0, 0x40, 0x29, 0x3D, 0x9A, 0xC6, 0x9F, 0x74, 0x30, 0xDB,
    0xBA, 0x7D, 0xAD, 0xE6, 0x3C, 0xE9, 0x82, 0x29, 0x9E, 0x04, 0xB7, 0x9D, 0x22, 0x78, 0x73, 0xD1,
];

fn p256_compressed_point(prefix: u8, x: &[u8; 32]) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = prefix;
    out[1..].copy_from_slice(x);
    out
}

fn p256_uncompressed_point(x: &[u8; 32], y: &[u8; 32]) -> [u8; 65] {
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(x);
    out[33..].copy_from_slice(y);
    out
}

#[test]
fn secp256r1_public_key_validates_sec1_framing_and_curve_membership() {
    // نقاط قياسية صالحة على منحنى NIST P-256: المولّد G مضغوطًا (0x02/0x03) وغير مضغوط (0x04) و 2G.
    let compressed_even = p256_compressed_point(0x02, &P256_GX);
    let pk_even = SecP256r1PublicKey::try_from_sec1_bytes(&compressed_even).unwrap();
    assert_eq!(pk_even.as_bytes(), &compressed_even);

    let compressed_odd = p256_compressed_point(0x03, &P256_GX);
    let pk_odd = SecP256r1PublicKey::try_from_sec1_bytes(&compressed_odd).unwrap();
    assert_eq!(pk_odd.as_bytes(), &compressed_odd);

    let uncompressed_g = p256_uncompressed_point(&P256_GX, &P256_GY);
    let pk_uncompressed = SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed_g).unwrap();
    assert_eq!(pk_uncompressed.as_bytes(), &uncompressed_g);

    let uncompressed_2g = p256_uncompressed_point(&P256_2GX, &P256_2GY);
    let pk_2g = SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed_2g).unwrap();
    assert_eq!(pk_2g.as_bytes(), &uncompressed_2g);

    // حالات الرفض: نقاط خارج المنحنى ([0x04; 65]، تعديل بت في y، إحداثيات >= p، نقطة (0,0))
    // بالإضافة إلى الأطوال والبادئات غير الصالحة.
    let mut off_curve_y = uncompressed_g;
    off_curve_y[64] ^= 0x01;
    let mut x_ge_p = uncompressed_g;
    x_ge_p[1..33].fill(0xFF);
    let mut y_ge_p = uncompressed_g;
    y_ge_p[33..].fill(0xFF);
    let zero_point = p256_uncompressed_point(&[0u8; 32], &[0u8; 32]);
    // x = p (حدّ العدد الأولي بالضبط) مضغوطًا وغير مضغوط -> مرفوض
    let p_bytes: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF,
    ];
    let compressed_x_eq_p = p256_compressed_point(0x02, &p_bytes);
    let uncompressed_x_eq_p = p256_uncompressed_point(&p_bytes, &P256_GY);
    // x = 1 ليس لـ (1^3 - 3 + b) جذر تربيعي في F_p
    let mut x_off_curve = [0u8; 32];
    x_off_curve[31] = 1;
    let compressed_off_curve = p256_compressed_point(0x02, &x_off_curve);

    let invalid_cases: [&[u8]; 17] = [
        b"",
        &[0x02u8; 32],
        &[0x04u8; 33],
        &[0x00u8; 33],
        &[0x01u8; 33],
        &[0x02u8; 34],
        &[0x04u8; 64],
        &[0x02u8; 65],
        &[0x04u8; 66],
        &[0x04u8; 65],
        &off_curve_y,
        &x_ge_p,
        &y_ge_p,
        &zero_point,
        &compressed_off_curve,
        &compressed_x_eq_p,
        &uncompressed_x_eq_p,
    ];
    for invalid in invalid_cases {
        assert_eq!(
            SecP256r1PublicKey::try_from_sec1_bytes(invalid).unwrap_err(),
            PqcError::InvalidSecP256r1PublicKey
        );
    }

    // التحقق من Solinas reduction وسلسلة الجمع الثابتة عند (p - 1)^2 ≡ 1 (mod p)
    let p_minus_1: [u64; 4] = [
        0xFFFF_FFFF_FFFF_FFFE,
        0x0000_0000_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0xFFFF_FFFF_0000_0001,
    ];
    assert_eq!(p256_field::mul_mod(&p_minus_1, &p_minus_1), [1, 0, 0, 0]);
    assert_eq!(p256_field::pow_sqrt_exp(&[1, 0, 0, 0]), [1, 0, 0, 0]);
}

#[test]
fn x25519_public_key_rejects_all_rfc7748_low_order_points_and_bad_lengths() {
    let valid_raw = [0xA1u8; 32];
    let valid_pk = X25519PublicKey::try_from_array(&valid_raw).unwrap();
    assert_eq!(valid_pk.as_bytes(), &valid_raw);
    assert_eq!(
        X25519PublicKey::try_from_bytes(&valid_raw).unwrap(),
        valid_pk
    );

    // رفض جميع نقاط الرتبة المنخفضة الـ 7 (بما فيها النقطة الصفرية) وكذلك نظائرها ذات البت 255 = 1 (14 تمثيلًا)
    for point in &X25519_LOW_ORDER_POINTS {
        assert_eq!(
            X25519PublicKey::try_from_array(point).unwrap_err(),
            PqcError::InvalidX25519PublicKey
        );
        assert_eq!(
            X25519PublicKey::try_from_bytes(point).unwrap_err(),
            PqcError::InvalidX25519PublicKey
        );

        let mut with_msb = *point;
        with_msb[31] |= 0x80;
        assert_eq!(
            X25519PublicKey::try_from_array(&with_msb).unwrap_err(),
            PqcError::InvalidX25519PublicKey
        );
    }

    // أطوال غير صالحة تُرفض بـ InvalidX25519PublicKey
    for bad_len in [0usize, 1, 31, 33, 64] {
        let bad = vec![0xA1u8; bad_len];
        assert_eq!(
            X25519PublicKey::try_from_bytes(&bad).unwrap_err(),
            PqcError::InvalidX25519PublicKey
        );
    }
}

#[test]
fn derive_hybrid_session_key_rejects_all_zero_classical_and_pqc_secrets_for_both_suites() {
    let zero = SecretKeyBytes::new([0u8; 32]);
    let nonzero_classical = SecretKeyBytes::new([0x42u8; 32]);
    let nonzero_pqc = SecretKeyBytes::new([0x22u8; 32]);
    let init_pk_raw = [0xA1u8; 32];
    let resp_pk_raw = [0xB2u8; 32];
    let init_x25519 = X25519PublicKey::try_from_array(&init_pk_raw).unwrap();
    let resp_x25519 = X25519PublicKey::try_from_array(&resp_pk_raw).unwrap();
    let kem_ct = [0x33u8; ML_KEM_768_CIPHERTEXT_LEN];
    let kem_ct_typed = MlKem768Ciphertext::from_array(&kem_ct);

    let p256_init_raw = p256_compressed_point(0x02, &P256_GX);
    let p256_resp_raw = p256_compressed_point(0x03, &P256_2GX);
    let p256_init = SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_raw).unwrap();
    let p256_resp = SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_raw).unwrap();

    let x25519_binding = HybridKeyBinding::X25519MlKem768 {
        initiator_public: init_x25519,
        responder_public: resp_x25519,
        kem_ciphertext: kem_ct_typed,
        transcript_context: b"ctx",
    };
    let p256_binding = HybridKeyBinding::SecP256r1MlKem768 {
        initiator_public: p256_init,
        responder_public: p256_resp,
        kem_ciphertext: kem_ct_typed,
        transcript_context: b"ctx",
    };

    for (binding, domain) in [
        (x25519_binding, b"X25519-MLKEM768-v1".as_slice()),
        (p256_binding, b"SecP256r1-MLKEM768-v1".as_slice()),
    ] {
        for (classical, pqc) in [
            (&zero, &nonzero_pqc),
            (&nonzero_classical, &zero),
            (&zero, &zero),
        ] {
            assert_eq!(
                derive_hybrid_session_key_with_roles(classical, pqc, domain, binding).unwrap_err(),
                PqcError::AllZeroSharedSecret
            );
        }
        assert!(
            derive_hybrid_session_key_with_roles(&nonzero_classical, &nonzero_pqc, domain, binding)
                .is_ok()
        );
    }
}

#[test]
fn hybrid_role_pinned_hkdf_agrees_between_initiator_and_responder() {
    let (responder_dk, responder_ek) = MlKem768::generate_keypair();
    let (kem_ct, initiator_pqc_ss) = responder_ek.encapsulate();
    let initiator_pqc_ss =
        SecretKeyBytes::from_writer(|out| out.copy_from_slice(initiator_pqc_ss.as_slice()));
    let responder_pqc_ss = SecretKeyBytes::from_writer(|out| {
        out.copy_from_slice(Zeroizing::new(responder_dk.decapsulate(&kem_ct)).as_slice())
    });

    // سرّ X25519 المشترك تبديلي بين الطرفين، بينما المفتاحان العامّان مميَّزان بالدور (ct_X, pk_X).
    let x25519_shared = SecretKeyBytes::new([0x42u8; 32]);
    let initiator_x25519_pub = [0xA1u8; 32];
    let responder_x25519_pub = [0xB2u8; 32];
    let domain = b"X25519-MLKEM768-v1";
    let transcript = b"handshake-transcript-v1";

    let binding = HybridKeyBinding::X25519MlKem768 {
        initiator_public: X25519PublicKey::try_from_array(&initiator_x25519_pub).unwrap(),
        responder_public: X25519PublicKey::try_from_array(&responder_x25519_pub).unwrap(),
        kem_ciphertext: MlKem768Ciphertext::try_from_bytes(kem_ct.as_slice()).unwrap(),
        transcript_context: transcript,
    };
    assert_eq!(binding.suite_id(), SuiteId::X25519MlKem768);

    let initiator_key =
        derive_hybrid_session_key_with_roles(&x25519_shared, &initiator_pqc_ss, domain, binding)
            .unwrap();

    let responder_key =
        derive_hybrid_session_key_with_roles(&x25519_shared, &responder_pqc_ss, domain, binding)
            .unwrap();

    assert!(constant_time_eq(
        initiator_key.as_bytes(),
        responder_key.as_bytes()
    ));
    assert!(!constant_time_eq(
        initiator_key.as_bytes(),
        x25519_shared.as_bytes()
    ));
    assert!(!constant_time_eq(
        initiator_key.as_bytes(),
        initiator_pqc_ss.as_bytes()
    ));
}

#[test]
fn hybrid_role_pinned_hkdf_supports_secp256r1_compressed_and_uncompressed() {
    let (pqc_ss, kem_ct) = ml_kem_768_roundtrip().unwrap();
    let p256_shared = SecretKeyBytes::new([0x55u8; 32]);
    let init_compressed_raw = p256_compressed_point(0x02, &P256_GX);
    let resp_uncompressed_raw = p256_uncompressed_point(&P256_2GX, &P256_2GY);

    let init_pk = SecP256r1PublicKey::try_from_sec1_bytes(&init_compressed_raw).unwrap();
    let resp_pk = SecP256r1PublicKey::try_from_sec1_bytes(&resp_uncompressed_raw).unwrap();

    let kem_ct_typed = MlKem768Ciphertext::try_from_bytes(&kem_ct).unwrap();
    let canonical_binding = HybridKeyBinding::SecP256r1MlKem768 {
        initiator_public: init_pk,
        responder_public: resp_pk,
        kem_ciphertext: kem_ct_typed,
        transcript_context: b"p256-handshake-v1",
    };
    assert_eq!(canonical_binding.suite_id(), SuiteId::SecP256r1MlKem768);

    let key_init = derive_hybrid_session_key_with_roles(
        &p256_shared,
        pqc_ss.as_secret_bytes(),
        b"SecP256r1-MLKEM768-v1",
        canonical_binding,
    )
    .unwrap();
    let key_resp = derive_hybrid_session_key_with_roles(
        &p256_shared,
        pqc_ss.as_secret_bytes(),
        b"SecP256r1-MLKEM768-v1",
        canonical_binding,
    )
    .unwrap();
    let swapped_key = derive_hybrid_session_key_with_roles(
        &p256_shared,
        pqc_ss.as_secret_bytes(),
        b"SecP256r1-MLKEM768-v1",
        HybridKeyBinding::SecP256r1MlKem768 {
            initiator_public: resp_pk,
            responder_public: init_pk,
            kem_ciphertext: kem_ct_typed,
            transcript_context: b"p256-handshake-v1",
        },
    )
    .unwrap();

    assert!(constant_time_eq(key_init.as_bytes(), key_resp.as_bytes()));
    assert!(!constant_time_eq(
        key_init.as_bytes(),
        swapped_key.as_bytes()
    ));
}

#[test]
fn hybrid_role_pinned_hkdf_rejects_swapped_roles() {
    let (pqc_ss, kem_ct) = ml_kem_768_roundtrip().unwrap();
    let x25519_shared = SecretKeyBytes::new([0x42u8; 32]);
    let initiator_x25519_pub = [0xA1u8; 32];
    let responder_x25519_pub = [0xB2u8; 32];
    let init_pk = X25519PublicKey::try_from_array(&initiator_x25519_pub).unwrap();
    let resp_pk = X25519PublicKey::try_from_array(&responder_x25519_pub).unwrap();
    let domain = b"X25519-MLKEM768-v1";
    let transcript = b"handshake-transcript-v1";

    let kem_ct_typed = MlKem768Ciphertext::try_from_bytes(&kem_ct).unwrap();
    let canonical_key = derive_hybrid_session_key_with_roles(
        &x25519_shared,
        pqc_ss.as_secret_bytes(),
        domain,
        HybridKeyBinding::X25519MlKem768 {
            initiator_public: init_pk,
            responder_public: resp_pk,
            kem_ciphertext: kem_ct_typed,
            transcript_context: transcript,
        },
    )
    .unwrap();

    // محاكاة الخطأ النسبي (peer || our) بعكس دورَي المبادر والمستجيب.
    let swapped_roles_key = derive_hybrid_session_key_with_roles(
        &x25519_shared,
        pqc_ss.as_secret_bytes(),
        domain,
        HybridKeyBinding::X25519MlKem768 {
            initiator_public: resp_pk,
            responder_public: init_pk,
            kem_ciphertext: kem_ct_typed,
            transcript_context: transcript,
        },
    )
    .unwrap();

    assert!(!constant_time_eq(
        canonical_key.as_bytes(),
        swapped_roles_key.as_bytes()
    ));
}

#[test]
fn hybrid_role_pinned_hkdf_detects_key_substitution_and_context_changes() {
    let (pqc_ss, kem_ct) = ml_kem_768_roundtrip().unwrap();
    let x25519_shared = SecretKeyBytes::new([0x42u8; 32]);
    let initiator_x25519_pub = [0xA1u8; 32];
    let responder_x25519_pub = [0xB2u8; 32];
    let mut substituted_initiator = initiator_x25519_pub;
    substituted_initiator[0] ^= 0x01;
    let mut substituted_responder = responder_x25519_pub;
    substituted_responder[31] ^= 0x80;
    let mut altered_ct = kem_ct;
    altered_ct[0] ^= 0x01;

    let init_pk = X25519PublicKey::try_from_array(&initiator_x25519_pub).unwrap();
    let resp_pk = X25519PublicKey::try_from_array(&responder_x25519_pub).unwrap();
    let sub_init_pk = X25519PublicKey::try_from_array(&substituted_initiator).unwrap();
    let sub_resp_pk = X25519PublicKey::try_from_array(&substituted_responder).unwrap();

    let p256_init_raw = p256_compressed_point(0x02, &P256_GX);
    let p256_resp_raw = p256_compressed_point(0x03, &P256_2GX);
    let p256_init = SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_raw).unwrap();
    let p256_resp = SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_raw).unwrap();

    let kem_ct_typed = MlKem768Ciphertext::try_from_bytes(&kem_ct).unwrap();
    let altered_ct_typed = MlKem768Ciphertext::try_from_bytes(&altered_ct).unwrap();

    let base_binding = HybridKeyBinding::X25519MlKem768 {
        initiator_public: init_pk,
        responder_public: resp_pk,
        kem_ciphertext: kem_ct_typed,
        transcript_context: b"handshake-transcript-v1",
    };
    let base_key = derive_hybrid_session_key_with_roles(
        &x25519_shared,
        pqc_ss.as_secret_bytes(),
        b"X25519-MLKEM768-v1",
        base_binding,
    )
    .unwrap();

    let sub_init_key = derive_hybrid_session_key_with_roles(
        &x25519_shared,
        pqc_ss.as_secret_bytes(),
        b"X25519-MLKEM768-v1",
        HybridKeyBinding::X25519MlKem768 {
            initiator_public: sub_init_pk,
            responder_public: resp_pk,
            kem_ciphertext: kem_ct_typed,
            transcript_context: b"handshake-transcript-v1",
        },
    )
    .unwrap();
    let sub_resp_key = derive_hybrid_session_key_with_roles(
        &x25519_shared,
        pqc_ss.as_secret_bytes(),
        b"X25519-MLKEM768-v1",
        HybridKeyBinding::X25519MlKem768 {
            initiator_public: init_pk,
            responder_public: sub_resp_pk,
            kem_ciphertext: kem_ct_typed,
            transcript_context: b"handshake-transcript-v1",
        },
    )
    .unwrap();
    let other_suite_key = derive_hybrid_session_key_with_roles(
        &x25519_shared,
        pqc_ss.as_secret_bytes(),
        b"X25519-MLKEM768-v1",
        HybridKeyBinding::SecP256r1MlKem768 {
            initiator_public: p256_init,
            responder_public: p256_resp,
            kem_ciphertext: kem_ct_typed,
            transcript_context: b"handshake-transcript-v1",
        },
    )
    .unwrap();
    let other_ct_key = derive_hybrid_session_key_with_roles(
        &x25519_shared,
        pqc_ss.as_secret_bytes(),
        b"X25519-MLKEM768-v1",
        HybridKeyBinding::X25519MlKem768 {
            initiator_public: init_pk,
            responder_public: resp_pk,
            kem_ciphertext: altered_ct_typed,
            transcript_context: b"handshake-transcript-v1",
        },
    )
    .unwrap();
    let other_ctx_key = derive_hybrid_session_key_with_roles(
        &x25519_shared,
        pqc_ss.as_secret_bytes(),
        b"X25519-MLKEM768-v1",
        HybridKeyBinding::X25519MlKem768 {
            initiator_public: init_pk,
            responder_public: resp_pk,
            kem_ciphertext: kem_ct_typed,
            transcript_context: b"handshake-transcript-v2",
        },
    )
    .unwrap();

    assert!(!constant_time_eq(
        base_key.as_bytes(),
        sub_init_key.as_bytes()
    ));
    assert!(!constant_time_eq(
        base_key.as_bytes(),
        sub_resp_key.as_bytes()
    ));
    assert!(!constant_time_eq(
        base_key.as_bytes(),
        other_suite_key.as_bytes()
    ));
    assert!(!constant_time_eq(
        base_key.as_bytes(),
        other_ct_key.as_bytes()
    ));
    assert!(!constant_time_eq(
        base_key.as_bytes(),
        other_ctx_key.as_bytes()
    ));

    assert_eq!(
        derive_hybrid_session_key_with_roles(
            &x25519_shared,
            pqc_ss.as_secret_bytes(),
            b"",
            base_binding,
        )
        .unwrap_err(),
        PqcError::EmptyDomainLabel
    );
}

#[test]
fn hybrid_role_pinned_hkdf_matches_lesson_9_3_expand_sequence() {
    use hmac::{Hmac, KeyInit, Mac, digest::FixedOutput};
    use sha2::Sha256;

    let classical_shared = SecretKeyBytes::new([0x11u8; 32]);
    let pqc_shared = SecretKeyBytes::new([0x22u8; 32]);
    let initiator_x25519_public = [0xA1u8; 32];
    let responder_x25519_public = [0xB2u8; 32];
    let kem_ct = [0x44u8; ML_KEM_768_CIPHERTEXT_LEN];
    let domain_label = b"X25519-MLKEM768-v1";
    let transcript_context = b"level-09-session-key";

    // التسلسل المطابق حرفيًا لمقطع الدرس 9.3 (Extract + Expand بتأطير الطول u64 BE).
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(classical_shared.as_bytes());
    ikm[32..].copy_from_slice(pqc_shared.as_bytes());

    let mut prk = Zeroizing::new([0u8; 32]);
    let mut extract = Hmac::<Sha256>::new_from_slice(domain_label).expect("valid salt");
    extract.update(&ikm[..]);
    FixedOutput::finalize_into(extract, (&mut *prk).into());

    let mut lesson_key = Zeroizing::new([0u8; 32]);
    let mut expand = Hmac::<Sha256>::new_from_slice(prk.as_slice()).expect("valid prk");
    expand.update(b"hybrid-role-pinned-v1");
    expand.update(&(SuiteId::X25519MlKem768 as u16).to_be_bytes());
    for field in [
        initiator_x25519_public.as_slice(),
        responder_x25519_public.as_slice(),
        kem_ct.as_slice(),
        transcript_context.as_slice(),
    ] {
        expand.update(&(field.len() as u64).to_be_bytes());
        expand.update(field);
    }
    expand.update(&[0x01u8]);
    FixedOutput::finalize_into(expand, (&mut *lesson_key).into());

    let crate_key = derive_hybrid_session_key_with_roles(
        &classical_shared,
        &pqc_shared,
        domain_label,
        HybridKeyBinding::X25519MlKem768 {
            initiator_public: X25519PublicKey::try_from_array(&initiator_x25519_public).unwrap(),
            responder_public: X25519PublicKey::try_from_array(&responder_x25519_public).unwrap(),
            kem_ciphertext: MlKem768Ciphertext::from_array(&kem_ct),
            transcript_context,
        },
    )
    .unwrap();

    assert!(constant_time_eq(
        crate_key.as_bytes(),
        lesson_key.as_slice()
    ));
}

#[test]
fn ml_kem_768_composable_apis_encapsulate_decapsulate_and_implicitly_reject_mutations() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<MlKem768DecapsulationKey>();

    let (dk, ek) = ml_kem_768_generate_keypair();
    assert_eq!(format!("{dk:?}"), "MlKem768DecapsulationKey([REDACTED])");

    let (sender_ss, ct_bytes) = ml_kem_768_encapsulate(&ek);
    assert_eq!(ct_bytes.len(), ML_KEM_768_CIPHERTEXT_LEN);
    assert_eq!(sender_ss.as_bytes().len(), 32);

    let receiver_ss = ml_kem_768_decapsulate(&dk, MlKem768Ciphertext::from_array(&ct_bytes));
    assert!(constant_time_eq(
        sender_ss.as_bytes(),
        receiver_ss.as_bytes()
    ));

    // العبث بأي بايت في النص المغلّف بطول 1088 بايت يفعّل الرفض الضمني الحتمي (FIPS 203)
    let mut mutated = ct_bytes;
    mutated[0] ^= 0x01;
    let rejected_1 = ml_kem_768_decapsulate(&dk, MlKem768Ciphertext::from_array(&mutated));
    let rejected_2 = dk.decapsulate(MlKem768Ciphertext::from_array(&mutated));
    assert_eq!(rejected_1.as_bytes().len(), 32);
    assert!(!constant_time_eq(
        sender_ss.as_bytes(),
        rejected_1.as_bytes()
    ));
    assert!(constant_time_eq(
        rejected_1.as_bytes(),
        rejected_2.as_bytes()
    ));
}

#[test]
fn derive_hybrid_session_key_rejects_empty_transcript_context_for_both_suites() {
    let classical = SecretKeyBytes::new([0x42u8; 32]);
    let pqc = SecretKeyBytes::new([0x22u8; 32]);
    let kem_ct = [0x33u8; ML_KEM_768_CIPHERTEXT_LEN];
    let kem_ct_typed = MlKem768Ciphertext::from_array(&kem_ct);

    let init_x25519 = X25519PublicKey::try_from_array(&[0xA1u8; 32]).unwrap();
    let resp_x25519 = X25519PublicKey::try_from_array(&[0xB2u8; 32]).unwrap();
    assert_eq!(
        derive_hybrid_session_key_with_roles(
            &classical,
            &pqc,
            b"X25519-MLKEM768-v1",
            HybridKeyBinding::X25519MlKem768 {
                initiator_public: init_x25519,
                responder_public: resp_x25519,
                kem_ciphertext: kem_ct_typed,
                transcript_context: b"",
            },
        )
        .unwrap_err(),
        PqcError::EmptyTranscriptContext
    );

    let p256_init_raw = p256_compressed_point(0x02, &P256_GX);
    let p256_resp_raw = p256_compressed_point(0x03, &P256_2GX);
    let p256_init = SecP256r1PublicKey::try_from_sec1_bytes(&p256_init_raw).unwrap();
    let p256_resp = SecP256r1PublicKey::try_from_sec1_bytes(&p256_resp_raw).unwrap();
    assert_eq!(
        derive_hybrid_session_key_with_roles(
            &classical,
            &pqc,
            b"SecP256r1-MLKEM768-v1",
            HybridKeyBinding::SecP256r1MlKem768 {
                initiator_public: p256_init,
                responder_public: p256_resp,
                kem_ciphertext: kem_ct_typed,
                transcript_context: b"",
            },
        )
        .unwrap_err(),
        PqcError::EmptyTranscriptContext
    );
}

#[test]
fn hmac_and_sha256_zeroize_on_drop_components() {
    use hmac::{
        Hmac,
        digest::{
            CtOutput,
            block_api::{Buffer, CoreProxy},
        },
    };
    use rl_test_utils::assert_zeroize_on_drop;
    use sha2::Sha256;

    // `sha2/zeroize` enables `ZeroizeOnDrop` on `Sha256` (and its inner `Sha256VarCore`
    // used by `Hmac<Sha256>` for `digest` and `opad_digest`).
    assert_zeroize_on_drop::<Sha256>();
    // `hmac 0.13` does not implement the `ZeroizeOnDrop` marker directly on `Hmac<D>`,
    // but `hmac/zeroize` forwards `digest/zeroize` and `block-buffer/zeroize`, ensuring
    // both `Hmac<Sha256>`'s internal block buffer and `CtOutput<Hmac<Sha256>>` zeroize on drop.
    assert_zeroize_on_drop::<CtOutput<Hmac<Sha256>>>();
    assert_zeroize_on_drop::<Buffer<<Hmac<Sha256> as CoreProxy>::Core>>();
}
