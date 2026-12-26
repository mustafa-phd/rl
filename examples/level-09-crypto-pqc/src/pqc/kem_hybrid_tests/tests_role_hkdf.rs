use super::super::*;
use super::*;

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
