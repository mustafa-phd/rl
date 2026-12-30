use level_09_crypto_pqc::aead::SecretKeyBytes;
use level_09_crypto_pqc::pqc::{
    HybridKeyBinding, ML_KEM_768_CIPHERTEXT_LEN, MlDsa65Signer, MlKem768Ciphertext, PqcError,
    X25519PublicKey, derive_hybrid_session_key_with_roles, ml_kem_768_decapsulate,
    ml_kem_768_encapsulate, ml_kem_768_generate_keypair, verify_ml_dsa_65,
};
use rl_alloc_counter::AllocDelta;

use super::ALLOC;

pub(crate) fn assert_pqc_kem_dsa_and_hybrid_kdf_budgets() {
    // 1) ML-KEM-768 keygen stays tightly bounded (ml-kem crate boxes internal matrices);
    //    encapsulate and decapsulate stay stack-allocated (0 allocs).
    let (dk, ek) = ALLOC.assert_max_allocs(
        "ml_kem_768_generate_keypair",
        AllocDelta::new(6, 0),
        ml_kem_768_generate_keypair,
    );
    let (ss_sender, ct_bytes) = ALLOC.assert_zero_allocs("ml_kem_768_encapsulate", || {
        ml_kem_768_encapsulate(&ek)
    });
    let ct = MlKem768Ciphertext::try_from_bytes(&ct_bytes).expect("valid ML-KEM-768 ct");
    let ss_receiver = ALLOC.assert_zero_allocs("ml_kem_768_decapsulate", || {
        ml_kem_768_decapsulate(&dk, ct)
    });
    assert_eq!(ss_sender.as_bytes(), ss_receiver.as_bytes());
    assert_eq!(ct_bytes.len(), ML_KEM_768_CIPHERTEXT_LEN);

    // 2) Hybrid session key derivation rejects zero secrets and derives keys with 0 allocs.
    let zero_key = SecretKeyBytes::new([0u8; 32]);
    let classical = SecretKeyBytes::new([0x11u8; 32]);
    let pqc_ss = SecretKeyBytes::new(*ss_sender.as_bytes());
    let init_raw = [0xA1u8; 32];
    let resp_raw = [0xB2u8; 32];
    let binding = HybridKeyBinding::X25519MlKem768 {
        initiator_public: X25519PublicKey::try_from_array(&init_raw).expect("valid init pk"),
        responder_public: X25519PublicKey::try_from_array(&resp_raw).expect("valid resp pk"),
        kem_ciphertext: ct,
        transcript_context: b"client-init||server-resp",
    };
    let err = ALLOC
        .assert_zero_allocs("derive_hybrid_session_key zero secret rejection", || {
            derive_hybrid_session_key_with_roles(
                &zero_key,
                &pqc_ss,
                b"tls13-hybrid-budget",
                binding,
            )
        })
        .unwrap_err();
    assert_eq!(err, PqcError::AllZeroSharedSecret);

    let derived = ALLOC
        .assert_zero_allocs("derive_hybrid_session_key_with_roles", || {
            derive_hybrid_session_key_with_roles(
                &classical,
                &pqc_ss,
                b"tls13-hybrid-budget",
                binding,
            )
        })
        .expect("valid hybrid session key derivation");
    assert_ne!(derived.as_bytes(), &[0u8; 32]);

    // 3) ML-DSA-65 deterministic sign + verify stay within tight bounded allocations.
    let signer = MlDsa65Signer::generate();
    let msg = b"release-manifest-v1";
    let ctx = b"rl-level-09-pqc-budget";
    let sig = ALLOC
        .assert_max_allocs(
            "ml_dsa_65 sign_deterministic_with_context",
            AllocDelta::new(2, 0),
            || signer.sign_deterministic_with_context(msg, ctx),
        )
        .expect("deterministic ML-DSA-65 sign");
    let verified = ALLOC.assert_zero_allocs("verify_ml_dsa_65 valid", || {
        verify_ml_dsa_65(signer.verifying_key(), msg, ctx, &sig)
    });
    assert!(verified, "valid ML-DSA-65 verify");
}
