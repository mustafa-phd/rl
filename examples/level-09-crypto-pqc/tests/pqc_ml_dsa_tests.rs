#![cfg(test)]

use level_09_crypto_pqc::pqc::*;

#[test]
fn ml_dsa_65_signs_and_verifies_with_context_isolation() {
    let signer = MlDsa65Signer::generate();
    let vk = signer.verifying_key();

    let msg = b"release-manifest-v1";
    let ctx = b"firmware-sign-v1";
    let sig1 = signer.sign_with_context(msg, ctx).unwrap();
    let sig2 = signer.sign_with_context(msg, ctx).unwrap();

    assert!(verify_ml_dsa_65(vk, msg, ctx, &sig1));
    assert!(verify_ml_dsa_65(vk, msg, ctx, &sig2));
    assert_ne!(sig1.encode(), sig2.encode());
    assert!(!verify_ml_dsa_65(vk, b"release-manifest-v2", ctx, &sig1));
    assert!(!verify_ml_dsa_65(vk, msg, b"other-context", &sig1));

    let det1 = signer.sign_deterministic_with_context(msg, ctx).unwrap();
    let det2 = signer.sign_deterministic_with_context(msg, ctx).unwrap();
    assert!(verify_ml_dsa_65(vk, msg, ctx, &det1));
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
fn ml_dsa_65_signer_redacts_debug_zeroizes_on_drop_and_borrows_verifying_key() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<MlDsa65Signer>();

    let signer = MlDsa65Signer::generate();
    assert_eq!(format!("{signer:?}"), "MlDsa65Signer([REDACTED])");

    let vk1 = signer.verifying_key();
    let vk2 = signer.verifying_key();
    assert!(std::ptr::eq(vk1, vk2));
}
