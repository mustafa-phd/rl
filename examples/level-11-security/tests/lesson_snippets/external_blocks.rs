use super::*;
use ed25519_dalek::{Signer, SigningKey};
use hmac::Mac;

#[test]
fn l11_external_blocks_enforce_zeroize_hmac_and_ed25519_invariants() {
    let mut payload = [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48];
    l111_fast_xor::fast_xor(&mut payload, 0x5A);
    assert_eq!((payload[0], payload[7]), (0x1B, 0x65));

    let mut secret = [0xAAu8; 8];
    {
        let lease = l112_ext_zeroizing_lease::ZeroizingLease { bytes: &mut secret };
        assert_eq!(lease.bytes.len(), 8);
    }
    assert_eq!(secret, [0u8; 8]);

    assert_eq!(l113_ext_hmac_vault_mod::demo(), Ok(()));

    let (inner_vault, rl_handle) =
        level_11_security::vault::HmacVault::provision(1, "tls", [0x11u8; 32]).unwrap();
    let mut rl_vault = l113_ext_rate_limited_vault::RateLimitedVault::new(inner_vault, 1);
    assert!(rl_vault.sign(&rl_handle, b"hello").is_ok());
    assert_eq!(
        rl_vault.sign(&rl_handle, b"second"),
        Err(level_11_security::vault::VaultError::RateLimitExceeded)
    );

    let hmac_vault = l113_ext_hmac_vault_verify::HmacVault { key: [0x22; 32] };
    let handle = l113_ext_hmac_vault_verify::VaultKeyRef {
        slot_id: 1,
        label: "k1",
    };
    let tag: [u8; 32] = hmac_vault
        .compute_mac(&handle, b"msg")
        .expect("mac")
        .finalize()
        .into_bytes()
        .into();
    assert_eq!(hmac_vault.verify(&handle, b"msg", &tag), Ok(true));
    assert_eq!(hmac_vault.verify(&handle, b"tampered", &tag), Ok(false));

    let mut hsm = l113_ext_rate_limited_hsm::RateLimitedHsm {
        key: [0x42; 32],
        ops: 0,
        max_ops: 1,
    };
    assert!(hsm.sign(b"tx-1").is_ok());
    assert_eq!(
        hsm.sign(b"tx-2"),
        Err(l113_ext_rate_limited_hsm::HsmError::RateLimitExceeded)
    );

    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let verifier = l115_ext_ed25519_gate::gate::Verifier::new(signing_key.verifying_key());
    let payload_str = r#"{"release":"1.0"}"#;
    let pt = "application/vnd.in-toto+json";
    let pae = format!(
        "DSSEv1 {} {} {} {}",
        pt.len(),
        pt,
        payload_str.len(),
        payload_str
    );
    let sig = signing_key.sign(pae.as_bytes());
    assert!(
        verifier
            .attest(l115_ext_ed25519_gate::gate::Draft(payload_str), &sig)
            .is_ok()
    );
    assert_eq!(
        verifier.attest(l115_ext_ed25519_gate::gate::Draft("forged"), &sig),
        Err(l115_ext_ed25519_gate::gate::AttestationError::InvalidSignature)
    );

    let policy = l115_ext_ed25519_policy::TrustedRootPolicy {
        trusted_issuer: "gha",
        verifying_key: signing_key.verifying_key(),
    };
    let policy_pae = l115_ext_ed25519_policy::frame_pair("edge-gw", "gha");
    let policy_sig = signing_key.sign(&policy_pae);
    assert_eq!(
        l115_ext_ed25519_policy::verify(&policy, "edge-gw", "gha", &policy_sig),
        Ok(())
    );
    assert_eq!(
        l115_ext_ed25519_policy::verify(&policy, "edge-gw", "evil", &policy_sig),
        Err(l115_ext_ed25519_policy::PolicyError::UntrustedIssuer)
    );
}
