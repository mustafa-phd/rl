use super::*;
use ed25519_dalek::{Signer, SigningKey};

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

    assert_eq!(
        l113_ext_hmac_vault_verify::sign_and_verify_demo(b"msg"),
        Ok(true)
    );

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
    let mut expected_body = Vec::new();
    expected_body.extend_from_slice(&(7u64).to_be_bytes());
    expected_body.extend_from_slice(b"edge-gw");
    expected_body.extend_from_slice(&(3u64).to_be_bytes());
    expected_body.extend_from_slice(b"gha");
    let expected_prefix = b"DSSEv1 28 application/vnd.in-toto+json 26 ";
    assert!(
        policy_pae.starts_with(expected_prefix),
        "expected DSSEv1 PAE prefix with 28-byte type len and 26-byte body len, got {:?}",
        String::from_utf8_lossy(&policy_pae[..policy_pae.len().min(48)]),
    );
    let mut expected_pae = expected_prefix.to_vec();
    expected_pae.extend_from_slice(&expected_body);
    assert_eq!(policy_pae, expected_pae);

    let policy_sig = signing_key.sign(&expected_pae);
    assert_eq!(
        l115_ext_ed25519_policy::verify(&policy, "edge-gw", "gha", &policy_sig),
        Ok(())
    );
    assert_eq!(
        l115_ext_ed25519_policy::verify(&policy, "edge-gw", "evil", &policy_sig),
        Err(l115_ext_ed25519_policy::PolicyError::UntrustedIssuer)
    );
    assert_eq!(
        l115_ext_ed25519_policy::verify(&policy, "backdoor", "gha", &policy_sig),
        Err(l115_ext_ed25519_policy::PolicyError::ForgedAttestation)
    );

    // NUL-injection collision resistance: boundary shifts must produce distinct DSSEv1 PAE bytes.
    let nul_left = l115_ext_ed25519_policy::frame_pair("edge-gw\0", "gha");
    let nul_right = l115_ext_ed25519_policy::frame_pair("edge-gw", "\0gha");
    assert_ne!(nul_left, nul_right);
    let nul_policy = l115_ext_ed25519_policy::TrustedRootPolicy {
        trusted_issuer: "\0gha",
        verifying_key: signing_key.verifying_key(),
    };
    let nul_left_sig = signing_key.sign(&nul_left);
    assert_eq!(
        l115_ext_ed25519_policy::verify(&nul_policy, "edge-gw", "\0gha", &nul_left_sig),
        Err(l115_ext_ed25519_policy::PolicyError::ForgedAttestation)
    );

    // Empty fields still emit exact big-endian zero lengths (16-byte body).
    let mut expected_empty = b"DSSEv1 28 application/vnd.in-toto+json 16 ".to_vec();
    expected_empty.extend_from_slice(&[0u8; 16]);
    assert_eq!(l115_ext_ed25519_policy::frame_pair("", ""), expected_empty);
}
