#![cfg(test)]
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use level_06_web_security::modern_auth::*;
use sha2::{Digest, Sha256};

// ---- 1. ScopedToken<S> & RecoveryService ----

struct SignedAssertion {
    claimed_user_id: u64,
    credential_id: &'static str,
    origin: &'static str,
    rp_id_hash: [u8; 32],
    challenge: &'static str,
    flags: u8,
    sign_count: u32,
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature: [u8; 64],
}

impl SignedAssertion {
    fn as_input(&self) -> AssertionInput<'_> {
        AssertionInput {
            claimed_user_id: self.claimed_user_id,
            credential_id: self.credential_id,
            origin: self.origin,
            rp_id_hash: self.rp_id_hash,
            challenge: self.challenge,
            flags: self.flags,
            sign_count: self.sign_count,
            authenticator_data: &self.authenticator_data,
            client_data_json: &self.client_data_json,
            signature: &self.signature,
        }
    }
}

fn passkey_signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[allow(clippy::too_many_arguments)]
fn sign_assertion(
    signer: &SigningKey,
    claimed_user_id: u64,
    credential_id: &'static str,
    origin: &'static str,
    rp_id_hash: [u8; 32],
    challenge: &'static str,
    flags: u8,
    sign_count: u32,
) -> SignedAssertion {
    let authenticator_data = build_authenticator_data(&rp_id_hash, flags, sign_count).to_vec();
    let client_data_json =
        format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}"}}"#)
            .into_bytes();
    let client_data_hash: [u8; 32] = Sha256::digest(&client_data_json).into();
    let mut signed_msg = Vec::with_capacity(authenticator_data.len() + 32);
    signed_msg.extend_from_slice(&authenticator_data);
    signed_msg.extend_from_slice(&client_data_hash);
    let signature = signer.sign(&signed_msg).to_bytes();
    SignedAssertion {
        claimed_user_id,
        credential_id,
        origin,
        rp_id_hash,
        challenge,
        flags,
        sign_count,
        authenticator_data,
        client_data_json,
        signature,
    }
}

fn make_verifier() -> (
    WebAuthnVerifier,
    [u8; 32],
    SigningKey,
    SigningKey,
    SigningKey,
) {
    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut verifier = WebAuthnVerifier::try_new("https://auth.example.com", rp_hash).unwrap();
    let hw_key = passkey_signer(0x11);
    let synced_key = passkey_signer(0x22);
    let hw_zero_key = passkey_signer(0x33);
    verifier
        .register_credential(
            "cred-hw-1",
            StoredPasskey::try_new(
                7,
                hw_key.verifying_key().to_bytes(),
                10,
                PasskeySyncState::DeviceBound,
            )
            .unwrap(),
        )
        .unwrap();
    verifier
        .register_credential(
            "cred-synced-1",
            StoredPasskey::try_new(
                7,
                synced_key.verifying_key().to_bytes(),
                0,
                PasskeySyncState::Synced,
            )
            .unwrap(),
        )
        .unwrap();
    verifier
        .register_credential(
            "cred-hw-zero",
            StoredPasskey::try_new(
                7,
                hw_zero_key.verifying_key().to_bytes(),
                0,
                PasskeySyncState::DeviceBound,
            )
            .unwrap(),
        )
        .unwrap();
    (verifier, rp_hash, hw_key, synced_key, hw_zero_key)
}

#[path = "modern_auth_integration/clock_rollback.rs"]
mod clock_rollback;
#[path = "modern_auth_integration/recovery_and_totp.rs"]
mod recovery_and_totp;
#[path = "modern_auth_integration/remember_me_and_oauth.rs"]
mod remember_me_and_oauth;
#[path = "modern_auth_integration/webauthn_core.rs"]
mod webauthn_core;
#[path = "modern_auth_integration/webauthn_hardening.rs"]
mod webauthn_hardening;
