#![cfg(test)]
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use level_06_web_security::modern_auth::{
    AssertionInput, FLAG_UP, FLAG_UV, MAX_TOTP_SKEW_STEPS, OAuthMixUpError, OAuthMixUpGuard,
    PasskeySyncState, RecoveryError, RecoveryService, RememberMeError, RememberMeStore,
    StoredPasskey, TotpError, TotpMaxSkew, TotpReplayGuard, UserVerificationRequirement,
    WebAuthnError, WebAuthnVerifier, build_authenticator_data, compute_rp_id_hash,
};
use sha2::{Digest, Sha256};

#[test]
fn totp_max_skew_enforces_upper_bound_and_rejected_steps_preserve_watermark() {
    assert_eq!(TotpMaxSkew::try_new(0).unwrap().steps(), 0);
    assert_eq!(
        TotpMaxSkew::try_new(MAX_TOTP_SKEW_STEPS).unwrap().steps(),
        MAX_TOTP_SKEW_STEPS
    );
    assert_eq!(
        TotpMaxSkew::try_new(MAX_TOTP_SKEW_STEPS + 1),
        Err(TotpError::SkewOutOfBounds {
            received_skew: MAX_TOTP_SKEW_STEPS + 1,
            max_allowed_skew: MAX_TOTP_SKEW_STEPS,
        })
    );
    assert_eq!(
        TotpMaxSkew::try_new(u64::MAX),
        Err(TotpError::SkewOutOfBounds {
            received_skew: u64::MAX,
            max_allowed_skew: MAX_TOTP_SKEW_STEPS,
        })
    );

    let skew = TotpMaxSkew::try_new(1).unwrap();
    let mut guard = TotpReplayGuard::try_with_capacity(2).unwrap();
    assert_eq!(guard.accept_step(1, 100, 100, skew), Ok(()));
    assert_eq!(guard.accept_step(2, 100, 100, skew), Ok(()));
    assert_eq!(guard.watermark(), Some(100));

    // StepOutOfWindow with large future current_step preserves watermark & live entries.
    assert_eq!(
        guard.accept_step(1, 100, 9_999, skew),
        Err(TotpError::StepOutOfWindow {
            current_step: 9_999,
            max_skew: 1,
            received_step: 100,
        })
    );
    assert_eq!(guard.watermark(), Some(100));

    // ReplayDetected at future step preserves watermark.
    assert_eq!(
        guard.accept_step(1, 100, 101, skew),
        Err(TotpError::ReplayDetected {
            last_accepted_step: 100,
            received_step: 100,
        })
    );
    assert_eq!(guard.watermark(), Some(100));

    // CapacityExceeded at future step preserves watermark & live entries.
    assert_eq!(
        guard.accept_step(3, 101, 101, skew),
        Err(TotpError::CapacityExceeded)
    );
    assert_eq!(guard.watermark(), Some(100));
    assert_eq!(guard.last_accepted_step(1), Some(100));
    assert_eq!(guard.last_accepted_step(2), Some(100));
}

#[test]
fn remember_me_rejected_branches_and_reads_preserve_watermark_and_live_sessions() {
    let mut store = RememberMeStore::try_with_capacity(2).unwrap();
    let c1 = store.issue_at(1, "sel-1", "val-1", 1_000, 200).unwrap();
    let c2 = store.issue_at(2, "sel-2", "val-2", 1_000, 200).unwrap();
    assert_eq!(store.watermark(), Some(1_000));

    // Shared `&self` lookup never mutates watermark.
    assert_eq!(store.active_sessions_for_user_at(1, 9_999), 0);
    assert_eq!(store.watermark(), Some(1_000));

    // Rejected issue_at branches preserve watermark.
    assert_eq!(
        store.issue_at(1, "bad:sel", "val", 9_999, 60).unwrap_err(),
        RememberMeError::MalformedCookie
    );
    assert_eq!(
        store
            .issue_at(1, "sel-1", "val-dup", 1_100, 60)
            .unwrap_err(),
        RememberMeError::DuplicateSelector
    );
    assert_eq!(
        store.issue_at(3, "sel-3", "val-3", 1_100, 60).unwrap_err(),
        RememberMeError::CapacityExceeded
    );
    assert_eq!(store.watermark(), Some(1_000));

    // Rejected verify_and_rotate_at branches preserve watermark.
    assert_eq!(
        store
            .verify_and_rotate_at("malformed", "val-new", 9_999)
            .unwrap_err(),
        RememberMeError::MalformedCookie
    );
    assert_eq!(
        store
            .verify_and_rotate_at("missing:val", "val-new", 9_999)
            .unwrap_err(),
        RememberMeError::UnknownSelector
    );
    assert_eq!(
        store
            .verify_and_rotate_at(c1.as_str(), "val-1", 1_100)
            .unwrap_err(),
        RememberMeError::ValidatorReused
    );
    // TheftDetected revokes user 2's sessions while still preserving watermark for user 1.
    assert_eq!(
        store
            .verify_and_rotate_at("sel-2:wrong", "val-new", 1_100)
            .unwrap_err(),
        RememberMeError::TheftDetected { user_id: 2 }
    );
    assert_eq!(store.watermark(), Some(1_000));
    assert_eq!(store.active_sessions_for_user(2), 0);
    assert_eq!(store.active_sessions_for_user_at(1, 1_050), 1);
    assert!(
        store
            .verify_and_rotate_at(c1.as_str(), "val-1-rot", 1_050)
            .is_ok()
    );
    assert_eq!(store.watermark(), Some(1_050));
    let _ = c2;
}

#[test]
fn webauthn_oauth_and_recovery_rejected_branches_preserve_watermarks() {
    // 1. WebAuthnVerifier
    let rp_hash = compute_rp_id_hash("auth.example.com");
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let mut webauthn =
        WebAuthnVerifier::try_with_capacity("https://auth.example.com", rp_hash, 1, 2).unwrap();
    let passkey = StoredPasskey::try_new(
        7,
        signing_key.verifying_key().to_bytes(),
        1,
        PasskeySyncState::DeviceBound,
    )
    .unwrap();
    webauthn.register_credential("cred-1", passkey).unwrap();
    webauthn
        .issue_challenge_at("ch-1", 7, UserVerificationRequirement::Required, 1_000, 200)
        .unwrap();
    assert_eq!(webauthn.watermark(), Some(1_000));

    assert_eq!(
        webauthn.issue_challenge_at("ch-1", 7, UserVerificationRequirement::Required, 1_100, 60),
        Err(WebAuthnError::DuplicateChallenge)
    );
    assert_eq!(
        webauthn.issue_challenge_at("ch-2", 7, UserVerificationRequirement::Required, 1_100, 60),
        Err(WebAuthnError::CapacityExceeded)
    );
    let auth_data = build_authenticator_data(&rp_hash, FLAG_UP | FLAG_UV, 2);
    let client_json =
        br#"{"type":"webauthn.get","challenge":"missing","origin":"https://auth.example.com"}"#;
    let sig = signing_key
        .sign(&[&auth_data[..], &Sha256::digest(client_json)[..]].concat())
        .to_bytes();
    assert_eq!(
        webauthn.verify_assertion_at(
            &AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "missing",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 2,
                authenticator_data: &auth_data,
                client_data_json: client_json,
                signature: &sig,
            },
            9_999,
        ),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );
    assert_eq!(webauthn.watermark(), Some(1_000));
    assert_eq!(webauthn.pending_challenges_len(), 1);

    // 2. OAuthMixUpGuard
    let mut oauth = OAuthMixUpGuard::try_with_capacity(1).unwrap();
    oauth
        .start_flow_at("st-1", "sess-1", "https://idp.example.com", 1_000, 200)
        .unwrap();
    assert_eq!(oauth.watermark(), Some(1_000));
    assert_eq!(
        oauth.start_flow_at("st-1", "sess-1", "https://idp.example.com", 1_100, 60),
        Err(OAuthMixUpError::DuplicateState)
    );
    assert_eq!(
        oauth.start_flow_at("st-2", "sess-2", "https://idp.example.com", 1_100, 60),
        Err(OAuthMixUpError::CapacityExceeded)
    );
    assert_eq!(
        oauth.verify_callback_at("missing", "sess-1", Some("https://idp.example.com"), 9_999),
        Err(OAuthMixUpError::UnknownState)
    );
    assert_eq!(oauth.watermark(), Some(1_000));
    assert_eq!(oauth.pending_states_len(), 1);

    // 3. RecoveryService
    let mut recovery = RecoveryService::try_with_capacity(2).unwrap();
    let ev1 = recovery
        .issue_email_verify_at(1, "ev-1", 1_000, 200)
        .unwrap();
    let _ev2 = recovery
        .issue_email_verify_at(2, "ev-2", 1_000, 200)
        .unwrap();
    let pr1 = recovery
        .issue_password_reset_at(1, "pr-1", 1_000, 200)
        .unwrap();
    let _pr2 = recovery
        .issue_password_reset_at(2, "pr-2", 1_000, 200)
        .unwrap();
    assert_eq!(recovery.active_email_verifies_watermark(), Some(1_000));
    assert_eq!(recovery.active_password_resets_watermark(), Some(1_000));

    assert_eq!(
        recovery
            .issue_email_verify_at(3, "ev-3", 1_100, 60)
            .unwrap_err(),
        RecoveryError::CapacityExceeded
    );
    assert_eq!(
        recovery
            .issue_password_reset_at(3, "pr-3", 1_100, 60)
            .unwrap_err(),
        RecoveryError::CapacityExceeded
    );
    let mut other_recovery = RecoveryService::try_with_capacity(2).unwrap();
    let forged_ev = other_recovery
        .issue_email_verify_at(1, "wrong", 1_000, 200)
        .unwrap();
    let forged_pr = other_recovery
        .issue_password_reset_at(1, "wrong", 1_000, 200)
        .unwrap();
    assert_eq!(
        recovery.complete_email_verify_at(forged_ev, 9_999),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    assert_eq!(
        recovery.complete_password_reset_at(forged_pr, 9_999),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    assert_eq!(recovery.active_email_verifies_watermark(), Some(1_000));
    assert_eq!(recovery.active_password_resets_watermark(), Some(1_000));
    assert_eq!(recovery.complete_email_verify_at(ev1, 1_050), Ok(1));
    assert_eq!(recovery.complete_password_reset_at(pr1, 1_050), Ok(2));
}
