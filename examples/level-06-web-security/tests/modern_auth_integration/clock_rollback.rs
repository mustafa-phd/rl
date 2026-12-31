use super::*;

#[test]
fn recovery_service_rejects_expired_tokens_after_clock_rollback() {
    let mut recovery = RecoveryService::try_with_capacity(8).unwrap();

    let ev = recovery
        .issue_email_verify_at(10, "ev-rollback", 1_000, 60)
        .unwrap();
    let pr = recovery
        .issue_password_reset_at(20, "pr-rollback", 1_000, 60)
        .unwrap();

    // Advance monotonic watermark past expiry (t = 1_060) via prune_expired.
    assert_eq!(recovery.prune_expired(1_060), 2);

    // Simulated NTP clock rollback to t = 1_010 must still reject both expired tokens.
    assert_eq!(
        recovery.complete_email_verify_at(ev, 1_010),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    assert_eq!(
        recovery.complete_password_reset_at(pr, 1_010),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );

    // Even without explicit prune_expired, observing a later timestamp on another user
    // advances the monotonic watermark so an expired token cannot be revived on rollback.
    let ev2 = recovery
        .issue_email_verify_at(11, "ev-rollback-2", 2_000, 60)
        .unwrap();
    let _ev_other = recovery
        .issue_email_verify_at(12, "ev-other", 2_060, 60)
        .unwrap();
    assert_eq!(
        recovery.complete_email_verify_at(ev2, 2_010),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
}

#[test]
fn remember_me_store_rejects_expired_cookie_after_clock_rollback() {
    let mut store = RememberMeStore::try_with_capacity(8).unwrap();

    let cookie = store.issue_at(42, "sel-rb", "val-1", 1_000, 60).unwrap();
    assert_eq!(store.active_sessions_for_user_at(42, 1_059), 1);

    // Read-only `&self` active_sessions_for_user_at at t = 1_060 reports 0 without mutating watermark.
    assert_eq!(store.active_sessions_for_user_at(42, 1_060), 0);
    assert_eq!(store.watermark(), Some(1_000));

    // Advance watermark to t = 1_060 via explicit maintenance prune_expired.
    assert_eq!(store.prune_expired(1_060), 1);
    assert_eq!(store.watermark(), Some(1_060));

    // Simulated NTP clock rollback to t = 1_010 must still see 0 live sessions and reject rotation.
    assert_eq!(store.active_sessions_for_user_at(42, 1_010), 0);
    assert_eq!(
        store
            .verify_and_rotate_at(cookie.as_str(), "val-2", 1_010)
            .err(),
        Some(RememberMeError::UnknownSelector)
    );
    assert_eq!(store.len(), 0);
    assert_eq!(store.active_sessions_for_user(42), 0);
}

#[test]
fn oauth_mixup_guard_rejects_expired_state_after_clock_rollback() {
    let mut guard = OAuthMixUpGuard::try_with_capacity(8).unwrap();

    guard
        .start_flow_at("st-rb", "sess-1", "https://idp.example.com", 1_000, 60)
        .unwrap();

    // Advance watermark to t = 1_060 by starting another flow at t = 1_060.
    guard
        .start_flow_at("st-later", "sess-2", "https://idp.example.com", 1_060, 60)
        .unwrap();

    // Simulated NTP clock rollback to t = 1_010 must still reject expired st-rb.
    assert_eq!(
        guard.verify_callback_at("st-rb", "sess-1", Some("https://idp.example.com"), 1_010),
        Err(OAuthMixUpError::UnknownState)
    );
}

#[test]
fn webauthn_verifier_rejects_expired_challenge_after_clock_rollback() {
    let (mut verifier, rp_hash, hw_key, _, _) = make_verifier();

    verifier
        .issue_challenge_at(
            "ch-rollback",
            7,
            UserVerificationRequirement::Required,
            1_000,
            60,
        )
        .unwrap();

    // Advance watermark past expiry (t = 1_060) by issuing another challenge at t = 1_060.
    verifier
        .issue_challenge_at(
            "ch-later",
            7,
            UserVerificationRequirement::Required,
            1_060,
            60,
        )
        .unwrap();

    // Simulated NTP clock rollback to t = 1_010 must still reject the expired challenge.
    let signed = sign_assertion(
        &hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-rollback",
        FLAG_UP | FLAG_UV,
        11,
    );
    assert_eq!(
        verifier.verify_assertion_at(&signed.as_input(), 1_010),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );
}
