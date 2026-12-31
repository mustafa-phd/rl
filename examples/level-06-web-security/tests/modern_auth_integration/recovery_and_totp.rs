use super::*;

#[test]
fn recovery_service_consumes_password_reset_once_and_bumps_session_version() {
    assert_eq!(std::mem::size_of::<EmailVerifyScope>(), 0);
    assert_eq!(std::mem::size_of::<PasswordResetScope>(), 0);
    let mut recovery = RecoveryService::try_new().unwrap();
    assert_eq!(recovery.session_version(7), 1);

    let email_tok = recovery.issue_email_verify(7, "ev-1").unwrap();
    assert_eq!(email_tok.user_id(), 7);
    assert_eq!(email_tok.token_id(), "ev:7:ev-1");
    assert_eq!(recovery.complete_email_verify(email_tok), Ok(7));
    // تفعيل البريد لا يرفع session_version
    assert_eq!(recovery.session_version(7), 1);

    // إعادة استخدام نفس معرّف رمز تفعيل البريد المستهلَك تُرفض وقت الإصدار
    assert_eq!(
        recovery.issue_email_verify(7, "ev-1").unwrap_err(),
        RecoveryError::TokenAlreadyConsumed
    );

    let reset_tok = recovery.issue_password_reset(7, "pr-1").unwrap();
    assert_eq!(recovery.complete_password_reset(reset_tok), Ok(2));
    assert_eq!(recovery.session_version(7), 2);

    // إعادة إصدار نفس معرّف الرمز المستهلَك تُرفض وقت الإصدار (Single-Use)
    assert_eq!(
        recovery.issue_password_reset(7, "pr-1").unwrap_err(),
        RecoveryError::TokenAlreadyConsumed
    );
    assert_eq!(recovery.session_version(7), 2);
}

#[test]
fn recovery_service_rejects_duplicate_and_consumed_ids_without_corrupting_live_tokens() {
    let mut recovery = RecoveryService::try_new().unwrap();

    // إصدار رمز تفعيل بريد نشط ثم محاولة إعادة إصدار نفس المعرّف تُرفض ولا تُفسد الرمز النشط
    let live_ev = recovery.issue_email_verify(7, "ev-live").unwrap();
    assert_eq!(
        recovery.issue_email_verify(7, "ev-live").unwrap_err(),
        RecoveryError::DuplicateRecoveryToken
    );
    // الرمز النشط ما زال صالحًا للاستهلاك
    assert_eq!(recovery.complete_email_verify(live_ev), Ok(7));

    // وجود رمز نشط جديد ثم محاولة إعادة إصدار معرّف مستهلَك سابقًا لا تُبطل الرمز النشط
    let live_ev2 = recovery.issue_email_verify(7, "ev-live-2").unwrap();
    assert_eq!(
        recovery.issue_email_verify(7, "ev-live").unwrap_err(),
        RecoveryError::TokenAlreadyConsumed
    );
    assert_eq!(recovery.complete_email_verify(live_ev2), Ok(7));

    // نفس الضمانات لرموز إعادة تعيين كلمة المرور
    let live_pr = recovery.issue_password_reset(7, "pr-live").unwrap();
    assert_eq!(
        recovery.issue_password_reset(7, "pr-live").unwrap_err(),
        RecoveryError::DuplicateRecoveryToken
    );
    assert_eq!(recovery.complete_password_reset(live_pr), Ok(2));

    let live_pr2 = recovery.issue_password_reset(7, "pr-live-2").unwrap();
    assert_eq!(
        recovery.issue_password_reset(7, "pr-live").unwrap_err(),
        RecoveryError::TokenAlreadyConsumed
    );
    assert_eq!(recovery.complete_password_reset(live_pr2), Ok(3));
    assert_eq!(recovery.session_version(7), 3);
}

#[test]
fn recovery_service_supersedes_prior_active_token_and_rejects_cross_instance() {
    let mut recovery = RecoveryService::try_new().unwrap();
    let mut other = RecoveryService::try_new().unwrap();

    // إصدار رمز أحدث لنفس المستخدم ونفس الغرض يُبطل الرمز السابق فورًا
    let old_reset = recovery.issue_password_reset(7, "pr-old").unwrap();
    let email_tok = recovery.issue_email_verify(7, "ev-1").unwrap();
    let new_reset = recovery.issue_password_reset(7, "pr-new").unwrap();

    assert_eq!(
        recovery.complete_password_reset(old_reset),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    assert_eq!(recovery.session_version(7), 1);

    // الرمز الأحدث ما زال صالحًا، ورمز الغرض الآخر لم يتأثر
    assert_eq!(recovery.complete_password_reset(new_reset), Ok(2));
    assert_eq!(recovery.complete_email_verify(email_tok), Ok(7));

    // إبطال رمز تفعيل البريد عند إصدار رمز أحدث
    let old_ev = recovery.issue_email_verify(7, "ev-old").unwrap();
    let new_ev = recovery.issue_email_verify(7, "ev-new").unwrap();
    assert_eq!(
        recovery.complete_email_verify(old_ev),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    assert_eq!(recovery.complete_email_verify(new_ev), Ok(7));

    // رمز صادر من نسخة RecoveryService أخرى يُرفض
    let foreign_reset = other.issue_password_reset(7, "pr-foreign").unwrap();
    assert_eq!(
        recovery.complete_password_reset(foreign_reset),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    let foreign_ev = other.issue_email_verify(7, "ev-foreign").unwrap();
    assert_eq!(
        recovery.complete_email_verify(foreign_ev),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
}

#[test]
fn recovery_service_rejects_empty_token_id() {
    let mut recovery = RecoveryService::try_new().unwrap();
    assert_eq!(
        recovery.issue_email_verify(7, "   ").unwrap_err(),
        RecoveryError::EmptyTokenOrParameter
    );
    assert_eq!(
        recovery.issue_password_reset(7, "").unwrap_err(),
        RecoveryError::EmptyTokenOrParameter
    );
}

#[test]
fn scoped_tokens_and_recovery_service_implement_zeroize_on_drop_and_redact_debug() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<SecretString>();
    assert_zeroize_on_drop::<CtDigest32>();
    assert_zeroize_on_drop::<ScopedToken<EmailVerifyScope>>();
    assert_zeroize_on_drop::<ScopedToken<PasswordResetScope>>();
    assert_zeroize_on_drop::<RecoveryService>();

    let mut recovery = RecoveryService::try_new().unwrap();
    let email_tok = recovery
        .issue_email_verify(42, "ultra-secret-email-token-999")
        .unwrap();
    let reset_tok = recovery
        .issue_password_reset(42, "ultra-secret-reset-token-888")
        .unwrap();

    let email_debug = format!("{email_tok:?}");
    assert!(email_debug.contains("[REDACTED]"));
    assert!(!email_debug.contains("ultra-secret-email-token-999"));
    assert!(!email_debug.contains("ev:42:"));

    let reset_debug = format!("{reset_tok:?}");
    assert!(reset_debug.contains("[REDACTED]"));
    assert!(!reset_debug.contains("ultra-secret-reset-token-888"));
    assert!(!reset_debug.contains("pr:42:"));

    let service_debug = format!("{recovery:?}");
    assert!(service_debug.contains("[REDACTED]"));
    assert!(!service_debug.contains("ultra-secret-email-token-999"));
    assert!(!service_debug.contains("ultra-secret-reset-token-888"));
}

// ---- 2. WebAuthnVerifier ----

#[test]
fn totp_replay_guard_rejects_same_or_older_step_and_out_of_window_lockout() {
    let skew = TotpMaxSkew::try_new(1).unwrap();
    let mut guard = TotpReplayGuard::try_new().unwrap();
    assert_eq!(guard.accept_step(7, 58_000_100, 58_000_100, skew), Ok(()));
    assert_eq!(guard.last_accepted_step(7), Some(58_000_100));

    // خطوة مستقبلية متطرفة (u64::MAX) تُرفض دون تعديل last_accepted_step (منع Lockout DoS)
    assert_eq!(
        guard.accept_step(7, u64::MAX, 58_000_100, skew),
        Err(TotpError::StepOutOfWindow {
            current_step: 58_000_100,
            max_skew: 1,
            received_step: u64::MAX,
        })
    );
    assert_eq!(guard.last_accepted_step(7), Some(58_000_100));

    // خطوة قديمة خارج نافذة الانحراف تُرفض
    assert_eq!(
        guard.accept_step(7, 58_000_098, 58_000_100, skew),
        Err(TotpError::StepOutOfWindow {
            current_step: 58_000_100,
            max_skew: 1,
            received_step: 58_000_098,
        })
    );

    // نفس النافذة تُرفض
    assert_eq!(
        guard.accept_step(7, 58_000_100, 58_000_100, skew),
        Err(TotpError::ReplayDetected {
            last_accepted_step: 58_000_100,
            received_step: 58_000_100,
        })
    );
    // نافذة أقدم ضمن الانحراف المسموح تُرفض كإعادة استخدام
    assert_eq!(
        guard.accept_step(7, 58_000_099, 58_000_100, skew),
        Err(TotpError::ReplayDetected {
            last_accepted_step: 58_000_100,
            received_step: 58_000_099,
        })
    );
    // مستخدم آخر مستقل تمامًا
    assert_eq!(guard.accept_step(8, 58_000_100, 58_000_100, skew), Ok(()));
    // خطوة لاحقة ضمن النافذة للمستخدم الأول تُقبل
    assert_eq!(guard.accept_step(7, 58_000_101, 58_000_100, skew), Ok(()));

    // حدود الإشباع عند 0 و u64::MAX بلا فيضان أو panic (بحارس جديد لحد الصفر لأن الساعة الرتيبة لا تعود للوراء)
    let mut zero_guard = TotpReplayGuard::try_new().unwrap();
    assert_eq!(zero_guard.accept_step(9, 0, 0, skew), Ok(()));
    assert_eq!(guard.accept_step(10, u64::MAX, u64::MAX, skew), Ok(()));
    // u64::MAX watermark must remain stored (permanent fallback) and block replay.
    assert_eq!(guard.last_accepted_step(10), Some(u64::MAX));
    assert_eq!(
        guard.accept_step(10, u64::MAX, u64::MAX, skew),
        Err(TotpError::ReplayDetected {
            last_accepted_step: u64::MAX,
            received_step: u64::MAX,
        })
    );
}

#[test]
fn totp_replay_guard_enforces_capacity_and_window_pruning() {
    let skew = TotpMaxSkew::try_new(1).unwrap();
    let mut guard = TotpReplayGuard::try_with_capacity(2).unwrap();
    assert!(guard.is_empty());

    assert_eq!(guard.accept_step(1, 100, 100, skew), Ok(()));
    assert_eq!(guard.accept_step(2, 100, 100, skew), Ok(()));
    assert_eq!(guard.len(), 2);

    // At capacity while both entries are still inside the protocol replay window (expires_at = 111).
    assert_eq!(
        guard.accept_step(3, 101, 101, skew),
        Err(TotpError::CapacityExceeded)
    );
    assert_eq!(guard.prune_expired(102), 0);

    // Advancing to step 111 expires both user 1 and user 2 watermarks (100 + 10 + 1 = 111 <= 111).
    assert_eq!(guard.prune_expired(111), 2);
    assert!(guard.is_empty());
    assert_eq!(guard.accept_step(3, 111, 111, skew), Ok(()));
    assert_eq!(guard.len(), 1);
}

#[test]
fn totp_replay_guard_rejects_pruned_code_replay_after_ntp_clock_rollback() {
    let skew = TotpMaxSkew::try_new(1).unwrap();
    let mut guard = TotpReplayGuard::try_with_capacity(2).unwrap();

    // 1. Accept user 7 at step 100 (anchored to MAX_TOTP_SKEW_STEPS=10 -> expires at 111).
    assert_eq!(guard.accept_step(7, 100, 100, skew), Ok(()));
    assert_eq!(guard.last_accepted_step(7), Some(100));

    // 2. Advance clock to step 115 and prune user 7's expired replay record.
    assert_eq!(guard.prune_expired(115), 1);
    assert!(guard.is_empty());

    // 3. Step server clock backward to 100 and replay step 100:
    // monotonic watermark remains at 115, so step 100 is rejected as StepOutOfWindow.
    assert_eq!(
        guard.accept_step(7, 100, 100, skew),
        Err(TotpError::StepOutOfWindow {
            current_step: 115,
            max_skew: 1,
            received_step: 100,
        })
    );
    assert!(guard.is_empty());

    // 4. Pruning with a rolled-back clock does not drop live entries or regress the watermark.
    assert_eq!(guard.accept_step(7, 116, 115, skew), Ok(()));
    assert_eq!(guard.prune_expired(90), 0);
    assert_eq!(guard.len(), 1);
    assert_eq!(
        guard.accept_step(7, 116, 90, skew),
        Err(TotpError::ReplayDetected {
            last_accepted_step: 116,
            received_step: 116,
        })
    );
}

#[test]
fn modern_auth_stores_reject_zero_ttl_fail_closed() {
    let mut oauth = OAuthMixUpGuard::try_with_capacity(2).unwrap();
    assert_eq!(
        oauth.start_flow_at("st-zero", "sess-1", "https://idp.example.com", 1_000, 0),
        Err(OAuthMixUpError::InvalidTtl)
    );
    assert_eq!(oauth.pending_states_len(), 0);

    let mut webauthn = WebAuthnVerifier::try_with_capacity(
        "https://app.example.com",
        compute_rp_id_hash("app.example.com"),
        2,
        2,
    )
    .unwrap();
    assert_eq!(
        webauthn.issue_challenge_at(
            "ch-zero",
            42,
            UserVerificationRequirement::Required,
            1_000,
            0
        ),
        Err(WebAuthnError::InvalidTtl)
    );
    assert_eq!(webauthn.pending_challenges_len(), 0);

    let mut remember_me = RememberMeStore::try_with_capacity(2).unwrap();
    assert_eq!(
        remember_me
            .issue_at(42, "sel-zero", "val-zero", 1_000, 0)
            .unwrap_err(),
        RememberMeError::InvalidTtl
    );
    assert_eq!(remember_me.active_sessions_for_user(42), 0);

    let mut recovery = RecoveryService::try_with_capacity(2).unwrap();
    assert_eq!(
        recovery
            .issue_email_verify_at(42, "ev-zero", 1_000, 0)
            .unwrap_err(),
        RecoveryError::InvalidTtl
    );
    assert_eq!(
        recovery
            .issue_password_reset_at(42, "pr-zero", 1_000, 0)
            .unwrap_err(),
        RecoveryError::InvalidTtl
    );
    assert_eq!(recovery.active_email_verifies_len(), 0);
    assert_eq!(recovery.active_password_resets_len(), 0);
}

// ---- 4. RememberMeStore ----

#[test]
fn auth_stores_implement_zeroize_on_drop_and_redact_debug() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<WebAuthnVerifier>();
    assert_zeroize_on_drop::<RememberMeStore>();
    assert_zeroize_on_drop::<OAuthMixUpGuard>();

    let (mut webauthn, _rp_hash, _, _, _) = make_verifier();
    webauthn
        .issue_challenge(
            "secret-webauthn-challenge-xyz",
            7,
            UserVerificationRequirement::Required,
        )
        .unwrap();
    let webauthn_debug = format!("{webauthn:?}");
    assert!(webauthn_debug.contains("[REDACTED]"));
    assert!(!webauthn_debug.contains("secret-webauthn-challenge-xyz"));

    let mut remember_me = RememberMeStore::try_new().unwrap();
    remember_me
        .issue(7, "sel-secret-999", "val-secret-888")
        .unwrap();
    let remember_debug = format!("{remember_me:?}");
    assert!(remember_debug.contains("[REDACTED]"));
    assert!(!remember_debug.contains("sel-secret-999"));
    assert!(!remember_debug.contains("val-secret-888"));

    let mut oauth = OAuthMixUpGuard::try_new().unwrap();
    oauth
        .start_flow(
            "oauth-state-secret-111",
            "oauth-session-secret-222",
            "https://idp-a.example.com",
        )
        .unwrap();
    let oauth_debug = format!("{oauth:?}");
    assert!(oauth_debug.contains("[REDACTED]"));
    assert!(!oauth_debug.contains("oauth-state-secret-111"));
    assert!(!oauth_debug.contains("oauth-session-secret-222"));
}

#[test]
fn bounded_ttl_store_supports_ct_digest32_without_ord() {
    use secret_primitives::CtDigest32;
    use ttl_store::{BoundedTtlStore, CapacityExceeded, OverflowPolicy};

    let mut store: BoundedTtlStore<CtDigest32, ()> =
        BoundedTtlStore::new(2, OverflowPolicy::RejectOnFull);
    store
        .insert(CtDigest32::new([0x11; 32]), (), 1_100, 1_000)
        .unwrap();
    store
        .insert(CtDigest32::new([0x22; 32]), (), 1_200, 1_000)
        .unwrap();
    assert_eq!(
        store.insert(CtDigest32::new([0x33; 32]), (), 1_300, 1_050),
        Err(CapacityExceeded)
    );

    // After d1 expires at 1_100, d3 fits.
    store
        .insert(CtDigest32::new([0x33; 32]), (), 1_300, 1_100)
        .unwrap();
    assert_eq!(store.get_live(&CtDigest32::new([0x11; 32]), 1_100), None);
    assert_eq!(
        store.get_live(&CtDigest32::new([0x22; 32]), 1_100),
        Some(&())
    );
    assert_eq!(
        store.get_live(&CtDigest32::new([0x33; 32]), 1_100),
        Some(&())
    );
}
