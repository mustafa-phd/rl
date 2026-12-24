#![forbid(unsafe_code)]

use level_06_web_security::modern_auth::*;

// ---- 1. ScopedToken<S> & RecoveryService ----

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

fn make_verifier() -> (WebAuthnVerifier, [u8; 32]) {
    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut verifier = WebAuthnVerifier::try_new("https://auth.example.com", rp_hash).unwrap();
    verifier
        .register_credential(
            "cred-hw-1",
            StoredPasskey {
                owner_user_id: 7,
                last_sign_count: 10,
                is_synced_passkey: false,
                frozen: false,
            },
        )
        .unwrap();
    verifier
        .register_credential(
            "cred-synced-1",
            StoredPasskey {
                owner_user_id: 7,
                last_sign_count: 0,
                is_synced_passkey: true,
                frozen: false,
            },
        )
        .unwrap();
    verifier
        .register_credential(
            "cred-hw-zero",
            StoredPasskey {
                owner_user_id: 7,
                last_sign_count: 0,
                is_synced_passkey: false,
                frozen: false,
            },
        )
        .unwrap();
    (verifier, rp_hash)
}

#[test]
fn webauthn_accepts_valid_assertion_and_rejects_challenge_replay() {
    let (mut verifier, rp_hash) = make_verifier();
    verifier.issue_challenge("ch-100", 7, true).unwrap();

    let input = AssertionInput {
        claimed_user_id: 7,
        credential_id: "cred-hw-1",
        origin: "https://auth.example.com",
        rp_id_hash: rp_hash,
        challenge: "ch-100",
        flags: FLAG_UP | FLAG_UV,
        sign_count: 11,
    };
    assert_eq!(verifier.verify_assertion(&input), Ok(()));
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(11));

    // إعادة استخدام نفس التحدّي تُرفض فورًا
    assert_eq!(
        verifier.verify_assertion(&input),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );
}

#[test]
fn webauthn_rejects_empty_and_duplicate_credentials_and_challenges() {
    let (mut verifier, _) = make_verifier();
    let key = StoredPasskey {
        owner_user_id: 7,
        last_sign_count: 0,
        is_synced_passkey: false,
        frozen: false,
    };
    assert_eq!(
        verifier.register_credential("   ", key.clone()),
        Err(WebAuthnError::EmptyTokenOrParameter)
    );
    assert_eq!(
        verifier.register_credential("cred-hw-1", key),
        Err(WebAuthnError::DuplicateCredential)
    );

    assert_eq!(
        verifier.issue_challenge("", 7, true),
        Err(WebAuthnError::EmptyTokenOrParameter)
    );
    verifier.issue_challenge("ch-dup", 7, true).unwrap();
    assert_eq!(
        verifier.issue_challenge("ch-dup", 7, true),
        Err(WebAuthnError::DuplicateChallenge)
    );
}

#[test]
fn webauthn_rejects_origin_rpid_flags_owner_unknown_and_consumes_failed_challenges() {
    let (mut verifier, rp_hash) = make_verifier();

    // أصل مختلف (موقع تصيّد) + استهلاك التحدّي رغم الفشل
    verifier.issue_challenge("ch-origin", 7, true).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com.evil.test",
            rp_id_hash: rp_hash,
            challenge: "ch-origin",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 11,
        }),
        Err(WebAuthnError::OriginMismatch)
    );
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-origin",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 11,
        }),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );

    // تجزئة rpIdHash غير مطابقة + استهلاك التحدّي رغم الفشل
    verifier.issue_challenge("ch-rpid", 7, true).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: compute_rp_id_hash("evil.example.com"),
            challenge: "ch-rpid",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 11,
        }),
        Err(WebAuthnError::RpIdHashMismatch)
    );
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-rpid",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 11,
        }),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );

    // غياب UP
    verifier.issue_challenge("ch-up", 7, true).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-up",
            flags: FLAG_UV,
            sign_count: 11,
        }),
        Err(WebAuthnError::UserPresenceMissing)
    );

    // غياب UV عند اشتراطه على الخادم
    verifier.issue_challenge("ch-uv", 7, true).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-uv",
            flags: FLAG_UP,
            sign_count: 11,
        }),
        Err(WebAuthnError::UserVerificationRequired)
    );

    // السماح بغياب UV فقط عندما تحدّد سياسة الخادم require_uv = false
    verifier.issue_challenge("ch-no-uv", 7, false).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-no-uv",
            flags: FLAG_UP,
            sign_count: 11,
        }),
        Ok(())
    );
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(11));

    // مفتاح غير مسجّل
    verifier.issue_challenge("ch-unknown", 7, true).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-does-not-exist",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-unknown",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 12,
        }),
        Err(WebAuthnError::UnknownCredential)
    );

    // ربط مفتاح بحساب مختلف (Cross-Account Binding)
    verifier.issue_challenge("ch-owner", 99, true).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 99,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-owner",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 12,
        }),
        Err(WebAuthnError::CredentialOwnerMismatch)
    );

    // عدم تطابق claimed_user_id مع expected_user_id المرتبط بالتحدّي
    verifier.issue_challenge("ch-user-bind", 7, true).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 99,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-user-bind",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 12,
        }),
        Err(WebAuthnError::CredentialOwnerMismatch)
    );
}

#[test]
fn webauthn_freezes_cloned_credential_and_rejects_nonsynced_zero_counter() {
    let (mut verifier, rp_hash) = make_verifier();

    // كشف استنساخ المفتاح العتادي (signCount ثابت أو متراجع) يجمّد المفتاح فورًا
    verifier.issue_challenge("ch-clone", 7, true).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-clone",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 10,
        }),
        Err(WebAuthnError::ClonedAuthenticatorSuspected {
            stored_count: 10,
            received_count: 10,
        })
    );
    assert_eq!(verifier.is_credential_frozen("cred-hw-1"), Some(true));

    // أي محاولة لاحقة بالمفتاح المجمَّد تُرفض فورًا حتى مع sign_count أعلى
    verifier
        .issue_challenge("ch-after-freeze", 7, true)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-after-freeze",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 25,
        }),
        Err(WebAuthnError::CredentialFrozen)
    );
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(10));

    // مفتاح غير متزامن مع 0 -> 0 يُرفض كاشتباه استنساخ ويُجمَّد
    verifier.issue_challenge("ch-hw-zero", 7, true).unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 7,
            credential_id: "cred-hw-zero",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge: "ch-hw-zero",
            flags: FLAG_UP | FLAG_UV,
            sign_count: 0,
        }),
        Err(WebAuthnError::ClonedAuthenticatorSuspected {
            stored_count: 0,
            received_count: 0,
        })
    );
    assert_eq!(verifier.is_credential_frozen("cred-hw-zero"), Some(true));
}

#[test]
fn webauthn_supports_synced_passkey_zero_sign_count() {
    let (mut verifier, rp_hash) = make_verifier();
    verifier.issue_challenge("ch-sync-1", 7, true).unwrap();
    verifier.issue_challenge("ch-sync-2", 7, true).unwrap();

    let first = AssertionInput {
        claimed_user_id: 7,
        credential_id: "cred-synced-1",
        origin: "https://auth.example.com",
        rp_id_hash: rp_hash,
        challenge: "ch-sync-1",
        flags: FLAG_UP | FLAG_UV,
        sign_count: 0,
    };
    assert_eq!(verifier.verify_assertion(&first), Ok(()));

    let second = AssertionInput {
        challenge: "ch-sync-2",
        ..first
    };
    assert_eq!(verifier.verify_assertion(&second), Ok(()));
    assert_eq!(verifier.stored_sign_count("cred-synced-1"), Some(0));
}

// ---- 3. TotpReplayGuard ----

#[test]
fn totp_replay_guard_rejects_same_or_older_step_and_out_of_window_lockout() {
    let mut guard = TotpReplayGuard::try_new().unwrap();
    assert_eq!(guard.accept_step(7, 58_000_100, 58_000_100, 1), Ok(()));
    assert_eq!(guard.last_accepted_step(7), Some(58_000_100));

    // خطوة مستقبلية متطرفة (u64::MAX) تُرفض دون تعديل last_accepted_step (منع Lockout DoS)
    assert_eq!(
        guard.accept_step(7, u64::MAX, 58_000_100, 1),
        Err(TotpError::StepOutOfWindow {
            current_step: 58_000_100,
            max_skew: 1,
            received_step: u64::MAX,
        })
    );
    assert_eq!(guard.last_accepted_step(7), Some(58_000_100));

    // خطوة قديمة خارج نافذة الانحراف تُرفض
    assert_eq!(
        guard.accept_step(7, 58_000_098, 58_000_100, 1),
        Err(TotpError::StepOutOfWindow {
            current_step: 58_000_100,
            max_skew: 1,
            received_step: 58_000_098,
        })
    );

    // نفس النافذة تُرفض
    assert_eq!(
        guard.accept_step(7, 58_000_100, 58_000_100, 1),
        Err(TotpError::ReplayDetected {
            last_accepted_step: 58_000_100,
            received_step: 58_000_100,
        })
    );
    // نافذة أقدم ضمن الانحراف المسموح تُرفض كإعادة استخدام
    assert_eq!(
        guard.accept_step(7, 58_000_099, 58_000_100, 1),
        Err(TotpError::ReplayDetected {
            last_accepted_step: 58_000_100,
            received_step: 58_000_099,
        })
    );
    // مستخدم آخر مستقل تمامًا
    assert_eq!(guard.accept_step(8, 58_000_100, 58_000_100, 1), Ok(()));
    // خطوة لاحقة ضمن النافذة للمستخدم الأول تُقبل
    assert_eq!(guard.accept_step(7, 58_000_101, 58_000_100, 1), Ok(()));

    // حدود الإشباع عند 0 و u64::MAX بلا فيضان أو panic
    assert_eq!(guard.accept_step(9, 0, 0, 1), Ok(()));
    assert_eq!(guard.accept_step(10, u64::MAX, u64::MAX, 1), Ok(()));
    // u64::MAX watermark must remain stored (permanent fallback) and block replay.
    assert_eq!(guard.last_accepted_step(10), Some(u64::MAX));
    assert_eq!(
        guard.accept_step(10, u64::MAX, u64::MAX, 1),
        Err(TotpError::ReplayDetected {
            last_accepted_step: u64::MAX,
            received_step: u64::MAX,
        })
    );
}

#[test]
fn totp_replay_guard_enforces_capacity_and_window_pruning() {
    let mut guard = TotpReplayGuard::try_with_capacity(2).unwrap();
    assert!(guard.is_empty());

    assert_eq!(guard.accept_step(1, 100, 100, 1), Ok(()));
    assert_eq!(guard.accept_step(2, 100, 100, 1), Ok(()));
    assert_eq!(guard.len(), 2);

    // At capacity while both entries are still inside their replay window (expires_at = 102).
    assert_eq!(
        guard.accept_step(3, 101, 101, 1),
        Err(TotpError::CapacityExceeded)
    );

    // Advancing to step 102 expires both user 1 and user 2 watermarks (100 + 1 + 1 = 102 <= 102).
    assert_eq!(guard.prune_expired(102), 2);
    assert!(guard.is_empty());
    assert_eq!(guard.accept_step(3, 102, 102, 1), Ok(()));
    assert_eq!(guard.len(), 1);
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
        webauthn.issue_challenge_at("ch-zero", 42, true, 1_000, 0),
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
fn remember_me_rotates_on_success_and_revokes_all_user_sessions_on_theft() {
    let mut store = RememberMeStore::try_new().unwrap();
    let cookie_laptop = store
        .issue(42, "sel-laptop", "val-initial-laptop-256bit")
        .unwrap();
    let _cookie_phone = store
        .issue(42, "sel-phone", "val-initial-phone-256bit")
        .unwrap();
    let cookie_other_user = store
        .issue(99, "sel-other", "val-other-user-256bit")
        .unwrap();
    assert_eq!(store.active_sessions_for_user(42), 2);
    assert_eq!(store.active_sessions_for_user(99), 1);

    // استخدام شرعي: تدوير validator
    let (uid, rotated_laptop) = store
        .verify_and_rotate(cookie_laptop.as_str(), "val-rotated-laptop-256bit")
        .unwrap();
    assert_eq!(uid, 42);
    assert_eq!(
        rotated_laptop.as_str(),
        "sel-laptop:val-rotated-laptop-256bit"
    );

    // التحقق من الكوكي المدوَّر نفسه ينجح ويدوّر مجددًا
    let (uid2, rotated_twice) = store
        .verify_and_rotate(rotated_laptop.as_str(), "val-rotated-twice-256bit")
        .unwrap();
    assert_eq!(uid2, 42);
    assert_eq!(
        rotated_twice.as_str(),
        "sel-laptop:val-rotated-twice-256bit"
    );

    // إعادة استخدام الكوكي القديم بعد التدوير = كشف سرقة وإبطال كافة جلسات المستخدم 42
    assert_eq!(
        store
            .verify_and_rotate(cookie_laptop.as_str(), "val-attacker-next")
            .err(),
        Some(RememberMeError::TheftDetected { user_id: 42 })
    );
    assert_eq!(store.active_sessions_for_user(42), 0);
    // جلسات المستخدمين الآخرين لا تتأثر
    assert_eq!(store.active_sessions_for_user(99), 1);
    assert!(
        store
            .verify_and_rotate(cookie_other_user.as_str(), "val-other-rotated")
            .is_ok()
    );
}

#[test]
fn remember_me_rejects_duplicates_delimiters_crlf_self_rotation_and_unknown_cookies() {
    let mut store = RememberMeStore::try_new().unwrap();
    let cookie = store.issue(42, "sel-1", "val-1").unwrap();

    // رفض تكرار selector
    assert_eq!(
        store.issue(42, "sel-1", "val-other").err(),
        Some(RememberMeError::DuplicateSelector)
    );
    // رفض المسافات والفواصل المنقوطة و CRLF
    assert_eq!(
        store.issue(42, "sel;evil", "val-ok").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.issue(42, "sel-ok", "val\r\nSet-Cookie: x=1").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.issue(42, "sel ok", "val-ok").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.verify_and_rotate(cookie.as_str(), "val;bad").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.verify_and_rotate(cookie.as_str(), "val\nnext").err(),
        Some(RememberMeError::MalformedCookie)
    );

    // رفض التدوير الذاتي (new_validator == current) دون إبطال الجلسة
    assert_eq!(
        store.verify_and_rotate(cookie.as_str(), "val-1").err(),
        Some(RememberMeError::ValidatorReused)
    );
    assert_eq!(store.active_sessions_for_user(42), 1);
    assert!(store.verify_and_rotate(cookie.as_str(), "val-2").is_ok());

    // كوكيات مشوّهة أو غير معروفة
    assert_eq!(
        store.verify_and_rotate("no-colon", "next").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.verify_and_rotate(":missing-selector", "next").err(),
        Some(RememberMeError::MalformedCookie)
    );
    assert_eq!(
        store.verify_and_rotate("unknown:validator", "next").err(),
        Some(RememberMeError::UnknownSelector)
    );
}

#[test]
fn remember_me_enforces_rfc6265_cookie_octet_allowlist() {
    let mut store = RememberMeStore::try_new().unwrap();
    let valid_cookie = store
        .issue(42, &"sel!#+-9<[ ]~".replace(' ', ""), "val_AZ09.~")
        .unwrap();

    for bad in [
        "bad\0null",
        "bad\x01ctrl",
        "bad\x1fctrl",
        "bad\x7fdel",
        "bad space",
        "bad\ttab",
        "bad\rcr",
        "bad\nlf",
        "bad\"quote",
        "bad,comma",
        "bad;semi",
        "bad\\slash",
        "bad:colon",
        "badéutf8",
        "قيمة",
    ] {
        assert_eq!(
            store.issue(42, bad, "val-ok").err(),
            Some(RememberMeError::MalformedCookie),
            "expected selector {bad:?} to be rejected"
        );
        assert_eq!(
            store.issue(42, "sel-ok", bad).err(),
            Some(RememberMeError::MalformedCookie),
            "expected validator {bad:?} to be rejected"
        );
        assert_eq!(
            store.verify_and_rotate(valid_cookie.as_str(), bad).err(),
            Some(RememberMeError::MalformedCookie),
            "expected rotated validator {bad:?} to be rejected"
        );
    }

    // الجلسة الأصلية لم تتأثر بالمحاولات المشوّهة ويمكن تدويرها بقيمة RFC 6265 صالحة
    assert!(
        store
            .verify_and_rotate(valid_cookie.as_str(), "val!#+-9<[]~")
            .is_ok()
    );
}

// ---- 5. OAuthMixUpGuard (RFC 9207) ----

#[test]
fn oauth_mixup_guard_enforces_rfc9207_session_binding_and_single_use_state() {
    let mut guard = OAuthMixUpGuard::try_new().unwrap();
    guard
        .start_flow("state-1", "sess-victim", "https://idp-a.example.com")
        .unwrap();

    // رفض تكرار state النشط
    assert_eq!(
        guard.start_flow("state-1", "sess-victim", "https://idp-a.example.com"),
        Err(OAuthMixUpError::DuplicateState)
    );

    assert_eq!(
        guard.verify_callback("state-1", "sess-victim", Some("https://idp-a.example.com")),
        Ok("https://idp-a.example.com".to_string())
    );
    // إعادة استخدام نفس state تُرفض
    assert_eq!(
        guard.verify_callback("state-1", "sess-victim", Some("https://idp-a.example.com")),
        Err(OAuthMixUpError::UnknownState)
    );

    // هجوم Login CSRF: جلسة مختلفة تُرفض وتُستهلك state
    guard
        .start_flow("state-csrf", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback(
            "state-csrf",
            "sess-attacker",
            Some("https://idp-a.example.com")
        ),
        Err(OAuthMixUpError::SessionMismatch)
    );
    assert_eq!(
        guard.verify_callback(
            "state-csrf",
            "sess-victim",
            Some("https://idp-a.example.com")
        ),
        Err(OAuthMixUpError::UnknownState)
    );

    // هجوم Mix-Up: استجابة من مزوّد مختلف تُرفض وتستهلك state
    guard
        .start_flow("state-2", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback(
            "state-2",
            "sess-victim",
            Some("https://idp-evil.example.com")
        ),
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp-a.example.com".to_string(),
            received: "https://idp-evil.example.com".to_string(),
        })
    );
    assert_eq!(
        guard.verify_callback("state-2", "sess-victim", Some("https://idp-a.example.com")),
        Err(OAuthMixUpError::UnknownState)
    );

    // غياب iss أو كونه مسافات فقط يُرفض كـ MissingIssuer
    guard
        .start_flow("state-3", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback("state-3", "sess-victim", None),
        Err(OAuthMixUpError::MissingIssuer)
    );
    guard
        .start_flow("state-ws", "sess-victim", "https://idp-a.example.com")
        .unwrap();
    assert_eq!(
        guard.verify_callback("state-ws", "sess-victim", Some("   \t ")),
        Err(OAuthMixUpError::MissingIssuer)
    );

    // المطابقة حرفية: حتى الشرطة المائلة اللاحقة تُرفض
    assert_eq!(
        OAuthMixUpGuard::verify_issuer(
            "https://idp-a.example.com",
            Some("https://idp-a.example.com/")
        ),
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp-a.example.com".to_string(),
            received: "https://idp-a.example.com/".to_string(),
        })
    );
    assert_eq!(
        OAuthMixUpGuard::verify_issuer("https://idp-a.example.com", Some("   ")),
        Err(OAuthMixUpError::MissingIssuer)
    );
}

#[test]
fn auth_stores_implement_zeroize_on_drop_and_redact_debug() {
    use rl_test_utils::assert_zeroize_on_drop;

    assert_zeroize_on_drop::<WebAuthnVerifier>();
    assert_zeroize_on_drop::<RememberMeStore>();
    assert_zeroize_on_drop::<OAuthMixUpGuard>();

    let (mut webauthn, _rp_hash) = make_verifier();
    webauthn
        .issue_challenge("secret-webauthn-challenge-xyz", 7, true)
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
    let d1 = CtDigest32::new([0x11; 32]);
    let d2 = CtDigest32::new([0x22; 32]);
    let d3 = CtDigest32::new([0x33; 32]);

    store.insert(d1.clone(), (), 1_100, 1_000).unwrap();
    store.insert(d2.clone(), (), 1_200, 1_000).unwrap();
    assert_eq!(
        store.insert(d3.clone(), (), 1_300, 1_050),
        Err(CapacityExceeded)
    );

    // After d1 expires at 1_100, d3 fits.
    store.insert(d3.clone(), (), 1_300, 1_100).unwrap();
    assert_eq!(store.get_live(&d1, 1_100), None);
    assert_eq!(store.get_live(&d2, 1_100), Some(&()));
    assert_eq!(store.get_live(&d3, 1_100), Some(&()));
}

#[test]
fn webauthn_verifier_enforces_capacity_and_challenge_ttl() {
    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut verifier =
        WebAuthnVerifier::try_with_capacity("https://auth.example.com", rp_hash, 2, 1).unwrap();

    // Credential capacity cap (max_credentials = 1)
    verifier
        .register_credential(
            "cred-1",
            StoredPasskey {
                owner_user_id: 7,
                last_sign_count: 1,
                is_synced_passkey: false,
                frozen: false,
            },
        )
        .unwrap();
    assert_eq!(
        verifier.register_credential(
            "cred-2",
            StoredPasskey {
                owner_user_id: 8,
                last_sign_count: 1,
                is_synced_passkey: false,
                frozen: false,
            },
        ),
        Err(WebAuthnError::CapacityExceeded)
    );

    // Challenge capacity cap (max_pending_challenges = 2) and TTL expiration
    verifier
        .issue_challenge_at("chal-1", 7, true, 1_000, 60)
        .unwrap();
    verifier
        .issue_challenge_at("chal-2", 7, true, 1_000, 120)
        .unwrap();
    assert_eq!(
        verifier.issue_challenge_at("chal-3", 7, true, 1_030, 60),
        Err(WebAuthnError::CapacityExceeded)
    );
    assert_eq!(verifier.pending_challenges_len(), 2);

    // Expired challenge is rejected at now = 1_060 and frees a slot for chal-3
    assert_eq!(
        verifier.verify_assertion_at(
            &AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "chal-1",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 2,
            },
            1_060,
        ),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );
    verifier
        .issue_challenge_at("chal-3", 7, true, 1_060, 60)
        .unwrap();
    assert_eq!(verifier.pending_challenges_len(), 2);

    // Live challenge succeeds before expiry
    verifier
        .verify_assertion_at(
            &AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "chal-3",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 2,
            },
            1_119,
        )
        .unwrap();
    assert_eq!(verifier.prune_expired_challenges(1_120), 1);
    assert_eq!(verifier.pending_challenges_len(), 0);
}

#[test]
fn remember_me_store_enforces_capacity_and_ttl() {
    let mut store = RememberMeStore::try_with_capacity(2).unwrap();
    let c1 = store.issue_at(42, "sel-1", "val-1", 1_000, 100).unwrap();
    let c2 = store.issue_at(42, "sel-2", "val-2", 1_000, 200).unwrap();
    assert_eq!(
        store.issue_at(99, "sel-3", "val-3", 1_050, 100).err(),
        Some(RememberMeError::CapacityExceeded)
    );
    assert_eq!(store.active_sessions_for_user_at(42, 1_050), 2);
    assert_eq!(store.active_sessions_for_user_at(42, 1_100), 1);

    // Expired cookie c1 is rejected at now = 1_100
    assert_eq!(
        store
            .verify_and_rotate_at(c1.as_str(), "val-new", 1_100)
            .err(),
        Some(RememberMeError::UnknownSelector)
    );
    // Pruning expired c1 makes room for sel-3
    let c3 = store.issue_at(99, "sel-3", "val-3", 1_100, 200).unwrap();
    assert_eq!(store.len(), 2);
    assert!(!store.is_empty());

    // Live cookies c2 and c3 rotate cleanly before expiry
    let (uid2, _) = store
        .verify_and_rotate_at(c2.as_str(), "val-2b", 1_150)
        .unwrap();
    assert_eq!(uid2, 42);
    let (uid3, _) = store
        .verify_and_rotate_at(c3.as_str(), "val-3b", 1_150)
        .unwrap();
    assert_eq!(uid3, 99);
    assert_eq!(store.prune_expired(1_500), 2);
    assert!(store.is_empty());
}

#[test]
fn oauth_mixup_guard_enforces_capacity_and_ttl() {
    let mut guard = OAuthMixUpGuard::try_with_capacity(2).unwrap();
    guard
        .start_flow_at("st-1", "sess-1", "https://idp-a.example.com", 1_000, 60)
        .unwrap();
    guard
        .start_flow_at("st-2", "sess-2", "https://idp-a.example.com", 1_000, 120)
        .unwrap();
    assert_eq!(
        guard.start_flow_at("st-3", "sess-3", "https://idp-a.example.com", 1_030, 60),
        Err(OAuthMixUpError::CapacityExceeded)
    );
    assert_eq!(guard.pending_states_len(), 2);

    // Expired state st-1 is rejected at now = 1_060
    assert_eq!(
        guard.verify_callback_at("st-1", "sess-1", Some("https://idp-a.example.com"), 1_060),
        Err(OAuthMixUpError::UnknownState)
    );
    // After expiry, st-3 can be inserted
    guard
        .start_flow_at("st-3", "sess-3", "https://idp-a.example.com", 1_060, 60)
        .unwrap();
    assert_eq!(
        guard.verify_callback_at("st-3", "sess-3", Some("https://idp-a.example.com"), 1_100),
        Ok("https://idp-a.example.com".to_string())
    );
    assert_eq!(guard.prune_expired(1_120), 1);
    assert_eq!(guard.pending_states_len(), 0);
}
