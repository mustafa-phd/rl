use super::*;

fn parsed_webauthn_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse(include_str!("webauthn_totp.rs"))
        .expect("webauthn_totp.rs must parse cleanly")
}

fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

fn assert_recovery_capacity_and_monotonic_ttl() {
    let mut recovery = RecoveryService::try_with_capacity(2).unwrap();
    assert_eq!(
        recovery
            .issue_email_verify_at(1, "ev-zero", 1_000, 0)
            .unwrap_err(),
        RecoveryError::InvalidTtl
    );
    let ev1 = recovery
        .issue_email_verify_at(1, "ev-cap-1", 1_000, 60)
        .unwrap();
    let ev2 = recovery
        .issue_email_verify_at(2, "ev-cap-2", 1_000, 120)
        .unwrap();
    assert_eq!(recovery.active_email_verifies_len(), 2);
    assert_eq!(
        recovery
            .issue_email_verify_at(3, "ev-cap-3", 1_030, 60)
            .unwrap_err(),
        RecoveryError::CapacityExceeded
    );

    // Monotonic TTL expiry at t=1_060 and NTP clock-rollback non-revival at t=1_020.
    assert_eq!(
        recovery.complete_email_verify_at(ev1, 1_060),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    let ev_rollback = recovery
        .issue_email_verify_at(4, "ev-rb", 1_060, 10)
        .unwrap();
    // Completing ev2 at t=1_070 advances the monotonic watermark to 1_070 while ev_rollback
    // remains stored past its deadline (1_070); rolling the clock back to t=1_020 must not revive it.
    assert_eq!(recovery.complete_email_verify_at(ev2, 1_070), Ok(2));
    assert_eq!(
        recovery.complete_email_verify_at(ev_rollback, 1_020),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    assert!(recovery.prune_expired(1_070) <= 2);

    let pr1 = recovery
        .issue_password_reset_at(10, "pr-cap-1", 2_000, 60)
        .unwrap();
    let pr2 = recovery
        .issue_password_reset_at(20, "pr-cap-2", 2_000, 120)
        .unwrap();
    assert_eq!(recovery.active_password_resets_len(), 2);
    assert_eq!(
        recovery
            .issue_password_reset_at(30, "pr-cap-3", 2_010, 60)
            .unwrap_err(),
        RecoveryError::CapacityExceeded
    );
    assert_eq!(
        recovery.complete_password_reset_at(pr1, 2_060),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    assert_eq!(recovery.complete_password_reset_at(pr2, 2_060), Ok(2));
    assert_eq!(recovery.session_versions_len(), 1);
}

#[test]
fn recovery_service_consumes_once_supersedes_active_and_rejects_foreign_tokens() {
    assert_zeroize_on_drop::<ScopedToken<EmailVerifyScope>>();
    assert_zeroize_on_drop::<ScopedToken<PasswordResetScope>>();
    assert_zeroize_on_drop::<RecoveryService>();

    let ast = ex_guard_kit::ParsedSource::parse(include_str!("../modern_auth.rs"))
        .expect("modern_auth.rs must parse cleanly");
    ast.assert_non_exhaustive(
        "src/modern_auth.rs",
        &[
            "RecoveryError",
            "RememberMeError",
            "OAuthMixUpError",
            "TotpError",
            "WebAuthnError",
        ],
    )
    .expect("حارس #[non_exhaustive] على أخطاء modern_auth");
    ast.assert_newtype_private("src/modern_auth.rs", "TotpMaxSkew")
        .expect("حارس خصوصية الحقل الداخلي في TotpMaxSkew");

    let mut recovery = RecoveryService::try_new().unwrap();
    let mut other = RecoveryService::try_new().unwrap();
    assert_eq!(recovery.session_version(7), 1);

    // رفض معرّفات الرموز الفارغة أو المكوّنة من مسافات فقط
    assert_eq!(
        recovery.issue_email_verify(7, "").unwrap_err(),
        RecoveryError::EmptyTokenOrParameter
    );
    assert_eq!(
        recovery.issue_email_verify(7, "   ").unwrap_err(),
        RecoveryError::EmptyTokenOrParameter
    );
    assert_eq!(
        recovery.issue_password_reset(7, "").unwrap_err(),
        RecoveryError::EmptyTokenOrParameter
    );
    assert_eq!(
        recovery.issue_password_reset(7, "   ").unwrap_err(),
        RecoveryError::EmptyTokenOrParameter
    );

    let email_tok = recovery.issue_email_verify(7, "ev-1").unwrap();
    assert_eq!(email_tok.user_id(), 7);
    assert_eq!(email_tok.token_id(), "ev:7:ev-1");
    let tok_debug = format!("{email_tok:?}");
    assert!(tok_debug.contains("[REDACTED]"));
    assert!(!tok_debug.contains("ev-1"));
    // إعادة إصدار نفس المعرّف أثناء كونه نشطًا تُرفض بـ DuplicateRecoveryToken
    assert_eq!(
        recovery.issue_email_verify(7, "ev-1").unwrap_err(),
        RecoveryError::DuplicateRecoveryToken
    );
    assert_eq!(recovery.complete_email_verify(email_tok), Ok(7));
    assert_eq!(recovery.session_version(7), 1);

    // إعادة إصدار رمز تفعيل البريد المستهلَك تُرفض وقت الإصدار بـ TokenAlreadyConsumed
    assert_eq!(
        recovery.issue_email_verify(7, "ev-1").unwrap_err(),
        RecoveryError::TokenAlreadyConsumed
    );

    // إصدار رمز أحدث يُبطل الرمز النشط السابق لنفس المستخدم ونفس الغرض ويسجّله في used_tokens
    let old_reset = recovery.issue_password_reset(7, "pr-old").unwrap();
    assert_eq!(
        recovery.issue_password_reset(7, "pr-old").unwrap_err(),
        RecoveryError::DuplicateRecoveryToken
    );
    let old_ev = recovery.issue_email_verify(7, "ev-old").unwrap();
    let active_ev = recovery.issue_email_verify(7, "ev-active").unwrap();
    assert_eq!(
        recovery.complete_email_verify(old_ev),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    // إعادة إصدار رمز تفعيل البريد السابق المُبطَل تُرفض بـ TokenAlreadyConsumed
    assert_eq!(
        recovery.issue_email_verify(7, "ev-old").unwrap_err(),
        RecoveryError::TokenAlreadyConsumed
    );
    let reset_tok = recovery.issue_password_reset(7, "pr-1").unwrap();
    assert_eq!(
        recovery.complete_password_reset(old_reset),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    // إعادة إصدار المعرّف السابق المُبطَل تُرفض بـ TokenAlreadyConsumed
    assert_eq!(
        recovery.issue_password_reset(7, "pr-old").unwrap_err(),
        RecoveryError::TokenAlreadyConsumed
    );
    assert_eq!(recovery.complete_password_reset(reset_tok), Ok(2));
    assert_eq!(recovery.session_version(7), 2);
    assert_eq!(recovery.complete_email_verify(active_ev), Ok(7));

    assert_eq!(
        recovery.issue_password_reset(7, "pr-1").unwrap_err(),
        RecoveryError::TokenAlreadyConsumed
    );

    // رمز من نسخة خدمة أخرى يُرفض
    let foreign = other.issue_password_reset(7, "pr-foreign").unwrap();
    assert_eq!(
        recovery.complete_password_reset(foreign),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );

    assert_recovery_capacity_and_monotonic_ttl();
}

fn assert_webauthn_origin_flags_and_owner_checks(
    verifier: &mut WebAuthnVerifier,
    valid: &AssertionInput<'_>,
) {
    // 2. أصل مختلف + استهلاك التحدي عند الفشل
    verifier
        .issue_challenge("ch-2", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            origin: "https://evil.example.com",
            challenge: "ch-2",
            sign_count: 12,
            ..*valid
        }),
        Err(WebAuthnError::OriginMismatch)
    );
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            challenge: "ch-2",
            sign_count: 12,
            ..*valid
        }),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );

    // 3. rpIdHash مختلف
    verifier
        .issue_challenge("ch-3", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            rp_id_hash: [0xCD; 32],
            challenge: "ch-3",
            sign_count: 12,
            ..*valid
        }),
        Err(WebAuthnError::RpIdHashMismatch)
    );

    // 4. غياب FLAG_UP
    verifier
        .issue_challenge("ch-up", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            flags: FLAG_UV,
            challenge: "ch-up",
            sign_count: 12,
            ..*valid
        }),
        Err(WebAuthnError::UserPresenceMissing)
    );

    // 5. غياب UV عند اشتراطه على الخادم، وقبوله عند UserVerificationRequirement::Optional
    verifier
        .issue_challenge("ch-4", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            flags: FLAG_UP,
            challenge: "ch-4",
            sign_count: 12,
            ..*valid
        }),
        Err(WebAuthnError::UserVerificationRequired)
    );
    verifier
        .issue_challenge("ch-no-uv", 7, UserVerificationRequirement::Optional)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            flags: FLAG_UP,
            challenge: "ch-no-uv",
            sign_count: 12,
            ..*valid
        }),
        Ok(())
    );

    // 6. مفتاح غير معروف وربط عابر للحسابات
    verifier
        .issue_challenge("ch-unk", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            credential_id: "cred-missing",
            challenge: "ch-unk",
            sign_count: 13,
            ..*valid
        }),
        Err(WebAuthnError::UnknownCredential)
    );
    verifier
        .issue_challenge("ch-5", 99, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 99,
            challenge: "ch-5",
            sign_count: 13,
            ..*valid
        }),
        Err(WebAuthnError::CredentialOwnerMismatch)
    );
    verifier
        .issue_challenge("ch-user-mismatch", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            claimed_user_id: 99,
            challenge: "ch-user-mismatch",
            sign_count: 13,
            ..*valid
        }),
        Err(WebAuthnError::CredentialOwnerMismatch)
    );
}

fn assert_webauthn_clone_freezing_and_synced_passkeys(
    verifier: &mut WebAuthnVerifier,
    valid: &AssertionInput<'_>,
) {
    // 7. كشف استنساخ المفتاح العتادي وتجميده فورًا ضد المحاولات اللاحقة
    verifier
        .issue_challenge("ch-6", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            challenge: "ch-6",
            sign_count: 12,
            ..*valid
        }),
        Err(WebAuthnError::ClonedAuthenticatorSuspected {
            stored_count: 12,
            received_count: 12,
        })
    );
    assert_eq!(verifier.is_credential_frozen("cred-hw"), Some(true));
    verifier
        .issue_challenge("ch-frozen", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            challenge: "ch-frozen",
            sign_count: 99,
            ..*valid
        }),
        Err(WebAuthnError::CredentialFrozen)
    );

    // 8. قبول 0 -> 0 لأي مصادِق بلا عدّاد توقيع (DeviceBound أو Synced) وفق مواصفة W3C WebAuthn
    verifier
        .issue_challenge("ch-hw-zero", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            credential_id: "cred-hw-zero",
            challenge: "ch-hw-zero",
            sign_count: 0,
            ..*valid
        }),
        Ok(())
    );
    assert_eq!(verifier.is_credential_frozen("cred-hw-zero"), Some(false));
    assert_eq!(verifier.stored_sign_count("cred-hw-zero"), Some(0));
    verifier
        .issue_challenge("ch-sync", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            credential_id: "cred-sync",
            challenge: "ch-sync",
            sign_count: 0,
            ..*valid
        }),
        Ok(())
    );
    assert_eq!(verifier.is_credential_frozen("cred-sync"), Some(false));

    // 9. مفتاح Passkey متزامن بعدّاد مخزَّن غير صفري يرفض عدم تقدّم العدّاد ويجمّد المفتاح
    verifier
        .register_credential(
            "cred-sync-nonzero",
            StoredPasskey::new(7, 5, PasskeySyncMode::Synced),
        )
        .unwrap();
    verifier
        .issue_challenge(
            "ch-sync-nonzero-clone",
            7,
            UserVerificationRequirement::Required,
        )
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            credential_id: "cred-sync-nonzero",
            challenge: "ch-sync-nonzero-clone",
            sign_count: 5,
            ..*valid
        }),
        Err(WebAuthnError::ClonedAuthenticatorSuspected {
            stored_count: 5,
            received_count: 5,
        })
    );
    assert_eq!(
        verifier.is_credential_frozen("cred-sync-nonzero"),
        Some(true)
    );
    verifier
        .issue_challenge(
            "ch-sync-nonzero-frozen",
            7,
            UserVerificationRequirement::Required,
        )
        .unwrap();
    assert_eq!(
        verifier.verify_assertion(&AssertionInput {
            credential_id: "cred-sync-nonzero",
            challenge: "ch-sync-nonzero-frozen",
            sign_count: 6,
            ..*valid
        }),
        Err(WebAuthnError::CredentialFrozen)
    );
}

#[test]
fn webauthn_verifier_enforces_all_invariants_freezing_and_synced_passkeys() {
    super::tests_ast_guards::assert_modern_auth_constant_time_ast_guard_self_tests();

    let rp_hash = [0xAB; 32];
    let mut verifier = WebAuthnVerifier::new("https://auth.example.com", rp_hash);
    verifier
        .register_credential(
            "cred-hw",
            StoredPasskey::new(7, 10, PasskeySyncMode::DeviceBound),
        )
        .unwrap();
    verifier
        .register_credential(
            "cred-sync",
            StoredPasskey::new(7, 0, PasskeySyncMode::Synced),
        )
        .unwrap();
    verifier
        .register_credential(
            "cred-hw-zero",
            StoredPasskey::new(7, 0, PasskeySyncMode::DeviceBound),
        )
        .unwrap();

    assert_eq!(
        verifier.register_credential("", StoredPasskey::new(7, 0, PasskeySyncMode::DeviceBound)),
        Err(WebAuthnError::EmptyTokenOrParameter)
    );
    assert_eq!(
        verifier.register_credential(
            "   ",
            StoredPasskey::new(7, 0, PasskeySyncMode::DeviceBound)
        ),
        Err(WebAuthnError::EmptyTokenOrParameter)
    );
    assert_eq!(
        verifier.register_credential(
            "cred-hw",
            StoredPasskey::new(7, 0, PasskeySyncMode::DeviceBound)
        ),
        Err(WebAuthnError::DuplicateCredential)
    );
    assert_eq!(
        verifier.issue_challenge("   ", 7, UserVerificationRequirement::Required),
        Err(WebAuthnError::EmptyTokenOrParameter)
    );

    // 1. تأكيد صالح ثم رفض إعادة التحدي
    verifier
        .issue_challenge("ch-1", 7, UserVerificationRequirement::Required)
        .unwrap();
    let verifier_debug = format!("{verifier:?}");
    assert!(verifier_debug.contains("[REDACTED]"));
    assert!(!verifier_debug.contains("ch-1"));
    assert!(!verifier_debug.contains("171"));
    assert_eq!(
        verifier.issue_challenge("ch-1", 7, UserVerificationRequirement::Required),
        Err(WebAuthnError::DuplicateChallenge)
    );
    let valid = AssertionInput {
        claimed_user_id: 7,
        credential_id: "cred-hw",
        origin: "https://auth.example.com",
        rp_id_hash: rp_hash,
        challenge: "ch-1",
        flags: FLAG_UP | FLAG_UV,
        sign_count: 11,
    };
    let assertion_debug = format!("{valid:?}");
    assert!(assertion_debug.contains("[REDACTED]"));
    assert!(!assertion_debug.contains("ch-1"));
    assert!(!assertion_debug.contains("171"));
    assert_eq!(verifier.verify_assertion(&valid), Ok(()));
    assert_eq!(verifier.stored_sign_count("cred-hw"), Some(11));
    assert_eq!(
        verifier.verify_assertion(&valid),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );

    assert_webauthn_origin_flags_and_owner_checks(&mut verifier, &valid);
    assert_webauthn_clone_freezing_and_synced_passkeys(&mut verifier, &valid);

    let parsed = parsed_webauthn_source();
    super::tests_ast_guards::assert_verify_assertion_constant_time(&parsed)
        .expect("WebAuthnVerifier::verify_assertion must use constant-time rp_id_hash comparison");
}

#[test]
fn totp_replay_guard_rejects_same_older_and_out_of_window_steps() {
    let skew = TotpMaxSkew::DEFAULT;
    let mut guard = TotpReplayGuard::new();
    assert_eq!(guard.accept_step(7, 58_000_100, 58_000_100, skew), Ok(()));
    assert_eq!(
        guard.accept_step(7, u64::MAX, 58_000_100, skew),
        Err(TotpError::StepOutOfWindow {
            current_step: 58_000_100,
            max_skew: 1,
            received_step: u64::MAX,
        })
    );
    assert_eq!(guard.last_accepted_step(7), Some(58_000_100));
    assert_eq!(
        guard.accept_step(7, 58_000_100, 58_000_100, skew),
        Err(TotpError::ReplayDetected {
            last_accepted_step: 58_000_100,
            received_step: 58_000_100,
        })
    );
    assert_eq!(
        guard.accept_step(7, 58_000_099, 58_000_100, skew),
        Err(TotpError::ReplayDetected {
            last_accepted_step: 58_000_100,
            received_step: 58_000_099,
        })
    );
    assert_eq!(guard.accept_step(8, 58_000_100, 58_000_100, skew), Ok(()));
    assert_eq!(guard.accept_step(7, 58_000_101, 58_000_100, skew), Ok(()));
    assert_eq!(
        guard.accept_step(11, 58_000_098, 58_000_100, skew),
        Err(TotpError::StepOutOfWindow {
            current_step: 58_000_100,
            max_skew: 1,
            received_step: 58_000_098,
        })
    );
    assert_eq!(guard.last_accepted_step(11), None);

    // Run 0 and u64::MAX boundary checks on fresh instances so the monotonic watermark
    // does not conflict across unrelated timelines.
    let mut zero_guard = TotpReplayGuard::new();
    assert_eq!(zero_guard.accept_step(9, 0, 0, skew), Ok(()));
    assert_eq!(zero_guard.last_accepted_step(9), Some(0));

    let mut max_guard = TotpReplayGuard::new();
    assert_eq!(max_guard.accept_step(10, u64::MAX, u64::MAX, skew), Ok(()));
    assert_eq!(max_guard.last_accepted_step(10), Some(u64::MAX));

    assert_totp_capacity_prune_and_monotonic_rollback();
}

fn assert_totp_capacity_prune_and_monotonic_rollback() {
    let skew = TotpMaxSkew::DEFAULT;
    let mut bounded = TotpReplayGuard::try_with_capacity(2).unwrap();
    assert_eq!(bounded.accept_step(1, 100, 100, skew), Ok(()));
    assert_eq!(bounded.accept_step(2, 100, 100, skew), Ok(()));
    assert_eq!(bounded.len(), 2);
    assert_eq!(
        bounded.accept_step(3, 100, 100, skew),
        Err(TotpError::CapacityExceeded)
    );
    assert_eq!(bounded.last_accepted_step(3), None);

    // Monotonic clock rollback: current_step drops below watermark (100), so effective_step stays 100.
    assert_eq!(
        bounded.accept_step(1, 50, 50, skew),
        Err(TotpError::StepOutOfWindow {
            current_step: 100,
            max_skew: 1,
            received_step: 50,
        })
    );
    assert_eq!(
        bounded.accept_step(1, 100, 50, skew),
        Err(TotpError::ReplayDetected {
            last_accepted_step: 100,
            received_step: 100,
        })
    );

    // Pruning past the protocol skew bound (100 + MAX_TOTP_SKEW_STEPS + 1 = 111) reclaims expired entries.
    assert_eq!(bounded.prune_expired(105), 0);
    assert_eq!(bounded.prune_expired(111), 2);
    assert!(bounded.is_empty());
    assert_eq!(bounded.accept_step(3, 111, 111, skew), Ok(()));
    assert_eq!(bounded.last_accepted_step(3), Some(111));
}
