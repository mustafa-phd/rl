use super::*;

fn parsed_webauthn_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse(include_str!("webauthn_totp.rs"))
        .expect("webauthn_totp.rs must parse cleanly")
}

fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

// RFC 8032 §7.1 Test Vector 1 canonical Ed25519 public key.
const VALID_ED25519_PK: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

// Identity point (order 1, weak Ed25519 public key rejected by CanonicalEd25519Key).
const WEAK_ED25519_IDENTITY_PK: [u8; 32] = [
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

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
            StoredPasskey::try_new(7, VALID_ED25519_PK, 5, PasskeySyncState::Synced).unwrap(),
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

fn assert_webauthn_hardening_bounds_origin_and_ttl(rp_hash: [u8; 32]) {
    // 1) HttpOrigin validation: reject insecure/malformed origins, accept https & localhost/loopback.
    for bad_origin in [
        "",
        "http://auth.example.com",
        "javascript:alert(1)",
        "https://auth.example.com/path",
        "https://user:pass@auth.example.com",
    ] {
        assert_eq!(
            WebAuthnVerifier::try_new(bad_origin, rp_hash).unwrap_err(),
            WebAuthnError::InvalidOrigin,
            "origin {bad_origin:?} must be rejected"
        );
    }
    let local_verifier = WebAuthnVerifier::try_new("http://localhost:3000", rp_hash).unwrap();
    assert_eq!(
        local_verifier.expected_origin(),
        authority_primitives::ValidatedAuthority::<authority_primitives::HttpOrigin>::parse_origin(
            "http://localhost:3000"
        )
        .unwrap()
    );

    // 2) CanonicalEd25519Key validation in StoredPasskey::try_new.
    assert_eq!(
        StoredPasskey::try_new(7, [0u8; 32], 0, PasskeySyncState::DeviceBound),
        Err(WebAuthnError::InvalidPublicKey)
    );
    assert_eq!(
        StoredPasskey::try_new(
            7,
            WEAK_ED25519_IDENTITY_PK,
            0,
            PasskeySyncState::DeviceBound
        ),
        Err(WebAuthnError::InvalidPublicKey)
    );

    // 3) Bounded capacity, TTL expiry, and monotonic clock rollback protection.
    let mut bounded =
        WebAuthnVerifier::try_with_capacity("https://auth.example.com", rp_hash, 2, 1).unwrap();
    bounded
        .register_credential(
            "cred-cap-1",
            StoredPasskey::try_new(7, VALID_ED25519_PK, 0, PasskeySyncState::DeviceBound).unwrap(),
        )
        .unwrap();
    assert_eq!(bounded.credentials_len(), 1);
    assert_eq!(
        bounded.register_credential(
            "cred-cap-2",
            StoredPasskey::try_new(7, VALID_ED25519_PK, 0, PasskeySyncState::DeviceBound).unwrap(),
        ),
        Err(WebAuthnError::CapacityExceeded)
    );

    assert_eq!(
        bounded.issue_challenge_at(
            "ch-zero-ttl",
            7,
            UserVerificationRequirement::Required,
            1_000,
            0
        ),
        Err(WebAuthnError::InvalidTtl)
    );
    assert_eq!(
        bounded.issue_challenge_at(
            "ch-overflow-ttl",
            7,
            UserVerificationRequirement::Required,
            u64::MAX,
            60,
        ),
        Err(WebAuthnError::InvalidTtl)
    );
    bounded
        .issue_challenge_at(
            "ch-ttl-1",
            7,
            UserVerificationRequirement::Required,
            1_000,
            60,
        )
        .unwrap();
    bounded
        .issue_challenge_at(
            "ch-ttl-2",
            7,
            UserVerificationRequirement::Required,
            1_000,
            120,
        )
        .unwrap();
    assert_eq!(bounded.pending_challenges_len(), 2);
    assert_eq!(
        bounded.issue_challenge_at(
            "ch-ttl-3",
            7,
            UserVerificationRequirement::Required,
            1_030,
            60
        ),
        Err(WebAuthnError::CapacityExceeded)
    );

    let assertion_for = |ch: &'static str| AssertionInput {
        claimed_user_id: 7,
        credential_id: "cred-cap-1",
        origin: "https://auth.example.com",
        rp_id_hash: rp_hash,
        challenge: ch,
        flags: FLAG_UP | FLAG_UV,
        sign_count: 0,
    };
    // Expired at t=1_060; verify_assertion_at on ch-ttl-2 at t=1_070 advances watermark to 1_070.
    assert_eq!(
        bounded.verify_assertion_at(&assertion_for("ch-ttl-1"), 1_060),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );
    assert_eq!(
        bounded.verify_assertion_at(&assertion_for("ch-ttl-2"), 1_070),
        Ok(())
    );
    assert_eq!(bounded.watermark(), Some(1_070));
    // Clock rollback to t=1_020 must NOT revive ch-ttl-1 (expired at 1_060).
    assert_eq!(
        bounded.verify_assertion_at(&assertion_for("ch-ttl-1"), 1_020),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );
    assert!(bounded.prune_expired_challenges(1_070) <= 1);
}

#[test]
fn webauthn_verifier_enforces_all_invariants_freezing_and_synced_passkeys() {
    assert_zeroize_on_drop::<StoredPasskey>();
    assert_zeroize_on_drop::<WebAuthnVerifier>();
    super::tests_ast_guards::assert_modern_auth_constant_time_ast_guard_self_tests();

    let parsed = parsed_webauthn_source();
    assert!(
        parsed.struct_all_fields_private(
            "StoredPasskey",
            &[
                "owner_user_id",
                "public_key",
                "last_sign_count",
                "sync_state",
                "status",
            ]
        ),
        "StoredPasskey fields must remain private"
    );

    let rp_hash = [0xAB; 32];
    let mut verifier = WebAuthnVerifier::try_new("https://auth.example.com", rp_hash).unwrap();
    assert_eq!(
        verifier.expected_origin(),
        authority_primitives::ValidatedAuthority::<authority_primitives::HttpOrigin>::parse_origin(
            "https://auth.example.com"
        )
        .unwrap()
    );
    verifier
        .register_credential(
            "cred-hw",
            StoredPasskey::try_new(7, VALID_ED25519_PK, 10, PasskeySyncState::DeviceBound).unwrap(),
        )
        .unwrap();
    verifier
        .register_credential(
            "cred-sync",
            StoredPasskey::try_new(7, VALID_ED25519_PK, 0, PasskeySyncState::Synced).unwrap(),
        )
        .unwrap();
    verifier
        .register_credential(
            "cred-hw-zero",
            StoredPasskey::try_new(7, VALID_ED25519_PK, 0, PasskeySyncState::DeviceBound).unwrap(),
        )
        .unwrap();

    assert_eq!(
        verifier.register_credential(
            "",
            StoredPasskey::try_new(7, VALID_ED25519_PK, 0, PasskeySyncState::DeviceBound).unwrap()
        ),
        Err(WebAuthnError::EmptyTokenOrParameter)
    );
    assert_eq!(
        verifier.register_credential(
            "   ",
            StoredPasskey::try_new(7, VALID_ED25519_PK, 0, PasskeySyncState::DeviceBound).unwrap()
        ),
        Err(WebAuthnError::EmptyTokenOrParameter)
    );
    assert_eq!(
        verifier.register_credential(
            "cred-hw",
            StoredPasskey::try_new(7, VALID_ED25519_PK, 0, PasskeySyncState::DeviceBound).unwrap()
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
    assert_webauthn_hardening_bounds_origin_and_ttl(rp_hash);

    super::tests_ast_guards::assert_verify_assertion_constant_time(&parsed)
        .expect("WebAuthnVerifier::verify_assertion must use constant-time rp_id_hash comparison");
}
