use super::*;

#[test]
fn webauthn_verifier_enforces_capacity_and_challenge_ttl() {
    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut verifier =
        WebAuthnVerifier::try_with_capacity("https://auth.example.com", rp_hash, 2, 1).unwrap();
    let cred_1_key = passkey_signer(0x41);
    let cred_2_key = passkey_signer(0x42);

    // Credential capacity cap (max_credentials = 1)
    verifier
        .register_credential(
            "cred-1",
            StoredPasskey::try_new(
                7,
                cred_1_key.verifying_key().to_bytes(),
                1,
                PasskeySyncState::DeviceBound,
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        verifier.register_credential(
            "cred-2",
            StoredPasskey::try_new(
                8,
                cred_2_key.verifying_key().to_bytes(),
                1,
                PasskeySyncState::DeviceBound
            )
            .unwrap(),
        ),
        Err(WebAuthnError::CapacityExceeded)
    );

    // Challenge capacity cap (max_pending_challenges = 2) and TTL expiration
    verifier
        .issue_challenge_at(
            "chal-1",
            7,
            UserVerificationRequirement::Required,
            1_000,
            60,
        )
        .unwrap();
    verifier
        .issue_challenge_at(
            "chal-2",
            7,
            UserVerificationRequirement::Required,
            1_000,
            120,
        )
        .unwrap();
    assert_eq!(
        verifier.issue_challenge_at(
            "chal-3",
            7,
            UserVerificationRequirement::Required,
            1_030,
            60
        ),
        Err(WebAuthnError::CapacityExceeded)
    );
    assert_eq!(verifier.pending_challenges_len(), 2);

    // Expired challenge is rejected at now = 1_060 and frees a slot for chal-3
    let expired_assertion = sign_assertion(
        &cred_1_key,
        7,
        "cred-1",
        "https://auth.example.com",
        rp_hash,
        "chal-1",
        FLAG_UP | FLAG_UV,
        2,
    );
    assert_eq!(
        verifier.verify_assertion_at(&expired_assertion.as_input(), 1_060),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );
    verifier
        .issue_challenge_at(
            "chal-3",
            7,
            UserVerificationRequirement::Required,
            1_060,
            60,
        )
        .unwrap();
    assert_eq!(verifier.pending_challenges_len(), 2);

    // Live challenge succeeds before expiry
    let live_assertion = sign_assertion(
        &cred_1_key,
        7,
        "cred-1",
        "https://auth.example.com",
        rp_hash,
        "chal-3",
        FLAG_UP | FLAG_UV,
        2,
    );
    verifier
        .verify_assertion_at(&live_assertion.as_input(), 1_119)
        .unwrap();
    assert_eq!(verifier.prune_expired_challenges(1_120), 1);
    assert_eq!(verifier.pending_challenges_len(), 0);
}

#[test]
fn webauthn_verifier_validates_expected_origin_and_matches_canonical_equivalents() {
    let rp_hash = compute_rp_id_hash("auth.example.com");

    // ترفض try_new و try_with_capacity الأصول المشوّهة فورًا عند التهيئة
    for bad_origin in [
        "",
        "   ",
        "null",
        "javascript:alert(1)",
        "auth.example.com",
        "https://auth.example.com/path",
        "https://user@auth.example.com",
        "https://auth.example.com\r\nX-Evil: 1",
        "https://auth.example.com:0443",
    ] {
        assert_eq!(
            WebAuthnVerifier::try_new(bad_origin, rp_hash).unwrap_err(),
            WebAuthnError::InvalidOrigin,
            "expected try_new to reject malformed origin: {bad_origin:?}"
        );
    }

    // تقبل verify_assertion_at الأصول المكافئة قياسيًا (حالة أحرف DNS أو المنفذ الافتراضي :443)
    let (mut verifier, rp_hash, hw_key, _, _) = make_verifier();
    verifier
        .issue_challenge("ch-canon-1", 7, UserVerificationRequirement::Required)
        .unwrap();
    let canonical_equiv = sign_assertion(
        &hw_key,
        7,
        "cred-hw-1",
        "HTTPS://AUTH.EXAMPLE.COM:443",
        rp_hash,
        "ch-canon-1",
        FLAG_UP | FLAG_UV,
        11,
    );
    assert_eq!(
        verifier.verify_assertion_at(&canonical_equiv.as_input(), 100),
        Ok(())
    );
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(11));

    // وترفض الأصول غير المطابقة (منفذ مختلف أو مخطط مختلف أو مسار أو مضيف مختلف)
    for (ch, mismatched) in [
        ("ch-bad-1", "http://auth.example.com"),
        ("ch-bad-2", "https://auth.example.com:8443"),
        ("ch-bad-3", "https://auth.example.com/login"),
        ("ch-bad-4", "https://evil.example.com"),
    ] {
        verifier
            .issue_challenge(ch, 7, UserVerificationRequirement::Required)
            .unwrap();
        let bad = sign_assertion(
            &hw_key,
            7,
            "cred-hw-1",
            mismatched,
            rp_hash,
            ch,
            FLAG_UP | FLAG_UV,
            12,
        );
        assert_eq!(
            verifier.verify_assertion_at(&bad.as_input(), 100),
            Err(WebAuthnError::OriginMismatch),
            "expected OriginMismatch for {mismatched:?}"
        );
    }
}

#[test]
fn webauthn_verifier_enforces_cross_origin_and_secure_context_origins() {
    let rp_hash = compute_rp_id_hash("auth.example.com");

    // Non-loopback http:// origins must be rejected as insecure contexts.
    for insecure_origin in [
        "http://auth.example.com",
        "http://auth.example.com:8080",
        "http://localhost.evil.com",
        "http://192.168.1.10:8080",
        "http://[2001:db8::1]:8080",
    ] {
        assert_eq!(
            WebAuthnVerifier::try_new(insecure_origin, rp_hash).unwrap_err(),
            WebAuthnError::InvalidOrigin,
            "expected non-loopback http origin to be rejected: {insecure_origin:?}"
        );
    }

    // Loopback http:// origins (localhost, *.localhost, [::1]) are Secure Contexts.
    for loopback_origin in [
        "http://localhost",
        "http://localhost:3000",
        "http://app.localhost:8080",
        "http://[::1]",
        "http://[::1]:8080",
    ] {
        assert!(
            WebAuthnVerifier::try_new(loopback_origin, rp_hash).is_ok(),
            "expected loopback http origin to be accepted: {loopback_origin:?}"
        );
    }

    // crossOrigin: true must be rejected before credential lookup; crossOrigin: false accepted;
    // non-boolean crossOrigin rejected as MalformedClientData.
    let (mut verifier, rp_hash, hw_key, _, _) = make_verifier();

    let sign_with_client_data = |challenge: &'static str, sign_count: u32, raw_json: String| {
        let authenticator_data =
            build_authenticator_data(&rp_hash, FLAG_UP | FLAG_UV, sign_count).to_vec();
        let client_data_json = raw_json.into_bytes();
        let client_data_hash: [u8; 32] = Sha256::digest(&client_data_json).into();
        let mut signed_msg = Vec::with_capacity(authenticator_data.len() + 32);
        signed_msg.extend_from_slice(&authenticator_data);
        signed_msg.extend_from_slice(&client_data_hash);
        let signature = hw_key.sign(&signed_msg).to_bytes();
        SignedAssertion {
            claimed_user_id: 7,
            credential_id: "cred-hw-1",
            origin: "https://auth.example.com",
            rp_id_hash: rp_hash,
            challenge,
            flags: FLAG_UP | FLAG_UV,
            sign_count,
            authenticator_data,
            client_data_json,
            signature,
        }
    };

    verifier
        .issue_challenge("ch-xorigin-true", 7, UserVerificationRequirement::Required)
        .unwrap();
    let cross_origin_true = sign_with_client_data(
        "ch-xorigin-true",
        11,
        r#"{"type":"webauthn.get","challenge":"ch-xorigin-true","origin":"https://auth.example.com","crossOrigin":true}"#.to_string(),
    );
    assert_eq!(
        verifier.verify_assertion_at(&cross_origin_true.as_input(), 100),
        Err(WebAuthnError::CrossOriginNotAllowed)
    );
    // signCount must remain untouched after CrossOriginNotAllowed
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(10));

    verifier
        .issue_challenge("ch-xorigin-bad", 7, UserVerificationRequirement::Required)
        .unwrap();
    let cross_origin_malformed = sign_with_client_data(
        "ch-xorigin-bad",
        11,
        r#"{"type":"webauthn.get","challenge":"ch-xorigin-bad","origin":"https://auth.example.com","crossOrigin":"true"}"#.to_string(),
    );
    assert_eq!(
        verifier.verify_assertion_at(&cross_origin_malformed.as_input(), 100),
        Err(WebAuthnError::MalformedClientData)
    );

    verifier
        .issue_challenge("ch-xorigin-false", 7, UserVerificationRequirement::Required)
        .unwrap();
    let cross_origin_false = sign_with_client_data(
        "ch-xorigin-false",
        11,
        r#"{"type":"webauthn.get","challenge":"ch-xorigin-false","origin":"https://auth.example.com","crossOrigin":false}"#.to_string(),
    );
    assert_eq!(
        verifier.verify_assertion_at(&cross_origin_false.as_input(), 100),
        Ok(())
    );
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(11));
}

#[test]
fn webauthn_handles_escaped_client_data_json_and_oversized_authenticator_data_fallback() {
    let (mut verifier, rp_hash, hw_key, _, _) = make_verifier();

    // 1. Escaped JSON strings in clientDataJSON (Cow::Owned fallback path)
    verifier
        .issue_challenge_at(
            "ch-escaped",
            7,
            UserVerificationRequirement::Required,
            100,
            300,
        )
        .unwrap();
    let auth_data_1 = build_authenticator_data(&rp_hash, FLAG_UP | FLAG_UV, 11);
    let escaped_client_data =
        br#"{"type":"webauthn.\u0067et","challenge":"ch-escaped","origin":"https:\/\/auth.example.com"}"#;
    let hash_1: [u8; 32] = Sha256::digest(escaped_client_data).into();
    let mut msg_1 = Vec::with_capacity(auth_data_1.len() + 32);
    msg_1.extend_from_slice(&auth_data_1);
    msg_1.extend_from_slice(&hash_1);
    let sig_1 = hw_key.sign(&msg_1).to_bytes();

    assert_eq!(
        verifier.verify_assertion_at(
            &AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-escaped",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 11,
                authenticator_data: &auth_data_1,
                client_data_json: escaped_client_data,
                signature: &sig_1,
            },
            105,
        ),
        Ok(())
    );
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(11));

    // 2. Oversized authenticatorData (> 224 bytes, so authenticatorData || SHA-256 exceeds 256-byte stack buffer)
    verifier
        .issue_challenge_at(
            "ch-oversized",
            7,
            UserVerificationRequirement::Required,
            100,
            300,
        )
        .unwrap();
    let mut oversized_auth_data =
        build_authenticator_data(&rp_hash, FLAG_UP | FLAG_UV, 12).to_vec();
    oversized_auth_data.extend_from_slice(&[0xABu8; 256]);
    assert!(oversized_auth_data.len() + 32 > 256);
    let client_data_2 =
        br#"{"type":"webauthn.get","challenge":"ch-oversized","origin":"https://auth.example.com"}"#;
    let hash_2: [u8; 32] = Sha256::digest(client_data_2).into();
    let mut msg_2 = Vec::with_capacity(oversized_auth_data.len() + 32);
    msg_2.extend_from_slice(&oversized_auth_data);
    msg_2.extend_from_slice(&hash_2);
    let sig_2 = hw_key.sign(&msg_2).to_bytes();

    assert_eq!(
        verifier.verify_assertion_at(
            &AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-hw-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-oversized",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 12,
                authenticator_data: &oversized_auth_data,
                client_data_json: client_data_2,
                signature: &sig_2,
            },
            106,
        ),
        Ok(())
    );
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(12));
}

#[test]
fn webauthn_rejects_oversized_payloads_and_consumes_pending_challenge() {
    use level_06_web_security::modern_auth::{
        MAX_AUTHENTICATOR_DATA_BYTES, MAX_CLIENT_DATA_JSON_BYTES,
    };

    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut verifier = WebAuthnVerifier::try_new("https://auth.example.com", rp_hash).unwrap();
    let auth_data = build_authenticator_data(&rp_hash, FLAG_UP | FLAG_UV, 1);
    let dummy_sig = [0u8; 64];

    // 1. Oversized clientDataJSON is rejected before JSON parsing AND consumes the challenge
    verifier
        .issue_challenge_at(
            "ch-big-cdj",
            7,
            UserVerificationRequirement::Required,
            100,
            300,
        )
        .unwrap();
    let big_client_data = vec![b' '; MAX_CLIENT_DATA_JSON_BYTES + 1];
    assert_eq!(
        verifier.verify_assertion_at(
            &AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-big-cdj",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 1,
                authenticator_data: &auth_data,
                client_data_json: &big_client_data,
                signature: &dummy_sig,
            },
            101,
        ),
        Err(WebAuthnError::MalformedClientData)
    );
    assert_eq!(verifier.pending_challenges_len(), 0);
    assert_eq!(
        verifier.verify_assertion_at(
            &AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-big-cdj",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 1,
                authenticator_data: &auth_data,
                client_data_json: b"{}",
                signature: &dummy_sig,
            },
            101,
        ),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );

    // 2. Oversized authenticatorData is rejected before heap allocation AND consumes the challenge
    verifier
        .issue_challenge_at(
            "ch-big-ad",
            7,
            UserVerificationRequirement::Required,
            100,
            300,
        )
        .unwrap();
    let big_auth_data = vec![0u8; MAX_AUTHENTICATOR_DATA_BYTES + 1];
    let ok_client_data =
        br#"{"type":"webauthn.get","challenge":"ch-big-ad","origin":"https://auth.example.com"}"#;
    assert_eq!(
        verifier.verify_assertion_at(
            &AssertionInput {
                claimed_user_id: 7,
                credential_id: "cred-1",
                origin: "https://auth.example.com",
                rp_id_hash: rp_hash,
                challenge: "ch-big-ad",
                flags: FLAG_UP | FLAG_UV,
                sign_count: 1,
                authenticator_data: &big_auth_data,
                client_data_json: ok_client_data,
                signature: &dummy_sig,
            },
            102,
        ),
        Err(WebAuthnError::MalformedAuthenticatorData)
    );
    assert_eq!(verifier.pending_challenges_len(), 0);
}
