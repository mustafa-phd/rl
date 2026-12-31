use super::*;

#[test]
fn webauthn_accepts_valid_assertion_and_rejects_challenge_replay() {
    let (mut verifier, rp_hash, hw_key, _, _) = make_verifier();
    verifier
        .issue_challenge("ch-100", 7, UserVerificationRequirement::Required)
        .unwrap();

    let signed = sign_assertion(
        &hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-100",
        FLAG_UP | FLAG_UV,
        11,
    );
    assert_eq!(verifier.verify_assertion(&signed.as_input()), Ok(()));
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(11));

    // إعادة استخدام نفس التحدّي تُرفض فورًا
    assert_eq!(
        verifier.verify_assertion(&signed.as_input()),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );
}

#[test]
fn webauthn_rejects_empty_and_duplicate_credentials_and_challenges() {
    let (mut verifier, _, hw_key, _, _) = make_verifier();
    let key = StoredPasskey::try_new(
        7,
        hw_key.verifying_key().to_bytes(),
        0,
        PasskeySyncState::DeviceBound,
    )
    .unwrap();
    assert_eq!(key.owner_user_id(), 7);
    assert_eq!(key.public_key(), &hw_key.verifying_key().to_bytes());
    assert_eq!(key.last_sign_count(), 0);
    assert!(!key.is_synced_passkey());
    assert!(!key.is_frozen());
    let empty_id_key = StoredPasskey::try_new(
        7,
        hw_key.verifying_key().to_bytes(),
        0,
        PasskeySyncState::DeviceBound,
    )
    .unwrap();
    assert_eq!(
        verifier.register_credential("   ", empty_id_key),
        Err(WebAuthnError::EmptyTokenOrParameter)
    );
    assert_eq!(
        verifier.register_credential("cred-hw-1", key),
        Err(WebAuthnError::DuplicateCredential)
    );

    // رفض مفتاح عام ضعيف الرتبة ([0u8; 32]) أو نقطة غير صالحة على منحنى Ed25519 عند البناء نفسه
    assert_eq!(
        StoredPasskey::try_new(7, [0u8; 32], 0, PasskeySyncState::DeviceBound),
        Err(WebAuthnError::InvalidPublicKey)
    );
    // 0xED..0xFF: قيمة y >= p غير صالحة كـ compressed Edwards point
    assert_eq!(
        StoredPasskey::try_new(7, [0xFF; 32], 0, PasskeySyncState::DeviceBound),
        Err(WebAuthnError::InvalidPublicKey)
    );

    assert_eq!(
        verifier.issue_challenge("", 7, UserVerificationRequirement::Required),
        Err(WebAuthnError::EmptyTokenOrParameter)
    );
    verifier
        .issue_challenge("ch-dup", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(
        verifier.issue_challenge("ch-dup", 7, UserVerificationRequirement::Required),
        Err(WebAuthnError::DuplicateChallenge)
    );
}

#[test]
fn webauthn_rejects_forged_signature_swapped_key_and_tampered_payloads() {
    let (mut verifier, rp_hash, hw_key, _, _) = make_verifier();
    let attacker_key = passkey_signer(0xEE);

    // 1. توقيع مزوّر (قلب بت واحد) يرفض بـ InvalidSignature ويحرق التحدّي دون تجميد المفتاح
    verifier
        .issue_challenge("ch-forged", 7, UserVerificationRequirement::Required)
        .unwrap();
    let mut forged = sign_assertion(
        &hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-forged",
        FLAG_UP | FLAG_UV,
        10, // حتى لو كان sign_count قديمًا، التوقيع المزوّر يجب ألا يجمّد المفتاح
    );
    forged.signature[0] ^= 0x01;
    assert_eq!(
        verifier.verify_assertion(&forged.as_input()),
        Err(WebAuthnError::InvalidSignature)
    );
    assert_eq!(verifier.is_credential_frozen("cred-hw-1"), Some(false));
    assert_eq!(
        verifier.verify_assertion(&forged.as_input()),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );

    // 2. مفتاح توقيع مختلف (Swapped Key) يُرفض بـ InvalidSignature
    verifier
        .issue_challenge("ch-swapped", 7, UserVerificationRequirement::Required)
        .unwrap();
    let swapped = sign_assertion(
        &attacker_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-swapped",
        FLAG_UP | FLAG_UV,
        11,
    );
    assert_eq!(
        verifier.verify_assertion(&swapped.as_input()),
        Err(WebAuthnError::InvalidSignature)
    );

    // 3. تلاعب ببايتات authenticatorData (إلحاق بايت امتداد بعد التوقيع) يُرفض بـ InvalidSignature
    verifier
        .issue_challenge("ch-tamper-ad", 7, UserVerificationRequirement::Required)
        .unwrap();
    let mut tampered_ad = sign_assertion(
        &hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-tamper-ad",
        FLAG_UP | FLAG_UV,
        11,
    );
    tampered_ad.authenticator_data.push(0x00);
    assert_eq!(
        verifier.verify_assertion(&tampered_ad.as_input()),
        Err(WebAuthnError::InvalidSignature)
    );

    // 4. تلاعب ببايتات clientDataJSON (إضافة مسافة بعد التوقيع) يُرفض بـ InvalidSignature
    verifier
        .issue_challenge("ch-tamper-cd", 7, UserVerificationRequirement::Required)
        .unwrap();
    let mut tampered_cd = sign_assertion(
        &hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-tamper-cd",
        FLAG_UP | FLAG_UV,
        11,
    );
    tampered_cd.client_data_json.push(b' ');
    assert_eq!(
        verifier.verify_assertion(&tampered_cd.as_input()),
        Err(WebAuthnError::InvalidSignature)
    );
}

fn assert_origin_and_rpid_rejection_consumes_challenge(
    verifier: &mut WebAuthnVerifier,
    rp_hash: [u8; 32],
    hw_key: &SigningKey,
) {
    // أصل مختلف (موقع تصيّد) + استهلاك التحدّي رغم الفشل
    verifier
        .issue_challenge("ch-origin", 7, UserVerificationRequirement::Required)
        .unwrap();
    let bad_origin = sign_assertion(
        hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com.evil.test",
        rp_hash,
        "ch-origin",
        FLAG_UP | FLAG_UV,
        11,
    );
    assert_eq!(
        verifier.verify_assertion(&bad_origin.as_input()),
        Err(WebAuthnError::OriginMismatch)
    );
    let replay_origin = sign_assertion(
        hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-origin",
        FLAG_UP | FLAG_UV,
        11,
    );
    assert_eq!(
        verifier.verify_assertion(&replay_origin.as_input()),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );

    // تجزئة rpIdHash غير مطابقة + استهلاك التحدّي رغم الفشل
    verifier
        .issue_challenge("ch-rpid", 7, UserVerificationRequirement::Required)
        .unwrap();
    let bad_rpid = sign_assertion(
        hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        compute_rp_id_hash("evil.example.com"),
        "ch-rpid",
        FLAG_UP | FLAG_UV,
        11,
    );
    assert_eq!(
        verifier.verify_assertion(&bad_rpid.as_input()),
        Err(WebAuthnError::RpIdHashMismatch)
    );
    let replay_rpid = sign_assertion(
        hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-rpid",
        FLAG_UP | FLAG_UV,
        11,
    );
    assert_eq!(
        verifier.verify_assertion(&replay_rpid.as_input()),
        Err(WebAuthnError::UnknownOrReplayedChallenge)
    );
}

fn assert_flags_and_owner_rejection(
    verifier: &mut WebAuthnVerifier,
    rp_hash: [u8; 32],
    hw_key: &SigningKey,
) {
    // غياب UP
    verifier
        .issue_challenge("ch-up", 7, UserVerificationRequirement::Required)
        .unwrap();
    let no_up = sign_assertion(
        hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-up",
        FLAG_UV,
        11,
    );
    assert_eq!(
        verifier.verify_assertion(&no_up.as_input()),
        Err(WebAuthnError::UserPresenceMissing)
    );

    // غياب UV عند اشتراطه على الخادم
    verifier
        .issue_challenge("ch-uv", 7, UserVerificationRequirement::Required)
        .unwrap();
    let no_uv = sign_assertion(
        hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-uv",
        FLAG_UP,
        11,
    );
    assert_eq!(
        verifier.verify_assertion(&no_uv.as_input()),
        Err(WebAuthnError::UserVerificationRequired)
    );

    // السماح بغياب UV فقط عندما تحدّد سياسة الخادم require_uv = false
    verifier
        .issue_challenge("ch-no-uv", 7, UserVerificationRequirement::Optional)
        .unwrap();
    let uv_optional = sign_assertion(
        hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-no-uv",
        FLAG_UP,
        11,
    );
    assert_eq!(verifier.verify_assertion(&uv_optional.as_input()), Ok(()));
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(11));

    // مفتاح غير مسجّل
    verifier
        .issue_challenge("ch-unknown", 7, UserVerificationRequirement::Required)
        .unwrap();
    let unknown_cred = sign_assertion(
        hw_key,
        7,
        "cred-does-not-exist",
        "https://auth.example.com",
        rp_hash,
        "ch-unknown",
        FLAG_UP | FLAG_UV,
        12,
    );
    assert_eq!(
        verifier.verify_assertion(&unknown_cred.as_input()),
        Err(WebAuthnError::UnknownCredential)
    );

    // ربط مفتاح بحساب مختلف (Cross-Account Binding)
    verifier
        .issue_challenge("ch-owner", 99, UserVerificationRequirement::Required)
        .unwrap();
    let wrong_owner = sign_assertion(
        hw_key,
        99,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-owner",
        FLAG_UP | FLAG_UV,
        12,
    );
    assert_eq!(
        verifier.verify_assertion(&wrong_owner.as_input()),
        Err(WebAuthnError::CredentialOwnerMismatch)
    );

    // عدم تطابق claimed_user_id مع expected_user_id المرتبط بالتحدّي
    verifier
        .issue_challenge("ch-user-bind", 7, UserVerificationRequirement::Required)
        .unwrap();
    let wrong_claimed = sign_assertion(
        hw_key,
        99,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-user-bind",
        FLAG_UP | FLAG_UV,
        12,
    );
    assert_eq!(
        verifier.verify_assertion(&wrong_claimed.as_input()),
        Err(WebAuthnError::CredentialOwnerMismatch)
    );
}

#[test]
fn webauthn_rejects_origin_rpid_flags_owner_unknown_and_consumes_failed_challenges() {
    let (mut verifier, rp_hash, hw_key, _, _) = make_verifier();
    assert_origin_and_rpid_rejection_consumes_challenge(&mut verifier, rp_hash, &hw_key);
    assert_flags_and_owner_rejection(&mut verifier, rp_hash, &hw_key);
}

#[test]
fn webauthn_freezes_cloned_credential_and_allows_device_bound_zero_counter() {
    let (mut verifier, rp_hash, hw_key, _, hw_zero_key) = make_verifier();

    // كشف استنساخ المفتاح العتادي (signCount غير صفري ثابت أو متراجع بتوقيع صالح) يجمّد المفتاح فورًا
    verifier
        .issue_challenge("ch-clone", 7, UserVerificationRequirement::Required)
        .unwrap();
    let cloned = sign_assertion(
        &hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-clone",
        FLAG_UP | FLAG_UV,
        10,
    );
    assert_eq!(
        verifier.verify_assertion(&cloned.as_input()),
        Err(WebAuthnError::ClonedAuthenticatorSuspected {
            stored_count: 10,
            received_count: 10,
        })
    );
    assert_eq!(verifier.is_credential_frozen("cred-hw-1"), Some(true));

    // أي محاولة لاحقة بالمفتاح المجمَّد تُرفض فورًا حتى مع sign_count أعلى
    verifier
        .issue_challenge("ch-after-freeze", 7, UserVerificationRequirement::Required)
        .unwrap();
    let after_freeze = sign_assertion(
        &hw_key,
        7,
        "cred-hw-1",
        "https://auth.example.com",
        rp_hash,
        "ch-after-freeze",
        FLAG_UP | FLAG_UV,
        25,
    );
    assert_eq!(
        verifier.verify_assertion(&after_freeze.as_input()),
        Err(WebAuthnError::CredentialFrozen)
    );
    assert_eq!(verifier.stored_sign_count("cred-hw-1"), Some(10));

    // وفق مواصفة W3C WebAuthn (§7.2 خطوة 21): مفتاح DeviceBound بلا عدّاد توقيع يرسل 0 -> 0 يُقبل ولا يُجمَّد
    verifier
        .issue_challenge("ch-hw-zero", 7, UserVerificationRequirement::Required)
        .unwrap();
    let hw_zero = sign_assertion(
        &hw_zero_key,
        7,
        "cred-hw-zero",
        "https://auth.example.com",
        rp_hash,
        "ch-hw-zero",
        FLAG_UP | FLAG_UV,
        0,
    );
    assert!(verifier.verify_assertion(&hw_zero.as_input()).is_ok());
    assert_eq!(verifier.is_credential_frozen("cred-hw-zero"), Some(false));
    assert_eq!(verifier.stored_sign_count("cred-hw-zero"), Some(0));

    // وتأكيد ثانٍ بـ 0 -> 0 للمفتاح نفسه يستمر في العمل دون تجميد المستخدم الشرعي
    verifier
        .issue_challenge("ch-hw-zero-2", 7, UserVerificationRequirement::Required)
        .unwrap();
    let hw_zero_2 = sign_assertion(
        &hw_zero_key,
        7,
        "cred-hw-zero",
        "https://auth.example.com",
        rp_hash,
        "ch-hw-zero-2",
        FLAG_UP | FLAG_UV,
        0,
    );
    assert!(verifier.verify_assertion(&hw_zero_2.as_input()).is_ok());
    assert_eq!(verifier.is_credential_frozen("cred-hw-zero"), Some(false));
    assert_eq!(verifier.stored_sign_count("cred-hw-zero"), Some(0));
}

#[test]
fn webauthn_supports_synced_passkey_zero_sign_count() {
    let (mut verifier, rp_hash, _, synced_key, _) = make_verifier();
    verifier
        .issue_challenge("ch-sync-1", 7, UserVerificationRequirement::Required)
        .unwrap();
    verifier
        .issue_challenge("ch-sync-2", 7, UserVerificationRequirement::Required)
        .unwrap();

    let first = sign_assertion(
        &synced_key,
        7,
        "cred-synced-1",
        "https://auth.example.com",
        rp_hash,
        "ch-sync-1",
        FLAG_UP | FLAG_UV,
        0,
    );
    assert_eq!(verifier.verify_assertion(&first.as_input()), Ok(()));

    let second = sign_assertion(
        &synced_key,
        7,
        "cred-synced-1",
        "https://auth.example.com",
        rp_hash,
        "ch-sync-2",
        FLAG_UP | FLAG_UV,
        0,
    );
    assert_eq!(verifier.verify_assertion(&second.as_input()), Ok(()));
    assert_eq!(verifier.stored_sign_count("cred-synced-1"), Some(0));
}

// ---- 3. TotpReplayGuard ----
