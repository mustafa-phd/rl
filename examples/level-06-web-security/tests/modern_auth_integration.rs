#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use level_06_web_security::modern_auth::*;
use sha2::{Digest, Sha256};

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
    assert_eq!(
        verifier.register_credential("   ", key.clone()),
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

#[test]
fn webauthn_rejects_origin_rpid_flags_owner_unknown_and_consumes_failed_challenges() {
    let (mut verifier, rp_hash, hw_key, _, _) = make_verifier();

    // أصل مختلف (موقع تصيّد) + استهلاك التحدّي رغم الفشل
    verifier
        .issue_challenge("ch-origin", 7, UserVerificationRequirement::Required)
        .unwrap();
    let bad_origin = sign_assertion(
        &hw_key,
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
        &hw_key,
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
        &hw_key,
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
        &hw_key,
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

    // غياب UP
    verifier
        .issue_challenge("ch-up", 7, UserVerificationRequirement::Required)
        .unwrap();
    let no_up = sign_assertion(
        &hw_key,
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
        &hw_key,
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
        &hw_key,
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
        &hw_key,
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
        &hw_key,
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
        &hw_key,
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
fn webauthn_freezes_cloned_credential_and_rejects_nonsynced_zero_counter() {
    let (mut verifier, rp_hash, hw_key, _, hw_zero_key) = make_verifier();

    // كشف استنساخ المفتاح العتادي (signCount ثابت أو متراجع بتوقيع صالح) يجمّد المفتاح فورًا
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

    // مفتاح غير متزامن مع 0 -> 0 يُرفض كاشتباه استنساخ ويُجمَّد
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
    assert_eq!(
        verifier.verify_assertion(&hw_zero.as_input()),
        Err(WebAuthnError::ClonedAuthenticatorSuspected {
            stored_count: 0,
            received_count: 0,
        })
    );
    assert_eq!(verifier.is_credential_frozen("cred-hw-zero"), Some(true));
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
fn oauth_mixup_guard_rejects_non_https_userinfo_query_fragment_and_control_issuers() {
    let mut guard = OAuthMixUpGuard::try_new().unwrap();

    for bad_issuer in [
        "http://idp.example.com",
        "ftp://idp.example.com",
        "idp.example.com",
        "https://user@idp.example.com",
        "https://idp.example.com?foo=bar",
        "https://idp.example.com#frag",
        "https://idp.example.com\\evil",
        "https://idp.example.com\r\nX-Evil: 1",
        "https://idp.example.com/path with space",
    ] {
        assert_eq!(
            guard.start_flow_at("st-bad", "sess-1", bad_issuer, 1_000, 60),
            Err(OAuthMixUpError::InvalidIssuer),
            "expected start_flow_at to reject invalid issuer: {bad_issuer:?}"
        );
        assert_eq!(
            OAuthMixUpGuard::verify_issuer(bad_issuer, Some(bad_issuer)),
            Err(OAuthMixUpError::InvalidIssuer),
            "expected verify_issuer to reject invalid expected_issuer: {bad_issuer:?}"
        );
        assert_eq!(
            OAuthMixUpGuard::verify_issuer("https://idp.example.com", Some(bad_issuer)),
            Err(OAuthMixUpError::InvalidIssuer),
            "expected verify_issuer to reject invalid received_iss: {bad_issuer:?}"
        );
    }

    // مسار مستأجر صالح ومنفذ صريح مقبولان وفق RFC 8414 / RFC 9207
    let tenant_iss = "https://idp.example.com:8443/realms/prod";
    guard
        .start_flow_at("st-tenant", "sess-1", tenant_iss, 1_000, 60)
        .unwrap();
    assert_eq!(
        guard.verify_callback_at("st-tenant", "sess-1", Some(tenant_iss), 1_010),
        Ok(tenant_iss.to_string())
    );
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
fn modern_auth_non_at_methods_use_live_wall_clock_and_reject_u64_max_overflow() {
    use level_06_web_security::modern_auth::{
        DEFAULT_CHALLENGE_TTL_SECS, DEFAULT_OAUTH_STATE_TTL_SECS, DEFAULT_RECOVERY_TOKEN_TTL_SECS,
        DEFAULT_REMEMBER_ME_TTL_SECS,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. OAuthMixUpGuard: non-_at start_flow uses live clock (still live now, expired after TTL)
    let mut oauth = OAuthMixUpGuard::try_new().unwrap();
    oauth
        .start_flow("st-live", "sess-1", "https://idp.example.com")
        .unwrap();
    assert_eq!(oauth.prune_expired(now), 0);
    assert_eq!(
        oauth.verify_callback_at(
            "st-live",
            "sess-1",
            Some("https://idp.example.com"),
            now.saturating_add(DEFAULT_OAUTH_STATE_TTL_SECS)
                .saturating_add(5),
        ),
        Err(OAuthMixUpError::UnknownState)
    );
    assert_eq!(
        oauth.start_flow_at("st-ovf", "sess-1", "https://idp.example.com", u64::MAX, 10),
        Err(OAuthMixUpError::InvalidTtl)
    );

    // 2. RecoveryService: non-_at uses live clock, u64::MAX overflows cleanly
    let mut recovery = RecoveryService::try_new().unwrap();
    let email_tok = recovery.issue_email_verify(10, "ev-live").unwrap();
    assert_eq!(
        recovery.complete_email_verify_at(
            email_tok,
            now.saturating_add(DEFAULT_RECOVERY_TOKEN_TTL_SECS)
                .saturating_add(5),
        ),
        Err(RecoveryError::TokenRevokedOrUnknown)
    );
    assert_eq!(
        recovery
            .issue_email_verify_at(10, "ev-ovf", u64::MAX, 10)
            .err(),
        Some(RecoveryError::InvalidTtl)
    );
    assert_eq!(
        recovery
            .issue_password_reset_at(10, "pr-ovf", u64::MAX, 10)
            .err(),
        Some(RecoveryError::InvalidTtl)
    );
    let ev_edge = recovery
        .issue_email_verify_at(11, "ev-edge", u64::MAX - 5, 5)
        .unwrap();
    assert_eq!(
        recovery.complete_email_verify_at(ev_edge, u64::MAX - 1),
        Err(RecoveryError::InvalidTtl)
    );
    let pr_edge = recovery
        .issue_password_reset_at(12, "pr-edge", u64::MAX - 5, 5)
        .unwrap();
    assert_eq!(
        recovery.complete_password_reset_at(pr_edge, u64::MAX - 1),
        Err(RecoveryError::InvalidTtl)
    );

    // 3. RememberMeStore: non-_at uses live clock, u64::MAX overflows cleanly
    let mut rm = RememberMeStore::try_new().unwrap();
    let cookie = rm.issue(7, "sel-live", "val-live").unwrap();
    assert_eq!(
        rm.verify_and_rotate_at(
            cookie.as_str(),
            "val-next",
            now.saturating_add(DEFAULT_REMEMBER_ME_TTL_SECS)
                .saturating_add(5),
        )
        .err(),
        Some(RememberMeError::UnknownSelector)
    );
    assert_eq!(
        rm.issue_at(7, "sel-ovf", "val-ovf", u64::MAX, 10).err(),
        Some(RememberMeError::InvalidTtl)
    );

    // 4. WebAuthnVerifier: non-_at uses live clock, u64::MAX overflows cleanly
    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut wa = WebAuthnVerifier::try_new("https://auth.example.com", rp_hash).unwrap();
    wa.issue_challenge("ch-live", 7, UserVerificationRequirement::Required)
        .unwrap();
    assert_eq!(wa.prune_expired_challenges(now), 0);
    assert_eq!(
        wa.prune_expired_challenges(
            now.saturating_add(DEFAULT_CHALLENGE_TTL_SECS)
                .saturating_add(5)
        ),
        1
    );
    assert_eq!(
        wa.issue_challenge_at(
            "ch-ovf",
            7,
            UserVerificationRequirement::Required,
            u64::MAX,
            10
        ),
        Err(WebAuthnError::InvalidTtl)
    );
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
