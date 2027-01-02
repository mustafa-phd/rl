#![cfg(test)]

use level_09_crypto_pqc::tokens::*;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

const PINNED_KID: &str = "hs256-key-2026-q1";

fn sample_policy() -> JwtValidationPolicy<'static> {
    JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        None,
        1_750_000_100,
        30,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap()
    .try_with_pinned_kid(PINNED_KID)
    .unwrap()
}

fn sample_claims() -> JwtClaims {
    JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("billing-api"),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
        jti: None,
    }
}

#[test]
fn jws_hs256_roundtrip_accepts_valid_token() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let policy = sample_policy();
    let claims = sample_claims();

    let token = sign_jwt_hs256(&key, Some(PINNED_KID), Some("JWT"), &claims).unwrap();
    let verified = verify_jwt_hs256(token.as_str(), &key, &policy).unwrap();
    assert_eq!(verified, claims);
}

#[test]
fn jws_hs256_rejects_unpinned_kid() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let policy = sample_policy();
    let claims = sample_claims();

    let forged_header = JwtHeader {
        alg: "HS256".to_string(),
        kid: Some("../../etc/passwd".to_string()),
        typ: Some("JWT".to_string()),
        jku: None,
        x5u: None,
        crit: None,
    };
    let token =
        token_primitives::sign_jwt_hs256_with_unvalidated_header(&key, &forged_header, &claims)
            .unwrap();

    assert_eq!(
        verify_jwt_hs256(token.as_str(), &key, &policy),
        Err(JwtError::UnpinnedKeyId {
            expected: PINNED_KID.into(),
            actual: "../../etc/passwd".into(),
        })
    );
}

#[test]
fn jws_hs256_with_typ_validates_matching_and_rejects_mismatching_or_missing_typ() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let policy = sample_policy();
    let at_policy = policy.try_with_expected_typ(Some("at+jwt")).unwrap();
    let claims = sample_claims();

    // رمز وصول بنوع صريح "at+jwt" أو "AT+JWT" (مقارنة غير حساسة لحالة الأحرف وفق RFC 7515/9068)
    let at_token = sign_jwt_hs256(&key, Some(PINNED_KID), Some("at+jwt"), &claims).unwrap();
    assert_eq!(
        verify_jwt_hs256(at_token.as_str(), &key, &at_policy),
        Ok(claims.clone())
    );
    let upper_at_token = sign_jwt_hs256(&key, Some(PINNED_KID), Some("AT+JWT"), &claims).unwrap();
    assert_eq!(
        verify_jwt_hs256(upper_at_token.as_str(), &key, &at_policy),
        Ok(claims.clone())
    );

    // رفض رمز بنوع "JWT" عندما تتطلب السياسة "at+jwt"
    let jwt_token = sign_jwt_hs256(&key, Some(PINNED_KID), Some("JWT"), &claims).unwrap();
    assert_eq!(
        verify_jwt_hs256(jwt_token.as_str(), &key, &at_policy),
        Err(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: Some("JWT".into()),
        })
    );

    // رفض رمز بلا حقل typ عندما تتطلب السياسة "at+jwt"
    let no_typ_token = sign_jwt_hs256(&key, Some(PINNED_KID), None, &claims).unwrap();
    assert_eq!(
        verify_jwt_hs256(no_typ_token.as_str(), &key, &at_policy),
        Err(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: None,
        })
    );

    // قبول الرمز بلا تقييد typ عند تمرير expected_typ = None
    assert_eq!(
        verify_jwt_hs256(no_typ_token.as_str(), &key, &policy),
        Ok(claims)
    );
}

#[test]
fn sign_jwt_hs256_rejects_unsafe_kid_values() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let claims = sample_claims();
    let overlong = "k".repeat(129);

    for bad_kid in [
        "",
        ".",
        "..",
        "../../etc/passwd",
        "key/1",
        "key\\1",
        "key\0id",
        "key with space",
        overlong.as_str(),
    ] {
        assert_eq!(
            sign_jwt_hs256(&key, Some(bad_kid), Some("JWT"), &claims).unwrap_err(),
            JwtError::UnsafeKid,
            "expected sign_jwt_hs256 to reject unsafe kid '{bad_kid:?}'"
        );
        assert_eq!(
            sign_jwt_hs256(&key, Some(bad_kid), Some("at+jwt"), &claims).unwrap_err(),
            JwtError::UnsafeKid,
            "expected sign_jwt_hs256 with typ to reject unsafe kid '{bad_kid:?}'"
        );
    }
}

#[test]
fn jws_header_and_jwt_claims_reject_duplicate_json_keys_while_value_overwrites() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let policy = sample_policy();
    let claims = sample_claims();

    // 1) Derived JwtHeader with explicit fields rejects duplicate JSON keys
    let dup_header_json =
        format!(r#"{{"alg":"HS256","alg":"none","kid":"{PINNED_KID}","typ":"JWT"}}"#);
    let hdr_err = serde_json::from_str::<JwtHeader>(&dup_header_json)
        .expect_err("JwtHeader must reject duplicate JSON keys");
    assert!(
        hdr_err.to_string().contains("duplicate field"),
        "expected duplicate field error for JwtHeader, got: {hdr_err}"
    );

    // 2) Derived JwtClaims with explicit fields rejects duplicate JSON keys
    let dup_claims_json = r#"{"sub":"user-42","sub":"admin","iss":"https://auth.example.internal","aud":"billing-api","iat":1750000000,"exp":1750000600}"#;
    let claims_err = serde_json::from_str::<JwtClaims>(dup_claims_json)
        .expect_err("JwtClaims must reject duplicate JSON keys");
    assert!(
        claims_err.to_string().contains("duplicate field"),
        "expected duplicate field error for JwtClaims, got: {claims_err}"
    );

    // 3) End-to-end verify_jwt_hs256 rejects validly signed tokens with duplicate keys
    let valid_claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
    let dup_hdr_b64 = base64url_encode(dup_header_json.as_bytes());
    let dup_hdr_input = format!("{dup_hdr_b64}.{valid_claims_b64}");
    let dup_hdr_sig =
        base64url_encode(compute_hs256_mac(&key, dup_hdr_input.as_bytes()).as_slice());
    assert_eq!(
        verify_jwt_hs256(&format!("{dup_hdr_input}.{dup_hdr_sig}"), &key, &policy),
        Err(JwtError::InvalidJson)
    );

    let valid_hdr = JwtHeader {
        alg: "HS256".to_string(),
        kid: Some(PINNED_KID.to_string()),
        typ: Some("JWT".to_string()),
        jku: None,
        x5u: None,
        crit: None,
    };
    let valid_hdr_b64 = base64url_encode(&serde_json::to_vec(&valid_hdr).unwrap());
    let dup_claims_b64 = base64url_encode(dup_claims_json.as_bytes());
    let dup_claims_input = format!("{valid_hdr_b64}.{dup_claims_b64}");
    let dup_claims_sig =
        base64url_encode(compute_hs256_mac(&key, dup_claims_input.as_bytes()).as_slice());
    assert_eq!(
        verify_jwt_hs256(
            &format!("{dup_claims_input}.{dup_claims_sig}"),
            &key,
            &policy
        ),
        Err(JwtError::InvalidJson)
    );

    // 4) By contrast, serde_json::Value silently overwrites duplicate keys (last-key-wins)
    let hdr_val: serde_json::Value = serde_json::from_str(&dup_header_json)
        .expect("serde_json::Value overwrites duplicate keys");
    assert_eq!(hdr_val["alg"], "none");

    let claims_val: serde_json::Value =
        serde_json::from_str(dup_claims_json).expect("serde_json::Value overwrites duplicate keys");
    assert_eq!(claims_val["sub"], "admin");
}

#[test]
fn pae_encode_is_canonical_and_prevents_concatenation_ambiguity() {
    assert_eq!(pae_encode(&[]).unwrap(), 0u64.to_le_bytes());

    let a = pae_encode(&[b"ab", b"c"]).unwrap();
    let b = pae_encode(&[b"a", b"bc"]).unwrap();
    assert_ne!(a, b);

    let mut expected = Vec::new();
    expected.extend_from_slice(&2u64.to_le_bytes());
    expected.extend_from_slice(&2u64.to_le_bytes());
    expected.extend_from_slice(b"ab");
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(b"c");
    assert_eq!(a, expected);
}

#[test]
fn paseto_v4_local_roundtrip_with_and_without_footer() {
    let key = PasetoLocalKey::new([0x77u8; 32]);
    let nonce = [0x12u8; 32];
    let payload = br#"{"sub":"user-42","scope":"read:orders"}"#;
    let footer = br#"{"kid":"k4.lid.2026-01"}"#;
    let implicit = b"tenant=acme;channel=mtls";

    // مع footer و implicit assertion
    let token = seal_paseto_v4_local(
        &key,
        PasetoLocalOutboundNonce::from_bytes(nonce),
        payload,
        footer,
        implicit,
    )
    .unwrap();
    assert!(token.as_str().starts_with(PASETO_V4_LOCAL_HEADER));
    let (pt, decoded_footer) = open_paseto_v4_local(&key, token.as_str(), implicit).unwrap();
    assert_eq!(pt.as_bytes(), payload);
    assert_eq!(format!("{pt:?}"), "SecretBuffer([REDACTED])");
    assert_eq!(decoded_footer, footer);

    // بدون footer
    let no_footer_token = seal_paseto_v4_local(
        &key,
        PasetoLocalOutboundNonce::from_bytes([0x13u8; 32]),
        payload,
        b"",
        implicit,
    )
    .unwrap();
    assert_eq!(no_footer_token.as_str().matches('.').count(), 2);
    let (pt2, empty_footer) =
        open_paseto_v4_local(&key, no_footer_token.as_str(), implicit).unwrap();
    assert_eq!(pt2.as_bytes(), payload);
    assert!(empty_footer.is_empty());
}

#[test]
fn paseto_v4_local_rejects_tampered_payload_footer_and_implicit_assertion() {
    let key = PasetoLocalKey::new([0x77u8; 32]);
    let wrong_key = PasetoLocalKey::new([0x78u8; 32]);
    let nonce = PasetoLocalOutboundNonce::from_bytes([0x34u8; 32]);
    let payload = b"secret session state";
    let footer = b"kid=v4-primary";
    let implicit = b"tenant=acme";

    let token = seal_paseto_v4_local(&key, nonce, payload, footer, implicit).unwrap();
    let rest = token.as_str().strip_prefix(PASETO_V4_LOCAL_HEADER).unwrap();
    let (body_b64, footer_b64) = rest.split_once('.').unwrap();

    // 1) العبث ببايت واحد في النص المشفّر (بعد بايتات `nonce` البالغة `32` بايتًا)
    let mut body_bytes = base64url_decode(body_b64).unwrap();
    body_bytes[32] ^= 0x01;
    let tampered_payload = format!(
        "{PASETO_V4_LOCAL_HEADER}{}.{footer_b64}",
        base64url_encode(&body_bytes)
    );
    assert_eq!(
        open_paseto_v4_local(&key, &tampered_payload, implicit).unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    // 2) العبث بالتذييل (footer)
    let forged_footer = base64url_encode(b"kid=v4-attacker");
    let tampered_footer = format!("{PASETO_V4_LOCAL_HEADER}{body_b64}.{forged_footer}");
    assert_eq!(
        open_paseto_v4_local(&key, &tampered_footer, implicit).unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    // 3) تغيير الادعاء الضمني (implicit assertion)
    assert_eq!(
        open_paseto_v4_local(&key, token.as_str(), b"tenant=other").unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    // 4) مفتاح خاطئ أو ترويسة خاطئة
    assert_eq!(
        open_paseto_v4_local(&wrong_key, token.as_str(), implicit).unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );
    assert_eq!(
        open_paseto_v4_local(&key, "v2.local.abc", implicit).unwrap_err(),
        PrimitiveError::InvalidPasetoHeader
    );
}

#[test]
fn pkce_s256_matches_rfc7636_appendix_b_vector_and_verifies_constant_time() {
    // متجه الاختبار الرسمي في RFC 7636 Appendix B
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    let derived = derive_pkce_s256_challenge(verifier).unwrap();
    assert_eq!(derived, expected_challenge);
    assert!(verify_pkce_s256(verifier, expected_challenge).unwrap());
    assert!(!verify_pkce_s256(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN").unwrap());
}

#[test]
fn pkce_s256_rejects_invalid_length_and_disallowed_chars() {
    assert_eq!(
        derive_pkce_s256_challenge("too-short"),
        Err(PrimitiveError::InvalidPkceVerifierLength(9))
    );

    let too_long = "a".repeat(PKCE_MAX_VERIFIER_LEN + 1);
    assert_eq!(
        derive_pkce_s256_challenge(&too_long),
        Err(PrimitiveError::InvalidPkceVerifierLength(
            PKCE_MAX_VERIFIER_LEN + 1
        ))
    );

    let bad_char = format!("{}+", "a".repeat(PKCE_MIN_VERIFIER_LEN));
    assert_eq!(
        derive_pkce_s256_challenge(&bad_char),
        Err(PrimitiveError::InvalidPkceVerifierChar(b'+'))
    );
}

#[test]
fn token_keys_redact_debug_and_zeroize() {
    let mut hmac_key = Hs256Key::new([0xABu8; 32]);
    assert_eq!(format!("{hmac_key:?}"), "Hs256Key([REDACTED])");
    hmac_key.zeroize();
    assert!(bool::from(hmac_key.ct_eq(&Hs256Key::new([0u8; 32]))));

    let mut paseto_key = PasetoLocalKey::new([0xCDu8; 32]);
    assert_eq!(format!("{paseto_key:?}"), "PasetoLocalKey([REDACTED])");
    paseto_key.zeroize();
    assert!(bool::from(
        paseto_key.ct_eq(&PasetoLocalKey::new([0u8; 32]))
    ));
}

#[test]
fn paseto_v4_public_roundtrip_into_and_rejection_paths() {
    // Compile-time check that signing helpers are re-exported from level_09_crypto_pqc::tokens.
    let _ = sign_paseto_v4_public;
    let _ = sign_paseto_v4_public_into;

    // Deterministic Ed25519 public keys derived from seeds [0x3Cu8; 32] and [0x3Du8; 32].
    const VK_BYTES: [u8; 32] = [
        85, 38, 247, 66, 148, 23, 17, 179, 188, 83, 11, 164, 79, 246, 246, 218, 176, 240, 171, 113,
        175, 131, 47, 65, 167, 254, 59, 159, 218, 237, 156, 96,
    ];
    const WRONG_VK_BYTES: [u8; 32] = [
        112, 223, 158, 34, 121, 173, 190, 198, 209, 43, 242, 146, 17, 132, 201, 34, 46, 178, 78,
        216, 82, 0, 91, 246, 64, 19, 159, 82, 229, 156, 217, 174,
    ];
    const TOKEN: &str = "v4.public.eyJzdWIiOiJ1c2VyLTQyIiwicm9sZSI6ImF1ZGl0b3IifdgGTZeERB1QBfIjcxCP2ursebDVxPmYgIn_k2BJBkJfa19E4p0n_hSVL4HKBfrbx9URp5bCZ3d9QMc6YGBsUgo.eyJraWQiOiJrNC5waWQuMjAyNi0wMSJ9";

    let vk = CanonicalEd25519Key::try_from_bytes(&VK_BYTES).unwrap();
    let wrong_vk = CanonicalEd25519Key::try_from_bytes(&WRONG_VK_BYTES).unwrap();

    let message = br#"{"sub":"user-42","role":"auditor"}"#;
    let footer = br#"{"kid":"k4.pid.2026-01"}"#;
    let implicit = b"tenant=acme;env=prod";

    // 1) Allocating verify path
    assert!(TOKEN.starts_with(PASETO_V4_PUBLIC_HEADER));
    let (verified_msg, verified_footer) = verify_paseto_v4_public(&vk, TOKEN, implicit).unwrap();
    assert_eq!(verified_msg, message);
    assert_eq!(verified_footer, footer);

    // 2) Zero-allocation `_into` verify path matches allocating output
    let mut msg_out = [0u8; 128];
    let mut ftr_out = [0u8; 64];
    let (into_msg, into_ftr) =
        verify_paseto_v4_public_into(&vk, TOKEN, implicit, &mut msg_out, &mut ftr_out).unwrap();
    assert_eq!(into_msg, message);
    assert_eq!(into_ftr, footer);

    // 3) Rejection paths: wrong key, implicit assertion mismatch, tampered footer, tampered signature
    assert_eq!(
        verify_paseto_v4_public(&wrong_vk, TOKEN, implicit),
        Err(PrimitiveError::PasetoVerificationFailed)
    );
    assert_eq!(
        verify_paseto_v4_public(&vk, TOKEN, b"tenant=other"),
        Err(PrimitiveError::PasetoVerificationFailed)
    );

    let rest = TOKEN.strip_prefix(PASETO_V4_PUBLIC_HEADER).unwrap();
    let (body_b64, _ftr_b64) = rest.split_once('.').unwrap();
    let forged_footer_tok = format!(
        "{PASETO_V4_PUBLIC_HEADER}{body_b64}.{}",
        base64url_encode(b"forged-footer")
    );
    assert_eq!(
        verify_paseto_v4_public(&vk, &forged_footer_tok, implicit),
        Err(PrimitiveError::PasetoVerificationFailed)
    );

    let mut body_bytes = base64url_decode(body_b64).unwrap();
    let last = body_bytes.len() - 1;
    body_bytes[last] ^= 0x01;
    let tampered_sig_tok = format!(
        "{PASETO_V4_PUBLIC_HEADER}{}.{}",
        base64url_encode(&body_bytes),
        base64url_encode(footer)
    );
    assert_eq!(
        verify_paseto_v4_public(&vk, &tampered_sig_tok, implicit),
        Err(PrimitiveError::PasetoVerificationFailed)
    );
}

#[test]
fn eddsa_jwt_one_shot_and_split_step_validated_header_roundtrip_and_rejections() {
    // Compile-time check that EdDSA signing helpers are re-exported from level_09_crypto_pqc::tokens.
    let _ = sign_jwt_eddsa;
    let _ = |k, c| sign_jwt_eddsa_with_kid(k, "ed-2026-01", c);
    let _ = sign_jwt_eddsa_with_header;

    // Deterministic Ed25519 public keys derived from seeds [0x51u8; 32] and [0x52u8; 32].
    const VK_BYTES: [u8; 32] = [
        192, 80, 197, 99, 122, 68, 250, 134, 41, 255, 243, 204, 204, 226, 48, 12, 179, 98, 166, 61,
        153, 217, 95, 197, 65, 69, 38, 111, 67, 50, 68, 90,
    ];
    const WRONG_VK_BYTES: [u8; 32] = [
        32, 18, 203, 144, 202, 96, 232, 229, 216, 218, 246, 110, 34, 114, 210, 35, 62, 4, 134, 213,
        87, 232, 198, 97, 65, 237, 137, 32, 23, 125, 126, 183,
    ];
    const TOK: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwiaXNzIjoiaHR0cHM6Ly9hdXRoLmV4YW1wbGUuaW50ZXJuYWwiLCJhdWQiOiJiaWxsaW5nLWFwaSIsImlhdCI6MTc1MDAwMDAwMCwiZXhwIjoxNzUwMDAwNjAwLCJuYmYiOjE3NTAwMDAwMDB9.FJVJjz8IJ6WH1zLcSlGCYkv-B8Ss_kltHlzVBJBCImIw3u8OtzkeP_dB6NPRmzy3_AD47iFhDpVkTyjRyCAOBw";
    const KID_TOK: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6ImVkLTIwMjYtMDEifQ.eyJzdWIiOiJ1c2VyLTQyIiwiaXNzIjoiaHR0cHM6Ly9hdXRoLmV4YW1wbGUuaW50ZXJuYWwiLCJhdWQiOiJiaWxsaW5nLWFwaSIsImlhdCI6MTc1MDAwMDAwMCwiZXhwIjoxNzUwMDAwNjAwLCJuYmYiOjE3NTAwMDAwMDB9.lrIJ5tFXV6Gpmcmtu5Tbozv9aQczRcTpb87yUatPEM-ugetkZ_dG6icf10ujWyEDQb5e5oS5sUUFo2T9Ovd6BA";
    const AT_TOK: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6ImVkLTIwMjYtMDEifQ.eyJzdWIiOiJ1c2VyLTQyIiwiaXNzIjoiaHR0cHM6Ly9hdXRoLmV4YW1wbGUuaW50ZXJuYWwiLCJhdWQiOiJiaWxsaW5nLWFwaSIsImlhdCI6MTc1MDAwMDAwMCwiZXhwIjoxNzUwMDAwNjAwLCJuYmYiOjE3NTAwMDAwMDB9.owDmSh9Y6hTfunsMmXi7JikslaVriHksIvEoX3S1rngeV0hDtVx2t3JWSGOVprGAemUDk97crBU4yUq5JsVbCg";

    let vk = CanonicalEd25519Key::try_from_bytes(&VK_BYTES).unwrap();
    let wrong_vk = CanonicalEd25519Key::try_from_bytes(&WRONG_VK_BYTES).unwrap();
    let claims = sample_claims();
    let base_policy = JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        30,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();

    // 1) One-shot verify_jwt_eddsa
    assert_eq!(verify_jwt_eddsa(TOK, &vk, &base_policy), Ok(claims.clone()));

    // 2) Split-step ValidatedJwtHeader + verify_eddsa_signature_and_claims
    let parts = split_jwt_parts(TOK, SignatureRequirement::Required).unwrap();
    let proof = ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &base_policy).unwrap();
    assert_eq!(proof.alg(), "EdDSA");
    assert_eq!(
        verify_eddsa_signature_and_claims(parts, proof, &vk, &base_policy),
        Ok(claims.clone())
    );

    // 3) kid pinning & typ enforcement
    let pinned_policy = base_policy.try_with_pinned_kid("ed-2026-01").unwrap();
    assert_eq!(
        verify_jwt_eddsa(KID_TOK, &vk, &pinned_policy),
        Ok(claims.clone())
    );
    let wrong_pin = base_policy.try_with_pinned_kid("ed-2026-02").unwrap();
    assert!(matches!(
        verify_jwt_eddsa(KID_TOK, &vk, &wrong_pin),
        Err(JwtError::UnpinnedKeyId { .. })
    ));

    let at_policy = pinned_policy.try_with_expected_typ(Some("at+jwt")).unwrap();
    assert_eq!(verify_jwt_eddsa(AT_TOK, &vk, &at_policy), Ok(claims));
    assert!(matches!(
        verify_jwt_eddsa(AT_TOK, &vk, &pinned_policy),
        Err(JwtError::InvalidTokenType { .. })
    ));

    // 4) Wrong key, tampered signature, and cross-policy split-step rejection
    assert_eq!(
        verify_jwt_eddsa(TOK, &wrong_vk, &base_policy),
        Err(JwtError::InvalidSignature)
    );
    let mut tampered = TOK.as_bytes().to_vec();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    let tampered_str = std::str::from_utf8(&tampered).unwrap();
    assert!(verify_jwt_eddsa(tampered_str, &vk, &base_policy).is_err());

    let relaxed_policy = base_policy.try_with_expected_typ(None).unwrap();
    let relaxed_proof =
        ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &relaxed_policy).unwrap();
    let strict_at_policy = base_policy.try_with_expected_typ(Some("at+jwt")).unwrap();
    assert!(matches!(
        verify_eddsa_signature_and_claims(parts, relaxed_proof, &vk, &strict_at_policy),
        Err(JwtError::InvalidTokenType { .. })
    ));
}
