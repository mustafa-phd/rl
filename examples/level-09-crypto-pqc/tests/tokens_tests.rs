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

    let token = sign_jws_hs256(&key, PINNED_KID, &claims).unwrap();
    let verified = verify_jws_hs256(token.as_str(), &key, &policy).unwrap();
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
        verify_jws_hs256(token.as_str(), &key, &policy),
        Err(TokenError::Jwt(JwtError::UnpinnedKeyId {
            expected: PINNED_KID.into(),
            actual: "../../etc/passwd".into(),
        }))
    );
}

#[test]
fn jws_hs256_with_typ_validates_matching_and_rejects_mismatching_or_missing_typ() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let policy = sample_policy();
    let claims = sample_claims();

    // رمز وصول بنوع صريح "at+jwt" أو "AT+JWT" (مقارنة غير حساسة لحالة الأحرف وفق RFC 7515/9068)
    let at_token = sign_jws_hs256_with_typ(&key, PINNED_KID, Some("at+jwt"), &claims).unwrap();
    assert_eq!(
        verify_jws_hs256_with_typ(at_token.as_str(), &key, &policy, Some("at+jwt")),
        Ok(claims.clone())
    );
    let upper_at_token =
        sign_jws_hs256_with_typ(&key, PINNED_KID, Some("AT+JWT"), &claims).unwrap();
    assert_eq!(
        verify_jws_hs256_with_typ(upper_at_token.as_str(), &key, &policy, Some("at+jwt")),
        Ok(claims.clone())
    );

    // رفض رمز بنوع "JWT" عندما تتطلب السياسة "at+jwt"
    let jwt_token = sign_jws_hs256(&key, PINNED_KID, &claims).unwrap();
    assert_eq!(
        verify_jws_hs256_with_typ(jwt_token.as_str(), &key, &policy, Some("at+jwt")),
        Err(TokenError::Jwt(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: Some("JWT".into()),
        }))
    );

    // رفض رمز بلا حقل typ عندما تتطلب السياسة "at+jwt"
    let no_typ_token = sign_jws_hs256_with_typ(&key, PINNED_KID, None, &claims).unwrap();
    assert_eq!(
        verify_jws_hs256_with_typ(no_typ_token.as_str(), &key, &policy, Some("at+jwt")),
        Err(TokenError::Jwt(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: None,
        }))
    );

    // قبول الرمز بلا تقييد typ عند تمرير expected_typ = None
    assert_eq!(
        verify_jws_hs256_with_typ(no_typ_token.as_str(), &key, &policy, None),
        Ok(claims)
    );
}

#[test]
fn sign_jws_hs256_rejects_unsafe_kid_values() {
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
            sign_jws_hs256(&key, bad_kid, &claims).unwrap_err(),
            TokenError::Jwt(JwtError::UnsafeKid),
            "expected sign_jws_hs256 to reject unsafe kid '{bad_kid:?}'"
        );
        assert_eq!(
            sign_jws_hs256_with_typ(&key, bad_kid, Some("at+jwt"), &claims).unwrap_err(),
            TokenError::Jwt(JwtError::UnsafeKid),
            "expected sign_jws_hs256_with_typ to reject unsafe kid '{bad_kid:?}'"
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

    // 3) End-to-end verify_jws_hs256 rejects validly signed tokens with duplicate keys
    let valid_claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
    let dup_hdr_b64 = base64url_encode(dup_header_json.as_bytes());
    let dup_hdr_input = format!("{dup_hdr_b64}.{valid_claims_b64}");
    let dup_hdr_sig =
        base64url_encode(compute_hs256_mac(&key, dup_hdr_input.as_bytes()).as_slice());
    assert_eq!(
        verify_jws_hs256(&format!("{dup_hdr_input}.{dup_hdr_sig}"), &key, &policy),
        Err(TokenError::Jwt(JwtError::InvalidJson))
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
        verify_jws_hs256(
            &format!("{dup_claims_input}.{dup_claims_sig}"),
            &key,
            &policy
        ),
        Err(TokenError::Jwt(JwtError::InvalidJson))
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

    // 1) العبث ببايت واحد في النص المشفّر (بعد الـ 32 بايت الخاصة بالـ nonce)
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
