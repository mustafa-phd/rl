use super::*;

#[test]
fn two_step_eddsa_enforces_stricter_phase2_typ_and_jku_policies() {
    use ed25519_dalek::{Signer as _, SigningKey};
    use token_primitives::{
        HttpsUrl, JwtHeader, ValidatedAuthority, ValidatedJwtHeader, sign_jws_compact,
        verify_eddsa_signature_and_claims,
    };

    let sign_custom = |key: &SigningKey, header: &JwtHeader, claims: &JwtClaims| {
        sign_jws_compact::<64, _, _>(header, claims, |signing_input| {
            key.sign(signing_input).to_bytes()
        })
        .unwrap()
    };

    let key = SigningKey::from_bytes(&[0x77u8; 32]);
    let vk = CanonicalEd25519Key::try_from_verifying_key(key.verifying_key()).unwrap();
    let claims = sample_hs256_claims();
    let bootstrap_policy = JwtValidationPolicy::try_strict(
        "https://auth.example.test",
        "api.example.test",
        None,
        1_700_000_100,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();
    let strict_at_policy = bootstrap_policy
        .try_with_expected_typ(Some("at+jwt"))
        .unwrap();

    // 1. typ="JWT" validated in step 1 with expected_typ=None fails step 2 expecting "at+jwt".
    let jwt_tok = sign_jwt_eddsa(&key, &claims).unwrap();
    let jwt_parts = split_jwt_parts(jwt_tok.as_str(), SignatureRequirement::Required).unwrap();
    let jwt_proof =
        ValidatedJwtHeader::validate_eddsa(jwt_parts.header_b64(), &bootstrap_policy).unwrap();
    assert_eq!(jwt_proof.typ(), Some("JWT"));
    assert_eq!(
        verify_eddsa_signature_and_claims(jwt_parts, jwt_proof, &vk, &strict_at_policy),
        Err(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: Some("JWT".into()),
        })
    );

    // 2. Missing typ fails step 2 when expected_typ=Some("at+jwt").
    let untyped_tok = sign_custom(
        &key,
        &JwtHeader {
            alg: "EdDSA".to_string(),
            typ: None,
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        },
        &claims,
    );
    let untyped_parts =
        split_jwt_parts(untyped_tok.as_str(), SignatureRequirement::Required).unwrap();
    let untyped_proof =
        ValidatedJwtHeader::validate_eddsa(untyped_parts.header_b64(), &bootstrap_policy).unwrap();
    assert_eq!(untyped_proof.typ(), None);
    assert_eq!(
        verify_eddsa_signature_and_claims(untyped_parts, untyped_proof, &vk, &strict_at_policy),
        Err(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: None,
        })
    );

    // 3. typ="application/AT+JWT" passes step 2 expecting "at+jwt".
    let media_typ_tok = sign_custom(
        &key,
        &JwtHeader {
            alg: "EdDSA".to_string(),
            typ: Some("application/AT+JWT".to_string()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        },
        &claims,
    );
    let media_parts =
        split_jwt_parts(media_typ_tok.as_str(), SignatureRequirement::Required).unwrap();
    let media_proof =
        ValidatedJwtHeader::validate_eddsa(media_parts.header_b64(), &bootstrap_policy).unwrap();
    assert_eq!(media_proof.typ(), Some("application/AT+JWT"));
    assert_eq!(
        verify_eddsa_signature_and_claims(media_parts, media_proof, &vk, &strict_at_policy),
        Ok(claims.clone())
    );

    // 4. Oversized or empty typ fails closed during ValidatedJwtHeader::validate.
    for bad_typ in ["a".repeat(65), String::new()] {
        let bad_tok = sign_custom(
            &key,
            &JwtHeader {
                alg: "EdDSA".to_string(),
                typ: Some(bad_typ),
                kid: None,
                jku: None,
                x5u: None,
                crit: None,
            },
            &claims,
        );
        let bad_parts = split_jwt_parts(bad_tok.as_str(), SignatureRequirement::Required).unwrap();
        assert!(matches!(
            ValidatedJwtHeader::validate_eddsa(bad_parts.header_b64(), &bootstrap_policy),
            Err(JwtError::InvalidTokenType { .. })
        ));
    }

    // 5. Phase 2 tightening allowed_jku_hosts rejects a jku permitted in Phase 1.
    let allowed_hosts =
        [ValidatedAuthority::<HttpsUrl>::parse_authority("auth.example.test").unwrap()];
    let phase1_jku_policy = bootstrap_policy.with_allowed_jku_hosts(&allowed_hosts);
    let jku_tok = sign_custom(
        &key,
        &JwtHeader {
            alg: "EdDSA".to_string(),
            typ: Some("JWT".to_string()),
            kid: None,
            jku: Some("https://auth.example.test/jwks.json".to_string()),
            x5u: None,
            crit: None,
        },
        &claims,
    );
    let jku_parts = split_jwt_parts(jku_tok.as_str(), SignatureRequirement::Required).unwrap();
    let jku_proof =
        ValidatedJwtHeader::validate_eddsa(jku_parts.header_b64(), &phase1_jku_policy).unwrap();
    assert_eq!(
        verify_eddsa_signature_and_claims(jku_parts, jku_proof, &vk, &bootstrap_policy),
        Err(JwtError::UntrustedKeyUrl)
    );
}

#[test]
fn eddsa_rejects_forged_claims_paired_with_valid_header_and_signature() {
    use ed25519_dalek::SigningKey;
    use token_primitives::{ValidatedJwtHeader, verify_eddsa_signature_and_claims};

    let key = SigningKey::from_bytes(&[0x88u8; 32]);
    let vk = CanonicalEd25519Key::try_from_verifying_key(key.verifying_key()).unwrap();
    let original_claims = sample_hs256_claims();
    let policy = JwtValidationPolicy::try_strict(
        "https://auth.example.test",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();

    let valid_tok = sign_jwt_eddsa(&key, &original_claims).unwrap();
    let valid_parts = split_jwt_parts(valid_tok.as_str(), SignatureRequirement::Required).unwrap();
    let valid_proof =
        ValidatedJwtHeader::validate_eddsa(valid_parts.header_b64(), &policy).unwrap();

    let mut forged_claims = original_claims;
    forged_claims.sub = "admin".to_string();
    let forged_claims_b64 = base64url_encode(&serde_json::to_vec(&forged_claims).unwrap());
    let forged_tok = format!(
        "{}.{forged_claims_b64}.{}",
        valid_parts.header_b64(),
        valid_parts.sig_b64()
    );

    assert_eq!(
        verify_jwt_eddsa(&forged_tok, &vk, &policy),
        Err(JwtError::InvalidSignature)
    );

    let forged_parts = split_jwt_parts(&forged_tok, SignatureRequirement::Required).unwrap();
    assert_eq!(
        forged_parts.signing_input(),
        format!("{}.{forged_claims_b64}", valid_parts.header_b64())
    );
    let forged_proof =
        ValidatedJwtHeader::validate_eddsa(forged_parts.header_b64(), &policy).unwrap();
    assert_eq!(
        verify_eddsa_signature_and_claims(forged_parts, forged_proof, &vk, &policy),
        Err(JwtError::InvalidSignature)
    );
    assert_eq!(
        verify_eddsa_signature_and_claims(forged_parts, valid_proof, &vk, &policy),
        Err(JwtError::InvalidSignature)
    );
}

#[test]
fn sign_and_verify_jwt_eddsa_roundtrip_and_safe_header() {
    use ed25519_dalek::SigningKey;
    use rl_test_utils::assert_zeroize_on_drop;

    let key = SigningKey::from_bytes(&[0x33u8; 32]);
    let verifying_key = CanonicalEd25519Key::try_from_verifying_key(key.verifying_key()).unwrap();
    let hs256_key = Hs256Key::new([0x44u8; 32]);
    let claims = sample_hs256_claims();
    assert_zeroize_on_drop::<SecretString>();

    let token = sign_jwt_eddsa(&key, &claims).unwrap();
    assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
    assert!(!format!("{token:?}").contains(token.as_str()));

    let policy = JwtValidationPolicy::try_strict(
        "https://auth.example.test",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();
    assert_eq!(
        verify_jwt_eddsa(token.as_str(), &verifying_key, &policy).unwrap(),
        claims
    );

    let parts = split_jwt_parts(token.as_str(), SignatureRequirement::Required).unwrap();
    let validated_hdr = ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &policy).unwrap();
    assert_eq!(validated_hdr.alg(), "EdDSA");
    assert_eq!(validated_hdr.kid(), None);
    let verified =
        verify_eddsa_signature_and_claims(parts, validated_hdr, &verifying_key, &policy).unwrap();
    assert_eq!(verified, claims);

    // SafeJwtHeader::eddsa() + sign_jwt_eddsa_with_header roundtrip
    let safe_eddsa = SafeJwtHeader::eddsa()
        .with_typ("at+jwt")
        .unwrap()
        .with_kid("kid-eddsa-1")
        .unwrap();
    assert_eq!(safe_eddsa.alg(), "EdDSA");
    let header_tok = sign_jwt_eddsa_with_header(&key, &safe_eddsa, &claims).unwrap();
    let at_pinned_policy = policy
        .try_with_expected_typ(Some("at+jwt"))
        .unwrap()
        .try_with_pinned_kid("kid-eddsa-1")
        .unwrap();
    assert_eq!(
        verify_jwt_eddsa(header_tok.as_str(), &verifying_key, &at_pinned_policy).unwrap(),
        claims
    );

    // Cross-algorithm SafeJwtHeader rejection prevents HS256/EdDSA confusion
    let safe_hs256 = SafeJwtHeader::hs256().with_typ("JWT").unwrap();
    assert_eq!(
        sign_jwt_eddsa_with_header(&key, &safe_hs256, &claims).unwrap_err(),
        JwtError::DisallowedAlgorithm("HS256".into())
    );
    assert_eq!(
        sign_jwt_hs256_with_header(&hs256_key, &safe_eddsa, &claims).unwrap_err(),
        JwtError::DisallowedAlgorithm("EdDSA".into())
    );

    // sign_jwt_eddsa_with_kid roundtrip + unsafe kid rejection
    assert_eq!(
        sign_jwt_eddsa_with_kid(&key, "../etc/passwd", &claims).unwrap_err(),
        JwtError::UnsafeKid
    );
    let token_with_kid = sign_jwt_eddsa_with_kid(&key, "kid-eddsa-1", &claims).unwrap();
    let pinned_policy = policy.try_with_pinned_kid("kid-eddsa-1").unwrap();
    assert_eq!(
        verify_jwt_eddsa(token_with_kid.as_str(), &verifying_key, &pinned_policy).unwrap(),
        claims
    );

    let oversized_sig = "A".repeat(DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1);
    let oversized_tok = format!("{}.{oversized_sig}", parts.signing_input());
    let oversized_parts = split_jwt_parts(&oversized_tok, SignatureRequirement::Required).unwrap();
    assert_eq!(
        verify_eddsa_signature_and_claims(oversized_parts, validated_hdr, &verifying_key, &policy),
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES + 1,
            max: DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES,
        })
    );
}

#[test]
fn phase2_eddsa_enforces_x5u_ipv6_provenance_and_pinned_kid_without_reparse() {
    use ed25519_dalek::{Signer as _, SigningKey};
    use token_primitives::{HttpsUrl, JwtHeader, ValidatedAuthority, sign_jws_compact};

    let key = SigningKey::from_bytes(&[0x99u8; 32]);
    let vk = CanonicalEd25519Key::try_from_verifying_key(key.verifying_key()).unwrap();
    let claims = sample_hs256_claims();
    let allowed_ipv6 =
        [ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]:8443").unwrap()];
    let allowed_other_port =
        [ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]:443").unwrap()];

    let hdr = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: Some("JWT".to_string()),
        kid: Some("kid-v1".to_string()),
        jku: None,
        x5u: Some("https://[2001:0db8::1]:8443/certs/chain.pem".to_string()),
        crit: None,
    };
    let tok = sign_jws_compact::<64, _, _>(&hdr, &claims, |inp| key.sign(inp).to_bytes()).unwrap();
    let parts = split_jwt_parts(tok.as_str(), SignatureRequirement::Required).unwrap();

    let base_policy = JwtValidationPolicy::try_strict(
        "https://auth.example.test",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();
    let phase1_policy = base_policy.with_allowed_jku_hosts(&allowed_ipv6);
    let proof = ValidatedJwtHeader::validate_eddsa(parts.header_b64(), &phase1_policy).unwrap();

    // Same IPv6 host + port passes Phase 2
    assert_eq!(
        verify_eddsa_signature_and_claims(parts, proof, &vk, &phase1_policy),
        Ok(claims.clone())
    );
    // Different port fails Phase 2
    let wrong_port_policy = base_policy.with_allowed_jku_hosts(&allowed_other_port);
    assert_eq!(
        verify_eddsa_signature_and_claims(parts, proof, &vk, &wrong_port_policy),
        Err(JwtError::UntrustedKeyUrl)
    );
    // Phase 2 pinned_kid tightening rejects mismatched kid
    let wrong_pin = phase1_policy.try_with_pinned_kid("kid-v2").unwrap();
    assert_eq!(
        verify_eddsa_signature_and_claims(parts, proof, &vk, &wrong_pin),
        Err(JwtError::UnpinnedKeyId {
            expected: "kid-v2".into(),
            actual: "kid-v1".into(),
        })
    );
    // Excessive leeway fails closed at policy construction
    assert_eq!(
        phase1_policy.try_with_separate_leeways(31, 0),
        Err(JwtError::ExcessiveLeeway {
            leeway_secs: 31,
            max_leeway_secs: 30,
        })
    );
}

#[test]
fn verify_jwt_eddsa_verifies_signature_before_parsing_malformed_or_untrusted_headers() {
    use ed25519_dalek::SigningKey;

    let key = SigningKey::from_bytes(&[0x55u8; 32]);
    let vk = CanonicalEd25519Key::try_from_verifying_key(key.verifying_key()).unwrap();
    let policy = JwtValidationPolicy::try_strict(
        "https://auth.example.test",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();

    let forged_sig_b64 = base64url_encode(&[0xAAu8; 64]);
    let claims_b64 = base64url_encode(
        br#"{"sub":"u1","iss":"https://auth.example.test","aud":"api.example.test","iat":1700000000,"exp":1700000600}"#,
    );

    // 1) Malformed JSON header with forged signature must return InvalidSignature, not InvalidJson.
    let malformed_hdr_b64 = base64url_encode(b"{not-valid-json");
    let forged_malformed = format!("{malformed_hdr_b64}.{claims_b64}.{forged_sig_b64}");
    assert_eq!(
        verify_jwt_eddsa(&forged_malformed, &vk, &policy),
        Err(JwtError::InvalidSignature)
    );

    // 2) Untrusted jku header with forged signature must return InvalidSignature, not UntrustedKeyUrl.
    let untrusted_jku_hdr_b64 = base64url_encode(
        br#"{"alg":"EdDSA","typ":"JWT","jku":"https://evil.attacker.invalid/jwks.json"}"#,
    );
    let forged_jku = format!("{untrusted_jku_hdr_b64}.{claims_b64}.{forged_sig_b64}");
    assert_eq!(
        verify_jwt_eddsa(&forged_jku, &vk, &policy),
        Err(JwtError::InvalidSignature)
    );
}
