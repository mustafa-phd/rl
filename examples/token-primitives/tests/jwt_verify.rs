#![forbid(unsafe_code)]

use token_primitives::{
    CanonicalEd25519Key, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, DEFAULT_MAX_JWT_CLAIMS_BYTES,
    DEFAULT_MAX_JWT_EDDSA_SIGNATURE_BYTES, DEFAULT_MAX_JWT_HEADER_BYTES,
    DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
    DEFAULT_MAX_JWT_TOKEN_BYTES, Hs256Key, JwtAudience, JwtClaims, JwtError, JwtValidationPolicy,
    SafeJwtHeader, SecretString, SignatureRequirement, ValidatedJwtHeader, base64url_decode,
    base64url_encode, compute_hs256_mac, decode_and_validate_jwt_claims, decode_jwt_header,
    sign_jwt_eddsa, sign_jwt_eddsa_with_header, sign_jwt_eddsa_with_kid, sign_jwt_hs256,
    sign_jwt_hs256_with_header, split_jwt_parts, verify_eddsa_signature_and_claims,
    verify_jwt_eddsa, verify_jwt_hs256,
};

fn sample_hs256_claims() -> JwtClaims {
    JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.test".to_string(),
        aud: JwtAudience::from("api.example.test"),
        jti: Some("jti-001".to_string()),
        iat: Some(1_700_000_000),
        exp: 1_700_000_900,
        nbf: Some(1_700_000_000),
    }
}

#[test]
fn split_jwt_parts_borrows_contiguous_signing_input_without_allocation() {
    let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig123";
    let parts = split_jwt_parts(token, SignatureRequirement::Required).unwrap();
    assert_eq!(parts.header_b64(), "eyJhbGciOiJIUzI1NiJ9");
    assert_eq!(parts.claims_b64(), "eyJzdWIiOiJ1MSJ9");
    assert_eq!(parts.sig_b64(), "sig123");
    assert_eq!(
        parts.signing_input(),
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9"
    );
    assert_eq!(parts.signing_input().as_ptr(), token.as_ptr());

    // Empty signature allowed only with SignatureRequirement::AllowEmpty
    assert_eq!(
        split_jwt_parts("a.b.", SignatureRequirement::Required),
        Err(JwtError::MalformedToken)
    );
    let empty_sig = split_jwt_parts("a.b.", SignatureRequirement::AllowEmpty).unwrap();
    assert_eq!(empty_sig.sig_b64(), "");
    assert_eq!(empty_sig.signing_input(), "a.b");

    // Reject malformed segment counts or empty header/claims
    for bad in ["", "a", "a.b", "a.b.c.d", ".b.c", "a..c", ".."] {
        assert_eq!(
            split_jwt_parts(bad, SignatureRequirement::AllowEmpty),
            Err(JwtError::MalformedToken)
        );
    }
}

#[test]
fn hs256_sign_and_verify_roundtrip_and_tamper_rejection() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let wrong_key = Hs256Key::new([0x5Bu8; 32]);
    let claims = sample_hs256_claims();
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.test",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    )
    .with_pinned_kid("k-2026-01");

    let token = sign_jwt_hs256(&key, Some("k-2026-01"), Some("JWT"), &claims).unwrap();
    assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
    assert_eq!(
        verify_jwt_hs256(token.as_str(), &key, &policy),
        Ok(claims.clone())
    );

    // Wrong key
    assert_eq!(
        verify_jwt_hs256(token.as_str(), &wrong_key, &policy),
        Err(JwtError::InvalidSignature)
    );

    // Tampered signature byte
    let parts = split_jwt_parts(token.as_str(), SignatureRequirement::Required).unwrap();
    let mut sig = base64url_decode(parts.sig_b64()).unwrap();
    sig[0] ^= 0x01;
    let tampered_sig = format!("{}.{}", parts.signing_input(), base64url_encode(&sig));
    assert_eq!(
        verify_jwt_hs256(&tampered_sig, &key, &policy),
        Err(JwtError::InvalidSignature)
    );

    // Tampered payload
    let mut escalated = claims;
    escalated.sub = "admin".to_string();
    let escalated_b64 = base64url_encode(&serde_json::to_vec(&escalated).unwrap());
    let tampered_payload = format!(
        "{}.{}.{}",
        parts.header_b64(),
        escalated_b64,
        parts.sig_b64()
    );
    assert_eq!(
        verify_jwt_hs256(&tampered_payload, &key, &policy),
        Err(JwtError::InvalidSignature)
    );
}

#[test]
fn verify_jwt_hs256_rejects_duplicate_json_keys_explicit_nulls_and_claim_mismatches() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let claims = sample_hs256_claims();
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.test",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    );

    // Duplicate JSON keys in header
    let dup_hdr_b64 = base64url_encode(br#"{"alg":"HS256","alg":"none","typ":"JWT"}"#);
    let claims_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
    let dup_hdr_input = format!("{dup_hdr_b64}.{claims_b64}");
    let dup_hdr_sig =
        base64url_encode(compute_hs256_mac(&key, dup_hdr_input.as_bytes()).as_slice());
    assert_eq!(
        verify_jwt_hs256(&format!("{dup_hdr_input}.{dup_hdr_sig}"), &key, &policy),
        Err(JwtError::InvalidJson)
    );

    // Explicit null for nbf / iat / jti in claims
    let hdr_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    for bad_claims_json in [
        r#"{"sub":"u","iss":"https://auth.example.test","aud":"api.example.test","exp":1700000900,"nbf":null}"#,
        r#"{"sub":"u","iss":"https://auth.example.test","aud":"api.example.test","exp":1700000900,"iat":null}"#,
        r#"{"sub":"u","iss":"https://auth.example.test","aud":"api.example.test","exp":1700000900,"jti":null}"#,
        r#"{"sub":"u","sub":"admin","iss":"https://auth.example.test","aud":"api.example.test","exp":1700000900}"#,
    ] {
        let bad_b64 = base64url_encode(bad_claims_json.as_bytes());
        let input = format!("{hdr_b64}.{bad_b64}");
        let sig = base64url_encode(compute_hs256_mac(&key, input.as_bytes()).as_slice());
        assert_eq!(
            verify_jwt_hs256(&format!("{input}.{sig}"), &key, &policy),
            Err(JwtError::InvalidJson)
        );
    }

    // Issuer and audience mismatch
    let mut bad_iss = claims.clone();
    bad_iss.iss = "https://evil.example".to_string();
    let bad_iss_tok = sign_jwt_hs256(&key, None, Some("JWT"), &bad_iss).unwrap();
    assert_eq!(
        verify_jwt_hs256(bad_iss_tok.as_str(), &key, &policy),
        Err(JwtError::InvalidIssuer {
            expected: "https://auth.example.test".into(),
            actual: "https://evil.example".into(),
        })
    );

    let mut bad_aud = claims.clone();
    bad_aud.aud = JwtAudience::from("other-api");
    let bad_aud_tok = sign_jwt_hs256(&key, None, Some("JWT"), &bad_aud).unwrap();
    assert_eq!(
        verify_jwt_hs256(bad_aud_tok.as_str(), &key, &policy),
        Err(JwtError::InvalidAudience {
            expected: "api.example.test".into(),
            actual: "other-api".into(),
        })
    );

    // Multi-audience accepted when expected_aud is included
    let mut multi_aud = claims;
    multi_aud.aud = JwtAudience::Multiple(vec![
        "other-service".to_string(),
        "api.example.test".to_string(),
    ]);
    let multi_aud_tok = sign_jwt_hs256(&key, None, Some("JWT"), &multi_aud).unwrap();
    assert_eq!(
        verify_jwt_hs256(multi_aud_tok.as_str(), &key, &policy),
        Ok(multi_aud)
    );
}

#[test]
fn sign_jwt_hs256_rejects_unsafe_kid() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let claims = sample_hs256_claims();
    for bad_kid in ["", ".", "..", "../secret", "a/b", "a\\b", "k\0id"] {
        assert_eq!(
            sign_jwt_hs256(&key, Some(bad_kid), Some("JWT"), &claims).unwrap_err(),
            JwtError::UnsafeKid
        );
    }
}

#[test]
fn jwt_decoders_and_verifier_reject_oversized_segments_before_decode() {
    let key = Hs256Key::new([0x5Au8; 32]);
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.test",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    );

    let oversized_hdr = "A".repeat(DEFAULT_MAX_JWT_HEADER_BYTES + 1);
    assert_eq!(
        decode_jwt_header(&oversized_hdr),
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_HEADER_BYTES + 1,
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        })
    );
    let oversized_hdr_tok = format!("{oversized_hdr}.AAAA.BBBB");
    assert_eq!(
        verify_jwt_hs256(&oversized_hdr_tok, &key, &policy),
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_HEADER_BYTES + 1,
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        })
    );

    let oversized_claims = "A".repeat(DEFAULT_MAX_JWT_CLAIMS_BYTES + 1);
    assert_eq!(
        decode_and_validate_jwt_claims(&oversized_claims, &policy),
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_CLAIMS_BYTES + 1,
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        })
    );
    let valid_hdr = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let oversized_claims_tok = format!("{valid_hdr}.{oversized_claims}.BBBB");
    assert_eq!(
        verify_jwt_hs256(&oversized_claims_tok, &key, &policy),
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_CLAIMS_BYTES + 1,
            max: DEFAULT_MAX_JWT_CLAIMS_BYTES,
        })
    );
}

#[test]
fn verify_jwt_hs256_and_split_jwt_parts_reject_oversized_signature_in_o1() {
    assert_eq!(DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES, 43);
    let key = Hs256Key::new([0x5Au8; 32]);
    let policy = JwtValidationPolicy::strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        30,
        Some(3_600),
    );

    // 1 MiB signature suffix rejected before split_jwt_parts
    let one_mib_sig = format!("AAAA.BBBB.{}", "C".repeat(1024 * 1024));
    assert_eq!(
        verify_jwt_hs256(&one_mib_sig, &key, &policy),
        Err(JwtError::TokenTooLarge {
            actual: one_mib_sig.len(),
            max: DEFAULT_MAX_JWT_HS256_TOKEN_BYTES,
        })
    );
    assert_eq!(
        split_jwt_parts(&one_mib_sig, SignatureRequirement::Required),
        Err(JwtError::TokenTooLarge {
            actual: one_mib_sig.len(),
            max: DEFAULT_MAX_JWT_TOKEN_BYTES,
        })
    );

    // Total length within cap, but signature exceeds 43 bytes -> rejected before base64 decode
    let overlong_sig = format!(
        "AAAA.BBBB.{}",
        "C".repeat(DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES + 1)
    );
    assert_eq!(
        verify_jwt_hs256(&overlong_sig, &key, &policy),
        Err(JwtError::TokenTooLarge {
            actual: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES + 1,
            max: DEFAULT_MAX_JWT_HS256_SIGNATURE_BYTES,
        })
    );
}

#[test]
fn verifiers_reject_empty_expected_iss_and_aud_even_when_claims_match() {
    let hs256_key = Hs256Key::new([0x5Au8; 32]);
    let eddsa_key = ed25519_dalek::SigningKey::from_bytes(&[0x66u8; 32]);
    let eddsa_vk = CanonicalEd25519Key::try_from_verifying_key(eddsa_key.verifying_key()).unwrap();

    // 1. Empty issuer in both claims and const-built policy must fail closed.
    let mut empty_iss_claims = sample_hs256_claims();
    empty_iss_claims.iss = String::new();
    let empty_iss_b64 = base64url_encode(&serde_json::to_vec(&empty_iss_claims).unwrap());
    let empty_iss_policy = JwtValidationPolicy::strict(
        "",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    );
    let expected_iss_err = Err(JwtError::InvalidIssuer {
        expected: "non-empty issuer".into(),
        actual: "".into(),
    });
    assert_eq!(
        decode_and_validate_jwt_claims(&empty_iss_b64, &empty_iss_policy),
        expected_iss_err
    );
    let hs256_empty_iss_tok =
        sign_jwt_hs256(&hs256_key, None, Some("JWT"), &empty_iss_claims).unwrap();
    assert_eq!(
        verify_jwt_hs256(hs256_empty_iss_tok.as_str(), &hs256_key, &empty_iss_policy),
        expected_iss_err
    );
    let eddsa_empty_iss_tok = sign_jwt_eddsa(&eddsa_key, &empty_iss_claims).unwrap();
    assert_eq!(
        verify_jwt_eddsa(eddsa_empty_iss_tok.as_str(), &eddsa_vk, &empty_iss_policy),
        expected_iss_err
    );

    // 2. Empty audience in both claims and const-built policy (including via with_expected_aud) must fail closed.
    let mut empty_aud_claims = sample_hs256_claims();
    empty_aud_claims.aud = JwtAudience::from("");
    let empty_aud_b64 = base64url_encode(&serde_json::to_vec(&empty_aud_claims).unwrap());
    let empty_aud_policy = JwtValidationPolicy::strict(
        "https://auth.example.test",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    )
    .with_expected_aud("");
    let expected_aud_err = Err(JwtError::InvalidAudience {
        expected: "non-empty audience".into(),
        actual: "".into(),
    });
    assert_eq!(
        decode_and_validate_jwt_claims(&empty_aud_b64, &empty_aud_policy),
        expected_aud_err
    );
    let hs256_empty_aud_tok =
        sign_jwt_hs256(&hs256_key, None, Some("JWT"), &empty_aud_claims).unwrap();
    assert_eq!(
        verify_jwt_hs256(hs256_empty_aud_tok.as_str(), &hs256_key, &empty_aud_policy),
        expected_aud_err
    );
    let eddsa_empty_aud_tok = sign_jwt_eddsa(&eddsa_key, &empty_aud_claims).unwrap();
    assert_eq!(
        verify_jwt_eddsa(eddsa_empty_aud_tok.as_str(), &eddsa_vk, &empty_aud_policy),
        expected_aud_err
    );
}

#[path = "jwt_verify/eddsa.rs"]
mod eddsa;
