#![cfg(test)]

use level_09_crypto_pqc::binary_vm::{BinaryParseError, slice_checked_region};
use level_09_crypto_pqc::tokens;
use level_09_fuzz::{
    fuzz_inbound_nonce_try_from_slice, fuzz_jwt_claims_hooks, fuzz_slice_checked_region,
};

#[derive(Debug, PartialEq, Eq)]
enum TestHookError {
    Jwt(token_primitives::JwtError),
    RevokedJti,
}

impl From<token_primitives::JwtError> for TestHookError {
    fn from(err: token_primitives::JwtError) -> Self {
        Self::Jwt(err)
    }
}

fn sample_policy() -> tokens::JwtValidationPolicy<'static> {
    tokens::JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        Some("at+jwt"),
        1_750_000_100,
        30,
        tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap()
    .try_with_pinned_kid("k-2026-01")
    .unwrap()
}

fn sample_claims() -> tokens::JwtClaims {
    tokens::JwtClaims {
        sub: "user-901".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: tokens::JwtAudience::Multiple(vec![
            "other-api".to_string(),
            "billing-api".to_string(),
        ]),
        jti: Some("jti-revokable-01".to_string()),
        iat: Some(1_750_000_050),
        exp: 1_750_000_700,
        nbf: Some(1_750_000_060),
    }
}

#[test]
fn hs256_and_decode_borrowed_claims_hooks_cover_accept_reject_and_prehook_failure() {
    let policy = sample_policy();
    let claims = sample_claims();
    let hs256_key = tokens::Hs256Key::new([0x5Au8; 32]);
    let wrong_hs256_key = tokens::Hs256Key::new([0x99u8; 32]);

    let tok = tokens::sign_jwt_hs256(&hs256_key, Some("k-2026-01"), Some("at+jwt"), &claims)
        .expect("valid sign_jwt_hs256 must succeed");
    let parts = token_primitives::split_jwt_parts(
        tok.as_str(),
        token_primitives::SignatureRequirement::Required,
    )
    .expect("token must split");

    let mut saw_sub = String::new();
    let dec_ok: Result<tokens::JwtClaims, TestHookError> =
        token_primitives::decode_and_validate_jwt_claims_with_hook(
            parts.claims_b64(),
            &policy,
            |claims_ref| {
                saw_sub = claims_ref.sub().to_string();
                assert_eq!(claims_ref.jti(), Some("jti-revokable-01"));
                Ok(())
            },
        );
    assert_eq!(dec_ok, Ok(claims.clone()));
    assert_eq!(saw_sub, "user-901");

    let dec_revoked: Result<tokens::JwtClaims, TestHookError> =
        token_primitives::decode_and_validate_jwt_claims_with_hook(
            parts.claims_b64(),
            &policy,
            |claims_ref| {
                if claims_ref.jti() == Some("jti-revokable-01") {
                    Err(TestHookError::RevokedJti)
                } else {
                    Ok(())
                }
            },
        );
    assert_eq!(dec_revoked, Err(TestHookError::RevokedJti));

    let hs_ok: Result<tokens::JwtClaims, TestHookError> =
        token_primitives::verify_jwt_hs256_with_claims_hook(
            tok.as_str(),
            &hs256_key,
            &policy,
            |claims_ref| {
                assert_eq!(claims_ref.sub(), "user-901");
                Ok(())
            },
        );
    assert_eq!(hs_ok, Ok(claims));

    let hs_revoked: Result<tokens::JwtClaims, TestHookError> =
        token_primitives::verify_jwt_hs256_with_claims_hook(
            tok.as_str(),
            &hs256_key,
            &policy,
            |_| Err(TestHookError::RevokedJti),
        );
    assert_eq!(hs_revoked, Err(TestHookError::RevokedJti));

    let mut hs_hook_called = false;
    let hs_bad_mac: Result<tokens::JwtClaims, TestHookError> =
        token_primitives::verify_jwt_hs256_with_claims_hook(
            tok.as_str(),
            &wrong_hs256_key,
            &policy,
            |_| {
                hs_hook_called = true;
                Ok(())
            },
        );
    assert_eq!(
        hs_bad_mac,
        Err(TestHookError::Jwt(
            token_primitives::JwtError::InvalidSignature
        ))
    );
    assert!(!hs_hook_called);
}

#[test]
fn eddsa_borrowed_claims_hook_covers_accept_reject_and_prehook_failure() {
    let policy = sample_policy();
    let claims = sample_claims();
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32]);
    let vk = token_primitives::CanonicalEd25519Key::try_from_verifying_key(sk.verifying_key())
        .expect("canonical Ed25519 key");
    let wrong_vk = token_primitives::CanonicalEd25519Key::try_from_verifying_key(
        ed25519_dalek::SigningKey::from_bytes(&[0x45u8; 32]).verifying_key(),
    )
    .expect("canonical wrong Ed25519 key");

    let safe_hdr = tokens::SafeJwtHeader::eddsa()
        .with_kid("k-2026-01")
        .expect("safe kid")
        .with_typ("at+jwt")
        .expect("safe typ");
    let eddsa_tok = token_primitives::sign_jwt_eddsa_with_header(&sk, &safe_hdr, &claims)
        .expect("EdDSA token signs");
    let eddsa_parts = token_primitives::split_jwt_parts(
        eddsa_tok.as_str(),
        token_primitives::SignatureRequirement::Required,
    )
    .expect("EdDSA token splits");
    let eddsa_proof = token_primitives::ValidatedJwtHeader::validate(
        eddsa_parts.header_b64(),
        &["EdDSA"],
        &policy,
    )
    .expect("ValidatedJwtHeader::validate accepts EdDSA");

    let eddsa_ok: Result<tokens::JwtClaims, TestHookError> =
        token_primitives::verify_eddsa_signature_and_claims_with_hook(
            eddsa_parts,
            eddsa_proof,
            &vk,
            &policy,
            |claims_ref| {
                assert_eq!(claims_ref.sub(), "user-901");
                assert_eq!(claims_ref.jti(), Some("jti-revokable-01"));
                Ok(())
            },
        );
    assert_eq!(eddsa_ok, Ok(claims));

    let eddsa_revoked: Result<tokens::JwtClaims, TestHookError> =
        token_primitives::verify_eddsa_signature_and_claims_with_hook(
            eddsa_parts,
            eddsa_proof,
            &vk,
            &policy,
            |_| Err(TestHookError::RevokedJti),
        );
    assert_eq!(eddsa_revoked, Err(TestHookError::RevokedJti));

    let mut eddsa_hook_called = false;
    let eddsa_bad_sig: Result<tokens::JwtClaims, TestHookError> =
        token_primitives::verify_eddsa_signature_and_claims_with_hook(
            eddsa_parts,
            eddsa_proof,
            &wrong_vk,
            &policy,
            |_| {
                eddsa_hook_called = true;
                Ok(())
            },
        );
    assert_eq!(
        eddsa_bad_sig,
        Err(TestHookError::Jwt(
            token_primitives::JwtError::InvalidSignature
        ))
    );
    assert!(!eddsa_hook_called);
}

#[test]
fn fuzz_jwt_claims_hooks_runs_accept_and_reject_modes() {
    for (reject_flag, multi_aud, typ_sel) in [
        (0u8, 0u8, 0u8),
        (1u8, 0u8, 1u8),
        (0u8, 1u8, 2u8),
        (1u8, 1u8, 2u8),
    ] {
        let mut input = vec![0x37u8; 32]; // key_bytes
        input.push(reject_flag);
        input.push(multi_aud);
        input.push(typ_sel);
        input.push(4);
        input.extend_from_slice(b"sub1");
        input.push(5);
        input.extend_from_slice(b"jti-1");
        input.push(3);
        input.extend_from_slice(b"aud");
        fuzz_jwt_claims_hooks(&input);
    }
    fuzz_jwt_claims_hooks(&[]);
}

#[test]
fn validated_jwt_header_validate_and_sign_jwt_hs256_edges() {
    let policy = sample_policy();
    let claims = sample_claims();
    let key = tokens::Hs256Key::new([0x21u8; 32]);

    // sign_jwt_hs256 rejects unsafe kid and invalid typ
    assert_eq!(
        tokens::sign_jwt_hs256(&key, Some("../bad"), Some("at+jwt"), &claims).unwrap_err(),
        tokens::JwtError::UnsafeKid
    );
    assert!(matches!(
        tokens::sign_jwt_hs256(&key, Some("k-2026-01"), Some("bad/typ/extra"), &claims),
        Err(tokens::JwtError::InvalidTokenType { .. })
    ));

    // Valid signing with typ = Some("at+jwt") and typ = None
    let at_tok = tokens::sign_jwt_hs256(&key, Some("k-2026-01"), Some("at+jwt"), &claims)
        .expect("at+jwt token signs");
    let parts = tokens::split_jwt_parts(at_tok.as_str(), tokens::SignatureRequirement::Required)
        .expect("splits");

    let validated = tokens::ValidatedJwtHeader::validate(parts.header_b64(), &["HS256"], &policy)
        .expect("HS256 header validates");
    assert_eq!(validated.alg(), "HS256");
    assert_eq!(validated.typ(), Some("at+jwt"));
    assert_eq!(validated.kid(), Some("k-2026-01"));

    // Empty or mismatched allowlist fails closed
    assert!(tokens::ValidatedJwtHeader::validate(parts.header_b64(), &[], &policy).is_err());
    assert!(matches!(
        tokens::ValidatedJwtHeader::validate(parts.header_b64(), &["EdDSA"], &policy),
        Err(tokens::JwtError::DisallowedAlgorithm(_))
    ));

    let no_typ_tok = tokens::sign_jwt_hs256(&key, Some("k-2026-01"), None, &claims)
        .expect("typ=None token signs");
    let no_typ_policy = policy.try_with_expected_typ(None).unwrap();
    assert_eq!(
        tokens::verify_jwt_hs256(no_typ_tok.as_str(), &key, &no_typ_policy)
            .expect("typ=None token verifies"),
        claims
    );
}

#[test]
fn slice_checked_region_and_inbound_nonce_try_from_slice_edges() {
    let buf = [10u8, 20, 30, 40, 50, 60];
    assert_eq!(
        slice_checked_region(&buf, 2, 2, 2),
        Ok(&[30, 40, 50, 60][..])
    );
    assert_eq!(slice_checked_region(&buf, 6, 0, 8), Ok(&[][..]));
    assert_eq!(
        slice_checked_region(&buf, 4, 2, 2),
        Err(BinaryParseError::OutOfBounds)
    );
    assert_eq!(
        slice_checked_region(&buf, 0, u64::MAX, 2),
        Err(BinaryParseError::OffsetOverflow)
    );
    assert_eq!(
        slice_checked_region(&buf, u64::MAX, 1, 1),
        Err(BinaryParseError::OffsetOverflow)
    );

    // Exercise fuzz_slice_checked_region on overflow, out-of-bounds, and valid cases
    for (offset, count, entry_size) in [
        (0u64, 0u64, 0u64),
        (1, 2, 2),
        (4, 2, 2),
        (0, u64::MAX, 2),
        (u64::MAX, 1, 1),
    ] {
        let mut input = Vec::new();
        input.extend_from_slice(&offset.to_le_bytes());
        input.extend_from_slice(&count.to_le_bytes());
        input.extend_from_slice(&entry_size.to_le_bytes());
        input.extend_from_slice(&buf);
        fuzz_slice_checked_region(&input);
    }
    fuzz_slice_checked_region(&[]);

    // Direct check of InboundNonce::try_from_slice on both domains
    assert!(level_09_crypto_pqc::aead::AesGcmInboundNonce::try_from_slice(&[0u8; 11]).is_none());
    let aes_n = level_09_crypto_pqc::aead::AesGcmInboundNonce::try_from_slice(&[0x7Au8; 12])
        .expect("12-byte slice must succeed");
    assert_eq!(aes_n.as_slice(), &[0x7Au8; 12]);
    assert!(token_primitives::PasetoLocalInboundNonce::try_from_slice(&[0u8; 31]).is_none());
    let paseto_n = token_primitives::PasetoLocalInboundNonce::try_from_slice(&[0x5Bu8; 32])
        .expect("32-byte slice must succeed");
    assert_eq!(paseto_n.as_slice(), &[0x5Bu8; 32]);
    fuzz_inbound_nonce_try_from_slice(&[0x7Au8; 12]);
    fuzz_inbound_nonce_try_from_slice(&[0x5Bu8; 32]);
}

#[test]
fn sign_jwt_hs256_with_unvalidated_header_forged_headers_fail_strict_verification() {
    let policy = sample_policy();
    let claims = sample_claims();
    let key = tokens::Hs256Key::new([0x5Au8; 32]);

    let forged_headers = [
        token_primitives::JwtHeader {
            alg: "none".to_string(),
            kid: Some("k-2026-01".to_string()),
            typ: Some("at+jwt".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
        token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some("k-2026-01".to_string()),
            typ: Some("at+jwt".to_string()),
            jku: Some("https://attacker.example/jwks.json".to_string()),
            x5u: None,
            crit: None,
        },
        token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some("k-2026-01".to_string()),
            typ: Some("at+jwt".to_string()),
            jku: None,
            x5u: Some("https://attacker.example/cert.pem".to_string()),
            crit: None,
        },
        token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some("k-2026-01".to_string()),
            typ: Some("at+jwt".to_string()),
            jku: None,
            x5u: None,
            crit: Some(vec!["exp".to_string()]),
        },
        token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some("../../etc/passwd".to_string()),
            typ: Some("at+jwt".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
        token_primitives::JwtHeader {
            alg: "HS256".to_string(),
            kid: Some("k-2026-01".to_string()),
            typ: Some("bad/typ/extra".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
    ];

    for hdr in &forged_headers {
        let forged_tok =
            token_primitives::sign_jwt_hs256_with_unvalidated_header(&key, hdr, &claims)
                .expect("forged header signing must succeed without panic");
        assert!(
            tokens::verify_jwt_hs256(forged_tok.as_str(), &key, &policy).is_err(),
            "forged header {hdr:?} must fail strict verification"
        );
    }

    // Exercise fuzz_tokens with >= 40-byte inputs covering forged-header variants.
    for variant in 0u8..6 {
        let mut seed = vec![0x33u8; 64];
        seed[39] = variant;
        level_09_fuzz::fuzz_tokens(&seed);
    }
}

#[test]
fn canonical_level09_tokens_paseto_v4_public_and_eddsa_sign_verify_roundtrips() {
    use ed25519_dalek::SigningKey;

    let paseto_sk = SigningKey::from_bytes(&[0x3Cu8; 32]);
    let paseto_vk =
        tokens::CanonicalEd25519Key::try_from_verifying_key(paseto_sk.verifying_key()).unwrap();
    let message = br#"{"sub":"user-42","role":"auditor"}"#;
    let footer = br#"{"kid":"k4.pid.2026-01"}"#;
    let implicit = b"tenant=acme;env=prod";

    let paseto_tok = tokens::sign_paseto_v4_public(&paseto_sk, message, footer, implicit).unwrap();
    let mut tok_buf = [0u8; 512];
    let into_tok =
        tokens::sign_paseto_v4_public_into(&paseto_sk, message, footer, implicit, &mut tok_buf)
            .unwrap();
    assert_eq!(into_tok.expose_secret(), paseto_tok.as_str());
    let (v_msg, v_ftr) =
        tokens::verify_paseto_v4_public(&paseto_vk, paseto_tok.as_str(), implicit).unwrap();
    assert_eq!(v_msg, message);
    assert_eq!(v_ftr, footer);

    let jwt_sk = SigningKey::from_bytes(&[0x51u8; 32]);
    let jwt_vk =
        tokens::CanonicalEd25519Key::try_from_verifying_key(jwt_sk.verifying_key()).unwrap();
    let claims = tokens::JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: tokens::JwtAudience::from("billing-api"),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
        jti: None,
    };
    let base_policy = tokens::JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        30,
        tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();
    let tok = tokens::sign_jwt_eddsa(&jwt_sk, &claims).unwrap();
    assert_eq!(
        tokens::verify_jwt_eddsa(tok.as_str(), &jwt_vk, &base_policy),
        Ok(claims.clone())
    );
    let kid_tok = tokens::sign_jwt_eddsa_with_kid(&jwt_sk, "ed-2026-01", &claims).unwrap();
    let pinned_policy = base_policy.try_with_pinned_kid("ed-2026-01").unwrap();
    assert_eq!(
        tokens::verify_jwt_eddsa(kid_tok.as_str(), &jwt_vk, &pinned_policy),
        Ok(claims.clone())
    );
    let safe_hdr = tokens::SafeJwtHeader::eddsa()
        .with_kid("ed-2026-01")
        .unwrap()
        .with_typ("at+jwt")
        .unwrap();
    let at_tok = tokens::sign_jwt_eddsa_with_header(&jwt_sk, &safe_hdr, &claims).unwrap();
    let at_policy = pinned_policy.try_with_expected_typ(Some("at+jwt")).unwrap();
    assert_eq!(
        tokens::verify_jwt_eddsa(at_tok.as_str(), &jwt_vk, &at_policy),
        Ok(claims)
    );
}
