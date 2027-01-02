use super::*;
use ed25519_dalek::{Signer as _, SigningKey};
use token_primitives::{
    DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtAudience, JwtHeader, SignatureRequirement, sign_jws_compact,
    split_jwt_parts,
};

fn sample_claims() -> JwtClaims {
    JwtClaims {
        sub: "user-jwks-1".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: JwtAudience::from("orders-api"),
        jti: Some("jti-jwks-1".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    }
}

fn sign_custom(key: &SigningKey, header: &JwtHeader, claims: &JwtClaims) -> String {
    sign_jws_compact::<64, _, _>(header, claims, |signing_input| {
        key.sign(signing_input).to_bytes()
    })
    .unwrap()
    .as_str()
    .to_string()
}

#[test]
fn jwks_two_step_enforces_phase2_expected_typ_and_normalization() {
    let sk = SigningKey::from_bytes(&[0x21u8; 32]);
    let entry = JwkKeyMaterial {
        alg: JwkAlgorithm::EdDsa,
        verifying_key: CanonicalEd25519Key::try_from_verifying_key(sk.verifying_key()).unwrap(),
    };
    let claims = sample_claims();
    let bootstrap_policy = JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "orders-api",
        None,
        1_750_000_100,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();
    let strict_at_policy = bootstrap_policy
        .try_with_expected_typ(Some("at+jwt"))
        .unwrap();

    // 1. typ="JWT" passes bootstrap lookup but fails step-2 policy expecting "at+jwt".
    let jwt_tok = sign_custom(
        &sk,
        &JwtHeader {
            alg: "EdDSA".to_string(),
            typ: Some("JWT".to_string()),
            kid: Some("kid-1".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
        &claims,
    );
    let parts = split_jwt_parts(&jwt_tok, SignatureRequirement::Required).unwrap();
    let proof = ValidatedJwtHeader::validate(
        parts.header_b64(),
        JwkAlgorithm::SUPPORTED_ALGORITHMS,
        &bootstrap_policy,
    )
    .unwrap();
    assert_eq!(proof.typ(), Some("JWT"));
    assert_eq!(
        JwksVerifier::<StaticJwksProvider>::verify_with_entry(
            parts,
            proof,
            &entry,
            &strict_at_policy,
            None,
        ),
        Err(AuthError::Jwt(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: Some("JWT".into()),
        }))
    );

    // 2. Missing typ fails step-2 policy expecting "at+jwt".
    let untyped_tok = sign_custom(
        &sk,
        &JwtHeader {
            alg: "EdDSA".to_string(),
            typ: None,
            kid: Some("kid-1".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
        &claims,
    );
    let untyped_parts = split_jwt_parts(&untyped_tok, SignatureRequirement::Required).unwrap();
    let untyped_proof = ValidatedJwtHeader::validate(
        untyped_parts.header_b64(),
        JwkAlgorithm::SUPPORTED_ALGORITHMS,
        &bootstrap_policy,
    )
    .unwrap();
    assert_eq!(
        JwksVerifier::<StaticJwksProvider>::verify_with_entry(
            untyped_parts,
            untyped_proof,
            &entry,
            &strict_at_policy,
            None,
        ),
        Err(AuthError::Jwt(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: None,
        }))
    );

    // 3. "application/at+jwt" passes step-2 policy expecting "at+jwt".
    let at_tok = sign_custom(
        &sk,
        &JwtHeader {
            alg: "EdDSA".to_string(),
            typ: Some("application/at+jwt".to_string()),
            kid: Some("kid-1".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
        &claims,
    );
    let at_parts = split_jwt_parts(&at_tok, SignatureRequirement::Required).unwrap();
    let at_proof = ValidatedJwtHeader::validate(
        at_parts.header_b64(),
        JwkAlgorithm::SUPPORTED_ALGORITHMS,
        &bootstrap_policy,
    )
    .unwrap();
    assert_eq!(at_proof.typ(), Some("application/at+jwt"));
    assert_eq!(
        JwksVerifier::<StaticJwksProvider>::verify_with_entry(
            at_parts,
            at_proof,
            &entry,
            &strict_at_policy,
            None,
        )
        .as_ref(),
        Ok(&claims)
    );

    // 4. Oversized typ fails closed at step-1 validation.
    let oversized_tok = sign_custom(
        &sk,
        &JwtHeader {
            alg: "EdDSA".to_string(),
            typ: Some("a".repeat(80)),
            kid: Some("kid-1".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
        &claims,
    );
    let oversized_parts = split_jwt_parts(&oversized_tok, SignatureRequirement::Required).unwrap();
    assert!(matches!(
        ValidatedJwtHeader::validate(
            oversized_parts.header_b64(),
            JwkAlgorithm::SUPPORTED_ALGORITHMS,
            &bootstrap_policy,
        ),
        Err(JwtError::InvalidTokenType { .. })
    ));
}

struct StaticJwksProvider;

impl JwksProvider for StaticJwksProvider {
    async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
        Ok(Vec::new())
    }
}

struct OversizedJwksProvider {
    entries: Vec<JwkEntry>,
    fetches: std::sync::atomic::AtomicUsize,
}

impl JwksProvider for OversizedJwksProvider {
    async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
        self.fetches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.entries.clone())
    }
}

#[test]
fn jwks_verifier_rejects_oversized_initial_keys_and_preserves_copy_error() {
    rl_test_utils::assert_copy::<JwksError>();

    let sk1 = SigningKey::from_bytes(&[0x31u8; 32]);
    let sk2 = SigningKey::from_bytes(&[0x32u8; 32]);
    let entries = vec![
        JwkEntry::try_ed25519("kid-1", sk1.verifying_key()).unwrap(),
        JwkEntry::try_ed25519("kid-2", sk2.verifying_key()).unwrap(),
    ];

    let err = JwksVerifier::with_max_keys(entries, 60, 1, StaticJwksProvider)
        .err()
        .expect("oversized initial JWKS must fail closed");
    assert_eq!(err, JwksError::TooManyKeys { actual: 2, max: 1 });
}

#[tokio::test]
async fn jwks_verifier_rejects_oversized_refresh_without_mutating_snapshot() {
    let sk1 = SigningKey::from_bytes(&[0x41u8; 32]);
    let sk2 = SigningKey::from_bytes(&[0x42u8; 32]);
    let sk3 = SigningKey::from_bytes(&[0x43u8; 32]);
    let claims = sample_claims();
    let policy = JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "orders-api",
        None,
        1_750_000_100,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();

    let provider = OversizedJwksProvider {
        entries: vec![
            JwkEntry::try_ed25519("kid-1", sk1.verifying_key()).unwrap(),
            JwkEntry::try_ed25519("kid-2", sk2.verifying_key()).unwrap(),
            JwkEntry::try_ed25519("kid-3", sk3.verifying_key()).unwrap(),
        ],
        fetches: std::sync::atomic::AtomicUsize::new(0),
    };
    let verifier = JwksVerifier::with_max_keys(
        vec![JwkEntry::try_ed25519("kid-1", sk1.verifying_key()).unwrap()],
        60,
        2,
        provider,
    )
    .unwrap();
    assert_eq!(verifier.max_keys(), 2);
    assert_eq!(verifier.cached_key_count(), 1);

    // 1. تحديث يعيد 3 مفاتيح مقابل max_keys=2 يُرفض بـ TooManyKeys
    let tok_missing = sign_custom(
        &sk3,
        &JwtHeader {
            alg: "EdDSA".to_string(),
            typ: Some("JWT".to_string()),
            kid: Some("kid-3".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
        &claims,
    );
    assert_eq!(
        verifier.verify_jwt(&tok_missing, &policy, None).await,
        Err(AuthError::Jwks(JwksError::TooManyKeys {
            actual: 3,
            max: 2,
        }))
    );
    assert_eq!(
        verifier
            .provider()
            .fetches
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    // 2. اللقطة السابقة (kid-1) تبقى صالحة دون تعديل، والتبريد يمنع إعادة الجلب
    assert_eq!(verifier.cached_key_count(), 1);
    let tok_valid = sign_custom(
        &sk1,
        &JwtHeader {
            alg: "EdDSA".to_string(),
            typ: Some("JWT".to_string()),
            kid: Some("kid-1".to_string()),
            jku: None,
            x5u: None,
            crit: None,
        },
        &claims,
    );
    assert_eq!(
        verifier.verify_jwt(&tok_valid, &policy, None).await,
        Ok(claims)
    );
    assert_eq!(
        verifier.verify_jwt(&tok_missing, &policy, None).await,
        Err(AuthError::Jwks(JwksError::UnknownKeyId("kid-3".into())))
    );
    assert_eq!(
        verifier
            .provider()
            .fetches
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}
