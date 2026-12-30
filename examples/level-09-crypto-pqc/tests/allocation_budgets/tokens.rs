use level_09_crypto_pqc::tokens::{
    DEFAULT_JWT_MAX_TOKEN_AGE_SECS, Hs256Key, JwtClaims, JwtError, JwtValidationPolicy,
    PasetoLocalKey, PasetoLocalOutboundNonce, SignatureRequirement, derive_pkce_s256_challenge,
    open_paseto_v4_local_into, seal_paseto_v4_local_into, sign_jwt_hs256, split_jwt_parts,
    verify_jwt_hs256, verify_jwt_hs256_with_claims_hook, verify_pkce_s256,
};
use rl_alloc_counter::AllocDelta;

use super::ALLOC;

pub(crate) fn assert_tokens_zero_copy_and_paseto_into_budgets() {
    // 1) PKCE S256 verification runs with zero heap allocations.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = derive_pkce_s256_challenge(verifier).expect("valid PKCE verifier");
    assert!(
        ALLOC
            .assert_zero_allocs("verify_pkce_s256 valid", || {
                verify_pkce_s256(verifier, &challenge)
            })
            .expect("PKCE check succeeds")
    );

    // 2) JWT HS256 MAC-first rejection and zero-copy hook rejection allocate zero heap bytes.
    let key = Hs256Key::new([0x5Au8; 32]);
    let wrong_key = Hs256Key::new([0xA5u8; 32]);
    let claims = JwtClaims {
        sub: "svc-billing".to_string(),
        iss: "https://auth.example.internal".to_string(),
        aud: "billing-api".into(),
        jti: Some("jti-budget-1".to_string()),
        iat: Some(1_750_000_000),
        exp: 1_750_000_600,
        nbf: Some(1_750_000_000),
    };
    let policy = JwtValidationPolicy::try_strict(
        "https://auth.example.internal",
        "billing-api",
        Some("JWT"),
        1_750_000_100,
        15,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .expect("valid policy");

    let token = ALLOC
        .assert_max_allocs("sign_jwt_hs256", AllocDelta::new(2, 0), || {
            sign_jwt_hs256(&key, Some("k1"), Some("JWT"), &claims)
        })
        .expect("sign_jwt_hs256 succeeds");

    let parts = ALLOC
        .assert_zero_allocs("split_jwt_parts", || {
            split_jwt_parts(token.as_str(), SignatureRequirement::Required)
        })
        .expect("split_jwt_parts succeeds");
    assert!(!parts.signing_input().is_empty());

    assert_eq!(
        ALLOC.assert_zero_allocs("verify_jwt_hs256 wrong key MAC-first", || {
            verify_jwt_hs256(token.as_str(), &wrong_key, &policy)
        }),
        Err(JwtError::InvalidSignature)
    );

    #[derive(Debug, PartialEq, Eq)]
    enum HookErr {
        Jwt(JwtError),
        Revoked,
    }
    impl From<JwtError> for HookErr {
        fn from(err: JwtError) -> Self {
            Self::Jwt(err)
        }
    }
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_jwt_hs256_with_claims_hook revoked rejection", || {
            verify_jwt_hs256_with_claims_hook(token.as_str(), &key, &policy, |c| {
                if c.jti() == Some("jti-budget-1") {
                    Err(HookErr::Revoked)
                } else {
                    Ok(())
                }
            })
        }),
        Err(HookErr::Revoked)
    );

    // 3) PASETO v4.local stack-buffer roundtrip allocates zero heap bytes.
    let paseto_key = PasetoLocalKey::new([0x77u8; 32]);
    let nonce = PasetoLocalOutboundNonce::generate().expect("nonce");
    let mut tok_buf = [0u8; 512];
    let mut pt_out = [0u8; 128];
    let mut footer_out = [0u8; 64];

    let tok_len = ALLOC
        .assert_zero_allocs("seal_paseto_v4_local_into", || {
            seal_paseto_v4_local_into(&paseto_key, nonce, b"user-42", b"k1", b"ctx", &mut tok_buf)
        })
        .expect("seal succeeds")
        .len();
    let tok_str = std::str::from_utf8(&tok_buf[..tok_len]).expect("ascii paseto");
    let (pt, ftr) = ALLOC
        .assert_zero_allocs("open_paseto_v4_local_into", || {
            open_paseto_v4_local_into(&paseto_key, tok_str, b"ctx", &mut pt_out, &mut footer_out)
        })
        .expect("open succeeds");
    assert_eq!(pt, b"user-42");
    assert_eq!(ftr, b"k1");
}
