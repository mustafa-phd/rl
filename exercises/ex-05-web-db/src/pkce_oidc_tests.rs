use super::*;
use crate::auth_tokens::DEFAULT_JWT_MAX_LEEWAY_SECS;

#[test]
fn pkce_verifier_rules_and_constant_time_challenge_comparison() {
    let valid = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    assert_eq!(validate_pkce_verifier(valid), Ok(()));
    assert_eq!(validate_pkce_verifier(&"a".repeat(128)), Ok(()));

    assert_eq!(
        validate_pkce_verifier("short"),
        Err(PkceError::InvalidLength(5))
    );
    assert_eq!(
        validate_pkce_verifier(&"a".repeat(129)),
        Err(PkceError::InvalidLength(129))
    );
    let invalid_char = format!("{}!", "a".repeat(42));
    assert_eq!(
        validate_pkce_verifier(&invalid_char),
        Err(PkceError::DisallowedByte(b'!'))
    );

    assert!(verify_pkce_challenge_ct("E9Melhoa2Owv", "E9Melhoa2Owv"));
    assert!(!verify_pkce_challenge_ct("E9Melhoa2Owv", "E9Melhoa2Owx"));
    assert!(!verify_pkce_challenge_ct("short", "longer"));
    assert!(!verify_pkce_challenge_ct("", ""));
}

#[test]
fn oidc_validation_policy_rejects_empty_and_unbounded_inputs() {
    assert_eq!(
        OidcValidationPolicy::new("  ", "n", "https://idp.test", "client-1", 1_500),
        Err(OidcError::EmptyState)
    );
    assert_eq!(
        OidcValidationPolicy::new("s", "", "https://idp.test", "client-1", 1_500),
        Err(OidcError::EmptyNonce)
    );
    assert_eq!(
        OidcValidationPolicy::new("s", "n", " ", "client-1", 1_500),
        Err(OidcError::EmptyIssuer)
    );
    assert_eq!(
        OidcValidationPolicy::new("s", "n", "https://idp.test", "", 1_500),
        Err(OidcError::EmptyAudience)
    );

    let base = OidcValidationPolicy::new("s", "n", "https://idp.test", "client-1", 1_500)
        .expect("valid base OIDC policy");
    assert_eq!(base.expected_state(), "s");
    assert_eq!(base.expected_nonce(), "n");
    assert_eq!(base.expected_iss(), "https://idp.test");
    assert_eq!(base.expected_aud(), "client-1");
    assert_eq!(base.expected_azp(), None);
    assert_eq!(base.now_unix(), 1_500);
    assert_eq!(base.leeway_secs(), 0);
    assert_eq!(base.max_token_age_secs(), DEFAULT_JWT_MAX_TOKEN_AGE_SECS);

    assert_eq!(
        base.with_expected_azp("   "),
        Err(OidcError::EmptyAuthorizedParty)
    );
    assert_eq!(
        base.with_leeway_secs(DEFAULT_JWT_MAX_LEEWAY_SECS + 1),
        Err(OidcError::ExcessiveLeeway)
    );
    assert_eq!(
        base.with_max_token_age_secs(0),
        Err(OidcError::InvalidMaxTokenAge)
    );
    assert_eq!(
        base.with_max_token_age_secs(MAX_OIDC_TOKEN_AGE_SECS + 1),
        Err(OidcError::InvalidMaxTokenAge)
    );
    assert!(validate_oidc_callback("s", &base_oidc_claims(), &base).is_err());
}

fn base_oidc_claims() -> OidcClaims {
    OidcClaims {
        iss: "https://idp.example.test".to_string(),
        aud: OidcAudience::from("client-1"),
        azp: None,
        nonce: "nonce-123".to_string(),
        iat: Some(1_000),
        exp: 2_000,
        nbf: Some(1_000),
    }
}

fn assert_oidc_identity_and_azp_checks(claims: &OidcClaims, policy: &OidcValidationPolicy<'_>) {
    let multi_aud_claims = |azp: Option<&str>| OidcClaims {
        aud: OidcAudience::from(vec!["client-other".to_string(), "client-1".to_string()]),
        azp: azp.map(String::from),
        ..base_oidc_claims()
    };
    assert_eq!(validate_oidc_callback("state-ok", claims, policy), Ok(()));
    assert_eq!(
        validate_oidc_callback("state-bad", claims, policy),
        Err(OidcError::StateMismatch)
    );
    assert_eq!(
        validate_oidc_callback("", claims, policy),
        Err(OidcError::StateMismatch)
    );
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            claims,
            &OidcValidationPolicy::new(
                policy.expected_state(),
                "nonce-other",
                policy.expected_iss(),
                policy.expected_aud(),
                policy.now_unix(),
            )
            .unwrap(),
        ),
        Err(OidcError::NonceMismatch)
    );
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            claims,
            &OidcValidationPolicy::new(
                policy.expected_state(),
                policy.expected_nonce(),
                "https://other.example.test",
                policy.expected_aud(),
                policy.now_unix(),
            )
            .unwrap(),
        ),
        Err(OidcError::IssuerMismatch)
    );
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            claims,
            &OidcValidationPolicy::new(
                policy.expected_state(),
                policy.expected_nonce(),
                policy.expected_iss(),
                "client-2",
                policy.now_unix(),
            )
            .unwrap(),
        ),
        Err(OidcError::AudienceMismatch)
    );
    let empty_aud_claims = OidcClaims {
        aud: OidcAudience::Multiple(Vec::new()),
        ..base_oidc_claims()
    };
    assert!(empty_aud_claims.aud.is_empty());
    assert_eq!(
        validate_oidc_callback("state-ok", &empty_aud_claims, policy),
        Err(OidcError::AudienceMismatch)
    );

    // OIDC Core 1.0 §3.1.3.7: الرمز متعدد الجماهير يتطلب azp مطابقًا للعميل
    let multi_aud_without_azp = multi_aud_claims(None);
    assert_eq!(multi_aud_without_azp.aud.len(), 2);
    assert_eq!(
        validate_oidc_callback("state-ok", &multi_aud_without_azp, policy),
        Err(OidcError::MissingAuthorizedParty)
    );
    assert_eq!(
        validate_oidc_callback("state-ok", &multi_aud_claims(Some("client-1")), policy),
        Ok(())
    );
    let multi_aud_bad_azp = multi_aud_claims(Some("client-other"));
    assert_eq!(
        validate_oidc_callback("state-ok", &multi_aud_bad_azp, policy),
        Err(OidcError::InvalidAuthorizedParty)
    );
    let custom_azp_policy = policy.with_expected_azp("client-other").unwrap();
    assert_eq!(
        validate_oidc_callback("state-ok", &multi_aud_bad_azp, &custom_azp_policy),
        Ok(())
    );
    let single_aud_bad_azp = OidcClaims {
        azp: Some("client-evil".to_string()),
        ..base_oidc_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &single_aud_bad_azp, policy),
        Err(OidcError::InvalidAuthorizedParty)
    );
    let single_aud_valid_azp = OidcClaims {
        azp: Some("client-1".to_string()),
        ..base_oidc_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &single_aud_valid_azp, policy),
        Ok(())
    );
}

fn assert_oidc_time_window_and_ttl_checks(claims: &OidcClaims, policy: &OidcValidationPolicy<'_>) {
    assert_eq!(
        policy.with_leeway_secs(DEFAULT_JWT_MAX_LEEWAY_SECS + 1),
        Err(OidcError::ExcessiveLeeway)
    );
    for bad_nbf in [2_000, 2_500] {
        let bad_window = OidcClaims {
            nbf: Some(bad_nbf),
            exp: 2_000,
            ..base_oidc_claims()
        };
        assert_eq!(
            validate_oidc_callback("state-ok", &bad_window, policy),
            Err(OidcError::InvalidTimeWindow)
        );
    }
    let iat_after_exp = OidcClaims {
        iat: Some(2_000),
        exp: 2_000,
        ..base_oidc_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &iat_after_exp, policy),
        Err(OidcError::InvalidIssuedAt)
    );
    let future_iat = OidcClaims {
        iat: Some(1_531),
        exp: 2_000,
        ..base_oidc_claims()
    };
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &future_iat,
            &policy.with_leeway_secs(30).unwrap(),
        ),
        Err(OidcError::InvalidIssuedAt)
    );
    assert_eq!(
        validate_oidc_callback("state-ok", claims, &policy.with_now_unix(1_999)),
        Ok(())
    );
    for expired_now in [2_000, 2_001] {
        assert_eq!(
            validate_oidc_callback("state-ok", claims, &policy.with_now_unix(expired_now)),
            Err(OidcError::Expired)
        );
    }
    let not_yet_valid_claims = OidcClaims {
        iat: Some(900),
        nbf: Some(1_000),
        ..base_oidc_claims()
    };
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &not_yet_valid_claims,
            &policy.with_now_unix(999),
        ),
        Err(OidcError::NotYetValid)
    );
}

#[test]
fn oidc_callback_validates_state_nonce_and_time_claims() {
    let claims = base_oidc_claims();
    let injected_now_unix: u64 = 1_500;
    let policy = OidcValidationPolicy::new(
        "state-ok",
        "nonce-123",
        "https://idp.example.test",
        "client-1",
        injected_now_unix,
    )
    .expect("valid OidcValidationPolicy");
    assert_eq!(policy.max_token_age_secs(), DEFAULT_JWT_MAX_TOKEN_AGE_SECS);
    assert_eq!(claims.aud.len(), 1);
    assert!(!claims.aud.is_empty());

    assert_oidc_identity_and_azp_checks(&claims, &policy);
    assert_oidc_time_window_and_ttl_checks(&claims, &policy);

    // سقف العمر الثلاثي (مطابق لـ token-primitives):
    let long_lived_claims = OidcClaims {
        iat: Some(1_000),
        exp: 1_000 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1,
        nbf: Some(1_000),
        ..base_oidc_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &long_lived_claims, &policy),
        Err(OidcError::TokenLifetimeExceeded)
    );
    let exact_max_ttl_claims = OidcClaims {
        iat: Some(1_000),
        exp: 1_000 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        nbf: Some(1_000),
        ..base_oidc_claims()
    };
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &exact_max_ttl_claims,
            &policy
                .with_now_unix(1_000 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 10)
                .with_leeway_secs(30)
                .unwrap(),
        ),
        Err(OidcError::TokenLifetimeExceeded)
    );
    let no_iat_valid = OidcClaims {
        iat: None,
        exp: 1_500 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        nbf: Some(1_000),
        ..base_oidc_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &no_iat_valid, &policy),
        Ok(())
    );
    let no_iat_too_long = OidcClaims {
        iat: None,
        exp: 1_500 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1,
        nbf: Some(1_000),
        ..base_oidc_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &no_iat_too_long, &policy),
        Err(OidcError::TokenLifetimeExceeded)
    );
    let max_exp_claims = OidcClaims {
        iat: None,
        exp: u64::MAX,
        nbf: Some(1_000),
        ..claims
    };
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &max_exp_claims,
            &policy.with_leeway_secs(30).unwrap(),
        ),
        Err(OidcError::TokenLifetimeExceeded)
    );
}
