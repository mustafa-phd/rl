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
fn oidc_callback_validates_state_nonce_and_time_claims() {
    let base_claims = || OidcClaims {
        iss: "https://idp.example.test".to_string(),
        aud: OidcAudience::from("client-1"),
        azp: None,
        nonce: "nonce-123".to_string(),
        iat: Some(1_000),
        exp: 2_000,
        nbf: Some(1_000),
    };
    let multi_aud_claims = |azp: Option<&str>| OidcClaims {
        aud: OidcAudience::from(vec!["client-other".to_string(), "client-1".to_string()]),
        azp: azp.map(String::from),
        ..base_claims()
    };
    let claims = base_claims();
    // ساعة اختبار حتمية محقونة صراحةً عبر now_unix (لا نستخدم ساعة حقيقية ولا طابع 2023 ثابتًا)
    let injected_now_unix: u64 = 1_500;
    let policy = OidcValidationPolicy::new(
        "state-ok",
        "nonce-123",
        "https://idp.example.test",
        "client-1",
        injected_now_unix,
    );
    assert_eq!(policy.max_token_age_secs, DEFAULT_JWT_MAX_TOKEN_AGE_SECS);
    assert_eq!(claims.aud.len(), 1);
    assert!(!claims.aud.is_empty());

    assert_eq!(validate_oidc_callback("state-ok", &claims, &policy), Ok(()));

    // رفض state و nonce و iss و aud غير المطابقة
    assert_eq!(
        validate_oidc_callback("state-bad", &claims, &policy),
        Err(OidcError::StateMismatch)
    );
    assert_eq!(
        validate_oidc_callback("", &claims, &policy),
        Err(OidcError::StateMismatch)
    );
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &claims,
            &OidcValidationPolicy {
                expected_nonce: "nonce-other",
                ..policy
            },
        ),
        Err(OidcError::NonceMismatch)
    );
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &claims,
            &OidcValidationPolicy {
                expected_iss: "https://other.example.test",
                ..policy
            },
        ),
        Err(OidcError::IssuerMismatch)
    );
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &claims,
            &OidcValidationPolicy {
                expected_aud: "client-2",
                ..policy
            },
        ),
        Err(OidcError::AudienceMismatch)
    );
    let empty_aud_claims = OidcClaims {
        aud: OidcAudience::Multiple(Vec::new()),
        ..base_claims()
    };
    assert!(empty_aud_claims.aud.is_empty());
    assert_eq!(
        validate_oidc_callback("state-ok", &empty_aud_claims, &policy),
        Err(OidcError::AudienceMismatch)
    );

    // OIDC Core 1.0 §3.1.3.7: الرمز متعدد الجماهير يتطلب azp مطابقًا للعميل
    let multi_aud_without_azp = multi_aud_claims(None);
    assert_eq!(multi_aud_without_azp.aud.len(), 2);
    assert_eq!(
        validate_oidc_callback("state-ok", &multi_aud_without_azp, &policy),
        Err(OidcError::MissingAuthorizedParty)
    );

    let multi_aud_valid_azp = multi_aud_claims(Some("client-1"));
    assert_eq!(
        validate_oidc_callback("state-ok", &multi_aud_valid_azp, &policy),
        Ok(())
    );

    let multi_aud_bad_azp = multi_aud_claims(Some("client-other"));
    assert_eq!(
        validate_oidc_callback("state-ok", &multi_aud_bad_azp, &policy),
        Err(OidcError::InvalidAuthorizedParty)
    );

    // عند تحديد expected_azp صراحةً تُطابَق به مطالبة azp
    let custom_azp_policy = OidcValidationPolicy {
        expected_azp: Some("client-other"),
        ..policy
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &multi_aud_bad_azp, &custom_azp_policy),
        Ok(())
    );

    // حتى مع جمهور مفرد: وجود azp غير مطابق يُرفض
    let single_aud_bad_azp = OidcClaims {
        azp: Some("client-evil".to_string()),
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &single_aud_bad_azp, &policy),
        Err(OidcError::InvalidAuthorizedParty)
    );
    let single_aud_valid_azp = OidcClaims {
        azp: Some("client-1".to_string()),
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &single_aud_valid_azp, &policy),
        Ok(())
    );

    // سقف هامش انحراف الساعة <= DEFAULT_JWT_MAX_LEEWAY_SECS
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &claims,
            &OidcValidationPolicy {
                leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
                ..policy
            },
        ),
        Err(OidcError::ExcessiveLeeway)
    );

    // رفض النوافذ الزمنية الفارغة أو المعكوسة (nbf >= exp)
    let inverted_window = OidcClaims {
        nbf: Some(2_000),
        exp: 2_000,
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &inverted_window, &policy),
        Err(OidcError::InvalidTimeWindow)
    );
    let reversed_window = OidcClaims {
        nbf: Some(2_500),
        exp: 2_000,
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &reversed_window, &policy),
        Err(OidcError::InvalidTimeWindow)
    );

    // رفض iat >= exp أو iat في المستقبل بعد now + leeway
    let iat_after_exp = OidcClaims {
        iat: Some(2_000),
        exp: 2_000,
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &iat_after_exp, &policy),
        Err(OidcError::InvalidIssuedAt)
    );
    let future_iat = OidcClaims {
        iat: Some(1_531),
        exp: 2_000,
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &future_iat,
            &OidcValidationPolicy {
                leeway_secs: 30,
                ..policy
            },
        ),
        Err(OidcError::InvalidIssuedAt)
    );

    // حدود exp و nbf الدقيقة
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &claims,
            &OidcValidationPolicy {
                now_unix: 1_999,
                ..policy
            },
        ),
        Ok(())
    );
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &claims,
            &OidcValidationPolicy {
                now_unix: 2_000,
                ..policy
            },
        ),
        Err(OidcError::Expired)
    );
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &claims,
            &OidcValidationPolicy {
                now_unix: 2_001,
                ..policy
            },
        ),
        Err(OidcError::Expired)
    );
    let not_yet_valid_claims = OidcClaims {
        iat: Some(900),
        nbf: Some(1_000),
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &not_yet_valid_claims,
            &OidcValidationPolicy {
                now_unix: 999,
                ..policy
            },
        ),
        Err(OidcError::NotYetValid)
    );

    // سقف العمر الثلاثي (مطابق لـ token-primitives):
    // 1) exp - iat > max_token_age_secs
    let long_lived_claims = OidcClaims {
        iat: Some(1_000),
        exp: 1_000 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1,
        nbf: Some(1_000),
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &long_lived_claims, &policy),
        Err(OidcError::TokenLifetimeExceeded)
    );

    // 2) now - iat > max_token_age_secs داخل نافذة هامش ما بعد انتهاء exp
    let exact_max_ttl_claims = OidcClaims {
        iat: Some(1_000),
        exp: 1_000 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        nbf: Some(1_000),
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback(
            "state-ok",
            &exact_max_ttl_claims,
            &OidcValidationPolicy {
                now_unix: 1_000 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 10,
                leeway_secs: 30,
                ..policy
            },
        ),
        Err(OidcError::TokenLifetimeExceeded)
    );

    // 3) غياب iat (iat: None): الفحص الاحتياطي exp - now <= max_token_age_secs
    let no_iat_valid = OidcClaims {
        iat: None,
        exp: 1_500 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        nbf: Some(1_000),
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &no_iat_valid, &policy),
        Ok(())
    );
    let no_iat_too_long = OidcClaims {
        iat: None,
        exp: 1_500 + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1,
        nbf: Some(1_000),
        ..base_claims()
    };
    assert_eq!(
        validate_oidc_callback("state-ok", &no_iat_too_long, &policy),
        Err(OidcError::TokenLifetimeExceeded)
    );

    // أمان الفيضان عند u64::MAX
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
            &OidcValidationPolicy {
                leeway_secs: 30,
                ..policy
            },
        ),
        Err(OidcError::TokenLifetimeExceeded)
    );
}
