#![forbid(unsafe_code)]

use serde::Deserialize;
use token_primitives::{
    DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtAudience, JwtError,
    JwtTemporalClaims, JwtTemporalPolicy, JwtValidationPolicy, deserialize_non_null_u64,
    revocation_retain_until_unix, validate_jwt_leeway, validate_jwt_temporal_claims,
};

#[test]
fn validate_leeway_enforces_30_second_maximum() {
    assert_eq!(validate_jwt_leeway(0), Ok(()));
    assert_eq!(validate_jwt_leeway(30), Ok(()));
    assert_eq!(
        validate_jwt_leeway(31),
        Err(JwtError::ExcessiveLeeway {
            leeway_secs: 31,
            max_leeway_secs: 30,
        })
    );
    assert_eq!(
        validate_jwt_leeway(60),
        Err(JwtError::ExcessiveLeeway {
            leeway_secs: 60,
            max_leeway_secs: 30,
        })
    );
}

#[test]
fn revocation_retain_until_unix_adds_bounded_leeway_and_saturates() {
    assert_eq!(
        revocation_retain_until_unix(1_700_000_000, 0),
        Ok(1_700_000_000)
    );
    assert_eq!(
        revocation_retain_until_unix(1_700_000_000, DEFAULT_JWT_MAX_LEEWAY_SECS),
        Ok(1_700_000_030)
    );
    assert_eq!(
        revocation_retain_until_unix(u64::MAX - 5, DEFAULT_JWT_MAX_LEEWAY_SECS),
        Ok(u64::MAX)
    );
    assert_eq!(
        revocation_retain_until_unix(1_700_000_000, DEFAULT_JWT_MAX_LEEWAY_SECS + 1),
        Err(JwtError::ExcessiveLeeway {
            leeway_secs: 31,
            max_leeway_secs: 30,
        })
    );
}

#[test]
fn jwt_audience_supports_single_multiple_empty_and_serde_roundtrip() {
    let single_from_str: JwtAudience = "billing-api".into();
    let single_from_string: JwtAudience = String::from("billing-api").into();
    assert_eq!(single_from_str, single_from_string);
    assert!(single_from_str.contains("billing-api"));
    assert!(!single_from_str.contains("admin-api"));
    assert_eq!(single_from_str.len(), 1);
    assert!(!single_from_str.is_empty());
    assert_eq!(single_from_str.as_display_string(), "billing-api");

    let multi: JwtAudience = vec!["api-a".to_string(), "api-b".to_string()].into();
    assert!(multi.contains("api-a"));
    assert!(multi.contains("api-b"));
    assert!(!multi.contains("api-c"));
    assert_eq!(multi.len(), 2);
    assert!(!multi.is_empty());
    assert_eq!(multi.as_display_string(), "api-a,api-b");

    let empty_single = JwtAudience::from("");
    assert!(empty_single.is_empty());
    assert_eq!(empty_single.len(), 1);
    assert!(!empty_single.contains("billing-api"));

    let empty_multi = JwtAudience::from(Vec::<String>::new());
    assert!(empty_multi.is_empty());
    assert_eq!(empty_multi.len(), 0);
    assert!(!empty_multi.contains("billing-api"));
    assert_eq!(empty_multi.as_display_string(), "");

    // RFC 7519 untagged JSON serialization/deserialization
    assert_eq!(
        serde_json::from_str::<JwtAudience>(r#""billing-api""#).unwrap(),
        single_from_str
    );
    assert_eq!(
        serde_json::from_str::<JwtAudience>(r#"["api-a","api-b"]"#).unwrap(),
        multi
    );
    assert_eq!(
        serde_json::from_str::<JwtAudience>(r#"[]"#).unwrap(),
        empty_multi
    );
    assert_eq!(
        serde_json::to_string(&single_from_str).unwrap(),
        r#""billing-api""#
    );
    assert_eq!(
        serde_json::to_string(&multi).unwrap(),
        r#"["api-a","api-b"]"#
    );
}

#[test]
fn deserialize_non_null_u64_rejects_null_and_preserves_absent() {
    #[derive(Debug, PartialEq, Eq, Deserialize)]
    struct Sample {
        #[serde(default, deserialize_with = "deserialize_non_null_u64")]
        nbf: Option<u64>,
    }

    assert_eq!(
        serde_json::from_str::<Sample>(r#"{}"#).unwrap(),
        Sample { nbf: None }
    );
    assert_eq!(
        serde_json::from_str::<Sample>(r#"{"nbf":1750000000}"#).unwrap(),
        Sample {
            nbf: Some(1_750_000_000)
        }
    );
    assert!(serde_json::from_str::<Sample>(r#"{"nbf":null}"#).is_err());
}

#[test]
fn validate_jwt_temporal_claims_rejects_inverted_windows_invalid_iat_and_excessive_leeway() {
    let now = 1_750_000_100;
    let policy = JwtTemporalPolicy::with_uniform_leeway(now, DEFAULT_JWT_MAX_LEEWAY_SECS).unwrap();
    assert_eq!(policy.now_unix(), now);
    assert_eq!(policy.exp_nbf_leeway_secs(), DEFAULT_JWT_MAX_LEEWAY_SECS);
    assert_eq!(policy.iat_leeway_secs(), DEFAULT_JWT_MAX_LEEWAY_SECS);

    // Valid window passes
    let valid = JwtTemporalClaims {
        iat: Some(1_750_000_000),
        nbf: Some(1_750_000_000),
        exp: 1_750_000_600,
    };
    assert_eq!(validate_jwt_temporal_claims(&valid, &policy), Ok(()));

    // nbf == exp (empty [nbf, exp) window) must fail closed even within leeway
    let empty_window = JwtTemporalClaims {
        iat: Some(1_750_000_000),
        nbf: Some(1_750_000_100),
        exp: 1_750_000_100,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&empty_window, &policy),
        Err(JwtError::InvalidTimeWindow {
            nbf: 1_750_000_100,
            exp: 1_750_000_100,
        })
    );

    // nbf > exp within 2 * leeway_secs must fail closed instead of being accepted
    let inverted_window = JwtTemporalClaims {
        iat: Some(1_750_000_000),
        nbf: Some(1_750_000_120),
        exp: 1_750_000_080,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&inverted_window, &policy),
        Err(JwtError::InvalidTimeWindow {
            nbf: 1_750_000_120,
            exp: 1_750_000_080,
        })
    );

    // iat == exp must fail closed
    let iat_eq_exp = JwtTemporalClaims {
        iat: Some(1_750_000_110),
        nbf: None,
        exp: 1_750_000_110,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&iat_eq_exp, &policy),
        Err(JwtError::InvalidIssuedAt {
            iat: 1_750_000_110,
            exp: 1_750_000_110,
            now,
        })
    );

    // iat > exp must fail closed
    let iat_gt_exp = JwtTemporalClaims {
        iat: Some(1_750_000_120),
        nbf: None,
        exp: 1_750_000_110,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&iat_gt_exp, &policy),
        Err(JwtError::InvalidIssuedAt {
            iat: 1_750_000_120,
            exp: 1_750_000_110,
            now,
        })
    );

    // iat > now + leeway_secs must fail closed (boundary +0 passes, +1 fails)
    let iat_at_boundary = JwtTemporalClaims {
        iat: Some(now + DEFAULT_JWT_MAX_LEEWAY_SECS),
        nbf: None,
        exp: now + DEFAULT_JWT_MAX_LEEWAY_SECS + 60,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&iat_at_boundary, &policy),
        Ok(())
    );

    let iat_past_boundary = JwtTemporalClaims {
        iat: Some(now + DEFAULT_JWT_MAX_LEEWAY_SECS + 1),
        nbf: None,
        exp: now + DEFAULT_JWT_MAX_LEEWAY_SECS + 61,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&iat_past_boundary, &policy),
        Err(JwtError::InvalidIssuedAt {
            iat: now + DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            exp: now + DEFAULT_JWT_MAX_LEEWAY_SECS + 61,
            now,
        })
    );

    // Excessive leeway on either exp_nbf_leeway_secs or iat_leeway_secs must fail closed at construction
    assert_eq!(
        JwtTemporalPolicy::new(
            now,
            DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        ),
        Err(JwtError::ExcessiveLeeway {
            leeway_secs: 31,
            max_leeway_secs: 30,
        })
    );

    assert_eq!(
        JwtTemporalPolicy::new(
            now,
            0,
            DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        ),
        Err(JwtError::ExcessiveLeeway {
            leeway_secs: 31,
            max_leeway_secs: 30,
        })
    );

    assert_eq!(
        JwtTemporalPolicy::new(now, 0, 0, Some(0)),
        Err(JwtError::InvalidMaxTokenAge)
    );
    assert_eq!(
        policy.with_max_token_age(Some(0)),
        Err(JwtError::InvalidMaxTokenAge)
    );
}

#[test]
fn validate_jwt_temporal_claims_handles_u64_max_saturation_and_strict_exp_nbf() {
    // u64::MAX saturation: now = u64::MAX - 5, leeway = 30, iat = u64::MAX - 1, exp = u64::MAX
    let max_policy = JwtTemporalPolicy::with_uniform_leeway(u64::MAX - 5, 30).unwrap();
    let max_valid = JwtTemporalClaims {
        iat: Some(u64::MAX - 1),
        nbf: Some(u64::MAX - 1),
        exp: u64::MAX,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&max_valid, &max_policy),
        Ok(())
    );

    // iat = u64::MAX with exp = u64::MAX fails closed (iat >= exp)
    let max_iat = JwtTemporalClaims {
        iat: Some(u64::MAX),
        nbf: None,
        exp: u64::MAX,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&max_iat, &max_policy),
        Err(JwtError::InvalidIssuedAt {
            iat: u64::MAX,
            exp: u64::MAX,
            now: u64::MAX - 5,
        })
    );

    // now = u64::MAX with exp = u64::MAX fails closed as TokenExpired (saturating_add)
    let at_max_policy = JwtTemporalPolicy::with_uniform_leeway(u64::MAX, 30).unwrap();
    assert_eq!(
        validate_jwt_temporal_claims(&max_valid, &at_max_policy),
        Err(JwtError::TokenExpired {
            exp: u64::MAX,
            now: u64::MAX,
        })
    );

    // strict_exp_nbf enforces zero leeway for exp/nbf while allowing bounded skew for iat
    let strict = JwtTemporalPolicy::strict_exp_nbf(1_500, 30).unwrap();
    let strict_ok = JwtTemporalClaims {
        iat: Some(1_530),
        nbf: Some(1_500),
        exp: 1_531,
    };
    assert_eq!(validate_jwt_temporal_claims(&strict_ok, &strict), Ok(()));

    let strict_nbf_fail = JwtTemporalClaims {
        iat: Some(1_500),
        nbf: Some(1_501),
        exp: 2_000,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&strict_nbf_fail, &strict),
        Err(JwtError::TokenNotYetValid {
            nbf: 1_501,
            now: 1_500,
        })
    );

    let strict_exp_fail = JwtTemporalClaims {
        iat: Some(1_400),
        nbf: Some(1_400),
        exp: 1_500,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&strict_exp_fail, &strict),
        Err(JwtError::TokenExpired {
            exp: 1_500,
            now: 1_500,
        })
    );
}

#[test]
fn validate_jwt_temporal_claims_enforces_max_token_age_bounds_and_saturation() {
    let now = 1_750_000_100;
    let default_policy = JwtTemporalPolicy::with_uniform_leeway(now, 30).unwrap();
    assert_eq!(
        default_policy.max_token_age_secs(),
        Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS)
    );
    assert_eq!(
        JwtTemporalPolicy::strict_exp_nbf(now, 30)
            .unwrap()
            .max_token_age_secs(),
        Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS)
    );

    // 1) Exact boundary with iat (exp - iat == max_age) passes; +1s fails
    let policy = JwtTemporalPolicy::with_uniform_leeway(now, 30)
        .unwrap()
        .with_max_token_age(Some(900))
        .unwrap();
    let boundary_with_iat = JwtTemporalClaims {
        iat: Some(1_750_000_000),
        nbf: None,
        exp: 1_750_000_900,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&boundary_with_iat, &policy),
        Ok(())
    );

    let oversized_ttl = JwtTemporalClaims {
        iat: Some(1_750_000_000),
        nbf: None,
        exp: 1_750_000_901,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&oversized_ttl, &policy),
        Err(JwtError::TokenLifetimeExceeded {
            lifetime_secs: 901,
            max_token_age_secs: 900,
        })
    );

    // 2) Age check with iat (now - iat > max_age even when exp - iat <= max_age under leeway)
    let leeway_age_policy = JwtTemporalPolicy::with_uniform_leeway(1_750_000_910, 30)
        .unwrap()
        .with_max_token_age(Some(900))
        .unwrap();
    assert_eq!(
        validate_jwt_temporal_claims(&boundary_with_iat, &leeway_age_policy),
        Err(JwtError::TokenLifetimeExceeded {
            lifetime_secs: 910,
            max_token_age_secs: 900,
        })
    );

    // 3) Missing iat: exp - now == max_age passes; +1s fails
    let no_iat_boundary = JwtTemporalClaims {
        iat: None,
        nbf: None,
        exp: now + 900,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&no_iat_boundary, &policy),
        Ok(())
    );

    let no_iat_oversized = JwtTemporalClaims {
        iat: None,
        nbf: None,
        exp: now + 901,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&no_iat_oversized, &policy),
        Err(JwtError::TokenLifetimeExceeded {
            lifetime_secs: 901,
            max_token_age_secs: 900,
        })
    );

    // 4) Explicitly disabling the cap via None allows long-lived tokens
    let uncapped = policy.with_max_token_age(None).unwrap();
    assert_eq!(
        validate_jwt_temporal_claims(&oversized_ttl, &uncapped),
        Ok(())
    );
    assert_eq!(
        validate_jwt_temporal_claims(&no_iat_oversized, &uncapped),
        Ok(())
    );

    // 5) u64::MAX saturation without panic (with and without iat)
    let zero_now_policy = JwtTemporalPolicy::with_uniform_leeway(0, 30).unwrap();
    let max_ttl_with_iat = JwtTemporalClaims {
        iat: Some(0),
        nbf: None,
        exp: u64::MAX,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&max_ttl_with_iat, &zero_now_policy),
        Err(JwtError::TokenLifetimeExceeded {
            lifetime_secs: u64::MAX,
            max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        })
    );

    let max_ttl_no_iat = JwtTemporalClaims {
        iat: None,
        nbf: None,
        exp: u64::MAX,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&max_ttl_no_iat, &zero_now_policy),
        Err(JwtError::TokenLifetimeExceeded {
            lifetime_secs: u64::MAX,
            max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        })
    );

    // Near u64::MAX within cap passes cleanly
    let near_max_policy = JwtTemporalPolicy::with_uniform_leeway(u64::MAX - 5, 30)
        .unwrap()
        .with_max_token_age(Some(10))
        .unwrap();
    let near_max_claims = JwtTemporalClaims {
        iat: Some(u64::MAX - 10),
        nbf: None,
        exp: u64::MAX,
    };
    assert_eq!(
        validate_jwt_temporal_claims(&near_max_claims, &near_max_policy),
        Ok(())
    );
}

#[test]
fn policy_constructors_unify_max_token_age_cap_between_1_and_3600() {
    let now = 1_750_000_100;
    let over_cap = DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1;
    let expected_exceeded = JwtError::TokenLifetimeExceeded {
        lifetime_secs: over_cap,
        max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    };

    // JwtTemporalPolicy::new
    assert_eq!(
        JwtTemporalPolicy::new(now, 0, 0, Some(0)),
        Err(JwtError::InvalidMaxTokenAge)
    );
    assert_eq!(
        JwtTemporalPolicy::new(now, 0, 0, Some(over_cap)),
        Err(expected_exceeded)
    );
    assert!(JwtTemporalPolicy::new(now, 0, 0, Some(1)).is_ok());
    assert!(JwtTemporalPolicy::new(now, 0, 0, Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS)).is_ok());
    assert!(JwtTemporalPolicy::new(now, 0, 0, None).is_ok());

    // JwtTemporalPolicy::with_max_token_age
    let base_temporal = JwtTemporalPolicy::with_uniform_leeway(now, 10).unwrap();
    assert_eq!(
        base_temporal.with_max_token_age(Some(0)),
        Err(JwtError::InvalidMaxTokenAge)
    );
    assert_eq!(
        base_temporal.with_max_token_age(Some(over_cap)),
        Err(expected_exceeded)
    );
    assert!(
        base_temporal
            .with_max_token_age(Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS))
            .is_ok()
    );
    assert!(base_temporal.with_max_token_age(None).is_ok());

    // JwtValidationPolicy::try_strict
    assert_eq!(
        JwtValidationPolicy::try_strict("iss", "aud", Some("JWT"), now, 0, Some(0)),
        Err(JwtError::InvalidMaxTokenAge)
    );
    assert_eq!(
        JwtValidationPolicy::try_strict("iss", "aud", Some("JWT"), now, 0, Some(over_cap)),
        Err(expected_exceeded)
    );
    let base_validation = JwtValidationPolicy::try_strict(
        "iss",
        "aud",
        Some("JWT"),
        now,
        10,
        Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
    )
    .unwrap();
    assert!(JwtValidationPolicy::try_strict("iss", "aud", Some("JWT"), now, 0, None).is_ok());

    // JwtValidationPolicy::try_with_max_token_age
    assert_eq!(
        base_validation.try_with_max_token_age(Some(0)),
        Err(JwtError::InvalidMaxTokenAge)
    );
    assert_eq!(
        base_validation.try_with_max_token_age(Some(over_cap)),
        Err(expected_exceeded)
    );
    assert!(base_validation.try_with_max_token_age(Some(1)).is_ok());
    assert!(base_validation.try_with_max_token_age(None).is_ok());
}
