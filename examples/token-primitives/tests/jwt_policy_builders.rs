#![cfg(test)]
#![forbid(unsafe_code)]

use token_primitives::{
    DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtError, JwtTemporalPolicy, JwtValidationPolicy,
    MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
};

#[test]
fn policy_constructors_unify_max_token_age_cap_between_1_and_86400() {
    let now = 1_750_000_100;
    let over_cap = MAX_ALLOWED_JWT_TOKEN_AGE_SECS + 1;
    let expected_exceeded = JwtError::TokenLifetimeExceeded {
        lifetime_secs: over_cap,
        max_token_age_secs: MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
    };

    // JwtTemporalPolicy::new
    assert_eq!(
        JwtTemporalPolicy::new(now, 0, 0, 0),
        Err(JwtError::InvalidMaxTokenAge)
    );
    assert_eq!(
        JwtTemporalPolicy::new(now, 0, 0, over_cap),
        Err(expected_exceeded)
    );
    assert!(JwtTemporalPolicy::new(now, 0, 0, 1).is_ok());
    assert!(JwtTemporalPolicy::new(now, 0, 0, DEFAULT_JWT_MAX_TOKEN_AGE_SECS).is_ok());
    assert!(JwtTemporalPolicy::new(now, 0, 0, MAX_ALLOWED_JWT_TOKEN_AGE_SECS).is_ok());

    // JwtTemporalPolicy::with_max_token_age
    let base_temporal = JwtTemporalPolicy::with_uniform_leeway(now, 10).unwrap();
    assert_eq!(
        base_temporal.with_max_token_age(0),
        Err(JwtError::InvalidMaxTokenAge)
    );
    assert_eq!(
        base_temporal.with_max_token_age(over_cap),
        Err(expected_exceeded)
    );
    assert!(
        base_temporal
            .with_max_token_age(DEFAULT_JWT_MAX_TOKEN_AGE_SECS)
            .is_ok()
    );
    assert!(
        base_temporal
            .with_max_token_age(MAX_ALLOWED_JWT_TOKEN_AGE_SECS)
            .is_ok()
    );

    // JwtValidationPolicy::try_strict
    assert_eq!(
        JwtValidationPolicy::try_strict("iss", "aud", Some("JWT"), now, 0, 0),
        Err(JwtError::InvalidMaxTokenAge)
    );
    assert_eq!(
        JwtValidationPolicy::try_strict("iss", "aud", Some("JWT"), now, 0, over_cap),
        Err(expected_exceeded)
    );
    assert!(matches!(
        JwtValidationPolicy::try_strict("", "aud", Some("JWT"), now, 0, 3_600),
        Err(JwtError::InvalidIssuer { .. })
    ));
    assert!(matches!(
        JwtValidationPolicy::try_strict("iss", "", Some("JWT"), now, 0, 3_600),
        Err(JwtError::InvalidAudience { .. })
    ));
    assert!(matches!(
        JwtValidationPolicy::try_strict("iss", "aud", Some(""), now, 0, 3_600),
        Err(JwtError::InvalidTokenType { .. })
    ));
    let base_validation = JwtValidationPolicy::try_strict(
        "iss",
        "aud",
        Some("JWT"),
        now,
        10,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap();
    assert!(
        JwtValidationPolicy::try_strict(
            "iss",
            "aud",
            Some("JWT"),
            now,
            0,
            MAX_ALLOWED_JWT_TOKEN_AGE_SECS
        )
        .is_ok()
    );

    // Fallible mutators on JwtValidationPolicy
    assert_eq!(
        base_validation.try_with_max_token_age(0),
        Err(JwtError::InvalidMaxTokenAge)
    );
    assert_eq!(
        base_validation.try_with_max_token_age(over_cap),
        Err(expected_exceeded)
    );
    assert!(base_validation.try_with_max_token_age(1).is_ok());
    assert!(
        base_validation
            .try_with_max_token_age(MAX_ALLOWED_JWT_TOKEN_AGE_SECS)
            .is_ok()
    );
    assert!(matches!(
        base_validation.try_with_expected_iss(""),
        Err(JwtError::InvalidIssuer { .. })
    ));
    assert!(matches!(
        base_validation.try_with_expected_aud(""),
        Err(JwtError::InvalidAudience { .. })
    ));
    assert!(matches!(
        base_validation.try_with_expected_typ(Some("")),
        Err(JwtError::InvalidTokenType { .. })
    ));
    assert_eq!(
        base_validation.try_with_pinned_kid("../etc"),
        Err(JwtError::UnsafeKid)
    );
    assert_eq!(
        base_validation.try_with_separate_leeways(31, 0),
        Err(JwtError::ExcessiveLeeway {
            leeway_secs: 31,
            max_leeway_secs: 30,
        })
    );
    assert_eq!(
        base_validation
            .try_with_expected_iss("https://new-iss.test")
            .unwrap()
            .try_with_expected_aud("new-aud")
            .unwrap()
            .try_with_expected_typ(Some("at+jwt"))
            .unwrap()
            .expected_typ(),
        Some("at+jwt")
    );
}
