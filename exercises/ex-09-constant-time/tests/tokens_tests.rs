//! اختبارات أمن الرموز للمستوى 9: تحقق `JWT` الصارم، ترميز `PAE`، ومقارنة `PKCE S256` بزمن ثابت.

#![cfg(test)]
mod tokens_cases;

use ex_09_constant_time::{
    DEFAULT_MAX_TOKEN_AGE_SECS, JwtAudienceView, JwtClaimsView, JwtPolicy, MAX_LEEWAY_SECS,
    TokenValidationError,
};

pub(crate) fn default_policy() -> JwtPolicy<'static> {
    JwtPolicy::try_new(
        "https://idp.internal",
        "orders-api",
        2_000,
        30,
        DEFAULT_MAX_TOKEN_AGE_SECS,
    )
    .expect("valid default JwtPolicy")
}

#[test]
fn jwt_policy_try_new_rejects_empty_and_out_of_range_inputs() {
    assert_eq!(
        JwtPolicy::try_new(" ", "orders-api", 2_000, 30, DEFAULT_MAX_TOKEN_AGE_SECS),
        Err(TokenValidationError::EmptyIssuer)
    );
    assert_eq!(
        JwtPolicy::try_new(
            "https://idp.internal",
            "",
            2_000,
            30,
            DEFAULT_MAX_TOKEN_AGE_SECS
        ),
        Err(TokenValidationError::EmptyAudience)
    );
    assert_eq!(
        JwtPolicy::try_new(
            "https://idp.internal",
            "orders-api",
            2_000,
            MAX_LEEWAY_SECS + 1,
            DEFAULT_MAX_TOKEN_AGE_SECS,
        ),
        Err(TokenValidationError::ExcessiveLeeway)
    );
    assert_eq!(
        JwtPolicy::try_new("https://idp.internal", "orders-api", 2_000, 30, 0),
        Err(TokenValidationError::InvalidMaxTokenAge)
    );
    assert_eq!(
        JwtPolicy::try_new("https://idp.internal", "orders-api", 2_000, 30, u64::MAX),
        Err(TokenValidationError::InvalidMaxTokenAge)
    );

    let policy = default_policy();
    assert_eq!(policy.expected_iss(), "https://idp.internal");
    assert_eq!(policy.expected_aud(), "orders-api");
    assert_eq!(policy.now_unix(), 2_000);
    assert_eq!(policy.leeway_secs(), 30);
    assert_eq!(policy.max_token_age_secs(), DEFAULT_MAX_TOKEN_AGE_SECS);
    assert_eq!(
        ex_09_constant_time::validate_jwt_claims(&default_claims(), &policy),
        Ok(())
    );
}

pub(crate) fn default_claims() -> JwtClaimsView<'static> {
    JwtClaimsView {
        iss: "https://idp.internal",
        aud: JwtAudienceView::Single("orders-api"),
        exp: 2_100,
        nbf: Some(1_950),
        iat: Some(1_950),
    }
}
