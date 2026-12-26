//! اختبارات أمن الرموز للمستوى 9: تحقق `JWT` الصارم، ترميز `PAE`، ومقارنة `PKCE S256` بزمن ثابت.

mod tokens_cases;

use ex_09_constant_time::{DEFAULT_MAX_TOKEN_AGE_SECS, JwtAudienceView, JwtClaimsView, JwtPolicy};

pub(crate) fn default_policy() -> JwtPolicy<'static> {
    JwtPolicy {
        expected_iss: "https://idp.internal",
        expected_aud: "orders-api",
        now_unix: 2_000,
        leeway_secs: 30,
        max_token_age_secs: DEFAULT_MAX_TOKEN_AGE_SECS,
    }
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
