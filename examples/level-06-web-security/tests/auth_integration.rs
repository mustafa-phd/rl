#![cfg(test)]
#![forbid(unsafe_code)]

use level_06_web_security::auth::*;

fn strict_hs256_policy(now_unix: u64) -> JwtValidationPolicy<'static> {
    JwtValidationPolicy::try_strict(
        "https://auth.example.com",
        "api.example.com",
        Some("JWT"),
        now_unix,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap()
    .try_with_separate_leeways(0, DEFAULT_JWT_MAX_LEEWAY_SECS)
    .unwrap()
}

#[path = "auth_integration/jwt_and_url.rs"]
mod jwt_and_url;
#[path = "auth_integration/rate_limiter_core.rs"]
mod rate_limiter_core;
#[path = "auth_integration/rate_limiter_dos.rs"]
mod rate_limiter_dos;
