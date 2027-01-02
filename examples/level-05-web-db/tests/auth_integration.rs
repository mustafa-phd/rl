#![cfg(test)]
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use level_05_web_db::auth::*;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use token_primitives::{JwtError, PrimitiveError};

pub(crate) fn sample_jwt_claims() -> JwtClaims {
    JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.test".to_string(),
        aud: Audience::Single("level-05-api".to_string()),
        jti: Some("jti-001".to_string()),
        iat: Some(1_700_000_000),
        exp: 1_700_000_900,
        nbf: Some(1_700_000_000),
    }
}

pub(crate) fn sample_jwt_policy(now_unix: u64) -> JwtValidationPolicy<'static> {
    JwtValidationPolicy::try_strict(
        "https://auth.example.test",
        "level-05-api",
        Some("JWT"),
        now_unix,
        0,
        3_600,
    )
    .unwrap()
}

pub(crate) struct ManualClock {
    base: Instant,
    offset_secs: std::sync::atomic::AtomicU64,
}

impl ManualClock {
    pub(crate) fn new() -> Self {
        Self {
            base: Instant::now(),
            offset_secs: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn advance_secs(&self, secs: u64) {
        self.offset_secs
            .fetch_add(secs, std::sync::atomic::Ordering::SeqCst);
    }
}

impl MonotonicClock for ManualClock {
    fn now(&self) -> Instant {
        let secs = self.offset_secs.load(std::sync::atomic::Ordering::SeqCst);
        self.base + Duration::from_secs(secs)
    }
}

pub(crate) struct MockJwksProvider {
    fetch_count: std::sync::atomic::AtomicUsize,
    next_keys: std::sync::Mutex<Vec<(VerifyingKey, String)>>,
}

impl MockJwksProvider {
    pub(crate) fn new(keys: Vec<(VerifyingKey, String)>) -> Self {
        Self {
            fetch_count: std::sync::atomic::AtomicUsize::new(0),
            next_keys: std::sync::Mutex::new(keys),
        }
    }

    pub(crate) fn set_keys(&self, keys: Vec<(VerifyingKey, String)>) {
        *self.next_keys.lock().unwrap() = keys;
    }

    pub(crate) fn fetch_count(&self) -> usize {
        self.fetch_count.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl JwksProvider for MockJwksProvider {
    async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
        self.fetch_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let entries = self
            .next_keys
            .lock()
            .unwrap()
            .iter()
            .map(|(vk, kid)| JwkEntry::try_ed25519(kid.clone(), *vk))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(entries)
    }
}

pub(crate) fn sign_eddsa_with_custom_header(
    key: &SigningKey,
    header: &JwtHeader,
    claims: &JwtClaims,
) -> String {
    let header_b64 = token_primitives::base64url_encode(&serde_json::to_vec(header).unwrap());
    let claims_b64 = token_primitives::base64url_encode(&serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let sig_b64 =
        token_primitives::base64url_encode(&key.sign(signing_input.as_bytes()).to_bytes());
    format!("{signing_input}.{sig_b64}")
}

#[path = "auth_integration/eddsa_and_capacity.rs"]
mod eddsa_and_capacity;
#[path = "auth_integration/jwks_async.rs"]
mod jwks_async;
#[path = "auth_integration/oidc_hardening.rs"]
mod oidc_hardening;
#[path = "auth_integration/pkce_oidc_jwt.rs"]
mod pkce_oidc_jwt;
#[path = "auth_integration/revocation_async.rs"]
mod revocation_async;
