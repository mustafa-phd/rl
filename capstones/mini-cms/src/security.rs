//! Stage 5: Production hardening primitives — session-bound HMAC-SHA256 `CSRF` tokens,
//! fixed-window per-key `RateLimiter`, and `IdempotencyStore` for safe retries.

use std::collections::HashMap;
use std::time::Instant;

use base64ct::{Base64UrlUnpadded, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

use crate::auth::SigningKey;
use crate::error::CmsError;

type HmacSha256 = Hmac<Sha256>;

const CSRF_DOMAIN: &[u8] = b"mini-cms:csrf:v1:";

/// Header carrying the session-bound CSRF token on mutating admin requests.
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Session-bound HMAC-SHA256 CSRF token issuer and constant-time verifier.
pub struct CsrfProtector {
    key: SigningKey,
}

impl CsrfProtector {
    /// Creates a new `CsrfProtector` with an OS CSPRNG secret key.
    pub fn try_new() -> Result<Self, CmsError> {
        Ok(Self {
            key: SigningKey::generate()?,
        })
    }

    /// Issues a deterministic session-bound CSRF token for `session_id`.
    pub fn issue_for_session(&self, session_id: &str) -> Result<String, CmsError> {
        let mac = self.compute_mac(session_id.as_bytes())?;
        Ok(Base64UrlUnpadded::encode_string(&mac))
    }

    /// Verifies `provided_token` against `session_id` in constant time.
    pub fn verify_for_session(
        &self,
        session_id: &str,
        provided_token: &str,
    ) -> Result<(), CmsError> {
        let mut provided = [0u8; 32];
        let decoded = Base64UrlUnpadded::decode(provided_token, &mut provided)
            .map_err(|_| CmsError::Forbidden)?;
        if decoded.len() != 32 {
            return Err(CmsError::Forbidden);
        }
        let expected = self.compute_mac(session_id.as_bytes())?;
        if bool::from(expected.ct_eq(&provided)) {
            Ok(())
        } else {
            Err(CmsError::Forbidden)
        }
    }

    fn compute_mac(&self, session_id: &[u8]) -> Result<[u8; 32], CmsError> {
        let mut mac = HmacSha256::new_from_slice(self.key.as_bytes())
            .map_err(|_| CmsError::Internal("HMAC init failed".to_string()))?;
        mac.update(CSRF_DOMAIN);
        mac.update(session_id);
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

/// Fixed-window per-key rate limiter protecting public and admin endpoints.
pub struct RateLimiter {
    max_requests: u32,
    window_secs: u64,
    buckets: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    /// Creates a rate limiter allowing at most `max_requests` per `window_secs` per key.
    pub fn new(max_requests: u32, window_secs: u64) -> Self {
        Self {
            max_requests: max_requests.max(1),
            window_secs: window_secs.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Checks and consumes one quota unit for `key`, returning [`CmsError::RateLimited`] on overflow.
    pub async fn check(&self, key: &str) -> Result<(), CmsError> {
        let now = Instant::now();
        let mut guard = self.buckets.lock().await;
        let entry = guard.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0).as_secs() >= self.window_secs {
            *entry = (now, 1);
            return Ok(());
        }
        if entry.1 >= self.max_requests {
            return Err(CmsError::RateLimited);
        }
        entry.1 += 1;
        Ok(())
    }
}

/// Cached JSON response stored for an `Idempotency-Key`.
#[derive(Debug, Clone)]
pub struct CachedIdempotentResponse {
    pub status_code: u16,
    pub body_json: String,
}

/// In-memory `Idempotency-Key` store scoped by `(actor_id, key)`.
pub struct IdempotencyStore {
    max_entries: usize,
    entries: Mutex<HashMap<(String, String), CachedIdempotentResponse>>,
}

impl IdempotencyStore {
    /// Creates a bounded idempotency cache.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(16),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Looks up a previously completed response for `(actor_id, key)`.
    pub async fn get(&self, actor_id: &str, key: &str) -> Option<CachedIdempotentResponse> {
        let guard = self.entries.lock().await;
        guard.get(&(actor_id.to_string(), key.to_string())).cloned()
    }

    /// Stores a completed response for `(actor_id, key)`.
    pub async fn insert(&self, actor_id: &str, key: &str, response: CachedIdempotentResponse) {
        let mut guard = self.entries.lock().await;
        if guard.len() >= self.max_entries {
            guard.clear();
        }
        guard.insert((actor_id.to_string(), key.to_string()), response);
    }
}
