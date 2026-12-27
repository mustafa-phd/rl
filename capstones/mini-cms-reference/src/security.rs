//! Stage 5: Production hardening primitives — session-bound `DomainHmacVerifier` CSRF tokens,
//! bounded zero-allocation `RateLimiter`, and bounded route-scoped `IdempotencyStore`
//! backed by `secret-primitives`, `token-primitives`, and `ttl-store`.

use std::sync::Mutex;

use axum::body::Bytes;
use secret_primitives::SecretString;
use secret_primitives::hmac_framing::DomainHmacVerifier;
use token_primitives::{base64url_decode_fixed, base64url_encode};
use ttl_store::keyed::KeyedTtlStore;
use ttl_store::{OverflowPolicy, current_unix_secs};
use zeroize::Zeroizing;

use crate::error::CmsError;

const CSRF_DOMAIN: &[u8] = b"mini-cms:csrf:v1";

/// Header carrying the session-bound CSRF token on mutating admin requests.
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Default maximum keys tracked in the rate limiter.
pub const DEFAULT_MAX_RATE_LIMIT_ENTRIES: usize = 10_000;

/// Default TTL in seconds for cached idempotency responses.
pub const DEFAULT_IDEMPOTENCY_TTL_SECS: u64 = 3_600;

ttl_store::define_key_domains! {
    RateLimitDomain => b"mini-cms.rate_limit.v1",
    IdempotencyDomain => b"mini-cms.idempotency.v1",
}

/// Session-bound HMAC-SHA256 CSRF token issuer and constant-time verifier.
#[derive(Debug)]
pub struct CsrfProtector {
    verifier: DomainHmacVerifier,
}

impl CsrfProtector {
    /// Creates a new `CsrfProtector` with an OS CSPRNG secret key.
    pub fn try_new() -> Result<Self, CmsError> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key)
            .map_err(|err| CmsError::Internal(format!("OS CSPRNG unavailable: {err}")))?;
        Ok(Self {
            verifier: DomainHmacVerifier::new(CSRF_DOMAIN, "CsrfProtector", *key),
        })
    }

    /// Issues a deterministic session-bound CSRF token wrapped in [`SecretString`].
    pub fn issue_for_session(&self, session_id: &str) -> Result<SecretString, CmsError> {
        let tag = self.verifier.compute_tag(&[session_id.as_bytes()]);
        Ok(SecretString::new(base64url_encode(tag.as_slice())))
    }

    /// Verifies `provided_token` against `session_id` in constant time.
    pub fn verify_for_session(
        &self,
        session_id: &str,
        provided_token: &str,
    ) -> Result<(), CmsError> {
        let provided =
            base64url_decode_fixed::<32>(provided_token).map_err(|_| CmsError::Forbidden)?;
        if self
            .verifier
            .verify_tag(&[session_id.as_bytes()], &provided)
        {
            Ok(())
        } else {
            Err(CmsError::Forbidden)
        }
    }
}

/// Bounded fixed-window per-key rate limiter backed by `ttl_store::keyed::KeyedTtlStore`
/// and `std::sync::Mutex` (zero heap allocation on check/hit/rejection).
#[derive(Debug)]
pub struct RateLimiter {
    max_requests: u32,
    window_secs: u64,
    buckets: Mutex<KeyedTtlStore<RateLimitDomain, (u64, u32)>>,
}

impl RateLimiter {
    /// Creates a bounded rate limiter allowing at most `max_requests` per `window_secs` per key.
    pub fn try_new(
        max_requests: u32,
        window_secs: u64,
        max_entries: usize,
    ) -> Result<Self, CmsError> {
        let store = KeyedTtlStore::try_new(max_entries.max(1), OverflowPolicy::EvictSoonest)
            .map_err(|err| CmsError::Internal(format!("OS CSPRNG unavailable: {err}")))?;
        Ok(Self {
            max_requests: max_requests.max(1),
            window_secs: window_secs.max(1),
            buckets: Mutex::new(store),
        })
    }

    /// Checks and consumes one quota unit for `key`, returning [`CmsError::RateLimited`] on overflow.
    pub fn check(&self, key: &str) -> Result<(), CmsError> {
        let now = current_unix_secs()
            .map_err(|err| CmsError::Internal(format!("system clock unavailable: {err}")))?;
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.prune_expired(now);

        if let Some(entry) = guard.get_mut(key) {
            if now.saturating_sub(entry.0) >= self.window_secs {
                *entry = (now, 1);
                let _ = guard.update_expiry(key, Some(now.saturating_add(self.window_secs)));
                return Ok(());
            }
            if entry.1 >= self.max_requests {
                return Err(CmsError::RateLimited);
            }
            entry.1 += 1;
            return Ok(());
        }

        let expires_at = now.saturating_add(self.window_secs);
        let _ = guard.insert(key, (now, 1), expires_at, now);
        Ok(())
    }

    /// Returns the number of currently tracked rate-limit keys.
    pub fn len(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if no rate-limit keys are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the configured maximum number of tracked rate-limit keys.
    pub fn max_entries(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .max_entries()
    }
}

/// Cached JSON response stored for an `Idempotency-Key` with zero-copy `Bytes` payload
/// and optional `ETag` header preserved on replay.
#[derive(Debug, Clone)]
pub struct CachedIdempotentResponse {
    pub status_code: u16,
    pub body_json: Bytes,
    pub etag: Option<String>,
}

/// Bounded in-memory `Idempotency-Key` store scoped by `(actor_id, route_scope, key)`
/// backed by `ttl_store::keyed::KeyedTtlStore` and `std::sync::Mutex`.
#[derive(Debug)]
pub struct IdempotencyStore {
    ttl_secs: u64,
    entries: Mutex<KeyedTtlStore<IdempotencyDomain, CachedIdempotentResponse>>,
}

impl IdempotencyStore {
    /// Creates a bounded idempotency cache with [`OverflowPolicy::EvictSoonest`].
    pub fn try_new(max_entries: usize) -> Result<Self, CmsError> {
        let store = KeyedTtlStore::try_new(max_entries.max(1), OverflowPolicy::EvictSoonest)
            .map_err(|err| CmsError::Internal(format!("OS CSPRNG unavailable: {err}")))?;
        Ok(Self {
            ttl_secs: DEFAULT_IDEMPOTENCY_TTL_SECS,
            entries: Mutex::new(store),
        })
    }

    /// Looks up a previously completed response for `(actor_id, route_scope, key)` with zero heap allocations.
    pub fn get(
        &self,
        actor_id: &str,
        route_scope: &str,
        key: &str,
    ) -> Option<CachedIdempotentResponse> {
        let now = current_unix_secs().ok()?;
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let composite = [actor_id.as_bytes(), route_scope.as_bytes(), key.as_bytes()];
        guard.get_live(composite.as_slice(), now).cloned()
    }

    /// Stores a completed response for `(actor_id, route_scope, key)` without wiping active entries.
    pub fn insert(
        &self,
        actor_id: &str,
        route_scope: &str,
        key: &str,
        response: CachedIdempotentResponse,
    ) {
        let Ok(now) = current_unix_secs() else {
            return;
        };
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let composite = [actor_id.as_bytes(), route_scope.as_bytes(), key.as_bytes()];
        let expires_at = now.saturating_add(self.ttl_secs);
        let _ = guard.insert(composite.as_slice(), response, expires_at, now);
    }

    /// Returns the number of currently stored idempotency entries.
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if no idempotency entries are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
