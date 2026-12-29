//! Stage 5: Production hardening primitives — session-bound `DomainHmacVerifier` CSRF tokens,
//! bounded zero-allocation `RateLimiter`, and bounded route-scoped `IdempotencyStore`
//! backed by `secret-primitives`, `token-primitives`, and `ttl-store`.

use std::borrow::Cow;
use std::sync::Mutex;

use axum::body::Bytes;
use axum::http::HeaderValue;
pub use idempotency_primitives::{
    IdempotencyConfig, IdempotencyDecision, IdempotencyError, IdempotencyLease, IdempotencyStore,
};
use secret_primitives::hmac_framing::DomainHmacVerifier;
use secret_primitives::{CtDigest32, SecretString};
use token_primitives::{base64url_decode_fixed, base64url_encode};
use ttl_store::keyed::{BlindedKey, KeyBlinder};
use ttl_store::{BoundedTtlStore, OverflowPolicy, TtlEntry};
use zeroize::Zeroizing;

use crate::error::CmsError;
use crate::util::current_unix_secs_u64;

const CSRF_DOMAIN: &[u8] = b"mini-cms:csrf:v1";

/// Header carrying the session-bound CSRF token on mutating admin requests.
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Default maximum keys tracked in the rate limiter.
pub const DEFAULT_MAX_RATE_LIMIT_ENTRIES: usize = 10_000;

/// Default TTL in seconds for cached idempotency responses.
pub const DEFAULT_IDEMPOTENCY_TTL_SECS: u64 = 3_600;

/// Default TTL in seconds for an in-flight idempotency lease before automatic expiry.
pub const DEFAULT_IDEMPOTENCY_INFLIGHT_TTL_SECS: u64 = 60;

ttl_store::define_key_domains! {
    RateLimitDomain => b"mini-cms.rate_limit.v1",
    #[doc(hidden)]
    pub IdempotencyDomain => b"mini-cms.idempotency.v1",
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
        getrandom::fill(&mut *key).map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}")))
        })?;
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

/// Bounded fixed-window per-key rate limiter backed by `ttl_store::BoundedTtlStore`
/// with a lock-free `KeyBlinder` outside `std::sync::Mutex` (zero heap allocation on
/// check/hit/rejection).
#[derive(Debug)]
pub struct RateLimiter {
    max_requests: u32,
    window_secs: u64,
    blinder: KeyBlinder<RateLimitDomain>,
    buckets: Mutex<BoundedTtlStore<BlindedKey<RateLimitDomain>, (u64, u32)>>,
}

impl Drop for RateLimiter {
    fn drop(&mut self) {
        if let Ok(buckets) = self.buckets.get_mut() {
            buckets.clear();
        }
    }
}

impl RateLimiter {
    /// Creates a bounded rate limiter allowing at most `max_requests` per `window_secs` per key.
    pub fn try_new(
        max_requests: u32,
        window_secs: u64,
        max_entries: usize,
    ) -> Result<Self, CmsError> {
        let blinder = KeyBlinder::try_new().map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}")))
        })?;
        let store = BoundedTtlStore::new(max_entries.max(1), OverflowPolicy::EvictSoonest);
        Ok(Self {
            max_requests: max_requests.max(1),
            window_secs: window_secs.max(1),
            blinder,
            buckets: Mutex::new(store),
        })
    }

    /// Checks and consumes one quota unit for `key`, returning [`CmsError::RateLimited`]
    /// on overflow.
    pub fn check(&self, key: &str) -> Result<(), CmsError> {
        self.check_parts(&[key.as_bytes()])
    }

    /// Checks and consumes one quota unit for a multi-part composite key (`&[&[u8]]`)
    /// with zero heap allocation by blinding the key parts on the stack before locking.
    pub fn check_parts(&self, parts: &[&[u8]]) -> Result<(), CmsError> {
        let now = current_unix_secs_u64()?;
        let blinded = self.blinder.blind_parts(parts);
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.prune_expired(now);

        match guard.entry(blinded) {
            TtlEntry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if now.saturating_sub(entry.0) >= self.window_secs {
                    *entry = (now, 1);
                    let _ = occ.update_expiry(Some(now.saturating_add(self.window_secs)));
                    return Ok(());
                }
                if entry.1 >= self.max_requests {
                    return Err(CmsError::RateLimited);
                }
                entry.1 += 1;
                Ok(())
            }
            TtlEntry::Vacant(vac) => {
                let expires_at = now.saturating_add(self.window_secs);
                let _ = vac.insert((now, 1), expires_at);
                Ok(())
            }
        }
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
/// and optional pre-validated `HeaderValue` `ETag` preserved on replay with zero heap allocations.
#[derive(Debug, Clone)]
pub struct CachedIdempotentResponse {
    pub status_code: u16,
    pub body_json: Bytes,
    pub etag: Option<HeaderValue>,
}

/// Direct type alias for the Mini-CMS route-scoped idempotency store over
/// [`idempotency_primitives::IdempotencyStore`] without a local wrapper facade.
pub type CmsIdempotencyStore = IdempotencyStore<IdempotencyDomain, CachedIdempotentResponse>;

/// Direct type alias for an in-flight Mini-CMS idempotency RAII lease.
pub type CmsIdempotencyLease<'a> =
    IdempotencyLease<'a, IdempotencyDomain, CachedIdempotentResponse>;

/// Direct type alias for a Mini-CMS idempotency reservation decision.
pub type CmsIdempotencyDecision<'a> =
    IdempotencyDecision<'a, IdempotencyDomain, CachedIdempotentResponse>;

/// Creates a bounded [`CmsIdempotencyStore`] directly over `idempotency-primitives`
/// with fail-closed `RejectOnFull` inflight leases and `EvictSoonest` completed response caching.
pub fn new_cms_idempotency_store(max_entries: usize) -> Result<CmsIdempotencyStore, CmsError> {
    let cap = max_entries.max(1);
    let config = IdempotencyConfig::try_new(cap, DEFAULT_IDEMPOTENCY_TTL_SECS)?
        .try_with_inflight_ttl_secs(DEFAULT_IDEMPOTENCY_INFLIGHT_TTL_SECS)?;
    Ok(IdempotencyStore::try_new(config)?)
}

/// Atomically checks `(actor_id, route_scope, key)` against `payload_sha256` on `store`,
/// propagating [`IdempotencyError`] (`InFlightConflict`, `PayloadMismatch`, `CapacityExceeded`)
/// directly into [`CmsError::Idempotency`] without intermediate wrapper enums.
pub fn reserve_cms_idempotency<'a>(
    store: &'a CmsIdempotencyStore,
    actor_id: &str,
    route_scope: &str,
    key: &str,
    payload_sha256: [u8; 32],
) -> Result<CmsIdempotencyDecision<'a>, CmsError> {
    let now = current_unix_secs_u64()?;
    reserve_cms_idempotency_at(store, actor_id, route_scope, key, payload_sha256, now)
}

#[cfg_attr(not(test), allow(dead_code))]
fn reserve_cms_idempotency_at<'a>(
    store: &'a CmsIdempotencyStore,
    actor_id: &str,
    route_scope: &str,
    key: &str,
    payload_sha256: [u8; 32],
    now_unix: u64,
) -> Result<CmsIdempotencyDecision<'a>, CmsError> {
    let composite = [actor_id.as_bytes(), route_scope.as_bytes(), key.as_bytes()];
    Ok(store.reserve_at(&composite, CtDigest32::new(payload_sha256), now_unix)?)
}

#[cfg(test)]
mod tests {
    use axum::body::Bytes;

    use super::{
        CachedIdempotentResponse, DEFAULT_IDEMPOTENCY_INFLIGHT_TTL_SECS, IdempotencyDecision,
        IdempotencyError, new_cms_idempotency_store, reserve_cms_idempotency_at,
    };
    use crate::error::CmsError;

    #[test]
    fn expired_lease_complete_cannot_overwrite_newer_active_lease() {
        let store = new_cms_idempotency_store(8).unwrap();
        let digest = [0x11u8; 32];
        let t0 = 1_000;

        let IdempotencyDecision::Proceed(stale_lease) =
            reserve_cms_idempotency_at(&store, "alice", "admin:create", "race-key", digest, t0)
                .unwrap()
        else {
            panic!("expected initial lease");
        };

        // Advance time past the inflight TTL so a newer request acquires a fresh lease.
        let t1 = t0 + DEFAULT_IDEMPOTENCY_INFLIGHT_TTL_SECS + 5;
        let IdempotencyDecision::Proceed(fresh_lease) =
            reserve_cms_idempotency_at(&store, "alice", "admin:create", "race-key", digest, t1)
                .unwrap()
        else {
            panic!("expected fresh lease after expiry");
        };

        // The stale lease attempts to complete — must NOT overwrite the active fresh lease.
        assert_eq!(
            stale_lease.complete_at(
                CachedIdempotentResponse {
                    status_code: 201,
                    body_json: Bytes::from_static(b"{\"stale\":true}"),
                    etag: None,
                },
                t1 + 1,
            ),
            Err(IdempotencyError::StaleLease)
        );

        assert!(matches!(
            reserve_cms_idempotency_at(&store, "alice", "admin:create", "race-key", digest, t1 + 1),
            Err(CmsError::Idempotency(IdempotencyError::InFlightConflict))
        ));

        // Completing the fresh lease succeeds and replays the fresh payload.
        fresh_lease
            .complete_at(
                CachedIdempotentResponse {
                    status_code: 201,
                    body_json: Bytes::from_static(b"{\"fresh\":true}"),
                    etag: None,
                },
                t1 + 2,
            )
            .unwrap();

        match reserve_cms_idempotency_at(
            &store,
            "alice",
            "admin:create",
            "race-key",
            digest,
            t1 + 3,
        )
        .unwrap()
        {
            IdempotencyDecision::Replay(cached) => {
                assert_eq!(cached.body_json.as_ref(), b"{\"fresh\":true}");
            }
            other => panic!("expected Replay of fresh lease, got {other:?}"),
        }
    }
}
