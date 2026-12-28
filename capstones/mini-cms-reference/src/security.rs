//! Stage 5: Production hardening primitives — session-bound `DomainHmacVerifier` CSRF tokens,
//! bounded zero-allocation `RateLimiter`, and bounded route-scoped `IdempotencyStore`
//! backed by `secret-primitives`, `token-primitives`, and `ttl-store`.

use std::borrow::Cow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Bytes;
use axum::http::HeaderValue;
use secret_primitives::hmac_framing::DomainHmacVerifier;
use secret_primitives::{SecretKeyBytes, SecretString};
use token_primitives::{base64url_decode_fixed, base64url_encode};
use ttl_store::keyed::{BlindedKey, KeyedTtlStore};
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

/// Default TTL in seconds for an in-flight idempotency lease before automatic expiry.
pub const DEFAULT_IDEMPOTENCY_INFLIGHT_TTL_SECS: u64 = 60;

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
            .map_err(|err| {
                CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}")))
            })?;
        Ok(Self {
            max_requests: max_requests.max(1),
            window_secs: window_secs.max(1),
            buckets: Mutex::new(store),
        })
    }

    /// Checks and consumes one quota unit for `key`, returning [`CmsError::RateLimited`] on overflow.
    pub fn check(&self, key: &str) -> Result<(), CmsError> {
        self.check_parts(&[key.as_bytes()])
    }

    /// Checks and consumes one quota unit for a multi-part composite key (`&[&[u8]]`)
    /// with zero heap allocation by blinding the key parts directly on the stack.
    pub fn check_parts(&self, parts: &[&[u8]]) -> Result<(), CmsError> {
        let now = current_unix_secs().map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("system clock unavailable: {err}")))
        })?;
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.prune_expired(now);

        let blinded = guard.blinder().blind_parts(parts);
        if let Some(entry) = guard.get_mut(&blinded) {
            if now.saturating_sub(entry.0) >= self.window_secs {
                *entry = (now, 1);
                let _ = guard.update_expiry(&blinded, Some(now.saturating_add(self.window_secs)));
                return Ok(());
            }
            if entry.1 >= self.max_requests {
                return Err(CmsError::RateLimited);
            }
            entry.1 += 1;
            return Ok(());
        }

        let expires_at = now.saturating_add(self.window_secs);
        let _ = guard.insert(&blinded, (now, 1), expires_at, now);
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
/// and optional pre-validated `HeaderValue` `ETag` preserved on replay with zero heap allocations.
#[derive(Debug, Clone)]
pub struct CachedIdempotentResponse {
    pub status_code: u16,
    pub body_json: Bytes,
    pub etag: Option<HeaderValue>,
}

#[derive(Debug, Clone)]
struct InFlightEntry {
    payload_sha256: [u8; 32],
    lease_id: u64,
}

#[derive(Debug, Clone)]
struct CompletedEntry {
    payload_sha256: [u8; 32],
    response: CachedIdempotentResponse,
}

#[derive(Debug)]
struct IdempotencyTables {
    inflight: KeyedTtlStore<IdempotencyDomain, InFlightEntry>,
    completed: KeyedTtlStore<IdempotencyDomain, CompletedEntry>,
}

/// Result of atomically reserving or looking up an `Idempotency-Key`.
#[derive(Debug)]
pub enum IdempotencyReservation<'a> {
    /// Exclusive `InFlight` lease acquired; call [`IdempotencyLease::complete`] on success.
    /// Dropping the lease without completing automatically rolls back the `InFlight` entry.
    Acquired(IdempotencyLease<'a>),
    /// A previous request with the same key and identical SHA-256 payload hash completed.
    Replay(CachedIdempotentResponse),
    /// Another request with the same key is currently in flight.
    InFlight,
    /// The key was already used with a different request payload SHA-256 digest.
    PayloadMismatch,
}

/// RAII lease guard for an in-flight idempotent request.
///
/// Holds only a stack-allocated [`BlindedKey`] so both [`Self::complete`] and automatic
/// rollback on `Drop` perform zero heap allocations.
#[derive(Debug)]
pub struct IdempotencyLease<'a> {
    store: &'a IdempotencyStore,
    blinded_key: BlindedKey<IdempotencyDomain>,
    payload_sha256: [u8; 32],
    lease_id: u64,
    completed: bool,
}

impl IdempotencyLease<'_> {
    /// Transitions the `InFlight` lease into a `Completed` cached response if this lease
    /// still owns the live `InFlight` entry.
    pub fn complete(mut self, response: CachedIdempotentResponse) {
        let Ok(now) = current_unix_secs() else {
            return;
        };
        let mut guard = self
            .store
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let owns_lease = matches!(
            guard.inflight.get_live(&self.blinded_key, now),
            Some(entry) if entry.lease_id == self.lease_id
        );
        self.completed = true;
        if !owns_lease {
            return;
        }
        let _ = guard.inflight.remove(&self.blinded_key);
        let expires_at = now.saturating_add(self.store.ttl_secs);
        let _ = guard.completed.insert(
            &self.blinded_key,
            CompletedEntry {
                payload_sha256: self.payload_sha256,
                response,
            },
            expires_at,
            now,
        );
    }
}

impl Drop for IdempotencyLease<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let mut guard = self
            .store
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let should_remove = matches!(
            guard.inflight.get(&self.blinded_key),
            Some(entry) if entry.lease_id == self.lease_id
        );
        if should_remove {
            let _ = guard.inflight.remove(&self.blinded_key);
        }
    }
}

/// Bounded in-memory `Idempotency-Key` store scoped by `(actor_id, route_scope, key)`
/// backed by two `ttl_store::keyed::KeyedTtlStore` tables under one `std::sync::Mutex`:
/// - `inflight` uses [`OverflowPolicy::RejectOnFull`] so active leases are never evicted.
/// - `completed` uses [`OverflowPolicy::EvictSoonest`] for bounded response replay.
///
/// Prevents TOCTOU duplicate writes with an atomic `InFlight` lease, verifies SHA-256
/// request payload digests, and replays `Bytes`-backed bodies and `HeaderValue` ETags
/// with zero heap allocations.
#[derive(Debug)]
pub struct IdempotencyStore {
    ttl_secs: u64,
    inflight_ttl_secs: u64,
    next_lease_id: AtomicU64,
    tables: Mutex<IdempotencyTables>,
}

impl IdempotencyStore {
    /// Creates a bounded idempotency store with fail-closed `RejectOnFull` inflight leases
    /// and `EvictSoonest` completed response caching.
    pub fn try_new(max_entries: usize) -> Result<Self, CmsError> {
        let cap = max_entries.max(1);
        let mut raw_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw_key).map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}")))
        })?;
        let inflight = KeyedTtlStore::from_key(
            SecretKeyBytes::new(*raw_key),
            cap,
            OverflowPolicy::RejectOnFull,
        );
        let completed = KeyedTtlStore::from_key(
            SecretKeyBytes::new(*raw_key),
            cap,
            OverflowPolicy::EvictSoonest,
        );
        Ok(Self {
            ttl_secs: DEFAULT_IDEMPOTENCY_TTL_SECS,
            inflight_ttl_secs: DEFAULT_IDEMPOTENCY_INFLIGHT_TTL_SECS,
            next_lease_id: AtomicU64::new(1),
            tables: Mutex::new(IdempotencyTables {
                inflight,
                completed,
            }),
        })
    }

    /// Atomically checks `(actor_id, route_scope, key)` against `payload_sha256` and either:
    /// - acquires an exclusive [`IdempotencyLease`] (`InFlight`),
    /// - replays a `Completed` response with zero heap allocations,
    /// - reports an active concurrent `InFlight` request,
    /// - reports a `PayloadMismatch` if the key was reused with a different payload digest, or
    /// - fails closed with [`CmsError::ServiceUnavailable`] if the inflight lease table is full.
    pub fn reserve_or_get(
        &self,
        actor_id: &str,
        route_scope: &str,
        key: &str,
        payload_sha256: [u8; 32],
    ) -> Result<IdempotencyReservation<'_>, CmsError> {
        let now = current_unix_secs().map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("system clock unavailable: {err}")))
        })?;
        let mut guard = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.inflight.prune_expired(now);
        guard.completed.prune_expired(now);

        let composite = [actor_id.as_bytes(), route_scope.as_bytes(), key.as_bytes()];
        let blinded_key = guard.inflight.blinder().blind_parts(composite.as_slice());

        if let Some(existing) = guard.completed.get_live(&blinded_key, now) {
            return if existing.payload_sha256 == payload_sha256 {
                Ok(IdempotencyReservation::Replay(existing.response.clone()))
            } else {
                Ok(IdempotencyReservation::PayloadMismatch)
            };
        }

        if let Some(existing) = guard.inflight.get_live(&blinded_key, now) {
            return if existing.payload_sha256 == payload_sha256 {
                Ok(IdempotencyReservation::InFlight)
            } else {
                Ok(IdempotencyReservation::PayloadMismatch)
            };
        }

        let lease_id = self.next_lease_id.fetch_add(1, Ordering::Relaxed);
        let expires_at = now.saturating_add(self.inflight_ttl_secs);
        guard
            .inflight
            .insert(
                &blinded_key,
                InFlightEntry {
                    payload_sha256,
                    lease_id,
                },
                expires_at,
                now,
            )
            .map_err(|_| {
                CmsError::ServiceUnavailable(Cow::Borrowed(
                    "idempotency inflight capacity exceeded",
                ))
            })?;

        Ok(IdempotencyReservation::Acquired(IdempotencyLease {
            store: self,
            blinded_key,
            payload_sha256,
            lease_id,
            completed: false,
        }))
    }

    /// Returns the number of currently stored idempotency entries (inflight + completed).
    pub fn len(&self) -> usize {
        let guard = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.inflight.len() + guard.completed.len()
    }

    /// Returns `true` if no idempotency entries are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Bytes;
    use axum::http::StatusCode;

    use super::{CachedIdempotentResponse, IdempotencyReservation, IdempotencyStore};
    use crate::error::CmsError;

    #[test]
    fn expired_lease_complete_cannot_overwrite_newer_active_lease() {
        let store = IdempotencyStore::try_new(8).unwrap();
        let digest = [0x11u8; 32];

        let IdempotencyReservation::Acquired(stale_lease) = store
            .reserve_or_get("alice", "admin:create", "race-key", digest)
            .unwrap()
        else {
            panic!("expected initial lease");
        };

        // Simulate lease expiry by moving the entry's expiry into the past.
        {
            let mut guard = store.tables.lock().unwrap();
            let _ = guard
                .inflight
                .update_expiry(&stale_lease.blinded_key, Some(1));
        }

        // A newer request acquires a fresh lease with a higher lease_id.
        let IdempotencyReservation::Acquired(fresh_lease) = store
            .reserve_or_get("alice", "admin:create", "race-key", digest)
            .unwrap()
        else {
            panic!("expected fresh lease after expiry");
        };

        // The stale lease attempts to complete — must NOT overwrite the active fresh lease.
        stale_lease.complete(CachedIdempotentResponse {
            status_code: 201,
            body_json: Bytes::from_static(b"{\"stale\":true}"),
            etag: None,
        });

        assert!(matches!(
            store
                .reserve_or_get("alice", "admin:create", "race-key", digest)
                .unwrap(),
            IdempotencyReservation::InFlight
        ));

        // Completing the fresh lease succeeds and replays the fresh payload.
        fresh_lease.complete(CachedIdempotentResponse {
            status_code: 201,
            body_json: Bytes::from_static(b"{\"fresh\":true}"),
            etag: None,
        });

        match store
            .reserve_or_get("alice", "admin:create", "race-key", digest)
            .unwrap()
        {
            IdempotencyReservation::Replay(cached) => {
                assert_eq!(cached.body_json.as_ref(), b"{\"fresh\":true}");
            }
            other => panic!("expected Replay of fresh lease, got {other:?}"),
        }
    }

    #[test]
    fn filling_completed_cache_never_evicts_active_inflight_lease() {
        let store = IdempotencyStore::try_new(2).unwrap();
        let active_digest = [0x22u8; 32];

        let IdempotencyReservation::Acquired(_active_lease) = store
            .reserve_or_get("alice", "admin:create", "active-inflight", active_digest)
            .unwrap()
        else {
            panic!("expected active inflight lease");
        };

        // Saturate and overflow the completed response cache well past capacity (2).
        for i in 0..6u8 {
            let key = format!("completed-{i}");
            let IdempotencyReservation::Acquired(lease) = store
                .reserve_or_get("alice", "admin:create", &key, [i; 32])
                .unwrap()
            else {
                panic!("expected lease for {key}");
            };
            lease.complete(CachedIdempotentResponse {
                status_code: 201,
                body_json: Bytes::from_static(b"{\"done\":true}"),
                etag: None,
            });
        }

        // The active inflight lease must still be intact and report InFlight.
        assert!(matches!(
            store
                .reserve_or_get("alice", "admin:create", "active-inflight", active_digest)
                .unwrap(),
            IdempotencyReservation::InFlight
        ));
    }

    #[test]
    fn full_inflight_store_fails_closed_with_service_unavailable() {
        let store = IdempotencyStore::try_new(2).unwrap();

        let IdempotencyReservation::Acquired(_lease_1) = store
            .reserve_or_get("alice", "admin:create", "k1", [1u8; 32])
            .unwrap()
        else {
            panic!("expected lease 1");
        };
        let IdempotencyReservation::Acquired(_lease_2) = store
            .reserve_or_get("alice", "admin:create", "k2", [2u8; 32])
            .unwrap()
        else {
            panic!("expected lease 2");
        };

        let err = store
            .reserve_or_get("alice", "admin:create", "k3", [3u8; 32])
            .expect_err("3rd concurrent inflight lease must fail closed");
        assert!(matches!(err, CmsError::ServiceUnavailable(_)));
        assert_eq!(err.status_and_message().0, StatusCode::SERVICE_UNAVAILABLE);

        // Existing active leases remain protected.
        assert!(matches!(
            store
                .reserve_or_get("alice", "admin:create", "k1", [1u8; 32])
                .unwrap(),
            IdempotencyReservation::InFlight
        ));
    }
}
