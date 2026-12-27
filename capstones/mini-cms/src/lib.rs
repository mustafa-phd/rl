#![forbid(unsafe_code)]

//! Complete hardened reference crate for the **Mini-CMS** capstone bridging Level 5
//! (Web & Databases) and Level 6 (Web & Application Security) on Rust 2024 (`rustc 1.100.1+`).
//!
//! - [`db`] (Stage 1): Async `libsql` storage with serialized writer + bounded WAL reader pool,
//!   idempotent SQL migrations, append-only revisions, optimistic locking (`version`/`ETag`),
//!   validated `Slug` / `ContentRecord`, `slug_redirects`, and `audit_logs`.
//! - [`auth`] (Stage 2): `Argon2id` password hashing, signed server-side sessions
//!   (`__Host-session`) backed by `secret-primitives`, `token-primitives`, and `ttl-store`,
//!   pure `RBAC`/`ABAC` policy (`can_perform`), and verified Axum [`auth::AuthenticatedActor`].
//! - [`templates`] (Stage 3): Compile-time checked `Askama` templates, safe
//!   `Markdown -> HTML` (`pulldown-cmark` -> `ammonia`), and per-request `CSP` nonces.
//! - [`media`] (Stage 4): Validated `MediaPolicy`/`PreparedMedia`, magic-bytes sniffing,
//!   Path Traversal defense, JPEG/PNG/WebP EXIF/XMP/ICCP stripping, random storage keys,
//!   and safe serving headers.
//! - [`security`], [`hooks`], and [`routes`] (Stage 5): `DomainHmacVerifier` `CSRF`,
//!   bounded `KeyedTtlStore` `RateLimiter` and route-scoped `IdempotencyStore`, native Rust
//!   [`hooks::ContentHook`], typestate Axum extractors, and server-wide `ConcurrencyLimitLayer`.

pub mod auth;
pub mod db;
pub mod error;
pub mod hooks;
pub mod media;
pub mod routes;
pub mod security;
pub mod templates;

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::FromRef;

use crate::auth::{AuthContext, SessionManager};
use crate::db::CmsStore;
use crate::error::CmsError;
use crate::hooks::HookRegistry;
use crate::media::{MediaPolicy, MediaStorage};
use crate::security::{
    CsrfProtector, DEFAULT_MAX_RATE_LIMIT_ENTRIES, IdempotencyStore, RateLimiter,
};

pub use routes::{build_router, build_service};

/// Shared application state wired into the Axum router (private fields with read-only accessors).
#[derive(Clone)]
pub struct CmsAppState {
    store: Arc<CmsStore>,
    sessions: Arc<SessionManager>,
    csrf: Arc<CsrfProtector>,
    rate_limiter: Arc<RateLimiter>,
    idempotency: Arc<IdempotencyStore>,
    media_policy: MediaPolicy,
    media_storage: MediaStorage,
    hooks: HookRegistry,
}

impl CmsAppState {
    /// Constructs a production-ready `CmsAppState` with fresh CSPRNG signing keys.
    pub fn try_new(
        store: Arc<CmsStore>,
        media_root: impl Into<PathBuf>,
        hooks: HookRegistry,
    ) -> Result<Self, CmsError> {
        Ok(Self {
            store,
            sessions: Arc::new(SessionManager::try_new(3600)?),
            csrf: Arc::new(CsrfProtector::try_new()?),
            rate_limiter: Arc::new(RateLimiter::try_new(
                120,
                60,
                DEFAULT_MAX_RATE_LIMIT_ENTRIES,
            )?),
            idempotency: Arc::new(IdempotencyStore::try_new(1_000)?),
            media_policy: MediaPolicy::default(),
            media_storage: MediaStorage::new(media_root)?,
            hooks,
        })
    }

    /// Replaces the rate limiter (useful for tests or custom quota profiles).
    pub fn with_rate_limiter(mut self, rate_limiter: Arc<RateLimiter>) -> Self {
        self.rate_limiter = rate_limiter;
        self
    }

    pub fn store(&self) -> &Arc<CmsStore> {
        &self.store
    }

    pub fn sessions(&self) -> &Arc<SessionManager> {
        &self.sessions
    }

    pub fn csrf(&self) -> &Arc<CsrfProtector> {
        &self.csrf
    }

    pub fn rate_limiter(&self) -> &Arc<RateLimiter> {
        &self.rate_limiter
    }

    pub fn idempotency(&self) -> &Arc<IdempotencyStore> {
        &self.idempotency
    }

    pub fn media_policy(&self) -> &MediaPolicy {
        &self.media_policy
    }

    pub fn media_storage(&self) -> &MediaStorage {
        &self.media_storage
    }

    pub fn hooks(&self) -> &HookRegistry {
        &self.hooks
    }
}

impl FromRef<CmsAppState> for AuthContext {
    fn from_ref(state: &CmsAppState) -> Self {
        AuthContext::new(Arc::clone(&state.store), Arc::clone(&state.sessions))
    }
}

impl FromRef<CmsAppState> for Arc<CsrfProtector> {
    fn from_ref(state: &CmsAppState) -> Self {
        Arc::clone(&state.csrf)
    }
}
