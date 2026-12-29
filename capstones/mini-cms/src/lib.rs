#![forbid(unsafe_code)]

//! Learner starter scaffold for the **Mini-CMS** capstone bridging Level 5
//! (Web & Databases) and Level 6 (Web & Application Security) on Rust 2024 (`rustc 1.100.1+`).
//!
//! Public types, constants, and method signatures match the complete reference crate in
//! `capstones/mini-cms-reference/`, while stage implementations remain `todo!("Stage N: ...")`
//! stubs so learners can build and verify each stage incrementally.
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
//!   bounded disk reads, and safe serving headers.
//! - [`security`], [`hooks`], and [`routes`] (Stage 5): `DomainHmacVerifier` `CSRF`,
//!   bounded `KeyedTtlStore` `RateLimiter` and atomic `IdempotencyStore`, native Rust
//!   [`hooks::ContentHook`], typestate Axum extractors, and server-wide `ConcurrencyLimitLayer`.

pub mod auth;
pub mod blocking;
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
use crate::blocking::BoundedBlockingExecutor;
use crate::db::CmsStore;
use crate::error::CmsError;
use crate::hooks::HookRegistry;
use crate::media::{MediaPolicy, MediaStorage};
use crate::security::{
    CmsIdempotencyStore, CsrfProtector, DEFAULT_MAX_RATE_LIMIT_ENTRIES, RateLimiter,
    new_cms_idempotency_store,
};

pub use routes::{build_router, build_service};

/// Maximum concurrent Argon2id password verifications permitted on the blocking pool.
pub const MAX_CONCURRENT_PASSWORD_VERIFICATIONS: usize = 4;

/// Maximum concurrent CPU-bound media validations/stripping operations on the blocking pool.
pub const MAX_CONCURRENT_MEDIA_PREPARATIONS: usize = 4;

#[derive(Clone)]
struct CmsAppStateInner {
    store: Arc<CmsStore>,
    sessions: Arc<SessionManager>,
    csrf: Arc<CsrfProtector>,
    rate_limiter: Arc<RateLimiter>,
    login_rate_limiter: Arc<RateLimiter>,
    idempotency: Arc<CmsIdempotencyStore>,
    media_policy: MediaPolicy,
    media_storage: MediaStorage,
    hooks: HookRegistry,
    password_verify_executor: BoundedBlockingExecutor,
    media_prepare_executor: BoundedBlockingExecutor,
}

/// Shared application state wired into the Axum router behind a single [`Arc`].
///
/// Cloning `CmsAppState` per HTTP request performs one atomic reference-count increment
/// and zero heap allocations.
#[derive(Clone)]
pub struct CmsAppState {
    inner: Arc<CmsAppStateInner>,
}

impl CmsAppState {
    /// Constructs a production-ready `CmsAppState` with fresh CSPRNG signing keys.
    pub fn try_new(
        store: Arc<CmsStore>,
        media_root: impl Into<PathBuf>,
        hooks: HookRegistry,
    ) -> Result<Self, CmsError> {
        Ok(Self {
            inner: Arc::new(CmsAppStateInner {
                store,
                sessions: Arc::new(SessionManager::try_new(3600)?),
                csrf: Arc::new(CsrfProtector::try_new()?),
                rate_limiter: Arc::new(RateLimiter::try_new(
                    120,
                    60,
                    DEFAULT_MAX_RATE_LIMIT_ENTRIES,
                )?),
                login_rate_limiter: Arc::new(RateLimiter::try_new(
                    120,
                    60,
                    DEFAULT_MAX_RATE_LIMIT_ENTRIES,
                )?),
                idempotency: Arc::new(new_cms_idempotency_store(1_000)?),
                media_policy: MediaPolicy::default(),
                media_storage: MediaStorage::new(media_root)?,
                hooks,
                password_verify_executor: BoundedBlockingExecutor::new(
                    MAX_CONCURRENT_PASSWORD_VERIFICATIONS,
                ),
                media_prepare_executor: BoundedBlockingExecutor::new(
                    MAX_CONCURRENT_MEDIA_PREPARATIONS,
                ),
            }),
        })
    }

    /// Replaces the rate limiter (useful for tests or custom quota profiles).
    pub fn with_rate_limiter(mut self, rate_limiter: Arc<RateLimiter>) -> Self {
        Arc::make_mut(&mut self.inner).rate_limiter = rate_limiter;
        self
    }

    /// Replaces the dedicated unauthenticated login rate limiter.
    pub fn with_login_rate_limiter(mut self, login_rate_limiter: Arc<RateLimiter>) -> Self {
        Arc::make_mut(&mut self.inner).login_rate_limiter = login_rate_limiter;
        self
    }

    /// Replaces the media upload/serving policy (useful for tests or custom size caps).
    pub fn with_media_policy(mut self, media_policy: MediaPolicy) -> Self {
        Arc::make_mut(&mut self.inner).media_policy = media_policy;
        self
    }

    pub fn store(&self) -> &Arc<CmsStore> {
        &self.inner.store
    }

    pub fn sessions(&self) -> &Arc<SessionManager> {
        &self.inner.sessions
    }

    pub fn csrf(&self) -> &Arc<CsrfProtector> {
        &self.inner.csrf
    }

    pub fn rate_limiter(&self) -> &Arc<RateLimiter> {
        &self.inner.rate_limiter
    }

    pub fn login_rate_limiter(&self) -> &Arc<RateLimiter> {
        &self.inner.login_rate_limiter
    }

    pub fn idempotency(&self) -> &Arc<CmsIdempotencyStore> {
        &self.inner.idempotency
    }

    pub fn media_policy(&self) -> &MediaPolicy {
        &self.inner.media_policy
    }

    pub fn media_storage(&self) -> &MediaStorage {
        &self.inner.media_storage
    }

    pub fn hooks(&self) -> &HookRegistry {
        &self.inner.hooks
    }

    pub(crate) fn password_verify_executor(&self) -> &BoundedBlockingExecutor {
        &self.inner.password_verify_executor
    }

    pub(crate) fn media_prepare_executor(&self) -> &BoundedBlockingExecutor {
        &self.inner.media_prepare_executor
    }
}

impl FromRef<CmsAppState> for AuthContext {
    fn from_ref(state: &CmsAppState) -> Self {
        AuthContext::new(
            Arc::clone(&state.inner.store),
            Arc::clone(&state.inner.sessions),
        )
    }
}

impl FromRef<CmsAppState> for Arc<CsrfProtector> {
    fn from_ref(state: &CmsAppState) -> Self {
        Arc::clone(&state.inner.csrf)
    }
}
