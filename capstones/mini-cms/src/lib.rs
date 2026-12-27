#![forbid(unsafe_code)]

//! Starter crate for the **Mini-CMS** capstone bridging Level 5 (Web & Databases)
//! and Level 6 (Web & Application Security) on Rust 2024 (`rustc 1.100.1+`).
//!
//! - [`db`] (Stage 1): Async `libsql` storage, idempotent SQL migrations, append-only
//!   revisions, optimistic locking (`version`/`ETag`), `slug_redirects`, and `audit_logs`.
//! - [`auth`] (Stage 2): `Argon2id` password hashing, signed server-side sessions
//!   (`__Host-session`), pure `RBAC`/`ABAC` policy (`can_perform`), and verified Axum
//!   [`auth::AuthenticatedActor`] extractor.
//! - [`templates`] (Stage 3): Compile-time checked `Askama` templates, safe
//!   `Markdown -> HTML` (`pulldown-cmark` -> `ammonia`), and per-request `CSP` nonces.
//! - [`media`] (Stage 4): Bounded uploads, magic-bytes sniffing, Path Traversal
//!   defense, JPEG/PNG EXIF/metadata stripping, random storage keys, and safe serving headers.
//! - [`security`], [`hooks`], and [`routes`] (Stage 5): Session-bound `CSRF`, rate limiting,
//!   `Idempotency-Key`, native Rust [`hooks::ContentHook`] extension boundary,
//!   and cleanly separated public vs admin Axum routes.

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
use crate::security::{CsrfProtector, IdempotencyStore, RateLimiter};

pub use routes::build_router;

/// Shared application state wired into the Axum router.
#[derive(Clone)]
pub struct CmsAppState {
    pub store: Arc<CmsStore>,
    pub sessions: Arc<SessionManager>,
    pub csrf: Arc<CsrfProtector>,
    pub rate_limiter: Arc<RateLimiter>,
    pub idempotency: Arc<IdempotencyStore>,
    pub media_policy: MediaPolicy,
    pub media_storage: MediaStorage,
    pub hooks: HookRegistry,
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
            rate_limiter: Arc::new(RateLimiter::new(120, 60)),
            idempotency: Arc::new(IdempotencyStore::new(1_000)),
            media_policy: MediaPolicy::default(),
            media_storage: MediaStorage::new(media_root)?,
            hooks,
        })
    }
}

impl FromRef<CmsAppState> for AuthContext {
    fn from_ref(state: &CmsAppState) -> Self {
        Self {
            store: Arc::clone(&state.store),
            sessions: Arc::clone(&state.sessions),
        }
    }
}
