#![forbid(unsafe_code)]

//! Complete hardened reference crate for the **Mini-CMS** capstone bridging Level 5
//! (Web & Databases) and Level 6 (Web & Application Security) on Rust 2024 (`rustc 1.100.1+`).
//!
//! Shared non-stage infrastructure lives in `mini-cms-core` and is re-exported here so all 7
//! integration tests in `capstones/mini-cms-tests/` run against the exact same public API paths
//! as the starter crate.

pub mod auth;
pub mod blocking;
pub mod db;
pub mod error;
pub mod hooks;
pub mod media;
pub mod routes;
pub mod security;
pub mod templates;
pub(crate) mod util;

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::FromRef;
use mini_cms_core::state::{AppStateParts, CmsRuntimeComponents, SharedAppState};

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
use crate::templates::SanitizedHtmlCache;

pub use mini_cms_core::{MAX_CONCURRENT_MEDIA_PREPARATIONS, MAX_CONCURRENT_PASSWORD_VERIFICATIONS};
pub use routes::{build_router, build_service};

/// Stage component type bundle for the reference [`CmsAppState`].
pub struct ReferenceComponents;

impl CmsRuntimeComponents for ReferenceComponents {
    type Store = CmsStore;
    type Sessions = SessionManager;
    type Csrf = CsrfProtector;
    type Limiter = RateLimiter;
    type Idempotency = CmsIdempotencyStore;
    type Storage = MediaStorage;
    type Hooks = HookRegistry;
    type Executor = BoundedBlockingExecutor;
    type HtmlCache = SanitizedHtmlCache;

    fn try_build_parts(
        store: Arc<Self::Store>,
        media_root: PathBuf,
        hooks: Self::Hooks,
    ) -> Result<AppStateParts<Self>, CmsError> {
        Ok(AppStateParts {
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
            media_prepare_executor: BoundedBlockingExecutor::new(MAX_CONCURRENT_MEDIA_PREPARATIONS),
            html_cache: Arc::new(SanitizedHtmlCache::default()),
        })
    }
}

/// Shared application state wired into the Axum router behind a single [`Arc`].
///
/// Cloning `CmsAppState` per HTTP request performs one atomic reference-count increment
/// and zero heap allocations.
pub type CmsAppState = SharedAppState<ReferenceComponents>;

impl FromRef<CmsAppState> for AuthContext {
    fn from_ref(state: &CmsAppState) -> Self {
        AuthContext::new(Arc::clone(state.store()), Arc::clone(state.sessions()))
    }
}
