//! Shared HTTP route DTOs, constants, and Axum/Tower router assembly helpers.

use std::fmt;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use tower::ServiceBuilder;
use tower::limit::{ConcurrencyLimit, ConcurrencyLimitLayer};
use tower_http::timeout::TimeoutLayer;

use crate::models::{ContentKind, ContentRecord, RevisionRecord, Slug};

/// Server-wide in-flight request concurrency limit applied outside the Axum router.
pub const MAX_CONCURRENT_REQUESTS: usize = 128;

/// Extra byte headroom added on top of the configured media policy limit for HTTP framing.
pub const BODY_LIMIT_OVERHEAD_BYTES: usize = 64 * 1024;

/// Default per-request HTTP timeout enforced by [`TimeoutLayer`].
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 15;

/// Request body for `POST /auth/login` with redacted `Debug` output for `password`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

impl Drop for LoginRequest {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password);
    }
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Request body for `POST /admin/api/v1/contents`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateContentRequest {
    pub kind: ContentKind,
    pub slug: Slug,
    pub title: String,
    pub body_md: String,
}

/// Request body for `PUT /admin/api/v1/contents/{id}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateContentRequest {
    pub title: String,
    pub body_md: String,
}

/// Request body for `POST /admin/api/v1/contents/{id}/rename-slug`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameSlugRequest {
    pub new_slug: Slug,
}

/// Combined content + revision JSON payload.
#[derive(Debug, Serialize)]
pub struct ContentWithRevisionResponse {
    pub content: ContentRecord,
    pub revision: RevisionRecord,
    pub etag: String,
}

/// Assembles public, auth, and admin route groups with shared body-size limit, timeout, and state.
pub fn assemble_cms_router<S>(
    public_routes: Router<S>,
    auth_routes: Router<S>,
    admin_routes: Router<S>,
    media_max_bytes: usize,
    state: S,
) -> Router
where
    S: Clone + Send + Sync + 'static,
{
    let body_limit = media_max_bytes.saturating_add(BODY_LIMIT_OVERHEAD_BYTES);
    Router::new()
        .merge(public_routes)
        .merge(auth_routes)
        .merge(admin_routes)
        .layer(DefaultBodyLimit::max(body_limit))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        ))
        .with_state(state)
}

/// Wraps an assembled [`Router`] in a server-wide [`ConcurrencyLimitLayer`] so the semaphore
/// is shared across all routes and connections.
pub fn wrap_with_concurrency_limit(router: Router) -> ConcurrencyLimit<Router> {
    ServiceBuilder::new()
        .layer(ConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
        .service(router)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_request_redacts_password_in_debug() {
        let req = LoginRequest {
            username: "editor".into(),
            password: "correct-horse-battery-staple".into(),
        };
        let dbg = format!("{req:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("correct-horse-battery-staple"));
    }
}
