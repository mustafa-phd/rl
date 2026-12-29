//! Stage 5: Separated Public, Auth, and RBAC/CSRF-protected Admin Axum routes
//! wrapped with `tower` body limit, timeout, and server-wide `ConcurrencyLimitLayer`.

mod admin;
mod auth;
pub mod extractors;
mod public;

use std::fmt;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use serde::{Deserialize, Serialize};
use tower::ServiceBuilder;
use tower::limit::{ConcurrencyLimit, ConcurrencyLimitLayer};
use tower_http::timeout::TimeoutLayer;

use crate::CmsAppState;
use crate::db::{ContentKind, ContentRecord, RevisionRecord, Slug, generate_random_id};
use crate::error::CmsError;

pub use self::admin::parse_if_match_version;
pub use self::auth::{UNKNOWN_LOGIN_ACTOR_ID, dummy_login_verification_count};
pub use self::extractors::{
    AuthorizedActor, CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia,
    Capability, ClientSourceIp, CsrfActor, CsrfAuthorizedActor, EditScope, ValidatedJson,
};

/// Server-wide in-flight request concurrency limit applied outside the Axum router.
pub const MAX_CONCURRENT_REQUESTS: usize = 128;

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

/// Response body for `POST /auth/login` with redacted `Debug` output for `csrf_token`.
#[derive(Serialize, Deserialize)]
pub struct LoginResponse {
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub csrf_token: String,
}

impl Drop for LoginResponse {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.csrf_token);
    }
}

impl fmt::Debug for LoginResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginResponse")
            .field("user_id", &self.user_id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("csrf_token", &"[REDACTED]")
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

/// Builds the complete Mini-CMS Axum router with clean separation between:
/// - Health & Public routes (`/healthz`, `/readyz`, `/posts`, `/api/v1/...`, `/media/{id}`)
/// - Auth routes (`/auth/login`, `/auth/logout`)
/// - Admin routes (`/admin/api/v1/...`)
pub fn build_router(state: CmsAppState) -> Router {
    let public_routes = Router::new()
        .route("/healthz", get(public::healthz))
        .route("/readyz", get(public::readyz))
        .route("/posts", get(public::list_public_posts_html))
        .route("/posts/{slug}", get(public::get_public_post_html))
        .route("/api/v1/contents", get(public::list_public_contents_json))
        .route(
            "/api/v1/contents/{slug}",
            get(public::get_public_content_json),
        )
        .route("/media/{id}", get(public::serve_media_asset));

    let auth_routes = Router::new()
        .route("/auth/login", post(auth::login_handler))
        .route("/auth/logout", post(auth::logout_handler));

    let admin_routes = Router::new()
        .route("/admin/api/v1/contents", post(admin::admin_create_content))
        .route(
            "/admin/api/v1/contents/{id}",
            put(admin::admin_update_content),
        )
        .route(
            "/admin/api/v1/contents/{id}/publish",
            post(admin::admin_publish_content),
        )
        .route(
            "/admin/api/v1/contents/{id}/rename-slug",
            post(admin::admin_rename_slug),
        )
        .route("/admin/api/v1/media", post(admin::admin_upload_media))
        .route(
            "/admin/api/v1/audit-logs",
            get(admin::admin_list_audit_logs),
        );

    let body_limit = state.media_policy().max_bytes().saturating_add(64 * 1024);

    Router::new()
        .merge(public_routes)
        .merge(auth_routes)
        .merge(admin_routes)
        .layer(DefaultBodyLimit::max(body_limit))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(15),
        ))
        .with_state(state)
}

/// Wraps [`build_router`] in an outer [`tower::ServiceBuilder`] carrying a server-wide
/// [`ConcurrencyLimitLayer`] so the semaphore is shared across all routes and connections.
pub fn build_service(state: CmsAppState) -> ConcurrencyLimit<Router> {
    let router = build_router(state);
    ServiceBuilder::new()
        .layer(ConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
        .service(router)
}

pub(super) fn request_id_from_headers(headers: &HeaderMap) -> Result<String, CmsError> {
    if let Some(val) = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
    {
        return Ok(val.to_string());
    }
    generate_random_id("req")
}
