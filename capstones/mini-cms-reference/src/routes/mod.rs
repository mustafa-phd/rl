//! Stage 5: Separated Public, Auth, and RBAC/CSRF-protected Admin Axum routes
//! assembled via [`mini_cms_core::routes`] helpers.

mod admin;
mod auth;
pub mod extractors;
mod public;

use std::fmt;

use axum::Router;
use axum::http::HeaderMap;
use axum::routing::{get, post, put};
use serde::{Deserialize, Serialize};
use tower::limit::ConcurrencyLimit;

use crate::CmsAppState;
use crate::db::generate_random_id;
use crate::error::CmsError;

pub use self::admin::parse_if_match_version;
pub use self::auth::{UNKNOWN_LOGIN_ACTOR_ID, dummy_login_verification_count};
pub use self::extractors::{
    AuthorizedActor, CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia,
    Capability, ClientSourceIp, CsrfActor, CsrfAuthorizedActor, EditScope, ValidatedJson,
};
pub use mini_cms_core::routes::{
    ContentWithRevisionResponse, CreateContentRequest, LoginRequest, MAX_CONCURRENT_REQUESTS,
    RenameSlugRequest, UpdateContentRequest,
};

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

/// Builds the complete Mini-CMS Axum router with clean separation between
/// public, auth, and admin route groups.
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

    let max_bytes = state.media_policy().max_bytes();
    mini_cms_core::routes::assemble_cms_router(
        public_routes,
        auth_routes,
        admin_routes,
        max_bytes,
        state,
    )
}

/// Wraps [`build_router`] in an outer server-wide [`tower::limit::ConcurrencyLimitLayer`].
pub fn build_service(state: CmsAppState) -> ConcurrencyLimit<Router> {
    mini_cms_core::routes::wrap_with_concurrency_limit(build_router(state))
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
