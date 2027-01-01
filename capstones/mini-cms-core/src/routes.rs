//! Shared HTTP route DTOs, constants, and Axum/Tower router assembly helpers.

use std::fmt;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::MethodRouter;
use serde::{Deserialize, Serialize};
use tower::ServiceBuilder;
use tower::limit::{ConcurrencyLimit, ConcurrencyLimitLayer};
use tower_http::timeout::TimeoutLayer;

use crate::error::CmsError;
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

/// Extracts a trimmed, bounded (`<= 64` bytes) `x-request-id` header or delegates to `fallback`.
pub fn request_id_from_headers<F>(headers: &HeaderMap, fallback: F) -> Result<String, CmsError>
where
    F: FnOnce() -> Result<String, CmsError>,
{
    if let Some(val) = headers
        .get("x-request-id")
        .and_then(|header_val| header_val.to_str().ok())
        .map(str::trim)
        .filter(|trimmed| !trimmed.is_empty() && trimmed.len() <= 64)
    {
        return Ok(val.to_string());
    }
    fallback()
}

/// Canonical handler table for all 15 Mini-CMS HTTP routes (public, auth, and admin).
pub struct CmsRouteHandlers<S> {
    pub healthz: MethodRouter<S>,
    pub readyz: MethodRouter<S>,
    pub list_public_posts_html: MethodRouter<S>,
    pub get_public_post_html: MethodRouter<S>,
    pub list_public_contents_json: MethodRouter<S>,
    pub get_public_content_json: MethodRouter<S>,
    pub serve_media_asset: MethodRouter<S>,
    pub login: MethodRouter<S>,
    pub logout: MethodRouter<S>,
    pub create_content: MethodRouter<S>,
    pub update_content: MethodRouter<S>,
    pub publish_content: MethodRouter<S>,
    pub rename_slug: MethodRouter<S>,
    pub upload_media: MethodRouter<S>,
    pub list_audit_logs: MethodRouter<S>,
}

/// Mounts all canonical Mini-CMS routes from `handlers` and applies shared body-size limit,
/// timeout, and state layers.
pub fn build_cms_router<S>(
    handlers: CmsRouteHandlers<S>,
    media_max_bytes: usize,
    state: S,
) -> Router
where
    S: Clone + Send + Sync + 'static,
{
    let public_routes = Router::new()
        .route("/healthz", handlers.healthz)
        .route("/readyz", handlers.readyz)
        .route("/posts", handlers.list_public_posts_html)
        .route("/posts/{slug}", handlers.get_public_post_html)
        .route("/api/v1/contents", handlers.list_public_contents_json)
        .route("/api/v1/contents/{slug}", handlers.get_public_content_json)
        .route("/media/{id}", handlers.serve_media_asset);

    let auth_routes = Router::new()
        .route("/auth/login", handlers.login)
        .route("/auth/logout", handlers.logout);

    let admin_routes = Router::new()
        .route("/admin/api/v1/contents", handlers.create_content)
        .route("/admin/api/v1/contents/{id}", handlers.update_content)
        .route(
            "/admin/api/v1/contents/{id}/publish",
            handlers.publish_content,
        )
        .route(
            "/admin/api/v1/contents/{id}/rename-slug",
            handlers.rename_slug,
        )
        .route("/admin/api/v1/media", handlers.upload_media)
        .route("/admin/api/v1/audit-logs", handlers.list_audit_logs);

    assemble_cms_router(
        public_routes,
        auth_routes,
        admin_routes,
        media_max_bytes,
        state,
    )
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

/// Generates `build_router` and `build_service` wired to the crate's `public`, `auth`, and
/// `admin` handler modules via [`CmsRouteHandlers`] and [`build_cms_router`].
#[macro_export]
macro_rules! define_cms_router {
    ($state:ty) => {
        /// Builds the complete Mini-CMS Axum router using the shared [`mini_cms_core::routes::CmsRouteHandlers`] contract.
        pub fn build_router(state: $state) -> ::axum::Router {
            let handlers = $crate::routes::CmsRouteHandlers {
                healthz: ::axum::routing::get(public::healthz),
                readyz: ::axum::routing::get(public::readyz),
                list_public_posts_html: ::axum::routing::get(public::list_public_posts_html),
                get_public_post_html: ::axum::routing::get(public::get_public_post_html),
                list_public_contents_json: ::axum::routing::get(public::list_public_contents_json),
                get_public_content_json: ::axum::routing::get(public::get_public_content_json),
                serve_media_asset: ::axum::routing::get(public::serve_media_asset),
                login: ::axum::routing::post(auth::login_handler),
                logout: ::axum::routing::post(auth::logout_handler),
                create_content: ::axum::routing::post(admin::admin_create_content),
                update_content: ::axum::routing::put(admin::admin_update_content),
                publish_content: ::axum::routing::post(admin::admin_publish_content),
                rename_slug: ::axum::routing::post(admin::admin_rename_slug),
                upload_media: ::axum::routing::post(admin::admin_upload_media),
                list_audit_logs: ::axum::routing::get(admin::admin_list_audit_logs),
            };
            let max_bytes = state.media_policy().max_bytes();
            $crate::routes::build_cms_router(handlers, max_bytes, state)
        }

        /// Wraps [`build_router`] in an outer server-wide [`tower::limit::ConcurrencyLimitLayer`].
        pub fn build_service(state: $state) -> ::tower::limit::ConcurrencyLimit<::axum::Router> {
            $crate::routes::wrap_with_concurrency_limit(build_router(state))
        }
    };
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

    #[test]
    fn login_response_redacts_csrf_token_in_debug() {
        let resp = LoginResponse {
            user_id: "usr_1".into(),
            username: "editor".into(),
            role: "editor".into(),
            csrf_token: "super-secret-csrf-token".into(),
        };
        let dbg = format!("{resp:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-csrf-token"));
    }

    #[test]
    fn request_id_from_headers_trims_valid_and_falls_back_on_invalid() {
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", "  req-abc-123  ".parse().unwrap());
        let id = request_id_from_headers(&headers, || Ok("fallback".into())).unwrap();
        assert_eq!(id, "req-abc-123");

        let empty = HeaderMap::new();
        let fb = request_id_from_headers(&empty, || Ok("req_generated".into())).unwrap();
        assert_eq!(fb, "req_generated");
    }
}
