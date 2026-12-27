//! Public SSR HTML, Headless JSON API, and sandboxed media serving handlers — Stage 5 stubs.

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use serde::Deserialize;

use crate::CmsAppState;
use crate::error::CmsError;

#[derive(Debug, Deserialize)]
pub(super) struct PaginationQuery {
    pub(super) limit: Option<i64>,
}

pub(super) async fn healthz() -> Response {
    todo!("Stage 5: return 200 OK JSON health response")
}

pub(super) async fn readyz(State(state): State<CmsAppState>) -> Result<Response, CmsError> {
    let _ = state;
    todo!("Stage 5: verify database readiness and return 200 OK")
}

pub(super) async fn list_public_posts_html(
    State(state): State<CmsAppState>,
) -> Result<Response, CmsError> {
    let _ = state;
    todo!("Stage 5: render PostListTemplate with per-request CSP nonce")
}

pub(super) async fn get_public_post_html(
    State(state): State<CmsAppState>,
    Path(slug): Path<String>,
) -> Result<Response, CmsError> {
    let _ = (state, slug);
    todo!("Stage 5: resolve slug (301 redirect or PostPageTemplate HTML with CSP nonce)")
}

pub(super) async fn list_public_contents_json(
    State(state): State<CmsAppState>,
    Query(query): Query<PaginationQuery>,
) -> Result<Response, CmsError> {
    let _ = (state, query.limit);
    todo!("Stage 5: rate-limit public API and return published contents JSON")
}

pub(super) async fn get_public_content_json(
    State(state): State<CmsAppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Response, CmsError> {
    let _ = (state, slug, headers);
    todo!("Stage 5: resolve slug with ETag/If-None-Match 304 support and 301 redirect")
}

pub(super) async fn serve_media_asset(
    State(state): State<CmsAppState>,
    Path(media_id): Path<String>,
) -> Result<Response, CmsError> {
    let _ = (state, media_id);
    todo!("Stage 5: serve media bytes with X-Content-Type-Options: nosniff and CSP sandbox")
}
