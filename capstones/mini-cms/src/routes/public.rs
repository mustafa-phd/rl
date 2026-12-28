//! Public SSR HTML, Headless JSON API, and sandboxed media serving handlers — Stage 5 stubs.

use axum::extract::{Path, State};
use axum::response::Response;

use crate::CmsAppState;
use crate::error::CmsError;
use crate::routes::extractors::ClientSourceIp;

pub(super) async fn healthz() -> Response {
    todo!("Stage 5: return 200 OK JSON health response")
}

pub(super) async fn readyz(State(state): State<CmsAppState>) -> Result<Response, CmsError> {
    let _ = state;
    todo!("Stage 5: verify database readiness and return 200 OK")
}

pub(super) async fn list_public_posts_html(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
) -> Result<Response, CmsError> {
    let _ = (state, source_ip);
    todo!(
        "Stage 5: enforce per-IP rate limit (posts) via ClientSourceIp, \
         render PostListTemplate with per-request CSP nonce, and set Cache-Control: no-store"
    )
}

pub(super) async fn get_public_post_html(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
    Path(slug): Path<String>,
) -> Result<Response, CmsError> {
    let _ = (state, source_ip, slug);
    todo!(
        "Stage 5: enforce per-IP rate limit (post) via ClientSourceIp, \
         resolve slug (301 redirect or PostPageTemplate HTML with per-request CSP nonce \
         and Cache-Control: no-store)"
    )
}

pub(super) async fn list_public_contents_json(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
) -> Result<Response, CmsError> {
    let _ = (state, source_ip);
    todo!(
        "Stage 5: enforce per-IP rate limit (api:list) via ClientSourceIp \
         and return up to 50 published contents as JSON"
    )
}

pub(super) async fn get_public_content_json(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
    Path(slug): Path<String>,
) -> Result<Response, CmsError> {
    let _ = (state, source_ip, slug);
    todo!(
        "Stage 5: enforce per-IP rate limit (api:get) via ClientSourceIp \
         and resolve slug with ETag header or 301 redirect"
    )
}

pub(super) async fn serve_media_asset(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
    Path(media_id): Path<String>,
) -> Result<Response, CmsError> {
    let _ = (state, source_ip, media_id);
    todo!(
        "Stage 5: enforce per-IP rate limit (media) via ClientSourceIp \
         and serve media bytes with X-Content-Type-Options: nosniff and CSP sandbox"
    )
}
