//! Public read-only HTML, JSON, health, and sandboxed media serving handlers.

use std::borrow::Cow;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, LOCATION, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};

use crate::CmsAppState;
use crate::db::SlugLookup;
use crate::error::CmsError;
use crate::media::{MEDIA_CSP_HEADER, MEDIA_NOSNIFF_HEADER};
use crate::routes::ContentWithRevisionResponse;
use crate::routes::extractors::ClientSourceIp;
use crate::templates::{
    PostListTemplate, PostPageTemplate, PostSummaryItem, build_csp_header, generate_csp_nonce,
};

pub(super) async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

pub(super) async fn readyz(
    State(state): State<CmsAppState>,
) -> Result<impl IntoResponse, CmsError> {
    state.store().ping().await?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "status": "ready" })),
    ))
}

pub(super) async fn list_public_posts_html(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
) -> Result<Response, CmsError> {
    source_ip.check_public_rate_limit(state.rate_limiter(), "posts")?;
    let rows = state.store().list_published_contents(50).await?;
    let items: Vec<PostSummaryItem> = rows
        .into_iter()
        .map(|(content, revision)| PostSummaryItem {
            slug: content.slug().to_string(),
            title: revision.title,
        })
        .collect();

    let nonce = generate_csp_nonce()?;
    let tpl = PostListTemplate {
        site_title: "Mini-CMS",
        items: &items,
        csp_nonce: &nonce,
    };
    let html = tpl.render_html()?;
    let mut response = Html(html).into_response();
    apply_html_security_headers(response.headers_mut(), &nonce)?;
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    Ok(response)
}

pub(super) async fn get_public_post_html(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
    Path(slug): Path<String>,
) -> Result<Response, CmsError> {
    source_ip.check_public_rate_limit(state.rate_limiter(), "post")?;
    match state.store().lookup_public_by_slug(&slug).await? {
        SlugLookup::Published { content, revision } => {
            let author_name = state
                .store()
                .find_user_by_id(content.author_id())
                .await?
                .map(|u| u.username().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let nonce = generate_csp_nonce()?;
            let tpl = PostPageTemplate::new(
                &revision.title,
                content.slug(),
                &author_name,
                content.version(),
                &revision.body_md,
                &nonce,
            );
            let html = tpl.render_html()?;
            let mut response = Html(html).into_response();
            apply_html_security_headers(response.headers_mut(), &nonce)?;
            response.headers_mut().insert(
                ETAG,
                HeaderValue::from_str(&content.etag())
                    .map_err(|_| CmsError::Internal(Cow::Borrowed("invalid ETag header")))?,
            );
            response.headers_mut().insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60"),
            );
            Ok(response)
        }
        SlugLookup::Redirect { new_slug } => {
            let loc = format!("/posts/{new_slug}");
            let mut response = StatusCode::MOVED_PERMANENTLY.into_response();
            response.headers_mut().insert(
                LOCATION,
                HeaderValue::from_str(&loc)
                    .map_err(|_| CmsError::Internal(Cow::Borrowed("invalid redirect location")))?,
            );
            Ok(response)
        }
        SlugLookup::NotFound => Err(CmsError::NotFound),
    }
}

pub(super) async fn list_public_contents_json(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
) -> Result<Response, CmsError> {
    source_ip.check_public_rate_limit(state.rate_limiter(), "api:list")?;
    let rows = state.store().list_published_contents(50).await?;
    let payload: Vec<ContentWithRevisionResponse> = rows
        .into_iter()
        .map(|(content, revision)| {
            let etag = content.etag();
            ContentWithRevisionResponse {
                content,
                revision,
                etag,
            }
        })
        .collect();
    let mut response = Json(payload).into_response();
    response.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    Ok(response)
}

pub(super) async fn get_public_content_json(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
    Path(slug): Path<String>,
) -> Result<Response, CmsError> {
    source_ip.check_public_rate_limit(state.rate_limiter(), "api:get")?;
    match state.store().lookup_public_by_slug(&slug).await? {
        SlugLookup::Published { content, revision } => {
            let etag = content.etag();
            let etag_header = HeaderValue::from_str(&etag)
                .map_err(|_| CmsError::Internal(Cow::Borrowed("invalid ETag header")))?;
            let mut response = Json(ContentWithRevisionResponse {
                content: *content,
                revision: *revision,
                etag,
            })
            .into_response();
            response.headers_mut().insert(ETAG, etag_header);
            response.headers_mut().insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60"),
            );
            Ok(response)
        }
        SlugLookup::Redirect { new_slug } => {
            let loc = format!("/api/v1/contents/{new_slug}");
            let mut response = StatusCode::MOVED_PERMANENTLY.into_response();
            response.headers_mut().insert(
                LOCATION,
                HeaderValue::from_str(&loc)
                    .map_err(|_| CmsError::Internal(Cow::Borrowed("invalid redirect location")))?,
            );
            Ok(response)
        }
        SlugLookup::NotFound => Err(CmsError::NotFound),
    }
}

pub(super) async fn serve_media_asset(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
    Path(media_id): Path<String>,
) -> Result<Response, CmsError> {
    source_ip.check_public_rate_limit(state.rate_limiter(), "media")?;
    let record = state
        .store()
        .get_media_by_id(&media_id)
        .await?
        .ok_or(CmsError::NotFound)?;
    let bytes = state
        .media_storage()
        .read_bounded(&record.storage_key, state.media_policy().max_bytes())
        .await?;

    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_str(&record.mime_type)
            .map_err(|_| CmsError::Internal(Cow::Borrowed("invalid MIME header")))?,
    );
    headers.insert(
        X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static(MEDIA_NOSNIFF_HEADER),
    );
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(MEDIA_CSP_HEADER),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    Ok(response)
}

fn apply_html_security_headers(headers: &mut HeaderMap, nonce: &str) -> Result<(), CmsError> {
    let csp = build_csp_header(nonce);
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp)
            .map_err(|_| CmsError::Internal(Cow::Borrowed("invalid CSP header")))?,
    );
    headers.insert(
        X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static(MEDIA_NOSNIFF_HEADER),
    );
    Ok(())
}
