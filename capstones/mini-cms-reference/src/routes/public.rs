//! Public read-only HTML, JSON, health, and sandboxed media serving handlers.

use std::borrow::Cow;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, LOCATION, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use mini_cms_core::models::StackEtag;

use crate::CmsAppState;
use crate::db::{PublicPostMetaLookup, SlugLookup};
use crate::error::CmsError;
use crate::media::{MEDIA_CSP_HEADER, MEDIA_NOSNIFF_HEADER};
use crate::routes::ContentWithRevisionResponse;
use crate::routes::extractors::ClientSourceIp;
use crate::templates::{
    CspNonce, PostListTemplate, PostPageTemplate, build_csp_header, generate_csp_nonce,
};

const HEALTHZ_JSON: &[u8] = br#"{"status":"ok"}"#;
const READYZ_JSON: &[u8] = br#"{"status":"ready"}"#;
const LOCATION_STACK_CAPACITY: usize = 160;

pub(super) async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        Bytes::from_static(HEALTHZ_JSON),
    )
}

pub(super) async fn readyz(
    State(state): State<CmsAppState>,
) -> Result<impl IntoResponse, CmsError> {
    state.store().ping().await?;
    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        Bytes::from_static(READYZ_JSON),
    ))
}

pub(super) async fn list_public_posts_html(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
) -> Result<Response, CmsError> {
    source_ip.check_public_rate_limit(state.rate_limiter(), "posts")?;
    let items = state.store().list_published_post_summaries(50).await?;

    let nonce = generate_csp_nonce()?;
    let tpl = PostListTemplate {
        site_title: "Mini-CMS",
        items: &items,
        csp_nonce: &nonce,
    };
    let html = tpl.render_html()?;
    let mut response = Html(html).into_response();
    apply_html_security_headers(response.headers_mut(), &nonce)?;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(super) async fn get_public_post_html(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
    Path(slug): Path<String>,
) -> Result<Response, CmsError> {
    source_ip.check_public_rate_limit(state.rate_limiter(), "post")?;
    match state.store().lookup_public_post_meta_by_slug(&slug).await? {
        PublicPostMetaLookup::Published(post) => {
            let nonce = generate_csp_nonce()?;
            let sanitized_body = match state.html_cache().get(post.content_id(), post.version())? {
                Some(hit) => hit,
                None => {
                    let body_md = state
                        .store()
                        .get_published_post_body_md(post.content_id(), post.version())
                        .await?
                        .ok_or(CmsError::NotFound)?;
                    state
                        .html_cache()
                        .get_or_render(post.content_id(), post.version(), &body_md)?
                }
            };
            let tpl = PostPageTemplate::from_sanitized(
                post.title(),
                post.slug(),
                post.author_username(),
                post.version(),
                sanitized_body,
                &nonce,
            );
            let html = tpl.render_html()?;
            let mut response = Html(html).into_response();
            apply_html_security_headers(response.headers_mut(), &nonce)?;
            response
                .headers_mut()
                .insert(ETAG, build_etag_header(post.content_id(), post.version())?);
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            Ok(response)
        }
        PublicPostMetaLookup::Redirect { new_slug } => {
            let mut response = StatusCode::MOVED_PERMANENTLY.into_response();
            response
                .headers_mut()
                .insert(LOCATION, build_location_header("/posts/", &new_slug)?);
            Ok(response)
        }
        PublicPostMetaLookup::NotFound => Err(CmsError::NotFound),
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
            let mut response = StatusCode::MOVED_PERMANENTLY.into_response();
            response.headers_mut().insert(
                LOCATION,
                build_location_header("/api/v1/contents/", &new_slug)?,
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

fn build_etag_header(content_id: &str, version: i64) -> Result<HeaderValue, CmsError> {
    let header = match StackEtag::try_new(content_id, version) {
        Ok(etag) => HeaderValue::from_bytes(etag.as_bytes()),
        Err(_) => {
            let owned = format!("\"cms-{content_id}-v{version}\"");
            HeaderValue::from_str(&owned)
        }
    };
    header.map_err(|_| CmsError::Internal(Cow::Borrowed("invalid ETag header")))
}

fn build_location_header(prefix: &str, slug: &str) -> Result<HeaderValue, CmsError> {
    let total_len = prefix.len().saturating_add(slug.len());
    let mut buf = [0u8; LOCATION_STACK_CAPACITY];
    let header = if let Some(target) = buf.get_mut(..total_len)
        && let Some((prefix_buf, slug_buf)) = target.split_at_mut_checked(prefix.len())
    {
        prefix_buf.copy_from_slice(prefix.as_bytes());
        slug_buf.copy_from_slice(slug.as_bytes());
        HeaderValue::from_bytes(target)
    } else {
        let mut owned = String::with_capacity(total_len);
        owned.push_str(prefix);
        owned.push_str(slug);
        HeaderValue::from_str(&owned)
    };
    header.map_err(|_| CmsError::Internal(Cow::Borrowed("invalid redirect location")))
}

fn apply_html_security_headers(headers: &mut HeaderMap, nonce: &CspNonce) -> Result<(), CmsError> {
    let csp = build_csp_header(nonce);
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_bytes(csp.as_bytes())
            .map_err(|_| CmsError::Internal(Cow::Borrowed("invalid CSP header")))?,
    );
    headers.insert(
        X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static(MEDIA_NOSNIFF_HEADER),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_etag_and_location_headers_match_exact_format_including_fallback() {
        let etag = build_etag_header("cnt_42", 7).unwrap();
        assert_eq!(etag.as_bytes(), b"\"cms-cnt_42-v7\"");

        let long_id = "a".repeat(200);
        let fallback_etag = build_etag_header(&long_id, 3).unwrap();
        assert_eq!(
            fallback_etag.to_str().unwrap(),
            format!("\"cms-{long_id}-v3\"")
        );

        let post_loc = build_location_header("/posts/", "new-slug").unwrap();
        assert_eq!(post_loc.as_bytes(), b"/posts/new-slug");

        let api_loc = build_location_header("/api/v1/contents/", "new-slug").unwrap();
        assert_eq!(api_loc.as_bytes(), b"/api/v1/contents/new-slug");

        let long_slug = "s".repeat(200);
        let fallback_loc = build_location_header("/api/v1/contents/", &long_slug).unwrap();
        assert_eq!(
            fallback_loc.to_str().unwrap(),
            format!("/api/v1/contents/{long_slug}")
        );
    }
}
