//! Stage 5: Separated Public, Auth, and RBAC/CSRF-protected Admin Axum routes
//! wrapped with `tower` body limit, timeout, and concurrency layers.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ETAG, IF_MATCH, LOCATION,
    SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::CmsAppState;
use crate::auth::{
    Action, AuthenticatedActor, Role, extract_session_cookie_value, verify_password,
};
use crate::db::{ContentKind, ContentRecord, RevisionRecord, SlugLookup, generate_random_id};
use crate::error::CmsError;
use crate::hooks::PublishHookContext;
use crate::media::{MEDIA_CSP_HEADER, MEDIA_NOSNIFF_HEADER, validate_and_prepare_media};
use crate::security::{CSRF_HEADER_NAME, CachedIdempotentResponse};
use crate::templates::{
    PostListTemplate, PostPageTemplate, PostSummaryItem, build_csp_header, generate_csp_nonce,
};

/// Request body for `POST /auth/login`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

/// Response body for `POST /auth/login`.
#[derive(Debug, Serialize, Deserialize)]
pub struct LoginResponse {
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub csrf_token: String,
}

/// Request body for `POST /admin/api/v1/contents`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateContentRequest {
    pub kind: ContentKind,
    pub slug: String,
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
    pub new_slug: String,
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
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/posts", get(list_public_posts_html))
        .route("/posts/{slug}", get(get_public_post_html))
        .route("/api/v1/contents", get(list_public_contents_json))
        .route("/api/v1/contents/{slug}", get(get_public_content_json))
        .route("/media/{id}", get(serve_media_asset));

    let auth_routes = Router::new()
        .route("/auth/login", post(login_handler))
        .route("/auth/logout", post(logout_handler));

    let admin_routes = Router::new()
        .route("/admin/api/v1/contents", post(admin_create_content))
        .route("/admin/api/v1/contents/{id}", put(admin_update_content))
        .route(
            "/admin/api/v1/contents/{id}/publish",
            post(admin_publish_content),
        )
        .route(
            "/admin/api/v1/contents/{id}/rename-slug",
            post(admin_rename_slug),
        )
        .route("/admin/api/v1/media", post(admin_upload_media))
        .route("/admin/api/v1/audit-logs", get(admin_list_audit_logs));

    let body_limit = state.media_policy.max_bytes.saturating_add(64 * 1024);

    Router::new()
        .merge(public_routes)
        .merge(auth_routes)
        .merge(admin_routes)
        .layer(DefaultBodyLimit::max(body_limit))
        .layer(ConcurrencyLimitLayer::new(128))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(15),
        ))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

async fn readyz(State(state): State<CmsAppState>) -> Result<impl IntoResponse, CmsError> {
    state.store.ping().await?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "status": "ready" })),
    ))
}

async fn list_public_posts_html(State(state): State<CmsAppState>) -> Result<Response, CmsError> {
    state.rate_limiter.check("public:posts").await?;
    let rows = state.store.list_published_contents(50).await?;
    let items: Vec<PostSummaryItem> = rows
        .into_iter()
        .map(|(content, revision)| PostSummaryItem {
            slug: content.slug,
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

async fn get_public_post_html(
    State(state): State<CmsAppState>,
    Path(slug): Path<String>,
) -> Result<Response, CmsError> {
    state.rate_limiter.check("public:post").await?;
    match state.store.lookup_public_by_slug(&slug).await? {
        SlugLookup::Published { content, revision } => {
            let author_name = state
                .store
                .find_user_by_id(&content.author_id)
                .await?
                .map(|u| u.username)
                .unwrap_or_else(|| "unknown".to_string());
            let nonce = generate_csp_nonce()?;
            let tpl = PostPageTemplate::new(
                &revision.title,
                &content.slug,
                &author_name,
                content.version,
                &revision.body_md,
                &nonce,
            );
            let html = tpl.render_html()?;
            let mut response = Html(html).into_response();
            apply_html_security_headers(response.headers_mut(), &nonce)?;
            response.headers_mut().insert(
                ETAG,
                HeaderValue::from_str(&content.etag())
                    .map_err(|_| CmsError::Internal("invalid ETag header".to_string()))?,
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
                    .map_err(|_| CmsError::Internal("invalid redirect location".to_string()))?,
            );
            Ok(response)
        }
        SlugLookup::NotFound => Err(CmsError::NotFound),
    }
}

async fn list_public_contents_json(State(state): State<CmsAppState>) -> Result<Response, CmsError> {
    state.rate_limiter.check("public:api:list").await?;
    let rows = state.store.list_published_contents(50).await?;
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

async fn get_public_content_json(
    State(state): State<CmsAppState>,
    Path(slug): Path<String>,
) -> Result<Response, CmsError> {
    state.rate_limiter.check("public:api:get").await?;
    match state.store.lookup_public_by_slug(&slug).await? {
        SlugLookup::Published { content, revision } => {
            let etag = content.etag();
            let mut response = Json(ContentWithRevisionResponse {
                content: *content,
                revision: *revision,
                etag: etag.clone(),
            })
            .into_response();
            response.headers_mut().insert(
                ETAG,
                HeaderValue::from_str(&etag)
                    .map_err(|_| CmsError::Internal("invalid ETag header".to_string()))?,
            );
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
                    .map_err(|_| CmsError::Internal("invalid redirect location".to_string()))?,
            );
            Ok(response)
        }
        SlugLookup::NotFound => Err(CmsError::NotFound),
    }
}

async fn serve_media_asset(
    State(state): State<CmsAppState>,
    Path(media_id): Path<String>,
) -> Result<Response, CmsError> {
    let record = state
        .store
        .get_media_by_id(&media_id)
        .await?
        .ok_or(CmsError::NotFound)?;
    let bytes = state.media_storage.read(&record.storage_key).await?;

    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_str(&record.mime_type)
            .map_err(|_| CmsError::Internal("invalid MIME header".to_string()))?,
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

async fn login_handler(
    State(state): State<CmsAppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, CmsError> {
    state
        .rate_limiter
        .check(&format!("auth:login:{}", req.username))
        .await?;

    let user = state
        .store
        .find_user_by_username(&req.username)
        .await?
        .ok_or(CmsError::Unauthorized)?;

    if !verify_password(&req.password, &user.password_hash)? {
        let req_id = request_id_from_headers(&headers)?;
        let _ = state
            .store
            .append_audit_log(&user.id, "auth:login_failed", &user.id, &req_id)
            .await;
        return Err(CmsError::Unauthorized);
    }

    let previous_cookie = headers
        .get(COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_session_cookie_value);

    let (session_id, signed_cookie) = state
        .sessions
        .rotate_session(previous_cookie, &user.id)
        .await?;
    let csrf_token = state.csrf.issue_for_session(&session_id)?;
    let set_cookie = state.sessions.format_set_cookie(&signed_cookie);

    let mut response = Json(LoginResponse {
        user_id: user.id,
        username: user.username,
        role: user.role,
        csrf_token,
    })
    .into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&set_cookie)
            .map_err(|_| CmsError::Internal("invalid Set-Cookie header".to_string()))?,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn logout_handler(
    State(state): State<CmsAppState>,
    actor: AuthenticatedActor,
    headers: HeaderMap,
) -> Result<Response, CmsError> {
    verify_csrf(&state, &actor, &headers)?;
    state.sessions.revoke_session(actor.session_id()).await;
    let clear_cookie = state.sessions.format_clear_cookie();
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&clear_cookie)
            .map_err(|_| CmsError::Internal("invalid Set-Cookie header".to_string()))?,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn admin_create_content(
    State(state): State<CmsAppState>,
    actor: AuthenticatedActor,
    headers: HeaderMap,
    Json(req): Json<CreateContentRequest>,
) -> Result<Response, CmsError> {
    verify_csrf(&state, &actor, &headers)?;
    if !actor.can(Action::CreatePost) {
        return Err(CmsError::Forbidden);
    }

    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty());

    if let Some(key) = idempotency_key
        && let Some(cached) = state.idempotency.get(actor.user_id(), key).await
    {
        let status = StatusCode::from_u16(cached.status_code).unwrap_or(StatusCode::CREATED);
        let mut response = (status, cached.body_json).into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(response);
    }

    let (content, revision) = state
        .store
        .create_draft(
            req.kind,
            &req.slug,
            actor.user_id(),
            &req.title,
            &req.body_md,
        )
        .await?;

    let req_id = request_id_from_headers(&headers)?;
    state
        .store
        .append_audit_log(actor.user_id(), "content:create", &content.id, &req_id)
        .await?;

    let etag = content.etag();
    let payload = ContentWithRevisionResponse {
        content,
        revision,
        etag: etag.clone(),
    };
    let body_json = serde_json::to_string(&payload)
        .map_err(|err| CmsError::Internal(format!("serialization failed: {err}")))?;

    if let Some(key) = idempotency_key {
        state
            .idempotency
            .insert(
                actor.user_id(),
                key,
                CachedIdempotentResponse {
                    status_code: StatusCode::CREATED.as_u16(),
                    body_json: body_json.clone(),
                },
            )
            .await;
    }

    let mut response = (StatusCode::CREATED, body_json).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.headers_mut().insert(
        ETAG,
        HeaderValue::from_str(&etag)
            .map_err(|_| CmsError::Internal("invalid ETag header".to_string()))?,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn admin_update_content(
    State(state): State<CmsAppState>,
    actor: AuthenticatedActor,
    Path(content_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpdateContentRequest>,
) -> Result<Response, CmsError> {
    verify_csrf(&state, &actor, &headers)?;

    // Author is strictly scoped to own content at the SQL WHERE boundary (returns 404 on IDOR).
    let require_author = match actor.role() {
        Role::Admin | Role::Editor => None,
        Role::Author => Some(actor.user_id()),
        Role::Viewer => return Err(CmsError::Forbidden),
    };

    let expected_version = parse_if_match_version(&headers, &content_id)?;
    let (content, revision) = state
        .store
        .append_revision(
            &content_id,
            actor.user_id(),
            &req.title,
            &req.body_md,
            expected_version,
            require_author,
        )
        .await?;

    let req_id = request_id_from_headers(&headers)?;
    state
        .store
        .append_audit_log(actor.user_id(), "content:update", &content.id, &req_id)
        .await?;

    let etag = content.etag();
    let mut response = Json(ContentWithRevisionResponse {
        content,
        revision,
        etag: etag.clone(),
    })
    .into_response();
    response.headers_mut().insert(
        ETAG,
        HeaderValue::from_str(&etag)
            .map_err(|_| CmsError::Internal("invalid ETag header".to_string()))?,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn admin_publish_content(
    State(state): State<CmsAppState>,
    actor: AuthenticatedActor,
    Path(content_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, CmsError> {
    verify_csrf(&state, &actor, &headers)?;
    if !actor.can(Action::PublishPost) {
        return Err(CmsError::Forbidden);
    }

    let content_before = state
        .store
        .get_content_by_id(&content_id)
        .await?
        .ok_or(CmsError::NotFound)?;
    let latest_rev = state
        .store
        .get_latest_revision(&content_id)
        .await?
        .ok_or(CmsError::NotFound)?;

    let hook_ctx = PublishHookContext {
        content_id: content_before.id.clone(),
        slug: content_before.slug.clone(),
        title: latest_rev.title.clone(),
        body_md: latest_rev.body_md.clone(),
        actor_id: actor.user_id().to_string(),
    };
    state
        .hooks
        .run_before_publish(&hook_ctx)
        .map_err(|err| CmsError::HookRejected(err.to_string()))?;

    let (content, revision) = state
        .store
        .publish_content(&content_id, Some(&latest_rev.id))
        .await?;

    state.hooks.run_after_publish(&hook_ctx);

    let req_id = request_id_from_headers(&headers)?;
    state
        .store
        .append_audit_log(actor.user_id(), "content:publish", &content.id, &req_id)
        .await?;

    let etag = content.etag();
    let mut response = Json(ContentWithRevisionResponse {
        content,
        revision,
        etag: etag.clone(),
    })
    .into_response();
    response.headers_mut().insert(
        ETAG,
        HeaderValue::from_str(&etag)
            .map_err(|_| CmsError::Internal("invalid ETag header".to_string()))?,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn admin_rename_slug(
    State(state): State<CmsAppState>,
    actor: AuthenticatedActor,
    Path(content_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<RenameSlugRequest>,
) -> Result<Response, CmsError> {
    verify_csrf(&state, &actor, &headers)?;
    if !actor.can(Action::PublishPost) {
        return Err(CmsError::Forbidden);
    }

    let updated = state.store.rename_slug(&content_id, &req.new_slug).await?;
    let req_id = request_id_from_headers(&headers)?;
    state
        .store
        .append_audit_log(actor.user_id(), "content:rename_slug", &updated.id, &req_id)
        .await?;

    let mut response = Json(updated).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn admin_upload_media(
    State(state): State<CmsAppState>,
    actor: AuthenticatedActor,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, CmsError> {
    verify_csrf(&state, &actor, &headers)?;
    if !actor.can(Action::UploadMedia) {
        return Err(CmsError::Forbidden);
    }

    let original_filename = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CmsError::BadRequest("missing x-filename header".to_string()))?;
    let declared_ct = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());

    let prepared =
        validate_and_prepare_media(original_filename, declared_ct, &body, &state.media_policy)?;
    state
        .media_storage
        .save(&prepared.storage_key, &prepared.cleaned_bytes)
        .await?;

    let record = state
        .store
        .insert_media_asset(
            actor.user_id(),
            &prepared.storage_key,
            &prepared.original_filename,
            prepared.mime.as_str(),
            prepared.cleaned_bytes.len() as i64,
            &prepared.sha256_hex,
        )
        .await?;

    let req_id = request_id_from_headers(&headers)?;
    state
        .store
        .append_audit_log(actor.user_id(), "media:upload", &record.id, &req_id)
        .await?;

    let mut response = (StatusCode::CREATED, Json(record)).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn admin_list_audit_logs(
    State(state): State<CmsAppState>,
    actor: AuthenticatedActor,
) -> Result<Response, CmsError> {
    if !actor.can(Action::ReadAuditLogs) {
        return Err(CmsError::Forbidden);
    }
    let logs = state.store.list_audit_logs(100).await?;
    let mut response = Json(logs).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

fn verify_csrf(
    state: &CmsAppState,
    actor: &AuthenticatedActor,
    headers: &HeaderMap,
) -> Result<(), CmsError> {
    let token = headers
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .ok_or(CmsError::Forbidden)?;
    state.csrf.verify_for_session(actor.session_id(), token)
}

fn parse_if_match_version(headers: &HeaderMap, content_id: &str) -> Result<i64, CmsError> {
    let raw = headers
        .get(IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| {
            CmsError::BadRequest("If-Match header with current ETag is required".to_string())
        })?;
    let unquoted = raw.trim_matches('"');
    let prefix = format!("cms-{content_id}-v");
    let version_str = unquoted
        .strip_prefix(&prefix)
        .ok_or_else(|| CmsError::VersionConflict {
            expected: -1,
            actual: 0,
        })?;
    version_str
        .parse::<i64>()
        .map_err(|_| CmsError::BadRequest("malformed If-Match ETag version".to_string()))
}

fn request_id_from_headers(headers: &HeaderMap) -> Result<String, CmsError> {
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

fn apply_html_security_headers(headers: &mut HeaderMap, nonce: &str) -> Result<(), CmsError> {
    let csp = build_csp_header(nonce);
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp)
            .map_err(|_| CmsError::Internal("invalid CSP header".to_string()))?,
    );
    headers.insert(
        X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static(MEDIA_NOSNIFF_HEADER),
    );
    Ok(())
}
