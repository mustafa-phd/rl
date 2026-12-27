//! Privileged admin handlers protected by compile-time typestate extractors
//! (`CsrfAuthorizedActor<C>`, `AuthorizedActor<C>`), route-scoped `Idempotency-Key`
//! caching with `ETag` replay, optimistic version checks, and zero avoidable clones.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::CmsAppState;
use crate::auth::Role;
use crate::error::CmsError;
use crate::hooks::PublishHookContext;
use crate::media::validate_and_prepare_media;
use crate::routes::extractors::{
    AuthorizedActor, CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia,
    CsrfAuthorizedActor,
};
use crate::routes::{
    ContentWithRevisionResponse, CreateContentRequest, RenameSlugRequest, UpdateContentRequest,
    request_id_from_headers,
};
use crate::security::CachedIdempotentResponse;

const IDEM_SCOPE_CREATE: &str = "admin:create_content";
const IDEM_SCOPE_PUBLISH: &str = "admin:publish_content";
const IDEM_SCOPE_UPLOAD: &str = "admin:upload_media";

pub(super) async fn admin_create_content(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanCreatePost>,
    headers: HeaderMap,
    Json(req): Json<CreateContentRequest>,
) -> Result<Response, CmsError> {
    let actor = actor.actor();
    let idempotency_key = extract_idempotency_key(&headers);

    if let Some(key) = idempotency_key
        && let Some(cached) = state
            .idempotency()
            .get(actor.user_id(), IDEM_SCOPE_CREATE, key)
    {
        return build_replayed_response(cached, StatusCode::CREATED);
    }

    let (content, revision) = state
        .store()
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
        .store()
        .append_audit_log(actor.user_id(), "content:create", content.id(), &req_id)
        .await?;

    let etag = content.etag();
    let etag_header = HeaderValue::from_str(&etag)
        .map_err(|_| CmsError::Internal("invalid ETag header".to_string()))?;
    let etag_for_cache = idempotency_key.map(|_| etag.clone());

    let payload = ContentWithRevisionResponse {
        content,
        revision,
        etag,
    };
    let body_bytes = Bytes::from(
        serde_json::to_vec(&payload)
            .map_err(|err| CmsError::Internal(format!("serialization failed: {err}")))?,
    );

    if let Some(key) = idempotency_key {
        state.idempotency().insert(
            actor.user_id(),
            IDEM_SCOPE_CREATE,
            key,
            CachedIdempotentResponse {
                status_code: StatusCode::CREATED.as_u16(),
                body_json: body_bytes.clone(),
                etag: etag_for_cache,
            },
        );
    }

    let mut response = (StatusCode::CREATED, body_bytes).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.headers_mut().insert(ETAG, etag_header);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(super) async fn admin_update_content(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanEditPost>,
    Path(content_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpdateContentRequest>,
) -> Result<Response, CmsError> {
    let actor = actor.actor();
    // Author is strictly scoped to own content at the SQL WHERE boundary (returns 404 on IDOR).
    let require_author = match actor.role() {
        Role::Admin | Role::Editor => None,
        Role::Author => Some(actor.user_id()),
        Role::Viewer => return Err(CmsError::Forbidden),
    };

    let expected_version = parse_if_match_version(&headers, &content_id)?;
    let (content, revision) = state
        .store()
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
        .store()
        .append_audit_log(actor.user_id(), "content:update", content.id(), &req_id)
        .await?;

    let etag = content.etag();
    let etag_header = HeaderValue::from_str(&etag)
        .map_err(|_| CmsError::Internal("invalid ETag header".to_string()))?;
    let mut response = Json(ContentWithRevisionResponse {
        content,
        revision,
        etag,
    })
    .into_response();
    response.headers_mut().insert(ETAG, etag_header);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(super) async fn admin_publish_content(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanPublishPost>,
    Path(content_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, CmsError> {
    let actor = actor.actor();
    let idempotency_key = extract_idempotency_key(&headers);

    if let Some(key) = idempotency_key
        && let Some(cached) = state
            .idempotency()
            .get(actor.user_id(), IDEM_SCOPE_PUBLISH, key)
    {
        return build_replayed_response(cached, StatusCode::OK);
    }

    let (content_before, latest_rev) = state
        .store()
        .get_publish_snapshot(&content_id)
        .await?
        .ok_or(CmsError::NotFound)?;

    let snapshot_version = content_before.version();
    if headers.contains_key(IF_MATCH) {
        let requested_version = parse_if_match_version(&headers, &content_id)?;
        if requested_version != snapshot_version {
            return Err(CmsError::VersionConflict {
                expected: requested_version,
                actual: snapshot_version,
            });
        }
    }

    let latest_rev_id = latest_rev.id;
    let (snap_content_id, snap_slug) = content_before.into_id_and_slug();
    let hook_ctx = PublishHookContext {
        content_id: snap_content_id,
        slug: snap_slug,
        title: latest_rev.title,
        body_md: latest_rev.body_md,
        actor_id: actor.user_id().to_string(),
    };
    state
        .hooks()
        .run_before_publish(&hook_ctx)
        .map_err(|err| CmsError::HookRejected(err.to_string()))?;

    let (content, revision) = state
        .store()
        .publish_content(&content_id, Some(&latest_rev_id), snapshot_version)
        .await?;

    state.hooks().run_after_publish(&hook_ctx);

    let req_id = request_id_from_headers(&headers)?;
    state
        .store()
        .append_audit_log(actor.user_id(), "content:publish", content.id(), &req_id)
        .await?;

    let etag = content.etag();
    let etag_header = HeaderValue::from_str(&etag)
        .map_err(|_| CmsError::Internal("invalid ETag header".to_string()))?;
    let etag_for_cache = idempotency_key.map(|_| etag.clone());

    let payload = ContentWithRevisionResponse {
        content,
        revision,
        etag,
    };
    let body_bytes = Bytes::from(
        serde_json::to_vec(&payload)
            .map_err(|err| CmsError::Internal(format!("serialization failed: {err}")))?,
    );

    if let Some(key) = idempotency_key {
        state.idempotency().insert(
            actor.user_id(),
            IDEM_SCOPE_PUBLISH,
            key,
            CachedIdempotentResponse {
                status_code: StatusCode::OK.as_u16(),
                body_json: body_bytes.clone(),
                etag: etag_for_cache,
            },
        );
    }

    let mut response = (StatusCode::OK, body_bytes).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.headers_mut().insert(ETAG, etag_header);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(super) async fn admin_rename_slug(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanPublishPost>,
    Path(content_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<RenameSlugRequest>,
) -> Result<Response, CmsError> {
    let actor = actor.actor();
    let updated = state
        .store()
        .rename_slug(&content_id, &req.new_slug)
        .await?;
    let req_id = request_id_from_headers(&headers)?;
    state
        .store()
        .append_audit_log(
            actor.user_id(),
            "content:rename_slug",
            updated.id(),
            &req_id,
        )
        .await?;

    let mut response = Json(updated).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(super) async fn admin_upload_media(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanUploadMedia>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, CmsError> {
    let actor = actor.actor();
    let idempotency_key = extract_idempotency_key(&headers);

    if let Some(key) = idempotency_key
        && let Some(cached) = state
            .idempotency()
            .get(actor.user_id(), IDEM_SCOPE_UPLOAD, key)
    {
        return build_replayed_response(cached, StatusCode::CREATED);
    }

    let original_filename = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CmsError::BadRequest("missing x-filename header".to_string()))?;
    let declared_ct = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());

    let prepared =
        validate_and_prepare_media(original_filename, declared_ct, &body, state.media_policy())?;
    state.media_storage().save(&prepared).await?;

    let record = state
        .store()
        .insert_media_asset(
            actor.user_id(),
            prepared.storage_key(),
            prepared.original_filename(),
            prepared.mime().as_str(),
            prepared.cleaned_bytes().len() as i64,
            prepared.sha256_hex(),
        )
        .await?;

    let req_id = request_id_from_headers(&headers)?;
    state
        .store()
        .append_audit_log(actor.user_id(), "media:upload", &record.id, &req_id)
        .await?;

    let body_bytes = Bytes::from(
        serde_json::to_vec(&record)
            .map_err(|err| CmsError::Internal(format!("serialization failed: {err}")))?,
    );

    if let Some(key) = idempotency_key {
        state.idempotency().insert(
            actor.user_id(),
            IDEM_SCOPE_UPLOAD,
            key,
            CachedIdempotentResponse {
                status_code: StatusCode::CREATED.as_u16(),
                body_json: body_bytes.clone(),
                etag: None,
            },
        );
    }

    let mut response = (StatusCode::CREATED, body_bytes).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub(super) async fn admin_list_audit_logs(
    State(state): State<CmsAppState>,
    _actor: AuthorizedActor<CanReadAuditLogs>,
) -> Result<Response, CmsError> {
    let logs = state.store().list_audit_logs(100).await?;
    let mut response = Json(logs).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

fn extract_idempotency_key(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty())
}

fn build_replayed_response(
    cached: CachedIdempotentResponse,
    fallback_status: StatusCode,
) -> Result<Response, CmsError> {
    let status = StatusCode::from_u16(cached.status_code).unwrap_or(fallback_status);
    let mut response = (status, cached.body_json).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(etag) = cached.etag {
        response.headers_mut().insert(
            ETAG,
            HeaderValue::from_str(&etag)
                .map_err(|_| CmsError::Internal("invalid cached ETag header".to_string()))?,
        );
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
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
