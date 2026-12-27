//! Authenticated Admin API handlers protected by typestate extractors — Stage 5 starter stubs.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use serde::Deserialize;

use crate::CmsAppState;
use crate::error::CmsError;
use crate::routes::extractors::{
    AuthorizedActor, CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia,
    CsrfAuthorizedActor,
};
use crate::routes::{CreateContentRequest, RenameSlugRequest, UpdateContentRequest};

#[derive(Debug, Deserialize)]
pub(super) struct AuditLogQuery {
    pub(super) limit: Option<i64>,
}

pub(super) async fn admin_create_content(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanCreatePost>,
    headers: HeaderMap,
    Json(req): Json<CreateContentRequest>,
) -> Result<Response, CmsError> {
    let _ = (state, actor, headers, req);
    todo!("Stage 5: create draft with Idempotency-Key + ETag replay and audit log")
}

pub(super) async fn admin_update_content(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanEditPost>,
    Path(content_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpdateContentRequest>,
) -> Result<Response, CmsError> {
    let _ = (state, actor, content_id, headers, req);
    todo!("Stage 5: parse If-Match ETag, enforce Author ABAC, append revision, audit log")
}

pub(super) async fn admin_publish_content(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanPublishPost>,
    Path(content_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, CmsError> {
    let _ = (state, actor, content_id, headers);
    todo!(
        "Stage 5: replay Idempotency-Key, snapshot + before_publish hooks + optimistic publish + after_publish"
    )
}

pub(super) async fn admin_rename_slug(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanPublishPost>,
    Path(content_id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<RenameSlugRequest>,
) -> Result<Response, CmsError> {
    let _ = (state, actor, content_id, headers, req);
    todo!("Stage 5: rename slug, record 301 redirect, and audit log")
}

pub(super) async fn admin_upload_media(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanUploadMedia>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, CmsError> {
    let _ = (state, actor, headers, body);
    todo!(
        "Stage 5: replay Idempotency-Key, prepare_upload, save to MediaStorage, insert DB row, audit log"
    )
}

pub(super) async fn admin_list_audit_logs(
    State(state): State<CmsAppState>,
    actor: AuthorizedActor<CanReadAuditLogs>,
    Query(query): Query<AuditLogQuery>,
) -> Result<Response, CmsError> {
    let _ = (state, actor, query.limit);
    todo!("Stage 5: return recent audit logs for Admin")
}
