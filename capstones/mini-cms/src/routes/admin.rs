//! Authenticated Admin API handlers protected by typestate extractors — Stage 5 starter stubs.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;

use crate::CmsAppState;
use crate::error::CmsError;
use crate::routes::extractors::{
    AuthorizedActor, CanCreatePost, CanEditPost, CanPublishPost, CanReadAuditLogs, CanUploadMedia,
    CsrfAuthorizedActor, ValidatedJson,
};
use crate::routes::{CreateContentRequest, RenameSlugRequest, UpdateContentRequest};

pub(super) async fn admin_create_content(
    State(state): State<CmsAppState>,
    actor: CsrfAuthorizedActor<CanCreatePost>,
    headers: HeaderMap,
    req: ValidatedJson<CreateContentRequest>,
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
    todo!(
        "Stage 5: parse If-Match ETag, match actor.projection() on EditScope, append revision, audit log"
    )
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
    req: ValidatedJson<RenameSlugRequest>,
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
    let _ = (state.media_prepare_executor(), actor, headers, body);
    todo!(
        "المرحلة 5: طبّق حدّ المعدّل لكل مستخدم وأعِد تشغيل Idempotency-Key، ثم رحّل \
         validate_and_prepare_media عبر BoundedBlockingExecutor::run_blocking لنقل \
         OwnedSemaphorePermit إلى داخل spawn_blocking بحيث يبقى التصريح محجوزًا حتى انتهاء معالجة \
         الوسائط ولو أُلغي الطلب أو انتهت مهلته، ثم احفظ الملف في MediaStorage مع تراجع تلقائي عند فشل \
         قاعدة البيانات وسجّل الصف وسجل التدقيق"
    )
}

pub(super) async fn admin_list_audit_logs(
    State(state): State<CmsAppState>,
    _actor: AuthorizedActor<CanReadAuditLogs>,
) -> Result<Response, CmsError> {
    let _ = state;
    todo!("Stage 5: return recent audit logs (limit 100) for Admin")
}

/// Parses an optimistic-locking `If-Match` header (`"cms-{content_id}-v{version}"`)
/// with zero heap allocations on valid and mismatched inputs.
pub fn parse_if_match_version(headers: &HeaderMap, content_id: &str) -> Result<i64, CmsError> {
    let _ = (headers, content_id);
    todo!("Stage 5: parse If-Match ETag via sequential strip_prefix with zero heap allocations")
}
