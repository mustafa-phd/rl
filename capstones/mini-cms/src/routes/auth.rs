//! Authentication handlers (`POST /auth/login`, `POST /auth/logout`) — Stage 5 starter stubs.

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;

use crate::CmsAppState;
use crate::error::CmsError;
use crate::routes::LoginRequest;
use crate::routes::extractors::{ClientSourceIp, CsrfActor};

/// Non-PII sentinel actor and target identifier recorded in `audit_logs` when a login
/// attempt targets an unknown username (never logs raw unknown usernames, passwords, or cookies).
pub const UNKNOWN_LOGIN_ACTOR_ID: &str = "usr_unknown";

/// Returns how many times the unknown-username dummy Argon2id verification path executed.
pub fn dummy_login_verification_count() -> u64 {
    todo!("Stage 5: track dummy Argon2id verification counter for unknown usernames")
}

pub(super) async fn login_handler(
    State(state): State<CmsAppState>,
    source_ip: ClientSourceIp,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, CmsError> {
    let _ = (
        state.password_verify_executor(),
        crate::db::ContentRecord::into_id_and_slug,
        crate::db::UserAuthRecord::into_login_parts,
        source_ip,
        headers,
        req,
    );
    todo!(
        "المرحلة 5: طبّق حدَّي المعدّل (عنوان IP للعميل + اسم المستخدم المطبَّع) قبل قاعدة البيانات \
         وArgon2id والتدقيق، ثم استعلم عن بيانات الدخول عبر find_user_for_login ورحّل التحقّق من \
         Argon2id (مع التجزئة الوهمية الثابتة عند غياب المستخدم) عبر BoundedBlockingExecutor::run_blocking \
         لنقل OwnedSemaphorePermit إلى داخل spawn_blocking ومنع استنزاف مسبح الخيوط عند انقطاع العميل أو \
         انتهاء المهلة، ثم أصدر الجلسة الموقَّعة ورمز CSRF"
    )
}

pub(super) async fn logout_handler(
    State(state): State<CmsAppState>,
    csrf_actor: CsrfActor,
) -> Result<Response, CmsError> {
    let _ = (state, csrf_actor);
    todo!("Stage 5: revoke session cookie and return 204 No Content with cleared cookie")
}
