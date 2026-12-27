//! Authentication handlers (`POST /auth/login`, `POST /auth/logout`) — Stage 5 starter stubs.

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;

use crate::CmsAppState;
use crate::error::CmsError;
use crate::routes::LoginRequest;
use crate::routes::extractors::CsrfActor;

/// Returns how many times the unknown-username dummy Argon2id verification path executed.
pub fn dummy_login_verification_count() -> u64 {
    todo!("Stage 5: track dummy Argon2id verification counter for unknown usernames")
}

pub(super) async fn login_handler(
    State(state): State<CmsAppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, CmsError> {
    let _ = (
        state.password_verify_semaphore(),
        crate::db::ContentRecord::into_id_and_slug,
        crate::db::UserRecord::into_public_identity,
        headers,
        req,
    );
    todo!(
        "Stage 5: rate-limit login, offload Argon2id via semaphore-gated spawn_blocking (static dummy hash on unknown user), issue signed session + CSRF"
    )
}

pub(super) async fn logout_handler(
    State(state): State<CmsAppState>,
    actor: CsrfActor,
    headers: HeaderMap,
) -> Result<Response, CmsError> {
    let _ = (state, actor, headers);
    todo!(
        "Stage 5: revoke session cookie, audit auth:logout, and return 204 No Content with cleared cookie"
    )
}
