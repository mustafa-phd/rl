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
        state.password_verify_semaphore(),
        crate::db::ContentRecord::into_id_and_slug,
        crate::db::UserRecord::into_login_parts,
        source_ip,
        headers,
        req,
    );
    todo!(
        "Stage 5: enforce dual-bucket (source IP + normalized username) login rate limits \
         before DB/Argon2id/audit, offload Argon2id via semaphore-gated spawn_blocking \
         (static dummy hash on unknown user), issue signed session + CSRF"
    )
}

pub(super) async fn logout_handler(
    State(state): State<CmsAppState>,
    csrf_actor: CsrfActor,
) -> Result<Response, CmsError> {
    let _ = (state, csrf_actor);
    todo!("Stage 5: revoke session cookie and return 204 No Content with cleared cookie")
}
