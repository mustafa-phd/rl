//! Authentication handlers (`POST /auth/login`, `POST /auth/logout`) with constant-cost
//! Argon2id dummy verification against username enumeration timing oracles.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Json;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::CmsAppState;
use crate::auth::{extract_session_cookie_value, hash_password, verify_password};
use crate::error::CmsError;
use crate::routes::extractors::CsrfActor;
use crate::routes::{LoginRequest, LoginResponse, request_id_from_headers};

static DUMMY_PASSWORD_HASH: LazyLock<Option<String>> =
    LazyLock::new(|| hash_password("mini-cms-dummy-timing-oracle-guard-2026").ok());

static DUMMY_VERIFY_COUNT: AtomicU64 = AtomicU64::new(0);

/// Returns how many times the unknown-username dummy Argon2id verification path executed.
pub fn dummy_login_verification_count() -> u64 {
    DUMMY_VERIFY_COUNT.load(Ordering::Relaxed)
}

pub(super) async fn login_handler(
    State(state): State<CmsAppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, CmsError> {
    let rate_key = format!("auth:login:{}", req.username);
    state.rate_limiter().check(&rate_key)?;

    let user = match state.store().find_user_by_username(&req.username).await? {
        Some(user) => user,
        None => {
            // Execute full Argon2id verification against a dummy PHC hash so missing usernames
            // match the computational cost of existing users (timing-oracle defense).
            if let Some(dummy_hash) = DUMMY_PASSWORD_HASH.as_deref() {
                let _ = verify_password(&req.password, dummy_hash);
            }
            DUMMY_VERIFY_COUNT.fetch_add(1, Ordering::Relaxed);
            return Err(CmsError::Unauthorized);
        }
    };

    if !verify_password(&req.password, user.password_hash())? {
        let req_id = request_id_from_headers(&headers)?;
        let _ = state
            .store()
            .append_audit_log(user.id(), "auth:login_failed", user.id(), &req_id)
            .await;
        return Err(CmsError::Unauthorized);
    }

    let previous_cookie = headers
        .get(COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_session_cookie_value);

    let (session_id, signed_cookie) = state
        .sessions()
        .rotate_session(previous_cookie, user.id())?;
    let csrf_token = state.csrf().issue_for_session(session_id.as_str())?;
    let set_cookie = state.sessions().format_set_cookie(signed_cookie.as_str());

    let (user_id, username, role) = user.into_public_identity();
    let mut response = Json(LoginResponse {
        user_id,
        username,
        role,
        csrf_token: csrf_token.as_str().to_string(),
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

pub(super) async fn logout_handler(
    State(state): State<CmsAppState>,
    csrf_actor: CsrfActor,
) -> Result<Response, CmsError> {
    state
        .sessions()
        .revoke_session(csrf_actor.actor().session_id());
    let clear_cookie = state.sessions().format_clear_cookie();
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
