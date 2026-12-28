//! Authentication handlers (`POST /auth/login`, `POST /auth/logout`) with semaphore-gated
//! `spawn_blocking` Argon2id verification and a static precomputed dummy PHC hash against
//! username enumeration timing oracles.

use std::sync::atomic::{AtomicU64, Ordering};

use axum::Json;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::CmsAppState;
use crate::auth::{extract_session_cookie_from_headers, verify_password};
use crate::error::CmsError;
use crate::routes::extractors::CsrfActor;
use crate::routes::{LoginRequest, LoginResponse, request_id_from_headers};

/// Precomputed static Argon2id PHC hash (`m=19456, t=2, p=1, v=19`) used for constant-cost
/// unknown-username rejection without blocking Tokio workers on lazy initialization.
const DUMMY_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Non-PII sentinel actor and target identifier recorded in `audit_logs` when a login
/// attempt targets an unknown username (never logs raw unknown usernames, passwords, or cookies).
pub const UNKNOWN_LOGIN_ACTOR_ID: &str = "usr_unknown";

static DUMMY_VERIFY_COUNT: AtomicU64 = AtomicU64::new(0);

/// Returns how many times the unknown-username dummy Argon2id verification path executed.
pub fn dummy_login_verification_count() -> u64 {
    DUMMY_VERIFY_COUNT.load(Ordering::Relaxed)
}

enum StoredHashInput {
    Static(&'static str),
    Owned(Zeroizing<String>),
}

impl StoredHashInput {
    fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }
}

async fn verify_password_offloaded(
    semaphore: &Semaphore,
    password: Zeroizing<String>,
    stored_hash: StoredHashInput,
) -> Result<bool, CmsError> {
    let _permit = semaphore
        .acquire()
        .await
        .map_err(|_| CmsError::Internal("password verification pool closed".to_string()))?;
    tokio::task::spawn_blocking(move || verify_password(password.as_str(), stored_hash.as_str()))
        .await
        .map_err(|err| CmsError::Internal(format!("password verification task failed: {err}")))?
}

pub(super) async fn login_handler(
    State(state): State<CmsAppState>,
    headers: HeaderMap,
    Json(mut req): Json<LoginRequest>,
) -> Result<Response, CmsError> {
    state
        .login_rate_limiter()
        .check_parts(&[b"auth:login", req.username.as_bytes()])?;

    let password = Zeroizing::new(std::mem::take(&mut req.password));

    let user = match state.store().find_user_by_username(&req.username).await? {
        Some(user) => user,
        None => {
            // Execute full Argon2id verification on the blocking pool against a static dummy
            // PHC hash so missing usernames match the computational cost of existing users.
            let _ = verify_password_offloaded(
                state.password_verify_semaphore(),
                password,
                StoredHashInput::Static(DUMMY_PASSWORD_HASH),
            )
            .await;
            DUMMY_VERIFY_COUNT.fetch_add(1, Ordering::Relaxed);
            let req_id = request_id_from_headers(&headers)?;
            state
                .store()
                .append_audit_log(
                    UNKNOWN_LOGIN_ACTOR_ID,
                    "auth:login_failed",
                    UNKNOWN_LOGIN_ACTOR_ID,
                    &req_id,
                )
                .await?;
            return Err(CmsError::Unauthorized);
        }
    };

    let stored_hash = StoredHashInput::Owned(Zeroizing::new(user.password_hash().to_string()));
    if !verify_password_offloaded(state.password_verify_semaphore(), password, stored_hash).await? {
        let req_id = request_id_from_headers(&headers)?;
        state
            .store()
            .append_audit_log(user.id(), "auth:login_failed", user.id(), &req_id)
            .await?;
        return Err(CmsError::Unauthorized);
    }

    let previous_cookie = extract_session_cookie_from_headers(&headers);

    let (session_id, signed_cookie) = state
        .sessions()
        .rotate_session(previous_cookie, user.id())?;
    let csrf_token = state.csrf().issue_for_session(session_id.as_str())?;
    let set_cookie = Zeroizing::new(state.sessions().format_set_cookie(signed_cookie.as_str()));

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
        HeaderValue::from_str(set_cookie.as_str())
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
