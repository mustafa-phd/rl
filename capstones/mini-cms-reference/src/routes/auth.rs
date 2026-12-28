//! Authentication handlers (`POST /auth/login`, `POST /auth/logout`) with semaphore-gated
//! `spawn_blocking` Argon2id verification and a static precomputed dummy PHC hash against
//! username enumeration timing oracles.

use std::borrow::Cow;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::header::{CACHE_CONTROL, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use secret_primitives::SecretString;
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

/// Best-effort peer IP extracted from `ConnectInfo<SocketAddr>` when available.
/// Never trusts spoofable `X-Forwarded-For` headers.
#[derive(Debug, Clone, Copy)]
pub(super) struct ClientSourceIp(Option<IpAddr>);

impl<S> FromRequestParts<S> for ClientSourceIp
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| match addr.ip() {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                v4 @ IpAddr::V4(_) => v4,
            });
        Ok(Self(ip))
    }
}

fn check_login_rate_limits(
    state: &CmsAppState,
    source_ip: Option<IpAddr>,
    raw_username: &str,
) -> Result<(), CmsError> {
    match source_ip {
        Some(IpAddr::V4(v4)) => {
            let octets = v4.octets();
            state
                .login_rate_limiter()
                .check_parts(&[b"auth:login:source", b"v4", &octets])?;
        }
        Some(IpAddr::V6(v6)) => {
            let octets = v6.octets();
            state
                .login_rate_limiter()
                .check_parts(&[b"auth:login:source", b"v6", &octets])?;
        }
        None => {
            state
                .login_rate_limiter()
                .check_parts(&[b"auth:login:source", b"unknown"])?;
        }
    }

    let trimmed = raw_username.trim();
    if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) {
        state
            .login_rate_limiter()
            .check_parts(&[b"auth:login:user", trimmed.as_bytes()])?;
    } else {
        let normalized = trimmed.to_ascii_lowercase();
        state
            .login_rate_limiter()
            .check_parts(&[b"auth:login:user", normalized.as_bytes()])?;
    }
    Ok(())
}

enum StoredHashInput {
    Static(&'static str),
    Owned(SecretString),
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
        .map_err(|_| CmsError::Internal(Cow::Borrowed("password verification pool closed")))?;
    tokio::task::spawn_blocking(move || verify_password(password.as_str(), stored_hash.as_str()))
        .await
        .map_err(|err| {
            CmsError::Internal(Cow::Owned(format!(
                "password verification task failed: {err}"
            )))
        })?
}

pub(super) async fn login_handler(
    State(state): State<CmsAppState>,
    ClientSourceIp(source_ip): ClientSourceIp,
    headers: HeaderMap,
    Json(mut req): Json<LoginRequest>,
) -> Result<Response, CmsError> {
    check_login_rate_limits(&state, source_ip, &req.username)?;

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

    let (user_id, username, role, password_hash) = user.into_login_parts();
    let stored_hash = StoredHashInput::Owned(password_hash);
    if !verify_password_offloaded(state.password_verify_semaphore(), password, stored_hash).await? {
        let req_id = request_id_from_headers(&headers)?;
        state
            .store()
            .append_audit_log(&user_id, "auth:login_failed", &user_id, &req_id)
            .await?;
        return Err(CmsError::Unauthorized);
    }

    let previous_cookie = extract_session_cookie_from_headers(&headers);

    let (session_id, signed_cookie) = state.sessions().rotate_session(previous_cookie, &user_id)?;
    let csrf_token = state.csrf().issue_for_session(session_id.as_str())?;
    let set_cookie = Zeroizing::new(state.sessions().format_set_cookie(signed_cookie.as_str()));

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
            .map_err(|_| CmsError::Internal(Cow::Borrowed("invalid Set-Cookie header")))?,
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
            .map_err(|_| CmsError::Internal(Cow::Borrowed("invalid Set-Cookie header")))?,
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}
