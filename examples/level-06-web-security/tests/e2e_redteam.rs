#![forbid(unsafe_code)]

//! اختبار تكامل Red-Team شامل (End-to-End) لبوابة Axum محصّنة بدفاعات المستوى 6.
//!
//! يطلق طلبات HTTP حقيقية عبر `axum::Router` للتحقق من 11 متجه هجوم:
//! 1. `alg:none` JWT bypass
//! 2. `IDOR` / cross-tenant access returning HTTP `404 Not Found`
//! 3. `CSRF` (missing/invalid double-submit token & `Sec-Fetch-Site: cross-site`)
//! 4. `JSON CSRF` (`text/plain` / non-JSON `Content-Type`)
//! 5. `Zip Slip` / path traversal
//! 6. `SSRF` (private / cloud metadata IP)
//! 7. `Open Redirect` (external host and disallowed port)
//! 8. `Oversized Body` (request body size limit)
//! 9. `Race Burst` (concurrent idempotent reservation / double-spend)
//! 10. `Pixel Flood` (malicious PNG IHDR dimensions)
//! 11. `Global Login DoS` (flooding non-existent usernames while a legitimate user still logs in)

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path as AxumPath, Query, State},
    http::{HeaderMap, Request, StatusCode, header},
    routing::{get, post},
};
use checksum_primitives::crc32_ieee;
use level_06_web_security::access::{Actor, AuthIssuer, Role, TenantScoped};
use level_06_web_security::auth::{
    AccountPresence, CanonicalEmail, DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    Hs256Key, JwtClaims, JwtError, JwtValidationPolicy, LoginRateLimiter, RateLimitError,
    SafeJwtHeader, constant_time_eq, dummy_credential_work, sign_jwt_hs256, validate_jwt_hs256,
};
use level_06_web_security::csrf::{
    AllowedOriginSet, CsrfTokenManager, require_json_content_type, verify_fetch_metadata_or_origin,
};
use level_06_web_security::injection::{safe_join_relative_path, validate_image_upload};
use level_06_web_security::protocol::{
    IdempotentReservationGuard, ReservationOutcome, validate_safe_redirect,
    validate_ssrf_socket_addr,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const NOW_UNIX: u64 = 1_700_000_500;
const MAX_BODY_BYTES: usize = 4 * 1024;
const ALLOWED_ORIGINS: &[&str] = &["https://app.example.com"];
const ALLOWED_REDIRECT_HOSTS: &[&str] = &["app.example.com", "docs.example.com"];

struct AppState {
    jwt_key: Hs256Key,
    jwt_issuer: String,
    jwt_audience: String,
    csrf: CsrfTokenManager,
    allowed_origins: AllowedOriginSet,
    login_limiter: Mutex<LoginRateLimiter>,
    users: HashMap<String, (String, Actor)>,
    existing_emails: HashSet<String>,
    invoices: HashMap<u64, TenantScoped<String>>,
    reservations: Arc<IdempotentReservationGuard>,
    upload_root: PathBuf,
}

impl AppState {
    fn jwt_policy(&self, now_unix: u64) -> JwtValidationPolicy<'_> {
        JwtValidationPolicy::strict(
            &self.jwt_issuer,
            &self.jwt_audience,
            Some("JWT"),
            now_unix,
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        )
        .with_separate_leeways(0, DEFAULT_JWT_MAX_LEEWAY_SECS)
    }
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
}

#[derive(Debug, Serialize)]
struct LoginResponse {
    token: String,
}

#[derive(Debug, Deserialize)]
struct TransferRequest {
    idempotency_key: String,
    amount: u64,
}

#[derive(Debug, Deserialize)]
struct ExtractRequest {
    entry_path: String,
}

#[derive(Debug, Deserialize)]
struct WebhookRequest {
    ip: String,
    port: u16,
}

#[derive(Debug, Deserialize)]
struct RedirectQuery {
    next: String,
}

fn build_app() -> (Router, Arc<AppState>) {
    let mut users = HashMap::new();
    let mut issuer = AuthIssuer::try_new().expect("OS CSPRNG available for AuthIssuer");
    issuer
        .register_session("redteam-alice-session", 10, 1001, Role::Member)
        .expect("valid alice session");
    issuer
        .register_session("redteam-mallory-session", 20, 2001, Role::Admin)
        .expect("valid mallory session");
    let alice_actor = Actor::authenticate("redteam-alice-session", &issuer).expect("alice actor");
    let mallory_actor =
        Actor::authenticate("redteam-mallory-session", &issuer).expect("mallory actor");
    users.insert(
        "alice@example.com".to_string(),
        ("correct-horse-battery-staple".to_string(), alice_actor),
    );
    users.insert(
        "mallory@evil-tenant.com".to_string(),
        ("mallory-secret-pass".to_string(), mallory_actor),
    );
    let existing_emails = users.keys().cloned().collect();

    let mut invoices = HashMap::new();
    invoices.insert(
        9001,
        TenantScoped::new(10, 1001, "INV-TENANT10-SECRET".to_string()),
    );

    let state = Arc::new(AppState {
        jwt_key: Hs256Key::new(*b"redteam-jwt-hmac-secret-32-bytes"),
        jwt_issuer: "https://auth.example.com".to_string(),
        jwt_audience: "api.example.com".to_string(),
        csrf: CsrfTokenManager::try_new(b"redteam-csrf-hmac-secret-32bytes!".to_vec())
            .expect("valid 32-byte CSRF secret"),
        allowed_origins: AllowedOriginSet::try_new(ALLOWED_ORIGINS)
            .expect("valid pre-parsed CSRF allowed origins"),
        login_limiter: Mutex::new(
            LoginRateLimiter::try_with_ip_and_account_limits(
                3, 60, 300, 4, // small account cap to prove non-existent flood never fills it
                5, 60, 300, 16, // small IP cap to prove botnet flood never globally locks out
            )
            .expect("OS CSPRNG available for LoginRateLimiter"),
        ),
        users,
        existing_emails,
        invoices,
        reservations: Arc::new(
            IdempotentReservationGuard::try_new(100)
                .expect("OS CSPRNG available for IdempotentReservationGuard"),
        ),
        upload_root: PathBuf::from("/srv/uploads"),
    });

    let router = Router::new()
        .route("/login", post(login_handler))
        .route("/invoices/{id}", get(invoice_handler))
        .route("/transfer", post(transfer_handler))
        .route("/extract", post(extract_handler))
        .route("/fetch-webhook", post(webhook_handler))
        .route("/redirect", get(redirect_handler))
        .route("/upload-avatar", post(upload_avatar_handler))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(Arc::clone(&state));

    (router, state)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn extract_cookie<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let cookie_hdr = header_str(headers, "cookie")?;
    for pair in cookie_hdr.split(';') {
        let (k, v) = pair.trim().split_once('=')?;
        if k == key {
            return Some(v);
        }
    }
    None
}

async fn login_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, StatusCode> {
    let client_ip = header_str(&headers, "x-client-ip").unwrap_or("203.0.113.1");
    let email = CanonicalEmail::parse(&payload.email).map_err(|_| StatusCode::BAD_REQUEST)?;
    let account_presence = if state.existing_emails.contains(email.as_str()) {
        AccountPresence::Existing
    } else {
        AccountPresence::NonExistent
    };

    {
        let limiter = state.login_limiter.lock().expect("limiter lock");
        limiter
            .check_login_allowed(client_ip, email.as_str(), account_presence, NOW_UNIX)
            .map_err(|err| match err {
                RateLimitError::IpRateLimited { .. } | RateLimitError::AccountLocked { .. } => {
                    StatusCode::TOO_MANY_REQUESTS
                }
                RateLimitError::RngUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            })?;
    }

    let password_ok = if let Some((expected_pw, _)) = state.users.get(email.as_str()) {
        constant_time_eq(expected_pw.as_bytes(), payload.password.as_bytes())
    } else {
        // Unified timing dummy work for non-existent accounts
        dummy_credential_work(payload.password.as_bytes())
    };

    if !password_ok {
        let mut limiter = state.login_limiter.lock().expect("limiter lock");
        let _ = limiter.record_login_failure(client_ip, email.as_str(), account_presence, NOW_UNIX);
        return Err(StatusCode::UNAUTHORIZED);
    }

    {
        let mut limiter = state.login_limiter.lock().expect("limiter lock");
        limiter.record_login_success(client_ip, email.as_str());
    }

    let header = SafeJwtHeader::hs256()
        .with_typ("JWT")
        .and_then(|h| h.with_kid("k-2026"))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let claims = JwtClaims {
        sub: email.as_str().to_string(),
        iss: "https://auth.example.com".into(),
        aud: "api.example.com".into(),
        jti: None,
        exp: NOW_UNIX + 600,
        nbf: Some(NOW_UNIX - 10),
        iat: Some(NOW_UNIX),
    };
    let token = sign_jwt_hs256(&state.jwt_key, &header, &claims)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(LoginResponse {
        token: token.as_str().to_string(),
    }))
}

async fn invoice_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(invoice_id): AxumPath<u64>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    let auth = header_str(&headers, "authorization").ok_or(StatusCode::UNAUTHORIZED)?;
    let token = auth
        .strip_prefix("Bearer ")
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let policy = state.jwt_policy(NOW_UNIX);
    let claims =
        validate_jwt_hs256(token, &state.jwt_key, &policy).map_err(|_| StatusCode::UNAUTHORIZED)?;

    let (_, actor) = state
        .users
        .get(&claims.sub)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let invoice = state
        .invoices
        .get(&invoice_id)
        .ok_or(StatusCode::NOT_FOUND)?;

    // CrossTenantDenied MUST map to HTTP 404 Not Found via AccessError::http_status_code()
    let data = invoice.access(actor).map_err(|err| {
        StatusCode::from_u16(err.http_status_code()).unwrap_or(StatusCode::NOT_FOUND)
    })?;
    Ok(data.clone())
}

async fn transfer_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, String), StatusCode> {
    verify_fetch_metadata_or_origin(
        "POST",
        header_str(&headers, "sec-fetch-site"),
        header_str(&headers, "sec-fetch-mode"),
        header_str(&headers, "origin"),
        header_str(&headers, "referer"),
        &state.allowed_origins,
    )
    .map_err(|_| StatusCode::FORBIDDEN)?;

    require_json_content_type(header_str(&headers, "content-type"))
        .map_err(|_| StatusCode::UNSUPPORTED_MEDIA_TYPE)?;

    let session_id = extract_cookie(&headers, "session_id").ok_or(StatusCode::UNAUTHORIZED)?;
    let cookie_csrf = extract_cookie(&headers, "csrf_token").ok_or(StatusCode::FORBIDDEN)?;
    let header_csrf = header_str(&headers, "x-csrf-token").ok_or(StatusCode::FORBIDDEN)?;
    state
        .csrf
        .verify_double_submit(session_id, cookie_csrf, header_csrf)
        .map_err(|_| StatusCode::FORBIDDEN)?;

    let payload: TransferRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    match state
        .reservations
        .reserve(&payload.idempotency_key, payload.amount)
    {
        Ok(ReservationOutcome::Reserved { remaining }) => {
            Ok((StatusCode::OK, format!("reserved:{remaining}")))
        }
        Ok(ReservationOutcome::Replayed { remaining }) => {
            Ok((StatusCode::OK, format!("replayed:{remaining}")))
        }
        Err(_) => Err(StatusCode::CONFLICT),
    }
}

async fn extract_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<ExtractRequest>,
) -> Result<String, StatusCode> {
    let safe_path = safe_join_relative_path(&state.upload_root, &payload.entry_path)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(safe_path.display().to_string())
}

async fn webhook_handler(Json(payload): Json<WebhookRequest>) -> Result<StatusCode, StatusCode> {
    let ip = IpAddr::from_str(&payload.ip).map_err(|_| StatusCode::BAD_REQUEST)?;
    validate_ssrf_socket_addr(SocketAddr::new(ip, payload.port))
        .map_err(|_| StatusCode::FORBIDDEN)?;
    Ok(StatusCode::OK)
}

async fn redirect_handler(Query(query): Query<RedirectQuery>) -> Result<StatusCode, StatusCode> {
    validate_safe_redirect(&query.next, ALLOWED_REDIRECT_HOSTS)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(StatusCode::FOUND)
}

async fn upload_avatar_handler(body: Bytes) -> Result<StatusCode, StatusCode> {
    validate_image_upload(&body, MAX_BODY_BYTES).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(StatusCode::CREATED)
}

fn make_png(width: u32, height: u32) -> Vec<u8> {
    let mut png = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
    png.extend_from_slice(&13u32.to_be_bytes());
    let crc_start = png.len();
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&width.to_be_bytes());
    png.extend_from_slice(&height.to_be_bytes());
    png.extend_from_slice(&[8, 2, 0, 0, 0]);
    let crc = crc32_ieee(&png[crc_start..]);
    png.extend_from_slice(&crc.to_be_bytes());
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
    png
}

fn make_user_jwt(state: &AppState, email: &str) -> String {
    let header = SafeJwtHeader::hs256()
        .with_typ("JWT")
        .unwrap()
        .with_kid("k-2026")
        .unwrap();
    let claims = JwtClaims {
        sub: email.to_string(),
        iss: "https://auth.example.com".into(),
        aud: "api.example.com".into(),
        jti: None,
        exp: NOW_UNIX + 600,
        nbf: Some(NOW_UNIX - 10),
        iat: Some(NOW_UNIX),
    };
    sign_jwt_hs256(&state.jwt_key, &header, &claims)
        .unwrap()
        .as_str()
        .to_string()
}

#[path = "e2e_redteam/scenarios.rs"]
mod scenarios;
