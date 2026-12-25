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

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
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

// ============================================================================
// 11 Red-Team Attack Scenarios
// ============================================================================

#[tokio::test]
async fn redteam_01_alg_none_jwt_bypass_is_rejected() {
    let (app, state) = build_app();
    // Crafted alg:none unsigned JWT (empty signature -> MalformedToken before header parse + HTTP 401)
    let alg_none_header = token_primitives::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    let claims_json = format!(
        r#"{{"sub":"alice@example.com","iss":"https://auth.example.com","aud":"api.example.com","exp":{}}}"#,
        NOW_UNIX + 600
    );
    let claims_b64 = token_primitives::base64url_encode(claims_json.as_bytes());
    let empty_sig_token = format!("{alg_none_header}.{claims_b64}.");

    let policy = state.jwt_policy(NOW_UNIX);
    assert_eq!(
        validate_jwt_hs256(&empty_sig_token, &state.jwt_key, &policy),
        Err(JwtError::MalformedToken)
    );
    let req = Request::builder()
        .uri("/invoices/9001")
        .header(header::AUTHORIZATION, format!("Bearer {empty_sig_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Crafted alg:none JWT with forged non-empty signature -> rejected at MAC check (InvalidSignature + HTTP 401)
    let dummy_sig = token_primitives::base64url_encode(b"forged-signature");
    let non_empty_sig_token = format!("{alg_none_header}.{claims_b64}.{dummy_sig}");

    assert_eq!(
        validate_jwt_hs256(&non_empty_sig_token, &state.jwt_key, &policy),
        Err(JwtError::InvalidSignature)
    );
    let req_non_empty = Request::builder()
        .uri("/invoices/9001")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {non_empty_sig_token}"),
        )
        .body(Body::empty())
        .unwrap();
    let resp_non_empty = app.clone().oneshot(req_non_empty).await.unwrap();
    assert_eq!(resp_non_empty.status(), StatusCode::UNAUTHORIZED);

    // Validly HMAC-signed alg:none JWT -> passes MAC check, then fails closed at validate_jwt_header
    // with JwtError::AlgNoneForbidden alongside HTTP 401
    let signing_input = format!("{alg_none_header}.{claims_b64}");
    let valid_mac = token_primitives::base64url_encode(
        token_primitives::compute_hs256_mac(&state.jwt_key, signing_input.as_bytes()).as_slice(),
    );
    let signed_none_token = format!("{signing_input}.{valid_mac}");
    assert_eq!(
        validate_jwt_hs256(&signed_none_token, &state.jwt_key, &policy),
        Err(JwtError::AlgNoneForbidden("none".to_string()))
    );
    let req_signed_none = Request::builder()
        .uri("/invoices/9001")
        .header(header::AUTHORIZATION, format!("Bearer {signed_none_token}"))
        .body(Body::empty())
        .unwrap();
    let resp_signed_none = app.oneshot(req_signed_none).await.unwrap();
    assert_eq!(resp_signed_none.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn redteam_02_idor_cross_tenant_access_returns_404_not_403() {
    let (app, state) = build_app();

    // Legitimate owner in tenant 10 succeeds (200 OK)
    let alice_jwt = make_user_jwt(&state, "alice@example.com");
    let ok_req = Request::builder()
        .uri("/invoices/9001")
        .header(header::AUTHORIZATION, format!("Bearer {alice_jwt}"))
        .body(Body::empty())
        .unwrap();
    let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // Admin from tenant 20 attempting cross-tenant IDOR MUST receive 404 Not Found (never 403)
    let mallory_jwt = make_user_jwt(&state, "mallory@evil-tenant.com");
    let idor_req = Request::builder()
        .uri("/invoices/9001")
        .header(header::AUTHORIZATION, format!("Bearer {mallory_jwt}"))
        .body(Body::empty())
        .unwrap();
    let idor_resp = app.oneshot(idor_req).await.unwrap();
    assert_eq!(idor_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn redteam_03_csrf_missing_token_and_cross_site_fetch_metadata_blocked() {
    let (app, state) = build_app();
    let valid_csrf = state.csrf.issue_token("sess-alice").unwrap();
    let cookie = format!("session_id=sess-alice; csrf_token={}", valid_csrf.as_str());

    // 3a) Cross-site Sec-Fetch-Site blocked even with valid CSRF token
    let cross_site_req = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", valid_csrf.as_str())
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-mode", "cors")
        .body(Body::from(r#"{"idempotency_key":"tx-1","amount":10}"#))
        .unwrap();
    let resp = app.clone().oneshot(cross_site_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3b) Missing/invalid X-CSRF-Token header blocked
    let bad_csrf_req = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", "forged.token")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(r#"{"idempotency_key":"tx-1","amount":10}"#))
        .unwrap();
    let resp2 = app.clone().oneshot(bad_csrf_req).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::FORBIDDEN);

    // 3c) Valid same-origin request with matching session-bound CSRF token succeeds
    let ok_req = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", valid_csrf.as_str())
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(r#"{"idempotency_key":"tx-ok","amount":10}"#))
        .unwrap();
    let resp3 = app.oneshot(ok_req).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
}

#[tokio::test]
async fn redteam_04_json_csrf_text_plain_content_type_rejected() {
    let (app, state) = build_app();
    let valid_csrf = state.csrf.issue_token("sess-alice").unwrap();
    let cookie = format!("session_id=sess-alice; csrf_token={}", valid_csrf.as_str());

    let req = Request::builder()
        .method("POST")
        .uri("/transfer")
        .header(header::CONTENT_TYPE, "text/plain")
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", valid_csrf.as_str())
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(r#"{"idempotency_key":"tx-plain","amount":10}"#))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn redteam_05_zip_slip_path_traversal_blocked() {
    let (app, _) = build_app();

    for evil_path in ["../../etc/passwd", "/etc/shadow", "a\\..\\..\\evil.sh"] {
        let req = Request::builder()
            .method("POST")
            .uri("/extract")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "entry_path": evil_path }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected Zip Slip rejection for {evil_path}"
        );
    }

    let safe_req = Request::builder()
        .method("POST")
        .uri("/extract")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"entry_path":"reports/2026/q1.pdf"}"#))
        .unwrap();
    assert_eq!(
        app.oneshot(safe_req).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn redteam_06_ssrf_private_and_cloud_metadata_ips_blocked() {
    let (app, _) = build_app();

    for evil_ip in [
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let req = Request::builder()
            .method("POST")
            .uri("/fetch-webhook")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "ip": evil_ip, "port": 443 }).to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected SSRF block for {evil_ip}"
        );
    }

    let ok_req = Request::builder()
        .method("POST")
        .uri("/fetch-webhook")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"ip":"93.184.216.34","port":443}"#))
        .unwrap();
    assert_eq!(app.oneshot(ok_req).await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn redteam_07_open_redirect_external_host_and_disallowed_port_blocked() {
    let (app, _) = build_app();

    for evil_next in [
        "https://evil.com/phish",
        "https://app.example.com:8443/steal",
        "https://app.example.com:8080/steal",
        "//evil.com",
        "/%5cevil.com",
        "/%25c2%2585/",
    ] {
        let req = Request::builder()
            .uri(format!("/redirect?next={evil_next}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected Open Redirect block for {evil_next}"
        );
    }

    let ok_req = Request::builder()
        .uri("/redirect?next=https://app.example.com:443/dashboard")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(ok_req).await.unwrap().status(),
        StatusCode::FOUND
    );
}

#[tokio::test]
async fn redteam_08_oversized_body_rejected_with_413() {
    let (app, _) = build_app();
    let oversized = vec![b'A'; MAX_BODY_BYTES + 512];

    let req = Request::builder()
        .method("POST")
        .uri("/upload-avatar")
        .body(Body::from(oversized))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn redteam_09_race_burst_concurrent_reservation_prevents_double_spend() {
    let (app, state) = build_app();
    let valid_csrf = state.csrf.issue_token("sess-race").unwrap();
    let cookie = format!("session_id=sess-race; csrf_token={}", valid_csrf.as_str());

    // Balance is 100; fire 10 concurrent requests each trying to reserve 40 with distinct keys
    // Only 2 can ever succeed (2 * 40 = 80 <= 100); remaining 8 must fail with 409 Conflict
    let mut handles = Vec::new();
    for i in 0..10usize {
        let router = app.clone();
        let c = cookie.clone();
        let tok = valid_csrf.as_str().to_owned();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method("POST")
                .uri("/transfer")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, c)
                .header("x-csrf-token", tok)
                .header("sec-fetch-site", "same-origin")
                .body(Body::from(
                    serde_json::json!({ "idempotency_key": format!("burst-{i}"), "amount": 40 })
                        .to_string(),
                ))
                .unwrap();
            router.oneshot(req).await.unwrap().status()
        }));
    }

    let mut ok_count = 0usize;
    let mut conflict_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            StatusCode::OK => ok_count += 1,
            StatusCode::CONFLICT => conflict_count += 1,
            other => panic!("unexpected status in race burst: {other}"),
        }
    }
    assert_eq!(ok_count, 2);
    assert_eq!(conflict_count, 8);
    assert_eq!(state.reservations.remaining().unwrap(), 20);
}

#[tokio::test]
async fn redteam_10_pixel_flood_malicious_png_dimensions_rejected() {
    let (app, _) = build_app();

    // 65535 x 65535 PNG (~16 GiB RGBA OOM bomb) with valid IHDR CRC-32
    let pixel_flood_png = make_png(65_535, 65_535);
    let evil_req = Request::builder()
        .method("POST")
        .uri("/upload-avatar")
        .body(Body::from(pixel_flood_png))
        .unwrap();
    let evil_resp = app.clone().oneshot(evil_req).await.unwrap();
    assert_eq!(evil_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Legitimate 512 x 512 PNG succeeds
    let ok_png = make_png(512, 512);
    let ok_req = Request::builder()
        .method("POST")
        .uri("/upload-avatar")
        .body(Body::from(ok_png))
        .unwrap();
    let ok_resp = app.oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn redteam_11_global_login_dos_nonexistent_flood_does_not_lock_out_legitimate_user() {
    let (app, state) = build_app();

    // Attacker floods 200 non-existent usernames from 100 distinct botnet IPs
    for i in 0..200usize {
        let req = Request::builder()
            .method("POST")
            .uri("/login")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-client-ip", format!("198.51.100.{}", i % 100))
            .body(Body::from(
                serde_json::json!({
                    "email": format!("ghost-{i}@example.com"),
                    "password": "wrong-password"
                })
                .to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Account rate-limit table MUST remain completely empty (0 entries allocated for non-existent users)
    assert_eq!(state.login_limiter.lock().unwrap().tracked_keys_len(), 0);

    // Legitimate user Alice from a normal IP still logs in cleanly with 200 OK
    let alice_req = Request::builder()
        .method("POST")
        .uri("/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-client-ip", "203.0.113.42")
        .body(Body::from(
            serde_json::json!({
                "email": "alice@example.com",
                "password": "correct-horse-battery-staple"
            })
            .to_string(),
        ))
        .unwrap();
    let alice_resp = app.oneshot(alice_req).await.unwrap();
    assert_eq!(alice_resp.status(), StatusCode::OK);
}
