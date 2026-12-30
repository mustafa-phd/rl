//! Focused hardening regression tests for login failure audit logging:
//! - Unknown usernames execute the constant-cost dummy Argon2id path and persist an
//!   `auth:login_failed` audit record with the non-PII sentinel (`UNKNOWN_LOGIN_ACTOR_ID`)
//!   and request ID, without logging raw unknown usernames or passwords.
//! - Audit-log write failures propagate as `500 Internal Server Error` on both unknown-user
//!   and existing-user wrong-password login attempts instead of being silently discarded.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::ServiceExt as AxumServiceExt;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, Request, StatusCode};
use mini_cms::auth::{Role, hash_password};
use mini_cms::db::CmsStore;
use mini_cms::hooks::HookRegistry;
use mini_cms::routes::{UNKNOWN_LOGIN_ACTOR_ID, dummy_login_verification_count};
use mini_cms::security::RateLimiter;
use mini_cms::{CmsAppState, build_router, build_service};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tower::ServiceExt;

use super::TEST_PW;

#[tokio::test]
async fn unknown_user_login_runs_dummy_argon2id_and_persists_non_pii_audit_log() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let state = CmsAppState::try_new(Arc::clone(&store), dir.path(), HookRegistry::new()).unwrap();
    let app = build_router(state);

    let raw_unknown_user = "probe-user-pii-secret@example.com";
    let raw_password = "never-log-this-password-999";
    let request_id = "req-unknown-login-audit-01";
    let dummy_before = dummy_login_verification_count();

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-request-id", request_id)
                .body(Body::from(
                    serde_json::json!({
                        "username": raw_unknown_user,
                        "password": raw_password,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(
        dummy_login_verification_count() > dummy_before,
        "unknown-username login must still execute the constant-cost dummy Argon2id path"
    );

    let logs = store.list_audit_logs(10).await.unwrap();
    let failed_entry = logs
        .iter()
        .find(|entry| entry.action == "auth:login_failed" && entry.request_id == request_id)
        .expect("unknown-username login failure must be persisted in audit_logs");

    assert_eq!(failed_entry.actor_id, UNKNOWN_LOGIN_ACTOR_ID);
    assert_eq!(failed_entry.target_id, UNKNOWN_LOGIN_ACTOR_ID);
    assert!(!failed_entry.actor_id.contains(raw_unknown_user));
    assert!(!failed_entry.target_id.contains(raw_unknown_user));
    assert!(!failed_entry.action.contains(raw_password));
    assert!(!failed_entry.request_id.contains(raw_password));
}

#[tokio::test]
async fn login_propagates_audit_log_write_errors_for_unknown_and_existing_users() {
    let db_dir = tempdir().unwrap();
    let db_path = db_dir.path().join("cms.db");
    let media_dir = tempdir().unwrap();

    let store = Arc::new(CmsStore::open_file(&db_path).await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();

    let state = CmsAppState::try_new(store, media_dir.path(), HookRegistry::new()).unwrap();
    let app = build_router(state);

    // Force append_audit_log to fail via a SQLite trigger on audit_logs.
    let raw_db = libsql::Builder::new_local(&db_path).build().await.unwrap();
    let raw_conn = raw_db.connect().unwrap();
    raw_conn
        .execute(
            "CREATE TRIGGER fail_audit_insert BEFORE INSERT ON audit_logs
             BEGIN SELECT RAISE(ABORT, 'simulated audit db failure'); END;",
            (),
        )
        .await
        .unwrap();
    drop(raw_conn);
    drop(raw_db);

    // 1. Unknown username must still run dummy Argon2id, then propagate the audit write error (500).
    let dummy_before = dummy_login_verification_count();
    let unknown_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-request-id", "req-audit-fail-unknown")
                .body(Body::from(
                    serde_json::json!({
                        "username": "ghost-user",
                        "password": "wrong-password",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        dummy_login_verification_count() > dummy_before,
        "dummy Argon2id path must execute before audit persistence on unknown usernames"
    );

    // 2. Existing user with wrong password must also propagate the audit write error (500).
    let wrong_pw_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-request-id", "req-audit-fail-existing")
                .body(Body::from(
                    serde_json::json!({
                        "username": "alice",
                        "password": "incorrect-password-for-alice",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_pw_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn rotating_unknown_usernames_hit_source_rate_limit_before_argon2_and_audit() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let limiter = Arc::new(RateLimiter::try_new(2, 60, 32).unwrap());
    let state = CmsAppState::try_new(Arc::clone(&store), dir.path(), HookRegistry::new())
        .unwrap()
        .with_login_rate_limiter(limiter);
    let app = build_router(state);

    let attacker_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 54321);

    // First two attempts from the same source IP with rotating unknown usernames run Argon2id
    // and persist non-PII audit logs.
    for i in 0..2 {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/auth/login")
            .header(CONTENT_TYPE, "application/json")
            .header("x-request-id", format!("req-spray-{i}"))
            .body(Body::from(
                serde_json::json!({
                    "username": format!("rotating-unknown-{i}"),
                    "password": "wrong-password",
                })
                .to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(attacker_ip));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let logs_before_limit = store.list_audit_logs(50).await.unwrap().len();
    assert_eq!(logs_before_limit, 2);
    let dummy_before_limit = dummy_login_verification_count();

    // Third attempt with a brand-new unknown username from the same source IP must be rejected
    // with 429 Too Many Requests BEFORE Argon2id or audit_logs insertion.
    let mut blocked_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .header("x-request-id", "req-spray-blocked")
        .body(Body::from(
            serde_json::json!({
                "username": "rotating-unknown-brand-new",
                "password": "wrong-password",
            })
            .to_string(),
        ))
        .unwrap();
    blocked_req
        .extensions_mut()
        .insert(ConnectInfo(attacker_ip));
    let blocked_resp = app.clone().oneshot(blocked_req).await.unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        dummy_login_verification_count(),
        dummy_before_limit,
        "rate-limited login must not execute dummy Argon2id verification"
    );
    assert_eq!(
        store.list_audit_logs(50).await.unwrap().len(),
        logs_before_limit,
        "rate-limited login must not insert audit_logs rows"
    );

    // Distributed probes across distinct source IPs targeting case/whitespace variants of the
    // same username must share the normalized username bucket and fail with 429 before Argon2id.
    for (idx, username) in ["TargetUser", "  targetuser  "].into_iter().enumerate() {
        let ip = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, (idx + 1) as u8)),
            40000,
        );
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/auth/login")
            .header(CONTENT_TYPE, "application/json")
            .header("x-request-id", format!("req-norm-{idx}"))
            .body(Body::from(
                serde_json::json!({
                    "username": username,
                    "password": "wrong-password",
                })
                .to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(ip));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let logs_before_user_limit = store.list_audit_logs(50).await.unwrap().len();
    let dummy_before_user_limit = dummy_login_verification_count();
    let third_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)), 40000);
    let mut user_blocked_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .header("x-request-id", "req-norm-blocked")
        .body(Body::from(
            serde_json::json!({
                "username": "TARGETUSER",
                "password": "wrong-password",
            })
            .to_string(),
        ))
        .unwrap();
    user_blocked_req
        .extensions_mut()
        .insert(ConnectInfo(third_ip));
    let user_blocked_resp = app.oneshot(user_blocked_req).await.unwrap();
    assert_eq!(user_blocked_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(dummy_login_verification_count(), dummy_before_user_limit);
    assert_eq!(
        store.list_audit_logs(50).await.unwrap().len(),
        logs_before_user_limit
    );
}

async fn post_login_over_tcp(
    server_addr: SocketAddr,
    client_ip: Ipv4Addr,
    username: &str,
    password: &str,
) -> u16 {
    let socket = TcpSocket::new_v4().unwrap();
    socket
        .bind(SocketAddr::new(IpAddr::V4(client_ip), 0))
        .unwrap();
    let mut stream = socket.connect(server_addr).await.unwrap();
    let body = serde_json::json!({
        "username": username,
        "password": password,
    })
    .to_string();
    let request = format!(
        "POST /auth/login HTTP/1.1\r\n\
         Host: {server_addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let status_line = response
        .lines()
        .next()
        .expect("TCP server must return an HTTP status line");
    status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status line must contain status code")
        .parse::<u16>()
        .expect("HTTP status code must be numeric")
}

#[tokio::test]
async fn tcp_server_connect_info_isolates_login_rate_limits_across_distinct_client_ips() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();

    let limiter = Arc::new(RateLimiter::try_new(2, 60, 32).unwrap());
    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new())
        .unwrap()
        .with_login_rate_limiter(limiter);
    let app = AxumServiceExt::<axum::extract::Request>::into_make_service_with_connect_info::<
        SocketAddr,
    >(build_service(state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    let ip_a = Ipv4Addr::new(127, 0, 0, 1);
    let ip_b = Ipv4Addr::new(127, 0, 0, 2);

    // IP A exhausts its per-IP login quota (2 attempts allowed, 3rd returns 429).
    for idx in 0..2 {
        let status =
            post_login_over_tcp(server_addr, ip_a, &format!("attacker-{idx}"), "wrong-pw").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED.as_u16());
    }
    let blocked_status = post_login_over_tcp(server_addr, ip_a, "attacker-2", "wrong-pw").await;
    assert_eq!(blocked_status, StatusCode::TOO_MANY_REQUESTS.as_u16());

    // IP B must remain unaffected and sign in successfully via its own ConnectInfo bucket.
    let legitimate_status = post_login_over_tcp(server_addr, ip_b, "alice", TEST_PW).await;
    assert_eq!(
        legitimate_status,
        StatusCode::OK.as_u16(),
        "exhausting login rate limit from IP A must not block legitimate login from IP B"
    );

    let _ = shutdown_tx.send(());
    server.await.unwrap();
}

#[tokio::test]
async fn login_propagates_password_verify_errors_symmetrically_for_known_and_unknown_users() {
    use http_body_util::BodyExt;

    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();

    let state = CmsAppState::try_new(Arc::clone(&store), dir.path(), HookRegistry::new()).unwrap();
    state.password_verify_executor().close();
    let app = build_router(state);

    let dummy_before = dummy_login_verification_count();
    let logs_before = store.list_audit_logs(50).await.unwrap().len();

    let existing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-request-id", "req-verify-err-existing")
                .body(Body::from(
                    serde_json::json!({
                        "username": "alice",
                        "password": "wrong-password",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let unknown_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .header("x-request-id", "req-verify-err-unknown")
                .body(Body::from(
                    serde_json::json!({
                        "username": "ghost-user",
                        "password": "wrong-password",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(existing_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(unknown_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let existing_body = existing_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let unknown_body = unknown_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        existing_body, unknown_body,
        "existing-user and unknown-user password verification errors must return identical bodies"
    );

    assert_eq!(
        dummy_login_verification_count(),
        dummy_before,
        "failed dummy password verification must not increment DUMMY_VERIFY_COUNT"
    );
    assert_eq!(
        store.list_audit_logs(50).await.unwrap().len(),
        logs_before,
        "failed password verification must not append auth:login_failed audit rows"
    );
}
