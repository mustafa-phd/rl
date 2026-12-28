//! Focused hardening regression tests for login failure audit logging:
//! - Unknown usernames execute the constant-cost dummy Argon2id path and persist an
//!   `auth:login_failed` audit record with the non-PII sentinel (`UNKNOWN_LOGIN_ACTOR_ID`)
//!   and request ID, without logging raw unknown usernames or passwords.
//! - Audit-log write failures propagate as `500 Internal Server Error` on both unknown-user
//!   and existing-user wrong-password login attempts instead of being silently discarded.

use std::sync::Arc;

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, Request, StatusCode};
use mini_cms::auth::{Role, hash_password};
use mini_cms::db::CmsStore;
use mini_cms::hooks::HookRegistry;
use mini_cms::routes::{UNKNOWN_LOGIN_ACTOR_ID, dummy_login_verification_count};
use mini_cms::{CmsAppState, build_router};
use tempfile::tempdir;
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
