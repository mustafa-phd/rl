#![forbid(unsafe_code)]

//! Stage 5 Hardening Tests:
//! - Concurrent identical `Idempotency-Key` requests never duplicate writes, media files,
//!   or audit rows.
//! - Reusing a completed `Idempotency-Key` with a different payload returns `409 Conflict`.
//! - Handler errors release `InFlight` idempotency leases automatically via RAII `Drop`.
//! - Slow/repeated `login_handler` Argon2id verifications do not starve `/healthz` on a
//!   single-threaded Tokio runtime.
//! - `serve_media_asset` enforces per-client rate limits (`429`) and `MediaPolicy::max_bytes()`
//!   (`413`) without buffering oversized files past `max_bytes + 1`.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt;
use mini_cms::auth::{Role, hash_password};
use mini_cms::db::CmsStore;
use mini_cms::error::CmsError;
use mini_cms::hooks::HookRegistry;
use mini_cms::media::{AllowedImageMime, MediaPolicy, MediaStorage};
use mini_cms::routes::LoginResponse;
use mini_cms::security::{
    CSRF_HEADER_NAME, CachedIdempotentResponse, IdempotencyReservation, IdempotencyStore,
    RateLimiter,
};
use mini_cms::{CmsAppState, build_router};
use serde_json::Value;
use tempfile::tempdir;
use tower::ServiceExt;

#[path = "stage_05_hardening/isolation_and_lifecycle.rs"]
mod isolation_and_lifecycle;

#[path = "stage_05_hardening/login_audit_hardening.rs"]
mod login_audit_hardening;

#[path = "stage_05_hardening/public_media_rate_limit.rs"]
mod public_media_rate_limit;

const TEST_PW: &str = "Strong-Passphrase-2026!";

async fn read_body_string(body: Body) -> String {
    let bytes = body.collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn login(app: &Router, username: &str, password: &str) -> (String, LoginResponse) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let body = read_body_string(resp.into_body()).await;
    let parsed: LoginResponse = serde_json::from_str(&body).unwrap();
    (cookie_pair, parsed)
}

fn minimal_png() -> Vec<u8> {
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0u8; 13]);
    png.extend_from_slice(&[0u8; 4]);
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0u8; 4]);
    png
}

#[test]
fn idempotency_store_inflight_conflict_raii_rollback_and_payload_mismatch() {
    let store = IdempotencyStore::try_new(8).unwrap();
    let hash_a = [0xAAu8; 32];
    let hash_b = [0xBBu8; 32];

    // 1. Acquire lease; concurrent callers see InFlight (same payload) or PayloadMismatch.
    {
        let lease = match store
            .reserve_or_get("alice", "admin:create", "key-1", hash_a)
            .unwrap()
        {
            IdempotencyReservation::Acquired(lease) => lease,
            other => panic!("expected Acquired, got {other:?}"),
        };
        assert!(matches!(
            store
                .reserve_or_get("alice", "admin:create", "key-1", hash_a)
                .unwrap(),
            IdempotencyReservation::InFlight
        ));
        assert!(matches!(
            store
                .reserve_or_get("alice", "admin:create", "key-1", hash_b)
                .unwrap(),
            IdempotencyReservation::PayloadMismatch
        ));
        // Drop lease without completing -> automatic RAII rollback.
        drop(lease);
    }

    // 2. After rollback, re-acquiring succeeds and completing caches a HeaderValue ETag.
    let lease = match store
        .reserve_or_get("alice", "admin:create", "key-1", hash_a)
        .unwrap()
    {
        IdempotencyReservation::Acquired(lease) => lease,
        other => panic!("expected Acquired after rollback, got {other:?}"),
    };
    lease.complete(CachedIdempotentResponse {
        status_code: 201,
        body_json: Bytes::from_static(b"{\"ok\":true}"),
        etag: Some(HeaderValue::from_static("\"cms-1-v1\"")),
    });

    // 3. Matching payload replays; different payload returns PayloadMismatch.
    match store
        .reserve_or_get("alice", "admin:create", "key-1", hash_a)
        .unwrap()
    {
        IdempotencyReservation::Replay(cached) => {
            assert_eq!(cached.status_code, 201);
            assert_eq!(
                cached.etag.as_ref().and_then(|h| h.to_str().ok()),
                Some("\"cms-1-v1\"")
            );
        }
        other => panic!("expected Replay, got {other:?}"),
    }
    assert!(matches!(
        store
            .reserve_or_get("alice", "admin:create", "key-1", hash_b)
            .unwrap(),
        IdempotencyReservation::PayloadMismatch
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_idempotent_create_and_upload_prevent_duplicates_and_reject_mismatch() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();

    let state = CmsAppState::try_new(Arc::clone(&store), dir.path(), HookRegistry::new()).unwrap();
    let app = build_router(state);
    let (cookie, login_resp) = login(&app, "alice", TEST_PW).await;

    // Fire 8 concurrent identical POST /admin/api/v1/contents requests with the same key.
    let payload = serde_json::json!({
        "kind": "post",
        "slug": "concurrent-post",
        "title": "Concurrent",
        "body_md": "Body"
    })
    .to_string();

    let mut handles = Vec::new();
    for _ in 0..8 {
        let app = app.clone();
        let cookie = cookie.clone();
        let csrf = login_resp.csrf_token.clone();
        let payload = payload.clone();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header(COOKIE, cookie)
                .header(CSRF_HEADER_NAME, csrf)
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", "idem-concurrent-create")
                .body(Body::from(payload))
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }));
    }

    let mut created_count = 0usize;
    let mut conflict_count = 0usize;
    for handle in handles {
        match handle.await.unwrap() {
            StatusCode::CREATED => created_count += 1,
            StatusCode::CONFLICT => conflict_count += 1,
            other => panic!("unexpected status for concurrent idempotent create: {other}"),
        }
    }
    assert!(created_count >= 1);
    assert_eq!(created_count + conflict_count, 8);

    // Exactly one content:create audit entry must exist despite 8 concurrent calls.
    let logs = store.list_audit_logs(50).await.unwrap();
    let create_events = logs.iter().filter(|l| l.action == "content:create").count();
    assert_eq!(create_events, 1);

    // Reusing the same Idempotency-Key with a different payload must return 409 Conflict.
    let mismatch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header(COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &login_resp.csrf_token)
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", "idem-concurrent-create")
                .body(Body::from(
                    serde_json::json!({
                        "kind": "post",
                        "slug": "different-slug",
                        "title": "Different",
                        "body_md": "Different"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch_resp.status(), StatusCode::CONFLICT);

    // Concurrent identical media uploads must produce exactly one stored file and audit log.
    let png = minimal_png();
    let mut upload_handles = Vec::new();
    for _ in 0..6 {
        let app = app.clone();
        let cookie = cookie.clone();
        let csrf = login_resp.csrf_token.clone();
        let png = png.clone();
        upload_handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, cookie)
                .header(CSRF_HEADER_NAME, csrf)
                .header("idempotency-key", "idem-concurrent-media")
                .header("x-filename", "hero.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(png))
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }));
    }
    for handle in upload_handles {
        let status = handle.await.unwrap();
        assert!(matches!(status, StatusCode::CREATED | StatusCode::CONFLICT));
    }
    let logs_after = store.list_audit_logs(50).await.unwrap();
    let upload_events = logs_after
        .iter()
        .filter(|l| l.action == "media:upload")
        .count();
    assert_eq!(upload_events, 1);
    let mut stored_files = 0usize;
    let mut rd = tokio::fs::read_dir(dir.path()).await.unwrap();
    while rd.next_entry().await.unwrap().is_some() {
        stored_files += 1;
    }
    assert_eq!(stored_files, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn login_argon2id_offload_does_not_starve_healthz_on_current_thread_runtime() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new()).unwrap();
    let app = build_router(state);

    // Spawn several concurrent unknown-user logins (each runs full 19 MiB Argon2id verification).
    let mut login_tasks = Vec::new();
    for i in 0..4 {
        let app = app.clone();
        login_tasks.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "username": format!("unknown-user-{i}"),
                        "password": "wrong-password-12345"
                    })
                    .to_string(),
                ))
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }));
    }

    // Yield once so login tasks enter spawn_blocking, then verify /healthz responds promptly.
    tokio::task::yield_now().await;
    let health = tokio::time::timeout(
        Duration::from_millis(250),
        app.clone().oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        ),
    )
    .await
    .expect("/healthz must not be starved by Argon2id login verification")
    .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    for task in login_tasks {
        assert_eq!(task.await.unwrap(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn serve_media_asset_enforces_rate_limit_and_bounded_max_bytes() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();

    let limiter = Arc::new(RateLimiter::try_new(2, 60, 32).unwrap());
    let policy = MediaPolicy::try_new(128, vec![AllowedImageMime::Png]).unwrap();
    let state = CmsAppState::try_new(Arc::clone(&store), dir.path(), HookRegistry::new())
        .unwrap()
        .with_rate_limiter(limiter)
        .with_media_policy(policy);
    let app = build_router(state);
    let (cookie, login_resp) = login(&app, "alice", TEST_PW).await;

    // Upload a valid small PNG (within 128 bytes).
    let upload = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &login_resp.csrf_token)
                .header("x-filename", "tiny.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(minimal_png()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::CREATED);
    let media: Value = serde_json::from_str(&read_body_string(upload.into_body()).await).unwrap();
    let media_id = media["id"].as_str().unwrap();
    let storage_key = media["storage_key"].as_str().unwrap();

    // First 2 reads succeed; 3rd read is rate-limited with 429 Too Many Requests.
    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/media/{media_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected);
    }

    // Overwrite the on-disk file with 512 bytes (> MediaPolicy::max_bytes() = 128).
    let storage = MediaStorage::new(dir.path()).unwrap();
    let oversized_path = storage.resolve_safe_path(storage_key).unwrap();
    tokio::fs::write(&oversized_path, vec![0x42u8; 512])
        .await
        .unwrap();

    assert!(matches!(
        storage.read_bounded(storage_key, 128).await,
        Err(CmsError::PayloadTooLarge {
            actual: 512,
            max: 128
        })
    ));

    // Serving the oversized file via a fresh router (fresh rate limiter) returns 413.
    let fresh_state = CmsAppState::try_new(store, dir.path(), HookRegistry::new())
        .unwrap()
        .with_media_policy(MediaPolicy::try_new(128, vec![AllowedImageMime::Png]).unwrap());
    let fresh_app = build_router(fresh_state);
    let oversized_resp = fresh_app
        .oneshot(
            Request::builder()
                .uri(format!("/media/{media_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oversized_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test(flavor = "current_thread")]
async fn media_upload_offload_does_not_starve_healthz_and_cleans_up_on_cancel() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();

    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new()).unwrap();
    let app = build_router(state);
    let (cookie, login_resp) = login(&app, "alice", TEST_PW).await;

    // Build a valid 512 KiB PNG so CPU-bound metadata stripping + SHA-256 + disk save take work.
    let mut large_png = Vec::with_capacity(512 * 1024 + 128);
    large_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    large_png.extend_from_slice(&13u32.to_be_bytes());
    large_png.extend_from_slice(b"IHDR");
    large_png.extend_from_slice(&[0u8; 13]);
    large_png.extend_from_slice(&[0u8; 4]);
    let idat = vec![0x5Au8; 512 * 1024];
    large_png.extend_from_slice(&(idat.len() as u32).to_be_bytes());
    large_png.extend_from_slice(b"IDAT");
    large_png.extend_from_slice(&idat);
    large_png.extend_from_slice(&[0u8; 4]);
    large_png.extend_from_slice(&0u32.to_be_bytes());
    large_png.extend_from_slice(b"IEND");
    large_png.extend_from_slice(&[0u8; 4]);

    let mut upload_tasks = Vec::new();
    for i in 0..4 {
        let app = app.clone();
        let cookie = cookie.clone();
        let csrf = login_resp.csrf_token.clone();
        let payload = large_png.clone();
        upload_tasks.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, cookie)
                .header(CSRF_HEADER_NAME, csrf)
                .header("x-filename", format!("large-{i}.png"))
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(payload))
                .unwrap();
            app.oneshot(req).await.unwrap().status()
        }));
    }

    // Yield once so uploads enter offloaded preparation, then verify /healthz stays responsive.
    tokio::task::yield_now().await;
    let health = tokio::time::timeout(
        Duration::from_millis(250),
        app.clone().oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        ),
    )
    .await
    .expect("/healthz must not be starved by offloaded media preparation")
    .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Cancel half of the in-flight upload tasks mid-flight and let the rest complete.
    for (idx, task) in upload_tasks.into_iter().enumerate() {
        if idx % 2 == 0 {
            task.abort();
            let _ = task.await;
        } else {
            assert_eq!(task.await.unwrap(), StatusCode::CREATED);
        }
    }

    // Poll up to 2 seconds for async RAII file cleanup to finish leaving zero stray .tmp files.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let stray_tmps = loop {
        let mut found = Vec::new();
        let mut rd = tokio::fs::read_dir(dir.path()).await.unwrap();
        while let Some(entry) = rd.next_entry().await.unwrap() {
            if entry.file_name().to_string_lossy().ends_with(".tmp") {
                found.push(entry.path());
            }
        }
        if found.is_empty() || tokio::time::Instant::now() >= deadline {
            break found;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert!(
        stray_tmps.is_empty(),
        "cancelled media uploads must leave zero stray .tmp files: {stray_tmps:?}"
    );
}
