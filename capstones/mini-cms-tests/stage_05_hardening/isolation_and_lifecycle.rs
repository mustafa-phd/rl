//! Hardening integration tests for login-flood rate-limit isolation, per-actor upload quotas,
//! HTTP/2 split `Cookie` header handling, and DB-failure media file rollback.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use mini_cms::auth::{Role, hash_password};
use mini_cms::db::CmsStore;
use mini_cms::hooks::HookRegistry;
use mini_cms::security::{CSRF_HEADER_NAME, RateLimiter};
use mini_cms::{CmsAppState, build_router};
use tempfile::tempdir;
use tower::ServiceExt;

use super::{TEST_PW, append_png_chunk, login, minimal_png};

#[tokio::test]
async fn login_flood_15k_usernames_does_not_evict_admin_rate_limit_buckets() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let admin_limiter = Arc::new(RateLimiter::try_new(1, 60, 64).unwrap());
    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new())
        .unwrap()
        .with_rate_limiter(admin_limiter);

    // Seed an authenticated admin bucket in the main rate limiter.
    state
        .rate_limiter()
        .check_parts(&[b"admin:media:upload", b"usr_alice"])
        .unwrap();
    assert_eq!(state.rate_limiter().len().unwrap(), 1);

    // Flood 15,000 unique usernames into the isolated login rate limiter.
    let mut buf = [0u8; 32];
    for i in 0u32..15_000 {
        let len = write_u32_ascii(&mut buf, i);
        state
            .login_rate_limiter()
            .check_parts(&[b"auth:login", &buf[..len]])
            .unwrap();
    }

    // The admin rate limiter must remain completely isolated and un-evicted.
    assert_eq!(state.rate_limiter().len().unwrap(), 1);
    assert!(
        state
            .rate_limiter()
            .check_parts(&[b"admin:media:upload", b"usr_alice"])
            .is_err(),
        "admin bucket must not be evicted by unauthenticated login floods"
    );
}

fn write_u32_ascii(buf: &mut [u8; 32], mut n: u32) -> usize {
    if n == 0 {
        buf[0] = b'0';
        return 1;
    }
    let mut digits = [0u8; 10];
    let mut count = 0;
    while n > 0 {
        digits[count] = b'0' + (n % 10) as u8;
        n /= 10;
        count += 1;
    }
    for i in 0..count {
        buf[i] = digits[count - 1 - i];
    }
    count
}

#[tokio::test]
async fn per_actor_upload_quota_does_not_starve_other_authors() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();
    store
        .insert_user("bob", &hash, Role::Author.as_str())
        .await
        .unwrap();

    let limiter = Arc::new(RateLimiter::try_new(1, 60, 64).unwrap());
    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new())
        .unwrap()
        .with_rate_limiter(limiter);
    let app = build_router(state);

    let (alice_cookie, alice_login) = login(&app, "alice", TEST_PW).await;
    let (bob_cookie, bob_login) = login(&app, "bob", TEST_PW).await;
    let png = minimal_png();

    // Alice uses her 1 allowed upload.
    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header("x-filename", "alice1.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(png.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);

    // Alice's second upload is rate-limited.
    let second = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header("x-filename", "alice2.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(png.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);

    // Bob's upload quota is independent and succeeds immediately.
    let bob_upload = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &bob_cookie)
                .header(CSRF_HEADER_NAME, &bob_login.csrf_token)
                .header("x-filename", "bob1.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(png))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_upload.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn http2_split_cookie_headers_authenticate_and_rotate_sessions() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();

    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new()).unwrap();
    let app = build_router(state);
    let (cookie_1, login_1) = login(&app, "alice", TEST_PW).await;

    // Authenticate with split HTTP/2 Cookie headers where __Host-session is in the second header.
    let create_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/v1/contents")
        .header(COOKIE, "theme=dark")
        .header(COOKIE, &cookie_1)
        .header(CSRF_HEADER_NAME, &login_1.csrf_token)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "kind": "post",
                "slug": "http2-split-cookie-post",
                "title": "HTTP/2 Split Cookie",
                "body_md": "Works across split Cookie frames"
            })
            .to_string(),
        ))
        .unwrap();
    let create_resp = app.clone().oneshot(create_req).await.unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    // Re-login with split Cookie headers: old session cookie_1 must be rotated and revoked.
    let relogin_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/login")
        .header(COOKIE, "prefs=compact")
        .header(COOKIE, &cookie_1)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": "alice", "password": TEST_PW }).to_string(),
        ))
        .unwrap();
    let relogin_resp = app.clone().oneshot(relogin_req).await.unwrap();
    assert_eq!(relogin_resp.status(), StatusCode::OK);
    assert!(relogin_resp.headers().contains_key(SET_COOKIE));

    // Old session cookie_1 must now be rejected as Unauthorized.
    let stale_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/v1/contents")
        .header(COOKIE, &cookie_1)
        .header(CSRF_HEADER_NAME, &login_1.csrf_token)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "kind": "post",
                "slug": "stale-session-post",
                "title": "Stale",
                "body_md": "Must fail"
            })
            .to_string(),
        ))
        .unwrap();
    let stale_resp = app.clone().oneshot(stale_req).await.unwrap();
    assert_eq!(stale_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn media_upload_rolls_back_saved_file_when_db_insert_fails() {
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
    let (cookie, login_resp) = login(&app, "alice", TEST_PW).await;

    // Install a SQLite trigger that forces insert_media_asset to fail after disk save.
    let raw_db = libsql::Builder::new_local(&db_path).build().await.unwrap();
    let raw_conn = raw_db.connect().unwrap();
    raw_conn
        .execute(
            "CREATE TRIGGER fail_media_insert BEFORE INSERT ON media_assets
             BEGIN SELECT RAISE(ABORT, 'simulated db failure'); END;",
            (),
        )
        .await
        .unwrap();
    drop(raw_conn);
    drop(raw_db);

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &login_resp.csrf_token)
                .header("x-filename", "rollback.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(minimal_png()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let remaining_files = loop {
        let mut count = 0usize;
        let mut rd = tokio::fs::read_dir(media_dir.path()).await.unwrap();
        while rd.next_entry().await.unwrap().is_some() {
            count += 1;
        }
        if count == 0 || tokio::time::Instant::now() >= deadline {
            break count;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };
    assert_eq!(
        remaining_files, 0,
        "rollback guard must delete the saved media file when insert_media_asset fails"
    );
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
    append_png_chunk(
        &mut large_png,
        b"IHDR",
        &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
    );
    let idat = vec![0x5Au8; 512 * 1024];
    append_png_chunk(&mut large_png, b"IDAT", &idat);
    append_png_chunk(&mut large_png, b"IEND", &[]);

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
