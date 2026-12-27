#![forbid(unsafe_code)]

//! Stage 5 Tests: End-to-end HTTP router tests covering public vs admin separation,
//! Argon2id login + timing-oracle guard, typestate CSRF/RBAC extractors, IDOR,
//! `ETag`/`If-Match`, optimistic publish conflict, `301` slug redirects, route-scoped
//! `Idempotency-Key` + `ETag` replay, bounded `RateLimiter` / `IdempotencyStore`,
//! safe media serving headers, `audit_logs`, `/healthz` & `/readyz`, and `ContentHook`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ETAG, IF_MATCH, LOCATION,
    SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use mini_cms::auth::{Role, hash_password};
use mini_cms::db::{CmsStore, ContentKind};
use mini_cms::error::CmsError;
use mini_cms::hooks::{
    ContentHook, ForbiddenTermHook, HookError, HookRegistry, PublishHookContext,
};
use mini_cms::routes::{LoginResponse, dummy_login_verification_count};
use mini_cms::security::{
    CSRF_HEADER_NAME, CachedIdempotentResponse, IdempotencyStore, RateLimiter,
};
use mini_cms::{CmsAppState, build_router, build_service};
use serde_json::Value;
use tempfile::{TempDir, tempdir};
use tower::ServiceExt;

const TEST_PW: &str = "Strong-Passphrase-2026!";

struct CountingAfterPublishHook {
    count: Arc<AtomicUsize>,
}

impl ContentHook for CountingAfterPublishHook {
    fn name(&self) -> &'static str {
        "counting-after-publish"
    }

    fn on_after_publish(&self, _ctx: &PublishHookContext) {
        self.count.fetch_add(1, Ordering::SeqCst);
    }
}

struct MutatingDuringBeforePublishHook {
    store: Arc<CmsStore>,
    triggered: Arc<AtomicBool>,
}

impl ContentHook for MutatingDuringBeforePublishHook {
    fn name(&self) -> &'static str {
        "concurrent-edit-simulator"
    }

    fn on_before_publish(&self, ctx: &PublishHookContext) -> Result<(), HookError> {
        if !self.triggered.swap(true, Ordering::SeqCst) {
            let store = Arc::clone(&self.store);
            let content_id = ctx.content_id.clone();
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async move {
                    let _ = store
                        .append_revision(&content_id, "racer", "Concurrent Edit", "Race", 1, None)
                        .await;
                });
            });
        }
        Ok(())
    }
}

struct TestApp {
    _dir: TempDir,
    store: Arc<CmsStore>,
    app: Router,
    after_publish_count: Arc<AtomicUsize>,
}

async fn setup_app() -> TestApp {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    for (name, role) in [
        ("alice", Role::Author),
        ("bob", Role::Author),
        ("eddie", Role::Editor),
        ("root_admin", Role::Admin),
    ] {
        store.insert_user(name, &hash, role.as_str()).await.unwrap();
    }

    let after_publish_count = Arc::new(AtomicUsize::new(0));
    let mut hooks = HookRegistry::new();
    hooks.register(Arc::new(ForbiddenTermHook::new([
        "forbidden-secret-phrase",
    ])));
    hooks.register(Arc::new(CountingAfterPublishHook {
        count: Arc::clone(&after_publish_count),
    }));

    let state = CmsAppState::try_new(Arc::clone(&store), dir.path(), hooks).unwrap();
    let app = build_router(state);
    TestApp {
        _dir: dir,
        store,
        app,
        after_publish_count,
    }
}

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
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Lax"));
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

async fn create_post(
    app: &Router,
    cookie: &str,
    csrf: &str,
    slug: &str,
    idem_key: Option<&str>,
) -> (StatusCode, Option<String>, Value) {
    let payload = serde_json::json!({
        "kind": "post",
        "slug": slug,
        "title": "Hello <script>alert(1)</script>",
        "body_md": "# Welcome\n\n<script>alert(2)</script>\n\n[Bad](javascript:alert(3))"
    })
    .to_string();
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/v1/contents")
        .header(COOKIE, cookie)
        .header(CSRF_HEADER_NAME, csrf)
        .header(CONTENT_TYPE, "application/json");
    if let Some(key) = idem_key {
        builder = builder.header("idempotency-key", key);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(payload)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let json: Value = serde_json::from_str(&read_body_string(resp.into_body()).await).unwrap();
    (status, etag, json)
}

#[tokio::test]
async fn health_unauth_csrf_and_create_idempotency_preserves_etag() {
    let ctx = setup_app().await;

    for path in ["/healthz", "/readyz"] {
        let resp = ctx
            .app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let unauth = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header("x-role", "admin")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"kind":"post","slug":"u","title":"No","body_md":"No"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let (alice_cookie, alice_login) = login(&ctx.app, "alice", TEST_PW).await;

    let no_csrf = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header(COOKIE, &alice_cookie)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"kind":"post","slug":"c","title":"No","body_md":"No"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let (status1, etag1, json1) = create_post(
        &ctx.app,
        &alice_cookie,
        &alice_login.csrf_token,
        "first-post",
        Some("idem-create-1"),
    )
    .await;
    assert_eq!(status1, StatusCode::CREATED);
    let etag1 = etag1.expect("initial create must return ETag");
    let content_id = json1["content"]["id"].as_str().unwrap().to_string();

    // Replaying with same Idempotency-Key returns cached response AND exact ETag.
    let (status2, etag2, json2) = create_post(
        &ctx.app,
        &alice_cookie,
        &alice_login.csrf_token,
        "first-post",
        Some("idem-create-1"),
    )
    .await;
    assert_eq!(status2, StatusCode::CREATED);
    assert_eq!(etag2.as_deref(), Some(etag1.as_str()));
    assert_eq!(json2["content"]["id"], content_id);

    // Draft must not leak on public routes.
    let draft_public = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/contents/first-post")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(draft_public.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn idor_optimistic_etag_update_and_author_publish_forbidden() {
    let ctx = setup_app().await;
    let (alice_cookie, alice_login) = login(&ctx.app, "alice", TEST_PW).await;
    let (bob_cookie, bob_login) = login(&ctx.app, "bob", TEST_PW).await;

    let (_, etag_v1, created) = create_post(
        &ctx.app,
        &alice_cookie,
        &alice_login.csrf_token,
        "alice-post",
        None,
    )
    .await;
    let etag_v1 = etag_v1.unwrap();
    let content_id = created["content"]["id"].as_str().unwrap();

    // Bob trying to edit Alice's draft receives 404 (IDOR/BOLA defense).
    let idor = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/admin/api/v1/contents/{content_id}"))
                .header(COOKIE, &bob_cookie)
                .header(CSRF_HEADER_NAME, &bob_login.csrf_token)
                .header(IF_MATCH, &etag_v1)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"title":"Pwned","body_md":"Pwned"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(idor.status(), StatusCode::NOT_FOUND);

    // Alice updates with matching ETag -> 200; stale ETag -> 412.
    let update = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/admin/api/v1/contents/{content_id}"))
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header(IF_MATCH, &etag_v1)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"title":"Updated","body_md":"# Safe"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update.status(), StatusCode::OK);

    let stale = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/admin/api/v1/contents/{content_id}"))
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header(IF_MATCH, &etag_v1)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"title":"Stale","body_md":"Stale"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);

    // Author cannot publish -> 403 Forbidden via CsrfAuthorizedActor<CanPublishPost>.
    let author_pub = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{content_id}/publish"))
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(author_pub.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn publish_idempotency_and_forbidden_term_hook() {
    let ctx = setup_app().await;
    let (alice_cookie, alice_login) = login(&ctx.app, "alice", TEST_PW).await;
    let (eddie_cookie, eddie_login) = login(&ctx.app, "eddie", TEST_PW).await;

    let (_, _, created) = create_post(
        &ctx.app,
        &alice_cookie,
        &alice_login.csrf_token,
        "first-post",
        None,
    )
    .await;
    let content_id = created["content"]["id"].as_str().unwrap();

    // Publish with Idempotency-Key -> 200 OK + ETag, hook runs once.
    let pub1 = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{content_id}/publish"))
                .header(COOKIE, &eddie_cookie)
                .header(CSRF_HEADER_NAME, &eddie_login.csrf_token)
                .header("idempotency-key", "idem-pub-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub1.status(), StatusCode::OK);
    let pub_etag = pub1
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(ctx.after_publish_count.load(Ordering::SeqCst), 1);

    // Replay publish with same Idempotency-Key returns same ETag and does NOT re-run hooks.
    let pub2 = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{content_id}/publish"))
                .header(COOKIE, &eddie_cookie)
                .header(CSRF_HEADER_NAME, &eddie_login.csrf_token)
                .header("idempotency-key", "idem-pub-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub2.status(), StatusCode::OK);
    assert_eq!(
        pub2.headers().get(ETAG).unwrap().to_str().unwrap(),
        pub_etag
    );
    assert_eq!(ctx.after_publish_count.load(Ordering::SeqCst), 1);

    // ForbiddenTermHook blocks publishing forbidden terms with 422.
    let (blocked, _) = ctx
        .store
        .create_draft(
            ContentKind::Post,
            "blocked-by-hook",
            "alice",
            "Draft",
            "Contains forbidden-secret-phrase",
        )
        .await
        .unwrap();
    let blocked_resp = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{}/publish", blocked.id()))
                .header(COOKIE, &eddie_cookie)
                .header(CSRF_HEADER_NAME, &eddie_login.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn html_rendering_and_slug_redirect_flow() {
    let ctx = setup_app().await;
    let (alice_cookie, alice_login) = login(&ctx.app, "alice", TEST_PW).await;
    let (eddie_cookie, eddie_login) = login(&ctx.app, "eddie", TEST_PW).await;

    let (_, _, created) = create_post(
        &ctx.app,
        &alice_cookie,
        &alice_login.csrf_token,
        "first-post",
        None,
    )
    .await;
    let content_id = created["content"]["id"].as_str().unwrap();

    let pub_resp = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{content_id}/publish"))
                .header(COOKIE, &eddie_cookie)
                .header(CSRF_HEADER_NAME, &eddie_login.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), StatusCode::OK);

    // Public HTML renders Askama + sanitized Markdown + CSP nonce.
    let html_resp = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/posts/first-post")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let csp = html_resp
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("script-src 'nonce-"));
    let html_body = read_body_string(html_resp.into_body()).await;
    assert!(html_body.contains("<h1>Welcome</h1>"));
    assert!(!html_body.contains("<script>alert(1)</script>"));
    assert!(!html_body.contains("javascript:alert(3)"));

    // Slug rename creates 301 Permanent Redirect.
    let rename = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{content_id}/rename-slug"))
                .header(COOKIE, &eddie_cookie)
                .header(CSRF_HEADER_NAME, &eddie_login.csrf_token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"new_slug":"renamed-post"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rename.status(), StatusCode::OK);

    let redirect = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/posts/first-post")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(redirect.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        redirect.headers().get(LOCATION).unwrap(),
        "/posts/renamed-post"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_edit_during_publish_hook_returns_412_precondition_failed() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("eddie", &hash, Role::Editor.as_str())
        .await
        .unwrap();
    let (draft, _) = store
        .create_draft(ContentKind::Post, "race-post", "eddie", "V1", "Body V1")
        .await
        .unwrap();

    let mut hooks = HookRegistry::new();
    hooks.register(Arc::new(MutatingDuringBeforePublishHook {
        store: Arc::clone(&store),
        triggered: Arc::new(AtomicBool::new(false)),
    }));
    let state = CmsAppState::try_new(Arc::clone(&store), dir.path(), hooks).unwrap();
    let app = build_router(state);
    let (eddie_cookie, eddie_login) = login(&app, "eddie", TEST_PW).await;

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{}/publish", draft.id()))
                .header(COOKIE, &eddie_cookie)
                .header(CSRF_HEADER_NAME, &eddie_login.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn media_upload_idempotency_and_sandbox_headers() {
    let ctx = setup_app().await;
    let (alice_cookie, alice_login) = login(&ctx.app, "alice", TEST_PW).await;
    let (admin_cookie, _) = login(&ctx.app, "root_admin", TEST_PW).await;

    let bad_upload = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header("x-filename", "evil.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from("<script>alert(1)</script>"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_upload.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let upload1 = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header("idempotency-key", "idem-upload-1")
                .header("x-filename", "hero.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(minimal_png()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload1.status(), StatusCode::CREATED);
    let media1: Value = serde_json::from_str(&read_body_string(upload1.into_body()).await).unwrap();
    let media_id = media1["id"].as_str().unwrap();

    // Replay upload with same Idempotency-Key returns same media ID without duplicating audit row.
    let upload2 = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header("idempotency-key", "idem-upload-1")
                .header("x-filename", "hero.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(minimal_png()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload2.status(), StatusCode::CREATED);
    let media2: Value = serde_json::from_str(&read_body_string(upload2.into_body()).await).unwrap();
    assert_eq!(media2["id"], media_id);

    let serve = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/media/{media_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(serve.status(), StatusCode::OK);
    assert_eq!(
        serve.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(
        serve.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
        "default-src 'none'; sandbox"
    );

    let admin_audit = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/v1/audit-logs")
                .header(COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_audit.status(), StatusCode::OK);
    let audit_logs: Vec<Value> =
        serde_json::from_str(&read_body_string(admin_audit.into_body()).await).unwrap();
    let upload_events = audit_logs
        .iter()
        .filter(|e| e["action"] == "media:upload")
        .count();
    assert_eq!(upload_events, 1);
}

#[tokio::test]
async fn audit_logs_rbac_and_logout_session_revocation() {
    let ctx = setup_app().await;
    let (alice_cookie, alice_login) = login(&ctx.app, "alice", TEST_PW).await;
    let (eddie_cookie, _) = login(&ctx.app, "eddie", TEST_PW).await;
    let (admin_cookie, _) = login(&ctx.app, "root_admin", TEST_PW).await;

    // Audit logs: forbidden for Editor, accessible to Admin.
    let editor_audit = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/v1/audit-logs")
                .header(COOKIE, &eddie_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(editor_audit.status(), StatusCode::FORBIDDEN);

    let admin_audit = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/api/v1/audit-logs")
                .header(COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_audit.status(), StatusCode::OK);

    // Logout revokes session immediately.
    let logout = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/logout")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert_eq!(logout.headers().get(CACHE_CONTROL).unwrap(), "no-store");

    let after_logout = ctx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"kind":"post","slug":"after","title":"N","body_md":"N"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rate_limiter_bounded_capacity_idempotency_eviction_and_dummy_login() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let limiter = Arc::new(RateLimiter::try_new(2, 60, 16).unwrap());
    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new())
        .unwrap()
        .with_rate_limiter(Arc::clone(&limiter));
    let app = build_service(state);

    // Quota exhaustion returns 429 Too Many Requests.
    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/contents")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected);
    }

    // Flooding unique usernames stays strictly bounded at max_entries (16).
    for i in 0..64 {
        let _ = limiter.check(&format!("attacker-user-{i}"));
    }
    assert!(limiter.len() <= limiter.max_entries());

    // IdempotencyStore capacity overflow evicts soonest instead of wiping active keys.
    let idem = IdempotencyStore::try_new(4).unwrap();
    for i in 0..5 {
        idem.insert(
            "actor-1",
            "scope",
            &format!("k-{i}"),
            CachedIdempotentResponse {
                status_code: 201,
                body_json: Bytes::from_static(b"{}"),
                etag: None,
            },
        );
    }
    assert_eq!(idem.len(), 4);
    assert!(idem.get("actor-1", "scope", "k-4").is_some());

    // Unknown username login runs dummy Argon2id verification path before returning 401.
    let before = dummy_login_verification_count();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"username":"nonexistent-user","password":"any-password"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(dummy_login_verification_count() > before);

    // Zero-allocation CmsError::status_and_message check.
    let (code, msg) = CmsError::RateLimited.status_and_message();
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(msg, "rate limit exceeded");
}
