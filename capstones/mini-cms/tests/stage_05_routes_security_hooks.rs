#![forbid(unsafe_code)]

//! Stage 5 Tests: End-to-end HTTP router tests covering public vs admin separation,
//! Argon2id login, CSRF enforcement, RBAC/ABAC + IDOR, `ETag`/`If-Match`, `301` slug
//! redirects, `Idempotency-Key`, safe media serving headers, rate limiting, `audit_logs`,
//! `/healthz` & `/readyz`, and native Rust `ContentHook` execution.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ETAG, IF_MATCH, LOCATION,
    SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use mini_cms::auth::{Role, hash_password};
use mini_cms::db::CmsStore;
use mini_cms::hooks::{ContentHook, ForbiddenTermHook, HookRegistry, PublishHookContext};
use mini_cms::routes::LoginResponse;
use mini_cms::security::{CSRF_HEADER_NAME, RateLimiter};
use mini_cms::{CmsAppState, build_router};
use serde_json::Value;
use tempfile::tempdir;
use tower::ServiceExt;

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

#[tokio::test]
async fn end_to_end_public_admin_rbac_csrf_etag_redirect_media_audit_and_hooks() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());

    // Seed users with real Argon2id hashes.
    let pw = "Strong-Passphrase-2026!";
    let hash = hash_password(pw).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();
    store
        .insert_user("bob", &hash, Role::Author.as_str())
        .await
        .unwrap();
    store
        .insert_user("eddie", &hash, Role::Editor.as_str())
        .await
        .unwrap();
    store
        .insert_user("root_admin", &hash, Role::Admin.as_str())
        .await
        .unwrap();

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

    // 1. Health & readiness probes.
    for path in ["/healthz", "/readyz"] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 2. Unauthenticated admin access fails even with caller-supplied role header.
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header("x-role", "admin")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "kind": "post",
                        "slug": "unauth",
                        "title": "No",
                        "body_md": "No"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Login as Author Alice.
    let (alice_cookie, alice_login) = login(&app, "alice", pw).await;

    // Missing CSRF token is rejected with 403.
    let no_csrf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header(COOKIE, &alice_cookie)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "kind": "post",
                        "slug": "csrf-test",
                        "title": "Blocked",
                        "body_md": "Blocked"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);

    // 4. Create draft with valid CSRF + Idempotency-Key.
    let create_payload = serde_json::json!({
        "kind": "post",
        "slug": "first-post",
        "title": "Hello <script>alert(1)</script>",
        "body_md": "# Welcome\n\n<script>alert(2)</script>\n\n[Bad](javascript:alert(3))"
    })
    .to_string();

    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header("idempotency-key", "idem-create-1")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(create_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    assert_eq!(
        create_resp.headers().get(CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let etag_v1 = create_resp
        .headers()
        .get(ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let created_json: Value =
        serde_json::from_str(&read_body_string(create_resp.into_body()).await).unwrap();
    let content_id = created_json["content"]["id"].as_str().unwrap().to_string();

    // Replaying with the same Idempotency-Key returns the cached response instead of 409 Conflict.
    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header("idempotency-key", "idem-create-1")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(create_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::CREATED);
    let replay_json: Value =
        serde_json::from_str(&read_body_string(replay_resp.into_body()).await).unwrap();
    assert_eq!(replay_json["content"]["id"], content_id);

    // Draft must NOT leak on public routes.
    let public_draft = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/contents/first-post")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(public_draft.status(), StatusCode::NOT_FOUND);

    // 5. Author Bob trying to edit Alice's draft receives 404 (IDOR/BOLA defense).
    let (bob_cookie, bob_login) = login(&app, "bob", pw).await;
    let idor_resp = app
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
                    serde_json::json!({ "title": "Pwned", "body_md": "Pwned" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(idor_resp.status(), StatusCode::NOT_FOUND);

    // 6. Author Alice updates her own draft with matching ETag -> 200; stale ETag -> 412.
    let update_resp = app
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
                    serde_json::json!({
                        "title": "Updated <script>alert(1)</script>",
                        "body_md": "# Safe Heading\n\n<script>alert(2)</script>\n\n[Bad](javascript:alert(3))"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_resp.status(), StatusCode::OK);

    let stale_update = app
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
                    serde_json::json!({ "title": "Stale", "body_md": "Stale" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_update.status(), StatusCode::PRECONDITION_FAILED);

    // 7. Author Alice cannot publish -> 403 Forbidden.
    let author_pub = app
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

    // 8. Editor Eddie publishes -> 200 OK, native after-publish hook runs.
    let (eddie_cookie, eddie_login) = login(&app, "eddie", pw).await;
    let pub_resp = app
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
    assert_eq!(after_publish_count.load(Ordering::SeqCst), 1);

    // 9. Public HTML route renders Askama + sanitized Markdown + strict CSP header.
    let html_resp = app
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
        .unwrap()
        .to_string();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("script-src 'nonce-"));
    let html_body = read_body_string(html_resp.into_body()).await;
    assert!(html_body.contains("<h1>Safe Heading</h1>"));
    assert!(!html_body.contains("<script>alert(1)</script>"));
    assert!(!html_body.contains("<script>alert(2)</script>"));
    assert!(!html_body.contains("javascript:alert(3)"));

    // 10. Native ContentHook blocks publishing content containing a forbidden term.
    let (blocked_draft, _) = store
        .create_draft(
            mini_cms::db::ContentKind::Post,
            "blocked-by-hook",
            "alice",
            "Draft",
            "Contains forbidden-secret-phrase inside body",
        )
        .await
        .unwrap();
    let blocked_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/admin/api/v1/contents/{}/publish",
                    blocked_draft.id
                ))
                .header(COOKIE, &eddie_cookie)
                .header(CSRF_HEADER_NAME, &eddie_login.csrf_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 11. Slug rename creates 301 Permanent Redirect from old slug to new slug.
    let rename_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/admin/api/v1/contents/{content_id}/rename-slug"))
                .header(COOKIE, &eddie_cookie)
                .header(CSRF_HEADER_NAME, &eddie_login.csrf_token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "new_slug": "renamed-post" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rename_resp.status(), StatusCode::OK);

    let redirect_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/posts/first-post")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(redirect_resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        redirect_resp.headers().get(LOCATION).unwrap(),
        "/posts/renamed-post"
    );

    // 12. Media upload accepts valid PNG, rejects disguised HTML, and serves with sandbox headers.
    let bad_upload = app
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

    let good_upload = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header("x-filename", "hero.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(minimal_png()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(good_upload.status(), StatusCode::CREATED);
    let media_json: Value =
        serde_json::from_str(&read_body_string(good_upload.into_body()).await).unwrap();
    let media_id = media_json["id"].as_str().unwrap();

    let serve_media = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/media/{media_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(serve_media.status(), StatusCode::OK);
    assert_eq!(
        serve_media.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(
        serve_media.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
        "default-src 'none'; sandbox"
    );

    // 13. Audit logs: forbidden for Editor, accessible to Admin.
    let editor_audit = app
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

    let (admin_cookie, _) = login(&app, "root_admin", pw).await;
    let admin_audit = app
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
    let audit_body = read_body_string(admin_audit.into_body()).await;
    assert!(audit_body.contains("content:publish"));
    assert!(audit_body.contains("media:upload"));
    assert!(!audit_body.contains(pw));

    // 14. Logout revokes session immediately.
    let logout_resp = app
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
    assert_eq!(logout_resp.status(), StatusCode::NO_CONTENT);

    let after_logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/contents")
                .header(COOKIE, &alice_cookie)
                .header(CSRF_HEADER_NAME, &alice_login.csrf_token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "kind": "post",
                        "slug": "after-logout",
                        "title": "No",
                        "body_md": "No"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rate_limiter_returns_429_when_quota_is_exceeded() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let mut state = CmsAppState::try_new(store, dir.path(), HookRegistry::new()).unwrap();
    state.rate_limiter = Arc::new(RateLimiter::new(2, 60));
    let app = build_router(state);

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
}
