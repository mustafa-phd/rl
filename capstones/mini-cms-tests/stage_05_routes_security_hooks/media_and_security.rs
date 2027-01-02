use super::*;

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
        .create_draft(
            ContentKind::Post,
            Slug::try_new("race-post").unwrap(),
            "eddie",
            "V1",
            "Body V1",
        )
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
    assert!(limiter.len().unwrap() <= limiter.max_entries());

    // IdempotencyStore capacity overflow evicts soonest instead of wiping active keys.
    let idem = new_cms_idempotency_store(4).unwrap();
    for i in 0..5u8 {
        let digest = [i; 32];
        let IdempotencyDecision::Proceed(lease) =
            reserve_cms_idempotency(&idem, "actor-1", "scope", &format!("k-{i}"), digest).unwrap()
        else {
            panic!("expected fresh idempotency lease");
        };
        lease
            .complete(
                CachedIdempotentResponse {
                    status_code: 201,
                    body_json: Bytes::from_static(b"{}"),
                    etag: None,
                },
                &ttl_store::SystemClock,
            )
            .unwrap();
    }
    assert_eq!(idem.len().unwrap(), 4);
    assert!(matches!(
        reserve_cms_idempotency(&idem, "actor-1", "scope", "k-4", [4u8; 32]).unwrap(),
        IdempotencyDecision::Replay(_)
    ));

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

async fn get_public_status_over_tcp(
    server_addr: std::net::SocketAddr,
    client_ip: std::net::Ipv4Addr,
    path: &str,
    spoofed_xff: Option<&str>,
) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpSocket;

    let socket = TcpSocket::new_v4().unwrap();
    socket
        .bind(std::net::SocketAddr::new(
            std::net::IpAddr::V4(client_ip),
            0,
        ))
        .unwrap();
    let mut stream = socket.connect(server_addr).await.unwrap();
    let xff = spoofed_xff.map_or_else(String::new, |v| format!("X-Forwarded-For: {v}\r\n"));
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: {server_addr}\r\n{xff}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let line = std::str::from_utf8(response.split(|&b| b == b'\n').next().unwrap()).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[tokio::test]
async fn tcp_connect_info_isolates_public_html_and_json_rate_limits_per_ip() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use axum::ServiceExt as AxumServiceExt;
    use axum::extract::ConnectInfo;
    use tokio::net::TcpListener;

    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    let author = store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();
    let (content, _) = store
        .create_draft(
            ContentKind::Post,
            Slug::try_new("rate-limit-post").unwrap(),
            "Rate Limit Post",
            "Hello",
            author.id(),
        )
        .await
        .unwrap();
    store
        .publish_content(content.id(), None, content.version())
        .await
        .unwrap();

    let limiter = Arc::new(RateLimiter::try_new(2, 60, 64).unwrap());
    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new())
        .unwrap()
        .with_rate_limiter(limiter);
    let router = build_router(state.clone());

    let app = AxumServiceExt::<axum::extract::Request>::into_make_service_with_connect_info::<
        SocketAddr,
    >(build_service(state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    let (ip_a, ip_b) = (Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(127, 0, 0, 2));
    for path in [
        "/posts",
        "/posts/rate-limit-post",
        "/api/v1/contents",
        "/api/v1/contents/rate-limit-post",
    ] {
        assert_eq!(
            get_public_status_over_tcp(addr, ip_a, path, None).await,
            200
        );
        assert_eq!(
            get_public_status_over_tcp(addr, ip_a, path, None).await,
            200
        );
        // Spoofed X-Forwarded-For must not bypass IP A's exhausted quota.
        assert_eq!(
            get_public_status_over_tcp(addr, ip_a, path, Some("198.51.100.99")).await,
            429,
            "IP A must stay rate-limited on {path} despite spoofed X-Forwarded-For"
        );
        // IP B has an independent per-IP bucket and still succeeds.
        assert_eq!(
            get_public_status_over_tcp(addr, ip_b, path, None).await,
            200,
            "exhausting {path} from IP A must not block IP B"
        );
    }

    // IPv4-mapped IPv6 (::ffff:127.0.0.1) must share IPv4 127.0.0.1's already-exhausted bucket.
    let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001);
    let mut mapped_req = Request::builder()
        .uri("/api/v1/contents")
        .body(Body::empty())
        .unwrap();
    mapped_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(IpAddr::V6(mapped), 44444)));
    let mapped_resp = router.oneshot(mapped_req).await.unwrap();
    assert_eq!(mapped_resp.status(), StatusCode::TOO_MANY_REQUESTS);

    let _ = shutdown_tx.send(());
    server.await.unwrap();
}
