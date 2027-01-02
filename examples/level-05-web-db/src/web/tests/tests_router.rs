use super::*;

#[tokio::test]
async fn health_endpoint_returns_ok_via_oneshot() {
    let app = build_router(AppState::in_memory_for_tests().await.unwrap());

    let resp = send(&app, get_req("/health")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = read_json(resp).await;
    assert_eq!(body, serde_json::json!({ "status": "ok" }));
}

#[tokio::test]
async fn post_and_get_item_roundtrip_and_404() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    let token = signed_bearer_for(&state, "svc-security-writer", "jti-item-create-1");
    let app = build_router(Arc::clone(&state));

    let queries_before_create = state.db().query_count();
    let create_resp = send(
        &app,
        post_json_bearer("/items", &token, r#"{"name":"sara"}"#),
    )
    .await;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    // استعلام INSERT ... RETURNING واحد فقط دون رحلة get_by_id إضافية
    assert_eq!(state.db().query_count() - queries_before_create, 1);

    let created: Item = read_json(create_resp).await;
    assert_eq!(created.name, "sara");
    assert_eq!(created.role, "svc-security-writer");

    let get_resp = send(&app, get_bearer(&format!("/items/{}", created.id), &token)).await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let fetched: Item = read_json(get_resp).await;
    assert_eq!(fetched, created);

    let missing_resp = send(&app, get_bearer("/items/9999", &token)).await;
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn post_item_requires_authenticated_user_and_rejects_missing_or_invalid_tokens() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    let app = build_router(Arc::clone(&state));
    let body = r#"{"name":"unauth-item"}"#;

    // 1. غياب ترويسة المصادقة -> 401 Unauthorized
    assert_eq!(
        send_status(&app, post_json_req("/items", body)).await,
        StatusCode::UNAUTHORIZED
    );

    // 2-5. رمز فاسد، منتهي الصلاحية، مُلغى، أو بـ sub فارغ -> 401 Unauthorized
    let expired_token = expired_bearer_for(&state, "expired-actor", "jti-post-expired");
    let revoked_claims = state_claims(&state, "revoked-actor", "jti-post-revoked");
    let revoked_token = sign_claims(&state, &revoked_claims);
    state
        .revocations()
        .revoke_until("jti-post-revoked", revoked_claims.exp)
        .unwrap();
    let blank_sub_token = signed_bearer_for(&state, "   ", "jti-post-blank-sub");

    for bad_auth in [
        "Basic dXNlcjpwYXNz".to_string(),
        "Bearer ".to_string(),
        "Bearer not-a-jwt".to_string(),
        format!("Bearer {expired_token}"),
        format!("Bearer {revoked_token}"),
        format!("Bearer {blank_sub_token}"),
    ] {
        assert_eq!(
            send_status(&app, post_json_with_auth("/items", bad_auth, body)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    assert_eq!(state.db.count_items().await.unwrap(), 0);
}

#[tokio::test]
async fn post_item_handles_sqli_payload_safely() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    let token = signed_bearer_for(&state, "tester-sub", "jti-sqli-1");
    let app = build_router(Arc::clone(&state));

    let resp = send(
        &app,
        post_json_bearer("/items", &token, r#"{"name":"'; DROP TABLE items; --"}"#),
    )
    .await;

    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: Item = read_json(resp).await;
    assert_eq!(created.role, "tester-sub");
    let count = state.db.count_items().await.unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn healthz_and_readyz_probes_return_ok() {
    let app = build_router(AppState::in_memory_for_tests().await.unwrap());

    for path in ["/healthz", "/readyz"] {
        let resp = send(&app, get_req(path)).await;
        assert_eq!(resp.status(), StatusCode::OK, "probe {path} should succeed");
        let body: serde_json::Value = read_json(resp).await;
        assert_eq!(body, serde_json::json!({ "status": "ok" }));
    }
}

#[tokio::test]
async fn post_item_rejects_empty_name_with_bad_request() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    let token = signed_bearer_for(&state, "engineer-sub", "jti-empty-name");
    let app = build_router(Arc::clone(&state));

    for payload in [r#"{"name":""}"#, r#"{"name":"   "}"#] {
        assert_eq!(
            send_status(&app, post_json_bearer("/items", &token, payload)).await,
            StatusCode::BAD_REQUEST,
            "payload {payload} should be rejected"
        );
    }

    assert_eq!(state.db.count_items().await.unwrap(), 0);
}

#[tokio::test]
async fn timeout_layer_returns_request_timeout() {
    let app = with_middleware(
        Router::new().route("/slow", get(std::future::pending::<StatusCode>)),
        Duration::from_millis(20),
        4,
    );

    assert_eq!(
        send_status(&app, get_req("/slow")).await,
        StatusCode::REQUEST_TIMEOUT
    );
}

#[tokio::test]
async fn non_timeout_middleware_error_returns_internal_server_error() {
    let svc = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_middleware_error))
        .service(tower::service_fn(|_req: Request<Body>| async {
            Err::<axum::response::Response, BoxError>(
                std::io::Error::other("unexpected middleware failure").into(),
            )
        }));

    let resp = svc.oneshot(get_req("/fail")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn concurrency_limit_layer_enforces_backpressure() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    let router = Router::new().route(
        "/gated",
        get({
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            let in_flight = Arc::clone(&in_flight);
            let peak = Arc::clone(&peak);
            move || {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                let in_flight = Arc::clone(&in_flight);
                let peak = Arc::clone(&peak);
                async move {
                    let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(current, Ordering::SeqCst);
                    entered.notify_one();
                    release.notified().await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }
        }),
    );

    let app = with_middleware(router, Duration::from_secs(5), 1);

    let req1 = spawn_get_status(&app, "/gated", None);

    // انتظر حتى يدخل الطلب الأول ويحجز التصريح الوحيد.
    entered.notified().await;

    let req2 = spawn_get_status(&app, "/gated", None);

    // اسمح لجدولة المهام بتمرير الطلب الثاني للتحقق من توقّفه عند حدّ التزامن.
    tokio::task::yield_now().await;
    assert_eq!(in_flight.load(Ordering::SeqCst), 1);
    assert_eq!(peak.load(Ordering::SeqCst), 1);

    // أطلق الطلب الأول فيدخل الثاني ثم أطلق الثاني.
    release.notify_one();
    entered.notified().await;
    release.notify_one();

    assert_eq!(req1.await.unwrap(), StatusCode::OK);
    assert_eq!(req2.await.unwrap(), StatusCode::OK);
    assert_eq!(peak.load(Ordering::SeqCst), 1);
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn post_item_rejects_body_over_64kib_with_payload_too_large() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    let token = signed_bearer_for(&state, "engineer-sub", "jti-oversized");
    let app = build_router(Arc::clone(&state));

    let oversized_name = "a".repeat(64 * 1024);
    let payload = format!(r#"{{"name":"{oversized_name}"}}"#);
    assert!(payload.len() > 64 * 1024);

    assert_eq!(
        send_status(&app, post_json_bearer("/items", &token, payload)).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(state.db.count_items().await.unwrap(), 0);
}

#[tokio::test]
async fn load_shed_layer_returns_service_unavailable_when_saturated() {
    let (router, entered, release) = gated_route("/gated");
    let app = with_load_shed_middleware(router, Duration::from_secs(5), 1);

    let req1 = spawn_get_status(&app, "/gated", None);

    // انتظر حتى يدخل الطلب الأول ويحجز التصريح الوحيد.
    entered.notified().await;

    // الطلب الثاني يُرفَض فورًا بـ 503 دون انتظار تحرير الطلب الأول.
    assert_eq!(
        send_status(&app, get_req("/gated")).await,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // أطلق الطلب الأول وتحقّق من نجاحه.
    release.notify_one();
    assert_eq!(req1.await.unwrap(), StatusCode::OK);
}

#[tokio::test]
async fn protected_me_route_accepts_valid_bearer_and_rejects_unauthorized_tokens() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    let app = build_router(Arc::clone(&state));

    let valid_claims = JwtClaims {
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
        ..state_claims(&state, "alice-42", "jti-session-1")
    };
    let valid_token = sign_claims(&state, &valid_claims);

    // 1. رمز صالح -> 200 OK
    let ok_resp = send(&app, get_bearer("/me", &valid_token)).await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let body: MeResponse = read_json(ok_resp).await;
    assert_eq!(body.sub, "alice-42");
    assert_eq!(body.iss, state.auth_issuer());
    assert_eq!(body.aud, state.auth_audience());
    assert_eq!(body.jti, "jti-session-1");

    // 2. غياب الترويسة -> 401 Unauthorized
    assert_eq!(
        send_status(&app, get_req("/me")).await,
        StatusCode::UNAUTHORIZED
    );

    // 3-5. مخطط غير Bearer أو alg: none أو رمز منتهي أو jti فارغ -> 401 Unauthorized
    let none_header = token_primitives::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload_b64 =
        token_primitives::base64url_encode(&serde_json::to_vec(&valid_claims).unwrap());
    let alg_none_token = format!("{none_header}.{payload_b64}.sig");
    let expired_token = expired_bearer_for(&state, "alice-42", "jti-expired");
    let empty_jti_claims = JwtClaims {
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
        ..state_claims(&state, "alice-42", "")
    };
    let empty_jti_token = sign_claims(&state, &empty_jti_claims);

    for bad_auth in [
        format!("Basic {valid_token}"),
        "Bearer ".to_string(),
        "Bearer not-a-jwt".to_string(),
        format!("Bearer {alg_none_token}"),
        format!("Bearer {expired_token}"),
        format!("Bearer {empty_jti_token}"),
    ] {
        assert_eq!(
            send_status(&app, get_with_auth("/me", bad_auth)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    // 6. رمز ملغى عبر jti -> 401 Unauthorized
    state
        .revocations()
        .revoke_until("jti-session-1", valid_claims.exp)
        .unwrap();
    assert_eq!(
        send_status(&app, get_bearer("/me", &valid_token)).await,
        StatusCode::UNAUTHORIZED
    );
}
