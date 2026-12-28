use super::*;
use axum::http::Uri;
use tower::Layer as _;

#[tokio::test]
async fn readyz_uses_select_1_and_enforces_dedicated_concurrency_bound() {
    let state = AppState::in_memory_for_tests().await.unwrap();
    state.db().insert_item("row-1", "alice").await.unwrap();
    state.db().insert_item("row-2", "bob").await.unwrap();

    let app = build_router(Arc::clone(&state));
    let before = state.db().query_count();
    let resp = send(&app, get_req("/readyz")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(state.db().query_count() - before, 1);

    // Dedicated probe concurrency bound rejects excess probes with 503 while /healthz stays 200 OK.
    let (readyz_router, entered, gate) = gated_route("/readyz");
    let slow_readyz = with_load_shed_middleware(readyz_router, Duration::from_secs(5), 1);
    let probes = Router::new()
        .route("/healthz", get(health))
        .merge(slow_readyz);

    let first = spawn_get_status(&probes, "/readyz", None);
    entered.notified().await;

    assert_eq!(
        send_status(&probes, get_req("/readyz")).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        send_status(&probes, get_req("/healthz")).await,
        StatusCode::OK
    );

    gate.notify_waiters();
    assert_eq!(first.await.unwrap(), StatusCode::OK);
}

#[tokio::test]
async fn real_system_clock_me_route_accepts_fresh_token_and_rejects_expired_or_tampered() {
    use crate::auth::{current_unix_timestamp, sign_jwt_hs256};

    let signing_key = Hs256Key::new([0x77; 32]);
    let state = Arc::new(AppState::new(
        LibsqlStore::open_in_memory().await.unwrap(),
        Hs256Key::new([0x77; 32]),
        "https://auth.realtime.test",
        "level-05-realtime",
        RevocationList::try_new().unwrap(),
    ));
    let app = build_router(Arc::clone(&state));
    let now = current_unix_timestamp();

    // 1. رمز مولَّد بساعة النظام الحقيقية -> 200 OK
    let fresh_claims = JwtClaims {
        sub: "realtime-alice".to_string(),
        iss: state.auth_issuer().to_string(),
        aud: Audience::Single(state.auth_audience().to_string()),
        jti: Some("jti-realtime-1".to_string()),
        iat: Some(now.saturating_sub(5)),
        exp: now.saturating_add(300),
        nbf: Some(now.saturating_sub(5)),
    };
    let fresh_token = sign_jwt_hs256(&signing_key, &fresh_claims).unwrap();
    let ok_resp = send(&app, get_bearer("/me", fresh_token.as_str())).await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let me_body: MeResponse = read_json(ok_resp).await;
    assert_eq!(me_body.sub, "realtime-alice");

    // 2. رمز منتهي الصلاحية مقارنةً بساعة النظام الحقيقية -> 401 Unauthorized
    let expired_claims = JwtClaims {
        jti: Some("jti-realtime-expired".to_string()),
        iat: Some(now.saturating_sub(600)),
        exp: now.saturating_sub(5),
        nbf: Some(now.saturating_sub(600)),
        ..fresh_claims
    };
    let expired_token = sign_jwt_hs256(&signing_key, &expired_claims).unwrap();
    assert_eq!(
        send(&app, get_bearer("/me", expired_token.as_str()))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. رمز تم التلاعب بحمولته -> 401 Unauthorized
    let mut parts = fresh_token.as_str().split('.');
    let header = parts.next().unwrap();
    let _payload = parts.next().unwrap();
    let sig = parts.next().unwrap();
    let forged_payload = token_primitives::base64url_encode(
        br#"{"sub":"admin","iss":"https://auth.realtime.test","aud":"level-05-realtime","jti":"jti-realtime-1","exp":9999999999}"#,
    );
    let tampered_token = format!("{header}.{forged_payload}.{sig}");
    assert_eq!(
        send(&app, get_bearer("/me", &tampered_token))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn server_wide_concurrency_limit_sheds_across_different_routes() {
    use tokio::sync::Notify;

    let entered_a = Arc::new(Notify::new());
    let release_a = Arc::new(Notify::new());

    let router = Router::new()
        .route(
            "/route-a",
            get({
                let entered = Arc::clone(&entered_a);
                let release = Arc::clone(&release_a);
                move || {
                    let entered = Arc::clone(&entered);
                    let release = Arc::clone(&release);
                    async move {
                        entered.notify_one();
                        release.notified().await;
                        StatusCode::OK
                    }
                }
            }),
        )
        .route("/route-b", get(|| async { StatusCode::OK }));

    let app = with_load_shed_middleware(router, Duration::from_secs(5), 1);

    // الطلب الأول على /route-a يحجز التصريح الوحيد على مستوى الخادم كاملًا.
    let req_a = spawn_get_status(&app, "/route-a", None);
    entered_a.notified().await;

    // الطلب الثاني على مسار مختلف تمامًا (/route-b) يجب أن يُرفَض بـ 503 Service Unavailable!
    let resp_b = send(&app, get_req("/route-b")).await;
    assert_eq!(resp_b.status(), StatusCode::SERVICE_UNAVAILABLE);

    // بعد تحرير /route-a ينجح الطلب الأول ويصبح /route-b متاحًا من جديد.
    release_a.notify_one();
    assert_eq!(req_a.await.unwrap(), StatusCode::OK);
    assert_eq!(
        send(&app, get_req("/route-b")).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn server_wide_concurrency_limit_serializes_across_different_routes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    let make_handler = |entered: Arc<Notify>,
                        release: Arc<Notify>,
                        in_flight: Arc<AtomicUsize>,
                        peak: Arc<AtomicUsize>| {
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
    };

    let router = Router::new()
        .route(
            "/route-a",
            get(make_handler(
                Arc::clone(&entered),
                Arc::clone(&release),
                Arc::clone(&in_flight),
                Arc::clone(&peak),
            )),
        )
        .route(
            "/route-b",
            get(make_handler(
                Arc::clone(&entered),
                Arc::clone(&release),
                Arc::clone(&in_flight),
                Arc::clone(&peak),
            )),
        );

    let app = with_middleware(router, Duration::from_secs(5), 1);

    let req_a = spawn_get_status(&app, "/route-a", None);
    entered.notified().await;

    let req_b = spawn_get_status(&app, "/route-b", None);
    tokio::task::yield_now().await;
    assert_eq!(in_flight.load(Ordering::SeqCst), 1);
    assert_eq!(peak.load(Ordering::SeqCst), 1);

    release.notify_one();
    entered.notified().await;
    release.notify_one();

    assert_eq!(req_a.await.unwrap(), StatusCode::OK);
    assert_eq!(req_b.await.unwrap(), StatusCode::OK);
    assert_eq!(peak.load(Ordering::SeqCst), 1);
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn prefix_layer_prepends_path_prefix_and_preserves_query_end_to_end() {
    let inner_router = Router::new().route(
        "/api/v1/hello",
        get(|uri: Uri| async move { format!("handled:{uri}") }),
    );

    // دون PrefixLayer: المسار غير المسبوق /hello يعيد 404 Not Found.
    let unprefixed = send(&inner_router, get_req("/hello")).await;
    assert_eq!(unprefixed.status(), StatusCode::NOT_FOUND);

    // مع PrefixLayer("/api/v1"): يُعاد توجيه /hello و /hello?lang=rust إلى /api/v1/hello.
    let layer = PrefixLayer::try_new("/api/v1/").unwrap();
    assert_eq!(layer.prefix(), "/api/v1");
    let mut prefixed_svc = ServiceBuilder::new().layer(layer).service(inner_router);

    let resp = tower::ServiceExt::<Request<Body>>::ready(&mut prefixed_svc)
        .await
        .unwrap()
        .call(get_req("/hello"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"handled:/api/v1/hello");

    let resp_with_query = prefixed_svc
        .oneshot(get_req("/hello?lang=rust"))
        .await
        .unwrap();
    assert_eq!(resp_with_query.status(), StatusCode::OK);
    let query_body = resp_with_query
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&query_body[..], b"handled:/api/v1/hello?lang=rust");
}

#[test]
fn prefix_layer_try_new_validates_and_normalizes_prefixes() {
    assert_eq!(PrefixLayer::try_new("").unwrap().prefix(), "");
    assert_eq!(PrefixLayer::try_new("/").unwrap().prefix(), "");
    assert_eq!(PrefixLayer::try_new("///").unwrap().prefix(), "");
    assert_eq!(PrefixLayer::try_new("/api/v1").unwrap().prefix(), "/api/v1");
    assert_eq!(
        PrefixLayer::try_new("/api/v1/").unwrap().prefix(),
        "/api/v1"
    );
    assert_eq!(PrefixLayer::try_new("api/v1").unwrap().prefix(), "/api/v1");
    assert_eq!(
        PrefixLayer::try_new("api/v1.2/").unwrap().prefix(),
        "/api/v1.2"
    );

    for invalid_byte_prefix in [
        " /api/v1",
        "/api/v1 ",
        "/api v1",
        "/api?debug=1",
        "/api#frag",
        "/api\r\nX-Injected: 1",
        "/api\x00v1",
        "/api\x7fv1",
        "/api\\v1",
    ] {
        assert_eq!(
            PrefixLayer::try_new(invalid_byte_prefix).unwrap_err(),
            PrefixError::InvalidByte,
            "prefix {invalid_byte_prefix:?} must be rejected as InvalidByte"
        );
    }

    for traversal_prefix in ["..", "/..", "/api/..", "/api/../admin", "../v1"] {
        assert_eq!(
            PrefixLayer::try_new(traversal_prefix).unwrap_err(),
            PrefixError::ParentDirSegment,
            "prefix {traversal_prefix:?} must be rejected as ParentDirSegment"
        );
    }
}

#[tokio::test]
async fn prefix_service_fails_closed_with_400_without_calling_inner_or_clobbering_uri() {
    use std::sync::atomic::AtomicUsize;

    let inner_calls = Arc::new(AtomicUsize::new(0));
    let inner = tower::service_fn({
        let inner_calls = Arc::clone(&inner_calls);
        move |_req: Request<Body>| {
            let inner_calls = Arc::clone(&inner_calls);
            async move {
                inner_calls.fetch_add(1, Ordering::SeqCst);
                Ok::<Response, Infallible>(Response::new(Body::from("inner-reached")))
            }
        }
    });

    let layer = PrefixLayer::try_new("/api/v1").unwrap();
    let mut svc = layer.layer(inner);

    // Authority-form URI (CONNECT example.com:443) has authority without scheme, so
    // attaching path_and_query fails Uri::from_parts(parts).
    let authority_uri = Uri::from_static("example.com:443");
    assert!(rewrite_uri_with_prefix(&authority_uri, "/api/v1").is_err());
    assert_eq!(authority_uri.to_string(), "example.com:443");

    let req = Request::builder()
        .method("CONNECT")
        .uri(authority_uri)
        .body(Body::empty())
        .unwrap();
    let resp = svc.ready().await.unwrap().call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        inner_calls.load(Ordering::SeqCst),
        0,
        "inner service must never be invoked when URI rewriting fails"
    );
}

#[tokio::test]
async fn timeout_outside_buffered_concurrency_limit_bounds_queue_wait_under_saturation() {
    use std::time::Instant;
    use tokio::sync::Notify;

    let entered = Arc::new(Notify::new());
    let router = Router::new().route(
        "/work",
        get({
            let entered = Arc::clone(&entered);
            move || {
                let entered = Arc::clone(&entered);
                async move {
                    entered.notify_one();
                    tokio::time::sleep(Duration::from_millis(450)).await;
                    StatusCode::OK
                }
            }
        }),
    );

    // TimeoutLayer(100ms) wraps BufferLayer -> ConcurrencyLimitLayer(1), so queue wait counts toward the 100ms deadline.
    let app = with_bounded_queue_middleware(router, Duration::from_millis(100), 1, 8);

    // First request saturates the single concurrency permit (and will itself time out at ~100ms,
    // while the inner handler stays in-flight for 450ms unless dropped; either way, a second
    // request arriving while the permit is held must fail promptly with 408 rather than succeeding after 450ms).
    let first = spawn_get_status(&app, "/work", None);
    entered.notified().await;

    let started = Instant::now();
    let second_status = send_status(&app, get_req("/work")).await;
    let elapsed = started.elapsed();

    assert_eq!(second_status, StatusCode::REQUEST_TIMEOUT);
    assert!(
        elapsed < Duration::from_millis(350),
        "queued request must time out promptly near 100ms instead of waiting 450ms+; elapsed={elapsed:?}"
    );
    assert_eq!(first.await.unwrap(), StatusCode::REQUEST_TIMEOUT);
}

#[tokio::test]
async fn timeout_directly_outside_unbuffered_concurrency_limit_does_not_time_out_during_poll_ready()
{
    use std::time::Instant;
    use tokio::sync::Notify;
    use tower::{
        Service, ServiceBuilder, ServiceExt, limit::ConcurrencyLimitLayer, timeout::TimeoutLayer,
    };

    let router = Router::new().route("/fast", get(|| async { StatusCode::OK }));
    let mut svc1 = ServiceBuilder::new()
        .layer(TimeoutLayer::new(Duration::from_millis(60)))
        .layer(ConcurrencyLimitLayer::new(1))
        .service(router);
    let mut svc2 = svc1.clone();

    // Acquire and hold the sole ConcurrencyLimit permit via poll_ready without calling `call` yet,
    // so TimeoutLayer's sleep timer has not started on either handle.
    let acquired = Arc::new(Notify::new());
    let acquired_for_first = Arc::clone(&acquired);
    let releaser = tokio::spawn(async move {
        let first_ready = ServiceExt::<Request<Body>>::ready(&mut svc1).await.unwrap();
        acquired_for_first.notify_one();
        tokio::time::sleep(Duration::from_millis(180)).await;
        first_ready.call(get_req("/fast")).await.unwrap()
    });
    acquired.notified().await;

    // Without BufferLayer, Timeout::poll_ready delegates to ConcurrencyLimit::poll_ready with NO timer,
    // so svc2 waits > 60ms (until ~180ms) without timing out and then succeeds.
    let started = Instant::now();
    let second_ready = ServiceExt::<Request<Body>>::ready(&mut svc2)
        .await
        .expect("unbuffered Timeout::poll_ready must not time out while waiting for a permit");
    let wait_elapsed = started.elapsed();

    assert!(
        wait_elapsed >= Duration::from_millis(120),
        "expected poll_ready wait to exceed 60ms timeout without timing out; elapsed={wait_elapsed:?}"
    );
    let second_resp = second_ready.call(get_req("/fast")).await.unwrap();
    assert_eq!(second_resp.status(), StatusCode::OK);
    assert_eq!(releaser.await.unwrap().status(), StatusCode::OK);
}
