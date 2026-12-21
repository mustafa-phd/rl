//! درسا 5.1 و 5.1ب: خادم `Axum` بحالة مشتركة `Arc` ومستخرجات مقيّدة بالأنواع
//! (`Json`/`Path`/`State`) مع سقف حجم الجسم (`DefaultBodyLimit`) وطبقات وسيط `tower`
//! (`LoadShedLayer` و `ConcurrencyLimitLayer` و `TimeoutLayer`).

use std::sync::Arc;
use std::time::Duration;

use axum::{
    error_handling::HandleErrorLayer,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    routing::{get, post},
    BoxError, Json, Router,
};
use serde::{Deserialize, Serialize};
use tower::{
    limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer, timeout::TimeoutLayer, ServiceBuilder,
};

use crate::libsql_store::{Item, LibsqlError, LibsqlStore};

/// حالة التطبيق المشتركة عبر `State<Arc<AppState>>`.
pub struct AppState {
    pub db: LibsqlStore,
}

impl AppState {
    /// إنشاء حالة جديدة بقاعدة بيانات `libsql` محلية في الذاكرة.
    pub async fn in_memory() -> Result<Arc<Self>, LibsqlError> {
        Ok(Arc::new(Self {
            db: LibsqlStore::open_in_memory().await?,
        }))
    }
}

/// حمولة إنشاء عنصر جديد (`POST /items`).
#[derive(Debug, Deserialize)]
pub struct CreateItemRequest {
    pub name: String,
    pub role: String,
}

/// استجابة فحص الجاهزية (`GET /health`).
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthResponse {
    pub status: String,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
    })
}

async fn readyz(State(state): State<Arc<AppState>>) -> Result<Json<HealthResponse>, StatusCode> {
    state
        .db
        .count_items()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(HealthResponse {
        status: "ok".to_string(),
    }))
}

async fn create_item(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CreateItemRequest>,
) -> Result<(StatusCode, Json<Item>), StatusCode> {
    if payload.name.trim().is_empty() || payload.role.trim().is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let id = state
        .db
        .insert_item(&payload.name, &payload.role)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let item = state
        .db
        .get_by_id(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok((StatusCode::CREATED, Json(item)))
}

async fn get_item(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<Item>, StatusCode> {
    let item = state
        .db
        .get_by_id(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(item))
}

async fn handle_middleware_error(err: BoxError) -> StatusCode {
    if err.is::<tower::load_shed::error::Overloaded>() {
        StatusCode::SERVICE_UNAVAILABLE
    } else if err.is::<tower::timeout::error::Elapsed>() {
        StatusCode::REQUEST_TIMEOUT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

/// تطبيق طبقات وسيط `tower` (معالجة الأخطاء، المهلة الزمنية، وحدّ التزامن) على موجّه `Axum`.
#[cfg(test)]
fn with_middleware(router: Router, timeout: Duration, max_concurrency: usize) -> Router {
    let middleware = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_middleware_error))
        .layer(TimeoutLayer::new(timeout))
        .layer(ConcurrencyLimitLayer::new(max_concurrency));

    router.with_state(()).layer(middleware)
}

/// تطبيق طبقات وسيط `tower` مع الرفض الفوري (`LoadShedLayer`) فوق حدّ التزامن والمهلة الزمنية.
fn with_load_shed_middleware(router: Router, timeout: Duration, max_concurrency: usize) -> Router {
    let middleware = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_middleware_error))
        .layer(LoadShedLayer::new())
        .layer(ConcurrencyLimitLayer::new(max_concurrency))
        .layer(TimeoutLayer::new(timeout));

    router.with_state(()).layer(middleware)
}

/// بناء موجّه `Axum` بسقف حجم الجسم (`DefaultBodyLimit`) وطبقات `tower` للرفض الفوري
/// (`LoadShedLayer`) وحدّ التزامن والمهلة الزمنية.
pub fn build_router(state: Arc<AppState>) -> Router {
    let router = Router::new()
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/readyz", get(readyz))
        .route("/items", post(create_item))
        .route("/items/:id", get(get_item))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state);

    with_load_shed_middleware(router, Duration::from_secs(5), 64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Request};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn health_endpoint_returns_ok_via_oneshot() {
        let app = build_router(AppState::in_memory().await.unwrap());

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body: HealthResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            HealthResponse {
                status: "ok".to_string()
            }
        );
    }

    #[tokio::test]
    async fn post_and_get_item_roundtrip_and_404() {
        let state = AppState::in_memory().await.unwrap();
        let app = build_router(state);

        let create_req = Request::builder()
            .method("POST")
            .uri("/items")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"name":"sara","role":"security"}"#))
            .unwrap();
        let create_resp = app.clone().oneshot(create_req).await.unwrap();
        assert_eq!(create_resp.status(), StatusCode::CREATED);

        let created_bytes = create_resp.into_body().collect().await.unwrap().to_bytes();
        let created: Item = serde_json::from_slice(&created_bytes).unwrap();
        assert_eq!(created.name, "sara");
        assert_eq!(created.role, "security");

        let get_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/items/{}", created.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let fetched_bytes = get_resp.into_body().collect().await.unwrap().to_bytes();
        let fetched: Item = serde_json::from_slice(&fetched_bytes).unwrap();
        assert_eq!(fetched, created);

        let missing_resp = app
            .oneshot(
                Request::builder()
                    .uri("/items/9999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn post_item_handles_sqli_payload_safely() {
        let state = AppState::in_memory().await.unwrap();
        let app = build_router(Arc::clone(&state));

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/items")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"name":"'; DROP TABLE items; --","role":"tester"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::CREATED);
        let count = state.db.count_items().await.unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn healthz_and_readyz_probes_return_ok() {
        let app = build_router(AppState::in_memory().await.unwrap());

        for path in ["/healthz", "/readyz"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK, "probe {path} should succeed");
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let body: HealthResponse = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                body,
                HealthResponse {
                    status: "ok".to_string()
                }
            );
        }
    }

    #[tokio::test]
    async fn post_item_rejects_empty_name_or_role_with_bad_request() {
        let state = AppState::in_memory().await.unwrap();
        let app = build_router(Arc::clone(&state));

        let invalid_payloads = [
            r#"{"name":"","role":"engineer"}"#,
            r#"{"name":"   ","role":"engineer"}"#,
            r#"{"name":"sara","role":""}"#,
            r#"{"name":"sara","role":"   "}"#,
        ];

        for payload in invalid_payloads {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/items")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(
                resp.status(),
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

        let resp = app
            .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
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

        let resp = svc
            .oneshot(Request::builder().uri("/fail").body(Body::empty()).unwrap())
            .await
            .unwrap();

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

        let app1 = app.clone();
        let req1 = tokio::spawn(async move {
            app1.oneshot(
                Request::builder()
                    .uri("/gated")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        });

        // انتظر حتى يدخل الطلب الأول ويحجز التصريح الوحيد.
        entered.notified().await;

        let app2 = app.clone();
        let req2 = tokio::spawn(async move {
            app2.oneshot(
                Request::builder()
                    .uri("/gated")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        });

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
        let state = AppState::in_memory().await.unwrap();
        let app = build_router(Arc::clone(&state));

        let oversized_name = "a".repeat(64 * 1024);
        let payload = format!(r#"{{"name":"{oversized_name}","role":"engineer"}}"#);
        assert!(payload.len() > 64 * 1024);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/items")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(state.db.count_items().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn load_shed_layer_returns_service_unavailable_when_saturated() {
        use tokio::sync::Notify;

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let router = Router::new().route(
            "/gated",
            get({
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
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
        );

        let app = with_load_shed_middleware(router, Duration::from_secs(5), 1);

        let app1 = app.clone();
        let req1 = tokio::spawn(async move {
            app1.oneshot(
                Request::builder()
                    .uri("/gated")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        });

        // انتظر حتى يدخل الطلب الأول ويحجز التصريح الوحيد.
        entered.notified().await;

        // الطلب الثاني يُرفَض فورًا بـ 503 دون انتظار تحرير الطلب الأول.
        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/gated")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);

        // أطلق الطلب الأول وتحقّق من نجاحه.
        release.notify_one();
        assert_eq!(req1.await.unwrap(), StatusCode::OK);
    }
}
