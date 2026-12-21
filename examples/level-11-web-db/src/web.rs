//! درسا 11.1 و 11.1ب: خادم `Axum` بحالة مشتركة `Arc` ومستخرجات مقيّدة بالأنواع
//! (`Json`/`Path`/`State`) مع طبقات وسيط `tower` (`TimeoutLayer` و `ConcurrencyLimitLayer`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    error_handling::HandleErrorLayer,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    BoxError, Json, Router,
};
use serde::{Deserialize, Serialize};
use tower::{limit::ConcurrencyLimitLayer, timeout::TimeoutLayer, ServiceBuilder};

use crate::sqlite_store::{Item, SqliteStore};

/// حالة التطبيق المشتركة عبر `State<Arc<AppState>>`.
pub struct AppState {
    pub db: Mutex<SqliteStore>,
}

impl AppState {
    /// إنشاء حالة جديدة بقاعدة بيانات SQLite في الذاكرة.
    pub fn in_memory() -> Result<Arc<Self>, crate::sqlite_store::SqliteError> {
        Ok(Arc::new(Self {
            db: Mutex::new(SqliteStore::open_in_memory()?),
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

async fn create_item(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CreateItemRequest>,
) -> Result<(StatusCode, Json<Item>), StatusCode> {
    if payload.name.trim().is_empty() || payload.role.trim().is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let db = state
        .db
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let id = db
        .insert_item(&payload.name, &payload.role)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let item = db
        .get_by_id(id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok((StatusCode::CREATED, Json(item)))
}

async fn get_item(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<Item>, StatusCode> {
    let db = state
        .db
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let item = db
        .get_by_id(id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(item))
}

async fn handle_middleware_error(_err: BoxError) -> StatusCode {
    StatusCode::REQUEST_TIMEOUT
}

/// بناء موجّه `Axum` مع طبقات `tower` للحماية بسقف زمني وحدّ تزامن (`Backpressure`).
pub fn build_router(state: Arc<AppState>) -> Router {
    let middleware = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_middleware_error))
        .layer(TimeoutLayer::new(Duration::from_secs(5)))
        .layer(ConcurrencyLimitLayer::new(64));

    Router::new()
        .route("/health", get(health))
        .route("/items", post(create_item))
        .route("/items/:id", get(get_item))
        .with_state(state)
        .layer(middleware)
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
        let app = build_router(AppState::in_memory().unwrap());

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
        let state = AppState::in_memory().unwrap();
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
        let state = AppState::in_memory().unwrap();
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
        let count = state.db.lock().unwrap().count_items().unwrap();
        assert_eq!(count, 1);
    }
}
