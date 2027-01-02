//! أدوات مساعدة مشتركة لاختبار موجّهات `Axum` داخل الذاكرة دون فتح منافذ شبكة حقيقية.
//!
//! تُفعَّل هذه الوحدة فقط عبر الميزة الاختيارية `axum` في `rl-test-utils`، مع الحفاظ على
//! `#![no_std]` و`#![forbid(unsafe_code)]` عند البناء بالإعدادات الافتراضية.

use std::string::String;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, header};
use axum::response::Response;
use http_body_util::BodyExt;
use serde::Serialize;
use tower::ServiceExt;

/// يقرأ كامل متن استجابة `Axum` كنص UTF-8.
#[expect(
    clippy::expect_used,
    reason = "in-memory Axum test helper intentionally panics on invalid test response"
)]
pub async fn response_text(resp: Response) -> String {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect axum response body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("axum response body must be valid UTF-8")
}

/// يُرسل طلبًا جاهزًا إلى نسخة مستنسخة من `app` عبر `tower::ServiceExt::oneshot`.
pub async fn oneshot_request(app: &Router, req: Request<Body>) -> Response {
    let Ok(resp) = app.clone().oneshot(req).await;
    resp
}

/// يُرسل طلب `GET` بسيطًا بلا متن إلى المسار `uri` على `app`.
#[expect(
    clippy::expect_used,
    reason = "in-memory Axum test helper intentionally panics on invalid test request"
)]
pub async fn oneshot_get(app: &Router, uri: &str) -> Response {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .expect("build GET request");
    oneshot_request(app, req).await
}

/// يُرسل طلب `method` إلى `uri` مع حمولة `JSON` مسلسَلة من `payload` وترويسة `application/json`.
#[expect(
    clippy::expect_used,
    reason = "in-memory Axum test helper intentionally panics on invalid test JSON/request"
)]
pub async fn oneshot_json<T: Serialize + ?Sized>(
    app: &Router,
    method: Method,
    uri: &str,
    payload: &T,
) -> Response {
    let body = serde_json::to_vec(payload).expect("serialize JSON request payload");
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("build JSON request");
    oneshot_request(app, req).await
}

/// يُرسل طلب `method` إلى `uri` مع نص `JSON` خام (مفيد لاختبار الحمولات الفاسدة أو الحقول الزائدة).
#[expect(
    clippy::expect_used,
    reason = "in-memory Axum test helper intentionally panics on invalid test request"
)]
pub async fn oneshot_json_raw(
    app: &Router,
    method: Method,
    uri: &str,
    raw_json: impl Into<Body>,
) -> Response {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(raw_json.into())
        .expect("build raw JSON request");
    oneshot_request(app, req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Json;
    use axum::http::StatusCode;
    use axum::routing::{get, post};

    #[tokio::test]
    async fn oneshot_get_and_json_helpers_roundtrip() {
        let app =
            Router::new()
                .route("/ping", get(|| async { "pong" }))
                .route(
                    "/echo",
                    post(|Json(v): Json<serde_json::Value>| async move {
                        (StatusCode::CREATED, Json(v))
                    }),
                );

        let ping = oneshot_get(&app, "/ping").await;
        assert_eq!(ping.status(), StatusCode::OK);
        assert_eq!(response_text(ping).await, "pong");

        let echo = oneshot_json(
            &app,
            Method::POST,
            "/echo",
            &serde_json::json!({"ok": true}),
        )
        .await;
        assert_eq!(echo.status(), StatusCode::CREATED);
        assert_eq!(response_text(echo).await, r#"{"ok":true}"#);

        let raw = oneshot_json_raw(&app, Method::POST, "/echo", r#"{"raw":1}"#).await;
        assert_eq!(raw.status(), StatusCode::CREATED);
        assert_eq!(response_text(raw).await, r#"{"raw":1}"#);
    }
}
