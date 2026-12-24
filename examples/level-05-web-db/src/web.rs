//! درسا 5.1 و 5.1ب: خادم `Axum` بحالة مشتركة `Arc` ومستخرجات مقيّدة بالأنواع
//! (`Json`/`Path`/`State`) مع سقف حجم الجسم (`DefaultBodyLimit`) وطبقات وسيط `tower`
//! (`LoadShedLayer` و `ConcurrencyLimitLayer` و `TimeoutLayer`).

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    BoxError, Json, Router,
    error_handling::HandleErrorLayer,
    extract::{DefaultBodyLimit, FromRequestParts, Path, State},
    http::{StatusCode, header, request::Parts},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tower::{
    ServiceBuilder, limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer, timeout::TimeoutLayer,
};

use crate::auth::{
    DEFAULT_JWT_MAX_TOKEN_AGE_SECS, Hs256Key, JwtClaims, JwtValidationPolicy, RevocationList,
    verify_jwt_hs256_with_revocation,
};
#[cfg(test)]
use crate::libsql_store::LibsqlError;
use crate::libsql_store::{Item, LibsqlStore};

/// الوقت الافتراضي الحتمي لساعة التحقق في الاختبارات المحلية.
pub const DEFAULT_AUTH_NOW_UNIX: u64 = 1_700_000_100;

/// مصدر الوقت الداخلي للتحقق من صلاحية الرموز (`exp`/`nbf`).
enum AuthClock {
    /// ساعة النظام الحقيقية (`SystemTime::now()`) لبيئات الإنتاج.
    System,
    /// ساعة حتمية قابلة للضبط في الاختبارات عبر [`AppState::with_fixed_clock`].
    Fixed(AtomicU64),
}

/// يحوّل طابع [`SystemTime`] إلى ثوانٍ منذ `UNIX_EPOCH` بفشل مغلق (`u64::MAX`)
/// إذا كانت ساعة المضيف تسبق عام 1970 حتى تُرفَض الرموز المنتهية بدل قبولها عند `0`.
fn system_time_to_unix_fail_closed(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(u64::MAX)
}

/// حالة التطبيق المشتركة عبر `State<Arc<AppState>>`.
pub struct AppState {
    pub db: LibsqlStore,
    pub auth_key: Hs256Key,
    pub auth_issuer: String,
    pub auth_audience: String,
    pub revocations: RevocationList,
    clock: AuthClock,
}

impl AppState {
    /// إنشاء حالة تطبيق إنتاجية بساعة نظام حقيقية (`SystemTime::now()`).
    pub fn new(
        db: LibsqlStore,
        auth_key: Hs256Key,
        auth_issuer: impl Into<String>,
        auth_audience: impl Into<String>,
        revocations: RevocationList,
    ) -> Self {
        Self {
            db,
            auth_key,
            auth_issuer: auth_issuer.into(),
            auth_audience: auth_audience.into(),
            revocations,
            clock: AuthClock::System,
        }
    }

    /// إنشاء حالة تطبيق بساعة حتمية ثابتة (`now_unix`) للاختبارات القابلة لإعادة الإنتاج.
    pub fn with_fixed_clock(
        db: LibsqlStore,
        auth_key: Hs256Key,
        auth_issuer: impl Into<String>,
        auth_audience: impl Into<String>,
        revocations: RevocationList,
        now_unix: u64,
    ) -> Self {
        Self {
            db,
            auth_key,
            auth_issuer: auth_issuer.into(),
            auth_audience: auth_audience.into(),
            revocations,
            clock: AuthClock::Fixed(AtomicU64::new(now_unix)),
        }
    }

    /// إنشاء حالة اختبارية فقط بقاعدة بيانات `libsql` محلية في الذاكرة ومفتاح حتمي
    /// (`[0x5A; 32]`) محصور داخل `#[cfg(test)]` حتى لا يُستخدم أبدًا في الإنتاج.
    #[cfg(test)]
    pub async fn in_memory_for_tests() -> Result<Arc<Self>, LibsqlError> {
        Ok(Arc::new(Self::with_fixed_clock(
            LibsqlStore::open_in_memory().await?,
            Hs256Key::new([0x5A; 32]),
            "https://auth.example.test",
            "level-05-api",
            RevocationList::try_new().unwrap(),
            DEFAULT_AUTH_NOW_UNIX,
        )))
    }

    /// يعيد الوقت الحالي المعتمد للتحقق من صلاحية الرموز (`exp`/`nbf`).
    pub fn now_unix(&self) -> u64 {
        match &self.clock {
            AuthClock::System => system_time_to_unix_fail_closed(SystemTime::now()),
            AuthClock::Fixed(clock) => clock.load(Ordering::Relaxed),
        }
    }

    /// يضبط ساعة التحقق الحتمية عند استخدام [`AppState::with_fixed_clock`] فقط،
    /// ولا يعدّل حالة الساعة الإنتاجية (`SystemTime`).
    pub fn set_now_unix(&self, now_unix: u64) {
        if let AuthClock::Fixed(clock) = &self.clock {
            clock.store(now_unix, Ordering::Relaxed);
        }
    }
}

/// حمولة إنشاء عنصر جديد (`POST /items`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateItemRequest {
    pub name: String,
    pub role: String,
}

/// استجابة فحص الجاهزية (`GET /health`).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct HealthResponse {
    pub status: &'static str,
}

/// استجابة المسار المحمي (`GET /me`) بعد نجاح مستخرج الرمز الحامل (`Bearer`).
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeResponse {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub jti: String,
}

/// مستخرج `Axum` عبر `FromRequestParts` يتحقق من ترويسة `Authorization: Bearer <jwt>`
/// ويفرض تثبيت `HS256` وصلاحية `iss`/`aud`/`exp`/`nbf` وعدم وجود `jti` في قائمة الإلغاء.
///
/// الحقل الداخلي خاص لمنع تزوير [`AuthenticatedUser`] من خارج وحدة `web` وتجاوز
/// [`FromRequestParts`]:
///
/// ```compile_fail,E0451
/// use level_05_web_db::auth::{Audience, JwtClaims};
/// use level_05_web_db::web::AuthenticatedUser;
///
/// let forged_claims = JwtClaims {
///     sub: String::from("admin"),
///     iss: String::from("https://issuer.example"),
///     aud: Audience::Single(String::from("api")),
///     jti: Some(String::from("jti-forged")),
///     iat: Some(1_700_000_000),
///     exp: 1_700_000_600,
///     nbf: Some(1_700_000_000),
/// };
/// // ❌ خطأ ترجمة E0451: الحقل الداخلي `0` خاص فلا يمكن بناء AuthenticatedUser مباشرةً
/// let _forged = AuthenticatedUser { 0: forged_claims };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser(JwtClaims);

impl AuthenticatedUser {
    /// يعيد مرجعًا للقراءة فقط إلى ادعاءات الرمز الموثَّق (`JwtClaims`).
    pub fn claims(&self) -> &JwtClaims {
        &self.0
    }

    /// يستهلك المستخرج ويعيد ملكية ادعاءات الرمز الموثَّق (`JwtClaims`).
    pub fn into_claims(self) -> JwtClaims {
        self.0
    }
}

/// يستخرج رمز `Bearer` من ترويسة `Authorization` بمطابقة غير حساسة لحالة الأحرف
/// لمخطط المصادقة (`Bearer`/`bearer`/`BEARER`) وفق RFC 9110 §11.1.
fn extract_bearer_token(auth_header: &str) -> Option<&str> {
    let (scheme, token) = auth_header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return None;
    }
    Some(token)
}

impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;

        let token = extract_bearer_token(auth_header).ok_or(StatusCode::UNAUTHORIZED)?;

        let policy = JwtValidationPolicy::strict(
            &state.auth_issuer,
            &state.auth_audience,
            Some("JWT"),
            state.now_unix(),
            0,
            Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
        );

        let claims =
            verify_jwt_hs256_with_revocation(token, &state.auth_key, &policy, &state.revocations)
                .map_err(|_| StatusCode::UNAUTHORIZED)?;

        Ok(Self(claims))
    }
}

async fn me(user: AuthenticatedUser) -> Json<MeResponse> {
    let claims = user.into_claims();
    Json(MeResponse {
        sub: claims.sub,
        iss: claims.iss,
        aud: claims.aud.as_display_string(),
        jti: claims.jti.unwrap_or_default(),
    })
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn readyz(State(state): State<Arc<AppState>>) -> Result<Json<HealthResponse>, StatusCode> {
    state
        .db
        .count_items()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(HealthResponse { status: "ok" }))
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

/// يبني موجّه فحوصات الحياة والجاهزية (`/health`، `/healthz`، `/readyz`) المعزول عن
/// `LoadShedLayer` و `ConcurrencyLimitLayer` لمنع عواصف `CrashLoopBackOff` تحت التشبع.
fn build_probes_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/readyz", get(readyz))
        .with_state(state)
}

/// يدمج موجّه الفحوصات المعزول مع موجّه مسارات العمل المحمي بطبقات الرفض الفوري وحدّ التزامن والمهلة.
fn assemble_router(
    probes: Router,
    business: Router,
    timeout: Duration,
    max_concurrency: usize,
) -> Router {
    probes.merge(with_load_shed_middleware(
        business,
        timeout,
        max_concurrency,
    ))
}

/// بناء موجّه `Axum` يعزل فحوصات `/health` و`/healthz` و`/readyz` خارج `LoadShedLayer`
/// و`ConcurrencyLimitLayer`، ويطبّق سقف حجم الجسم (`DefaultBodyLimit`) وطبقات الحماية
/// (`LoadShedLayer` + `ConcurrencyLimitLayer` + `TimeoutLayer`) على مسارات العمل فقط.
pub fn build_router(state: Arc<AppState>) -> Router {
    let probes = build_probes_router(Arc::clone(&state));
    let business = Router::new()
        .route("/me", get(me))
        .route("/items", post(create_item))
        .route("/items/{id}", get(get_item))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state);

    assemble_router(probes, business, Duration::from_secs(5), 64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Audience;
    use axum::body::Body;
    use axum::http::{Request, header};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn health_endpoint_returns_ok_via_oneshot() {
        let app = build_router(AppState::in_memory_for_tests().await.unwrap());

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
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body, serde_json::json!({ "status": "ok" }));
    }

    #[tokio::test]
    async fn post_and_get_item_roundtrip_and_404() {
        let state = AppState::in_memory_for_tests().await.unwrap();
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
        let state = AppState::in_memory_for_tests().await.unwrap();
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
        let app = build_router(AppState::in_memory_for_tests().await.unwrap());

        for path in ["/healthz", "/readyz"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK, "probe {path} should succeed");
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body, serde_json::json!({ "status": "ok" }));
        }
    }

    #[tokio::test]
    async fn post_item_rejects_empty_name_or_role_with_bad_request() {
        let state = AppState::in_memory_for_tests().await.unwrap();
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
        let state = AppState::in_memory_for_tests().await.unwrap();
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

    #[tokio::test]
    async fn protected_me_route_accepts_valid_bearer_and_rejects_unauthorized_tokens() {
        use crate::auth::sign_jwt_hs256;

        let state = AppState::in_memory_for_tests().await.unwrap();
        let app = build_router(Arc::clone(&state));

        let valid_claims = JwtClaims {
            sub: "alice-42".to_string(),
            iss: state.auth_issuer.clone(),
            aud: Audience::Single(state.auth_audience.clone()),
            jti: Some("jti-session-1".to_string()),
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            exp: DEFAULT_AUTH_NOW_UNIX + 300,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
        };
        let valid_token = sign_jwt_hs256(&state.auth_key, &valid_claims).unwrap();

        // 1. رمز صالح -> 200 OK
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", valid_token.as_str()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let bytes = ok_resp.into_body().collect().await.unwrap().to_bytes();
        let body: MeResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            MeResponse {
                sub: "alice-42".to_string(),
                iss: state.auth_issuer.clone(),
                aud: state.auth_audience.clone(),
                jti: "jti-session-1".to_string(),
            }
        );

        // 2. غياب الترويسة -> 401 Unauthorized
        let missing_resp = app
            .clone()
            .oneshot(Request::builder().uri("/me").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(missing_resp.status(), StatusCode::UNAUTHORIZED);

        // 3. مخطط مصادقة غير Bearer أو توقيع فاسد أو alg: none -> 401 Unauthorized
        let none_header = token_primitives::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload_b64 =
            token_primitives::base64url_encode(&serde_json::to_vec(&valid_claims).unwrap());
        let alg_none_token = format!("{none_header}.{payload_b64}.sig");

        for bad_auth in [
            format!("Basic {}", valid_token.as_str()),
            "Bearer ".to_string(),
            "Bearer not-a-jwt".to_string(),
            format!("Bearer {alg_none_token}"),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/me")
                        .header(header::AUTHORIZATION, bad_auth)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }

        // 4. رمز منتهي الصلاحية -> 401 Unauthorized
        let expired_claims = JwtClaims {
            jti: Some("jti-expired".to_string()),
            exp: DEFAULT_AUTH_NOW_UNIX - 1,
            ..valid_claims.clone()
        };
        let expired_token = sign_jwt_hs256(&state.auth_key, &expired_claims).unwrap();
        let expired_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", expired_token.as_str()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(expired_resp.status(), StatusCode::UNAUTHORIZED);

        // 5. رمز بـ jti فارغ -> 401 Unauthorized (فشل مغلق عند تفعيل فحص الإلغاء)
        let empty_jti_claims = JwtClaims {
            jti: Some(String::new()),
            ..valid_claims.clone()
        };
        let empty_jti_token = sign_jwt_hs256(&state.auth_key, &empty_jti_claims).unwrap();
        let empty_jti_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", empty_jti_token.as_str()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_jti_resp.status(), StatusCode::UNAUTHORIZED);

        // 6. رمز ملغى عبر jti -> 401 Unauthorized
        state
            .revocations
            .revoke_until("jti-session-1", valid_claims.exp);
        let revoked_resp = app
            .oneshot(
                Request::builder()
                    .uri("/me")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", valid_token.as_str()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked_resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn axum_jwks_extractor_supports_dynamic_key_rotation_and_cooldown() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::auth::{
            AuthToken, Ed25519SigningKey, Ed25519VerifyingKey, JwkEntry, JwksError, JwksProvider,
            JwksVerifier, Verified, sign_jwt_eddsa_with_kid, sign_jwt_hs256_with_kid,
        };

        struct DynamicProvider {
            fetches: AtomicUsize,
            keys: Mutex<Vec<(Ed25519VerifyingKey, String)>>,
        }

        impl JwksProvider for DynamicProvider {
            async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
                self.fetches.fetch_add(1, Ordering::SeqCst);
                let entries = self
                    .keys
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(vk, kid)| JwkEntry::ed25519(kid.clone(), *vk))
                    .collect();
                Ok(entries)
            }
        }

        struct JwksAppState {
            verifier: JwksVerifier<DynamicProvider>,
            revocations: RevocationList,
            now_unix: AtomicU64,
        }

        struct JwksAuthUser(AuthToken<Verified>);

        impl FromRequestParts<Arc<JwksAppState>> for JwksAuthUser {
            type Rejection = StatusCode;

            async fn from_request_parts(
                parts: &mut Parts,
                state: &Arc<JwksAppState>,
            ) -> Result<Self, Self::Rejection> {
                let raw = parts
                    .headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(extract_bearer_token)
                    .ok_or(StatusCode::UNAUTHORIZED)?;

                let policy = JwtValidationPolicy::strict(
                    "https://auth.example.test",
                    "level-05-api",
                    Some("JWT"),
                    state.now_unix.load(Ordering::Relaxed),
                    0,
                    Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
                );

                let verified = AuthToken::from_raw(raw)
                    .verify_with_jwks(&state.verifier, &policy, Some(&state.revocations))
                    .await
                    .map_err(|_| StatusCode::UNAUTHORIZED)?;

                Ok(Self(verified))
            }
        }

        let sk1 = Ed25519SigningKey::from_bytes(&[0xA1; 32]);
        let sk2 = Ed25519SigningKey::from_bytes(&[0xB2; 32]);
        let state = Arc::new(JwksAppState {
            verifier: JwksVerifier::new(
                vec![JwkEntry::ed25519("k1", sk1.verifying_key())],
                60,
                DynamicProvider {
                    fetches: AtomicUsize::new(0),
                    keys: Mutex::new(vec![
                        (sk1.verifying_key(), "k1".to_string()),
                        (sk2.verifying_key(), "k2".to_string()),
                    ]),
                },
            )
            .unwrap(),
            revocations: RevocationList::try_new().unwrap(),
            now_unix: AtomicU64::new(DEFAULT_AUTH_NOW_UNIX),
        });

        let app = Router::new()
            .route(
                "/secure",
                get(|JwksAuthUser(tok): JwksAuthUser| async move { tok.claims().sub.clone() }),
            )
            .with_state(Arc::clone(&state));

        let claims = JwtClaims {
            sub: "bob-7".to_string(),
            iss: "https://auth.example.test".to_string(),
            aud: Audience::Single("level-05-api".to_string()),
            jti: Some("jti-rot-1".to_string()),
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 10),
            exp: DEFAULT_AUTH_NOW_UNIX + 600,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 10),
        };

        // 1. مفتاح k2 غير موجود في الكاش الأولي -> تحديث واحد -> 200 OK
        let tok_k2 = sign_jwt_eddsa_with_kid(&sk2, "k2", &claims).unwrap();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/secure")
                    .header(header::AUTHORIZATION, format!("Bearer {}", tok_k2.as_str()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"bob-7");

        // 2. رفض هجوم خلط الخوارزميات EdDSA -> HS256 (توقيع HS256 ببايتات المفتاح العام k2) -> 401
        let confused_hs_tok = sign_jwt_hs256_with_kid(
            &Hs256Key::new(sk2.verifying_key().to_bytes()),
            "k2",
            &claims,
        )
        .unwrap();
        let resp_confused = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/secure")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", confused_hs_tok.as_str()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_confused.status(), StatusCode::UNAUTHORIZED);

        // 3. إغراق kid مجهول أثناء فترة التبريد -> 401 دون تكرار التحديث
        let tok_unknown = sign_jwt_eddsa_with_kid(&sk2, "k-evil", &claims).unwrap();
        let resp_unknown = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/secure")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", tok_unknown.as_str()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_unknown.status(), StatusCode::UNAUTHORIZED);

        // 4. إلغاء jti -> 401 حتى لو كان المفتاح والتوقيع سليمين
        state
            .revocations
            .revoke_until(claims.jti.as_deref().unwrap(), claims.exp);
        let resp_revoked = app
            .oneshot(
                Request::builder()
                    .uri("/secure")
                    .header(header::AUTHORIZATION, format!("Bearer {}", tok_k2.as_str()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_revoked.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn axum_jwks_extractor_deduplicates_refresh_and_serves_cached_keys_during_slow_fetch() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        use crate::auth::{
            AuthToken, Ed25519SigningKey, Ed25519VerifyingKey, JwkEntry, JwksError, JwksProvider,
            JwksVerifier, Verified, sign_jwt_eddsa_with_kid,
        };

        struct SlowProvider {
            fetches: Arc<AtomicUsize>,
            fetch_started: Arc<Notify>,
            release_fetch: Arc<Notify>,
            keys: Vec<(Ed25519VerifyingKey, String)>,
        }

        impl JwksProvider for SlowProvider {
            async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
                self.fetches.fetch_add(1, Ordering::SeqCst);
                self.fetch_started.notify_one();
                self.release_fetch.notified().await;
                Ok(self
                    .keys
                    .iter()
                    .map(|(vk, kid)| JwkEntry::ed25519(kid.clone(), *vk))
                    .collect())
            }
        }

        struct SlowJwksState {
            verifier: JwksVerifier<SlowProvider>,
            revocations: RevocationList,
        }

        struct SlowJwksUser(AuthToken<Verified>);

        impl FromRequestParts<Arc<SlowJwksState>> for SlowJwksUser {
            type Rejection = StatusCode;

            async fn from_request_parts(
                parts: &mut Parts,
                state: &Arc<SlowJwksState>,
            ) -> Result<Self, Self::Rejection> {
                let raw = parts
                    .headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(extract_bearer_token)
                    .ok_or(StatusCode::UNAUTHORIZED)?;

                let policy = JwtValidationPolicy::strict(
                    "https://auth.example.test",
                    "level-05-api",
                    Some("JWT"),
                    DEFAULT_AUTH_NOW_UNIX,
                    0,
                    Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
                );

                let verified = AuthToken::from_raw(raw)
                    .verify_with_jwks(&state.verifier, &policy, Some(&state.revocations))
                    .await
                    .map_err(|_| StatusCode::UNAUTHORIZED)?;

                Ok(Self(verified))
            }
        }

        let sk1 = Ed25519SigningKey::from_bytes(&[0xC1; 32]);
        let sk2 = Ed25519SigningKey::from_bytes(&[0xC2; 32]);
        let fetches = Arc::new(AtomicUsize::new(0));
        let fetch_started = Arc::new(Notify::new());
        let release_fetch = Arc::new(Notify::new());

        let state = Arc::new(SlowJwksState {
            verifier: JwksVerifier::new(
                vec![JwkEntry::ed25519("k1", sk1.verifying_key())],
                60,
                SlowProvider {
                    fetches: Arc::clone(&fetches),
                    fetch_started: Arc::clone(&fetch_started),
                    release_fetch: Arc::clone(&release_fetch),
                    keys: vec![
                        (sk1.verifying_key(), "k1".to_string()),
                        (sk2.verifying_key(), "k2".to_string()),
                    ],
                },
            )
            .unwrap(),
            revocations: RevocationList::try_new().unwrap(),
        });

        let app = Router::new()
            .route(
                "/secure",
                get(|SlowJwksUser(tok): SlowJwksUser| async move { tok.claims().sub.clone() }),
            )
            .with_state(state);

        let claims = JwtClaims {
            sub: "carol-9".to_string(),
            iss: "https://auth.example.test".to_string(),
            aud: Audience::Single("level-05-api".to_string()),
            jti: Some("jti-slow-1".to_string()),
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 10),
            exp: DEFAULT_AUTH_NOW_UNIX + 600,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 10),
        };

        let tok_k1 = sign_jwt_eddsa_with_kid(&sk1, "k1", &claims).unwrap();
        let tok_k2 = sign_jwt_eddsa_with_kid(&sk2, "k2", &claims).unwrap();

        // طلبان متزامنان للمفتاح المدوَّر k2 غير الموجود بعد في الكاش.
        let app_a = app.clone();
        let tok_a = format!("Bearer {}", tok_k2.as_str());
        let req_a = tokio::spawn(async move {
            app_a
                .oneshot(
                    Request::builder()
                        .uri("/secure")
                        .header(header::AUTHORIZATION, tok_a)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        });

        fetch_started.notified().await;

        let app_b = app.clone();
        let tok_b = format!("Bearer {}", tok_k2.as_str());
        let req_b = tokio::spawn(async move {
            app_b
                .oneshot(
                    Request::builder()
                        .uri("/secure")
                        .header(header::AUTHORIZATION, tok_b)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        });
        tokio::task::yield_now().await;

        // طلب يحمل المفتاح المخزَّن k1 ينجح فورًا أثناء تعليق التحديث البطيء.
        let cached_resp = tokio::time::timeout(
            Duration::from_millis(200),
            app.oneshot(
                Request::builder()
                    .uri("/secure")
                    .header(header::AUTHORIZATION, format!("Bearer {}", tok_k1.as_str()))
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("cached key Axum request must not stall during slow JWKS refresh")
        .unwrap();
        assert_eq!(cached_resp.status(), StatusCode::OK);

        // تحرير التحديث البطيء -> كلا الطلبَين المتزامنَين يعيدان 200 OK بعد جلب واحد فقط.
        release_fetch.notify_one();
        assert_eq!(req_a.await.unwrap(), StatusCode::OK);
        assert_eq!(req_b.await.unwrap(), StatusCode::OK);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn healthz_remains_200_ok_when_business_concurrency_limit_is_saturated() {
        use tokio::sync::Notify;

        let state = AppState::in_memory_for_tests().await.unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let probes = build_probes_router(Arc::clone(&state));
        let business = Router::new()
            .route(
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
            )
            .with_state(state);

        let app = assemble_router(probes, business, Duration::from_secs(5), 1);

        // 1. نشبع مسار العمل بطلب واحد يستنفد حد التزامن (max_concurrency = 1).
        let app_busy = app.clone();
        let busy_req = tokio::spawn(async move {
            app_busy
                .oneshot(
                    Request::builder()
                        .uri("/gated")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        });
        entered.notified().await;

        // 2. طلب عمل ثانٍ يُرفض فورًا بـ 503 Service Unavailable عبر LoadShedLayer.
        let shed_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/gated")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(shed_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 3. فحوصات الحياة والجاهزية المعزولة (/healthz و /readyz) تبقى 200 OK رغم تشبّع مسارات العمل!
        for probe in ["/healthz", "/readyz"] {
            let probe_resp = app
                .clone()
                .oneshot(Request::builder().uri(probe).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                probe_resp.status(),
                StatusCode::OK,
                "{probe} must stay 200 OK under business saturation"
            );
        }

        // 4. تحرير طلب العمل الأول ينهيه بـ 200 OK.
        release.notify_one();
        assert_eq!(busy_req.await.unwrap(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bearer_scheme_matching_is_case_insensitive_per_rfc9110() {
        use crate::auth::sign_jwt_hs256;

        let state = AppState::in_memory_for_tests().await.unwrap();
        let app = build_router(Arc::clone(&state));

        let claims = JwtClaims {
            sub: "alice-rfc9110".to_string(),
            iss: state.auth_issuer.clone(),
            aud: Audience::Single(state.auth_audience.clone()),
            jti: Some("jti-rfc9110".to_string()),
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 30),
            exp: DEFAULT_AUTH_NOW_UNIX + 300,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 30),
        };
        let token = sign_jwt_hs256(&state.auth_key, &claims).unwrap();

        for scheme in ["Bearer", "bearer", "BEARER", "BeArEr"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/me")
                        .header(
                            header::AUTHORIZATION,
                            format!("{scheme} {}", token.as_str()),
                        )
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "scheme '{scheme}' must be accepted per RFC 9110"
            );
        }
    }

    #[tokio::test]
    async fn post_item_rejects_unknown_json_fields_with_unprocessable_entity() {
        let state = AppState::in_memory_for_tests().await.unwrap();
        let app = build_router(Arc::clone(&state));

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/items")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"name":"sara","role":"security","is_admin":true}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(state.db.count_items().await.unwrap(), 0);
    }

    #[test]
    fn system_time_conversion_fails_closed_before_unix_epoch() {
        let post_epoch = UNIX_EPOCH + Duration::from_secs(DEFAULT_AUTH_NOW_UNIX);
        assert_eq!(
            system_time_to_unix_fail_closed(post_epoch),
            DEFAULT_AUTH_NOW_UNIX
        );

        if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(1)) {
            assert_eq!(system_time_to_unix_fail_closed(pre_epoch), u64::MAX);
        }
    }

    #[tokio::test]
    async fn set_now_unix_mutates_only_fixed_clock_and_not_system_clock() {
        let fixed_state = AppState::with_fixed_clock(
            LibsqlStore::open_in_memory().await.unwrap(),
            Hs256Key::new([0x5A; 32]),
            "https://auth.example.test",
            "level-05-api",
            RevocationList::try_new().unwrap(),
            DEFAULT_AUTH_NOW_UNIX,
        );
        assert_eq!(fixed_state.now_unix(), DEFAULT_AUTH_NOW_UNIX);
        fixed_state.set_now_unix(DEFAULT_AUTH_NOW_UNIX + 42);
        assert_eq!(fixed_state.now_unix(), DEFAULT_AUTH_NOW_UNIX + 42);

        let system_state = AppState::new(
            LibsqlStore::open_in_memory().await.unwrap(),
            Hs256Key::new([0x5A; 32]),
            "https://auth.example.test",
            "level-05-api",
            RevocationList::try_new().unwrap(),
        );
        let before = system_state.now_unix();
        assert!(before > 0);
        system_state.set_now_unix(123);
        let after = system_state.now_unix();
        assert_ne!(after, 123);
        assert!(after >= before);
    }

    #[tokio::test]
    async fn axum_extractor_with_leeway_rejects_revoked_token_across_leeway_window() {
        use crate::auth::{DEFAULT_JWT_MAX_LEEWAY_SECS, sign_jwt_hs256};

        struct LeewayState {
            auth_key: Hs256Key,
            revocations: RevocationList,
            now_unix: AtomicU64,
        }

        struct LeewayUser(JwtClaims);

        impl FromRequestParts<Arc<LeewayState>> for LeewayUser {
            type Rejection = StatusCode;

            async fn from_request_parts(
                parts: &mut Parts,
                state: &Arc<LeewayState>,
            ) -> Result<Self, Self::Rejection> {
                let raw = parts
                    .headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(extract_bearer_token)
                    .ok_or(StatusCode::UNAUTHORIZED)?;

                let policy = JwtValidationPolicy::strict(
                    "https://auth.example.test",
                    "level-05-api",
                    Some("JWT"),
                    state.now_unix.load(Ordering::Relaxed),
                    DEFAULT_JWT_MAX_LEEWAY_SECS,
                    Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
                );

                let claims = verify_jwt_hs256_with_revocation(
                    raw,
                    &state.auth_key,
                    &policy,
                    &state.revocations,
                )
                .map_err(|_| StatusCode::UNAUTHORIZED)?;

                Ok(Self(claims))
            }
        }

        let state = Arc::new(LeewayState {
            auth_key: Hs256Key::new([0x6C; 32]),
            revocations: RevocationList::try_new().unwrap(),
            now_unix: AtomicU64::new(DEFAULT_AUTH_NOW_UNIX),
        });
        let app = Router::new()
            .route(
                "/leeway-me",
                get(|LeewayUser(claims): LeewayUser| async move { claims.sub }),
            )
            .with_state(Arc::clone(&state));

        let claims = JwtClaims {
            sub: "leeway-user".to_string(),
            iss: "https://auth.example.test".to_string(),
            aud: Audience::Single("level-05-api".to_string()),
            jti: Some("jti-leeway-web-1".to_string()),
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 30),
            exp: DEFAULT_AUTH_NOW_UNIX + 300,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 30),
        };
        let token = sign_jwt_hs256(&state.auth_key, &claims).unwrap();

        // قبل الإلغاء: يُقبل الرمز داخل نافذة الـ leeway عند exp + 29
        state.now_unix.store(
            claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1,
            Ordering::Relaxed,
        );
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/leeway-me")
                    .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);

        // بعد الإلغاء بـ claims.exp وتشغيل prune_expired(claims.exp): لا يُبعَث الرمز أبدًا خلال [exp, exp + 30)
        state
            .revocations
            .revoke_until(claims.jti.as_deref().unwrap(), claims.exp);
        assert_eq!(state.revocations.prune_expired(claims.exp), 0);

        for ts in [claims.exp, claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1] {
            state.now_unix.store(ts, Ordering::Relaxed);
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/leeway-me")
                        .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "revoked token must stay rejected at timestamp {ts}"
            );
        }
    }
}
