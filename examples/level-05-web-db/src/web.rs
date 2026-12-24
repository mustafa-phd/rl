//! درسا 5.1 و 5.1ب: خادم `Axum` بحالة مشتركة `Arc` ومستخرجات مقيّدة بالأنواع
//! (`Json`/`Path`/`State`) مع سقف حجم الجسم (`DefaultBodyLimit`) وطبقات وسيط `tower`
//! (`LoadShedLayer` و `ConcurrencyLimitLayer` و `TimeoutLayer`).

use std::fmt;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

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
///
/// جميع الحقول خاصة لمنع تسريب مفتاح التحقق السري (`auth_key`) أو تعديل التهيئة من الخارج:
///
/// ```compile_fail,E0616
/// use level_05_web_db::web::AppState;
///
/// fn leak_key(state: &AppState) {
///     // ❌ خطأ ترجمة E0616: الحقل `auth_key` خاص داخل وحدة `web`
///     let _ = &state.auth_key;
/// }
/// ```
pub struct AppState {
    db: LibsqlStore,
    auth_key: Hs256Key,
    auth_issuer: String,
    auth_audience: String,
    revocations: RevocationList,
    clock: AuthClock,
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.auth_key.zeroize();
    }
}

impl ZeroizeOnDrop for AppState {}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("auth_key", &"[REDACTED]")
            .field("auth_issuer", &self.auth_issuer)
            .field("auth_audience", &self.auth_audience)
            .field("revocations_len", &self.revocations.len())
            .finish()
    }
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

    /// يعيد مرجعًا للقراءة فقط إلى مخزن `libsql`.
    pub fn db(&self) -> &LibsqlStore {
        &self.db
    }

    /// يعيد مُصدِر الرموز المعتمد (`iss`).
    pub fn auth_issuer(&self) -> &str {
        &self.auth_issuer
    }

    /// يعيد الجمهور المعتمد للرموز (`aud`).
    pub fn auth_audience(&self) -> &str {
        &self.auth_audience
    }

    /// يعيد مرجعًا للقراءة فقط إلى قائمة إلغاء الرموز (`jti`).
    pub fn revocations(&self) -> &RevocationList {
        &self.revocations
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
///
/// يُحظر قبول أي حقل صلاحيات أو أدوار من العميل (مثل `role`)؛
/// تُشتق هوية المُنشئ حصريًا من ادعاءات [`AuthenticatedUser`] الموثَّقة.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateItemRequest {
    pub name: String,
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
        .ping()
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(HealthResponse { status: "ok" }))
}

async fn create_item(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<CreateItemRequest>,
) -> Result<(StatusCode, Json<Item>), StatusCode> {
    if payload.name.trim().is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let actor = user.claims().sub.trim();
    if actor.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let item = state
        .db
        .insert_item_returning(&payload.name, actor)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok((StatusCode::CREATED, Json(item)))
}

async fn get_item(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(id): Path<i64>,
) -> Result<Json<Item>, StatusCode> {
    let actor = user.claims().sub.trim();
    if actor.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let item = state
        .db
        .get_by_id_for_owner(id, actor)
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

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_MAX_CONCURRENCY: usize = 16;

/// يبني موجّه فحوصات الحياة والجاهزية (`/health`، `/healthz`، `/readyz`) المعزول عن
/// تجمّع وسيط مسارات العمل؛ يبقى `/health` و`/healthz` بلا أقفال أو قاعدة بيانات،
/// بينما يحصل `/readyz` على حدّ تزامن ومهلة ورفض فوري خفيف ومستقل (`O(1)` عبر `SELECT 1`).
fn build_probes_router(state: Arc<AppState>) -> Router {
    build_probes_router_with_limits(state, PROBE_TIMEOUT, PROBE_MAX_CONCURRENCY)
}

fn build_probes_router_with_limits(
    state: Arc<AppState>,
    probe_timeout: Duration,
    probe_max_concurrency: usize,
) -> Router {
    let liveness = Router::new()
        .route("/health", get(health))
        .route("/healthz", get(health));
    let readiness = with_load_shed_middleware(
        Router::new()
            .route("/readyz", get(readyz))
            .with_state(state),
        probe_timeout,
        probe_max_concurrency,
    );
    liveness.merge(readiness)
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

    fn get_req(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn get_with_auth(uri: &str, auth: impl AsRef<str>) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header(header::AUTHORIZATION, auth.as_ref())
            .body(Body::empty())
            .unwrap()
    }

    fn get_bearer(uri: &str, token: &str) -> Request<Body> {
        get_with_auth(uri, format!("Bearer {token}"))
    }

    fn post_json_req(uri: &str, body: impl Into<Body>) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.into())
            .unwrap()
    }

    fn post_json_with_auth(
        uri: &str,
        auth: impl AsRef<str>,
        body: impl Into<Body>,
    ) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, auth.as_ref())
            .body(body.into())
            .unwrap()
    }

    fn post_json_bearer(uri: &str, token: &str, body: impl Into<Body>) -> Request<Body> {
        post_json_with_auth(uri, format!("Bearer {token}"), body)
    }

    fn signed_bearer_for(state: &AppState, sub: &str, jti: &str) -> String {
        let claims = state_claims(state, sub, jti);
        crate::auth::sign_jwt_hs256(&state.auth_key, &claims)
            .unwrap()
            .as_str()
            .to_string()
    }

    async fn send(app: &Router, req: Request<Body>) -> axum::response::Response {
        app.clone().oneshot(req).await.unwrap()
    }

    fn spawn_get_status(
        app: &Router,
        uri: &'static str,
        auth: Option<String>,
    ) -> tokio::task::JoinHandle<StatusCode> {
        let app = app.clone();
        tokio::spawn(async move {
            let req = match auth {
                Some(header_val) => get_with_auth(uri, header_val),
                None => get_req(uri),
            };
            app.oneshot(req).await.unwrap().status()
        })
    }

    async fn read_json<T: serde::de::DeserializeOwned>(resp: axum::response::Response) -> T {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn test_claims(sub: &str, iss: &str, aud: &str, jti: &str) -> JwtClaims {
        JwtClaims {
            sub: sub.to_string(),
            iss: iss.to_string(),
            aud: Audience::Single(aud.to_string()),
            jti: Some(jti.to_string()),
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 30),
            exp: DEFAULT_AUTH_NOW_UNIX + 300,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 30),
        }
    }

    fn state_claims(state: &AppState, sub: &str, jti: &str) -> JwtClaims {
        test_claims(sub, &state.auth_issuer, &state.auth_audience, jti)
    }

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
        use crate::auth::sign_jwt_hs256;

        let state = AppState::in_memory_for_tests().await.unwrap();
        let app = build_router(Arc::clone(&state));
        let body = r#"{"name":"unauth-item"}"#;

        // 1. غياب ترويسة المصادقة -> 401 Unauthorized
        assert_eq!(
            send(&app, post_json_req("/items", body)).await.status(),
            StatusCode::UNAUTHORIZED
        );

        // 2. رمز فاسد أو بمخطط خاطئ -> 401 Unauthorized
        for bad_auth in ["Basic dXNlcjpwYXNz", "Bearer ", "Bearer not-a-jwt"] {
            assert_eq!(
                send(&app, post_json_with_auth("/items", bad_auth, body))
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }

        // 3. رمز منتهي الصلاحية -> 401 Unauthorized
        let expired_claims = JwtClaims {
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            exp: DEFAULT_AUTH_NOW_UNIX - 1,
            ..state_claims(&state, "expired-actor", "jti-post-expired")
        };
        let expired_token = sign_jwt_hs256(&state.auth_key, &expired_claims).unwrap();
        assert_eq!(
            send(
                &app,
                post_json_bearer("/items", expired_token.as_str(), body)
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );

        // 4. رمز مُلغى -> 401 Unauthorized
        let revoked_claims = state_claims(&state, "revoked-actor", "jti-post-revoked");
        let revoked_token = sign_jwt_hs256(&state.auth_key, &revoked_claims).unwrap();
        state
            .revocations
            .revoke_until("jti-post-revoked", revoked_claims.exp);
        assert_eq!(
            send(
                &app,
                post_json_bearer("/items", revoked_token.as_str(), body)
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );

        // 5. رمز بـ sub فارغ (فشل مغلق) -> 401 Unauthorized
        let blank_sub_token = signed_bearer_for(&state, "   ", "jti-post-blank-sub");
        assert_eq!(
            send(&app, post_json_bearer("/items", &blank_sub_token, body))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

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

        let invalid_payloads = [r#"{"name":""}"#, r#"{"name":"   "}"#];

        for payload in invalid_payloads {
            let resp = send(&app, post_json_bearer("/items", &token, payload)).await;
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

        let resp = send(&app, get_req("/slow")).await;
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

        let resp = send(&app, post_json_bearer("/items", &token, payload)).await;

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

        let req1 = spawn_get_status(&app, "/gated", None);

        // انتظر حتى يدخل الطلب الأول ويحجز التصريح الوحيد.
        entered.notified().await;

        // الطلب الثاني يُرفَض فورًا بـ 503 دون انتظار تحرير الطلب الأول.
        let resp2 = send(&app, get_req("/gated")).await;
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
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            ..state_claims(&state, "alice-42", "jti-session-1")
        };
        let valid_token = sign_jwt_hs256(&state.auth_key, &valid_claims).unwrap();

        // 1. رمز صالح -> 200 OK
        let ok_resp = send(&app, get_bearer("/me", valid_token.as_str())).await;
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let body: MeResponse = read_json(ok_resp).await;
        assert_eq!(body.sub, "alice-42");
        assert_eq!(body.iss, state.auth_issuer);
        assert_eq!(body.aud, state.auth_audience);
        assert_eq!(body.jti, "jti-session-1");

        // 2. غياب الترويسة -> 401 Unauthorized
        assert_eq!(
            send(&app, get_req("/me")).await.status(),
            StatusCode::UNAUTHORIZED
        );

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
            let resp = send(&app, get_with_auth("/me", bad_auth)).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }

        // 4. رمز منتهي الصلاحية -> 401 Unauthorized
        let expired_claims = JwtClaims {
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            exp: DEFAULT_AUTH_NOW_UNIX - 1,
            ..state_claims(&state, "alice-42", "jti-expired")
        };
        let expired_token = sign_jwt_hs256(&state.auth_key, &expired_claims).unwrap();
        assert_eq!(
            send(&app, get_bearer("/me", expired_token.as_str()))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 5. رمز بـ jti فارغ -> 401 Unauthorized (فشل مغلق عند تفعيل فحص الإلغاء)
        let empty_jti_claims = JwtClaims {
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            ..state_claims(&state, "alice-42", "")
        };
        let empty_jti_token = sign_jwt_hs256(&state.auth_key, &empty_jti_claims).unwrap();
        assert_eq!(
            send(&app, get_bearer("/me", empty_jti_token.as_str()))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 6. رمز ملغى عبر jti -> 401 Unauthorized
        state
            .revocations
            .revoke_until("jti-session-1", valid_claims.exp);
        assert_eq!(
            send(&app, get_bearer("/me", valid_token.as_str()))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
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
            keys: Mutex<Vec<(Ed25519VerifyingKey, &'static str)>>,
        }

        impl JwksProvider for DynamicProvider {
            async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
                self.fetches.fetch_add(1, Ordering::SeqCst);
                let entries = self
                    .keys
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|&(vk, kid)| JwkEntry::try_ed25519(kid, vk))
                    .collect::<Result<Vec<_>, _>>()?;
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
                vec![JwkEntry::try_ed25519("k1", sk1.verifying_key()).unwrap()],
                60,
                DynamicProvider {
                    fetches: AtomicUsize::new(0),
                    keys: Mutex::new(vec![
                        (sk1.verifying_key(), "k1"),
                        (sk2.verifying_key(), "k2"),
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
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 10),
            exp: DEFAULT_AUTH_NOW_UNIX + 600,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 10),
            ..test_claims(
                "bob-7",
                "https://auth.example.test",
                "level-05-api",
                "jti-rot-1",
            )
        };

        // 1. مفتاح k2 غير موجود في الكاش الأولي -> تحديث واحد -> 200 OK
        let tok_k2 = sign_jwt_eddsa_with_kid(&sk2, "k2", &claims).unwrap();
        let resp = send(&app, get_bearer("/secure", tok_k2.as_str())).await;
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
        assert_eq!(
            send(&app, get_bearer("/secure", confused_hs_tok.as_str()))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 3. إغراق kid مجهول أثناء فترة التبريد -> 401 دون تكرار التحديث
        let tok_unknown = sign_jwt_eddsa_with_kid(&sk2, "k-evil", &claims).unwrap();
        assert_eq!(
            send(&app, get_bearer("/secure", tok_unknown.as_str()))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 4. إلغاء jti -> 401 حتى لو كان المفتاح والتوقيع سليمين
        state
            .revocations
            .revoke_until(claims.jti.as_deref().unwrap(), claims.exp);
        assert_eq!(
            send(&app, get_bearer("/secure", tok_k2.as_str()))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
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
            keys: Vec<(Ed25519VerifyingKey, &'static str)>,
        }

        impl JwksProvider for SlowProvider {
            async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
                self.fetches.fetch_add(1, Ordering::SeqCst);
                self.fetch_started.notify_one();
                self.release_fetch.notified().await;
                self.keys
                    .iter()
                    .map(|&(vk, kid)| JwkEntry::try_ed25519(kid, vk))
                    .collect()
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
                vec![JwkEntry::try_ed25519("k1", sk1.verifying_key()).unwrap()],
                60,
                SlowProvider {
                    fetches: Arc::clone(&fetches),
                    fetch_started: Arc::clone(&fetch_started),
                    release_fetch: Arc::clone(&release_fetch),
                    keys: vec![(sk1.verifying_key(), "k1"), (sk2.verifying_key(), "k2")],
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
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 10),
            exp: DEFAULT_AUTH_NOW_UNIX + 600,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 10),
            ..test_claims(
                "carol-9",
                "https://auth.example.test",
                "level-05-api",
                "jti-slow-1",
            )
        };

        let tok_k1 = sign_jwt_eddsa_with_kid(&sk1, "k1", &claims).unwrap();
        let tok_k2 = sign_jwt_eddsa_with_kid(&sk2, "k2", &claims).unwrap();

        // طلبان متزامنان للمفتاح المدوَّر k2 غير الموجود بعد في الكاش.
        let req_a = spawn_get_status(&app, "/secure", Some(format!("Bearer {}", tok_k2.as_str())));

        fetch_started.notified().await;

        let req_b = spawn_get_status(&app, "/secure", Some(format!("Bearer {}", tok_k2.as_str())));
        tokio::task::yield_now().await;

        // طلب يحمل المفتاح المخزَّن k1 ينجح فورًا أثناء تعليق التحديث البطيء.
        let cached_resp = tokio::time::timeout(
            Duration::from_millis(200),
            app.oneshot(get_bearer("/secure", tok_k1.as_str())),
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
        let busy_req = spawn_get_status(&app, "/gated", None);
        entered.notified().await;

        // 2. طلب عمل ثانٍ يُرفض فورًا بـ 503 Service Unavailable عبر LoadShedLayer.
        assert_eq!(
            send(&app, get_req("/gated")).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // 3. فحوصات الحياة والجاهزية المعزولة (/healthz و /readyz) تبقى 200 OK رغم تشبّع مسارات العمل!
        for probe in ["/healthz", "/readyz"] {
            assert_eq!(
                send(&app, get_req(probe)).await.status(),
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

        let claims = state_claims(&state, "alice-rfc9110", "jti-rfc9110");
        let token = sign_jwt_hs256(&state.auth_key, &claims).unwrap();

        for scheme in ["Bearer", "bearer", "BEARER", "BeArEr"] {
            let resp = send(
                &app,
                get_with_auth("/me", format!("{scheme} {}", token.as_str())),
            )
            .await;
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
        let token = signed_bearer_for(&state, "user-standard", "jti-unknown-field");
        let app = build_router(Arc::clone(&state));

        for payload in [
            r#"{"name":"sara","role":"admin"}"#,
            r#"{"name":"sara","is_admin":true}"#,
        ] {
            let resp = send(&app, post_json_bearer("/items", &token, payload)).await;
            assert_eq!(
                resp.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "payload {payload} with caller-supplied privilege/unknown field must be rejected"
            );
        }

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

        let claims = test_claims(
            "leeway-user",
            "https://auth.example.test",
            "level-05-api",
            "jti-leeway-web-1",
        );
        let token = sign_jwt_hs256(&state.auth_key, &claims).unwrap();

        // قبل الإلغاء: يُقبل الرمز داخل نافذة الـ leeway عند exp + 29
        state.now_unix.store(
            claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1,
            Ordering::Relaxed,
        );
        assert_eq!(
            send(&app, get_bearer("/leeway-me", token.as_str()))
                .await
                .status(),
            StatusCode::OK
        );

        // بعد الإلغاء بـ claims.exp وتشغيل prune_expired(claims.exp): لا يُبعَث الرمز أبدًا خلال [exp, exp + 30)
        state
            .revocations
            .revoke_until(claims.jti.as_deref().unwrap(), claims.exp);
        assert_eq!(state.revocations.prune_expired(claims.exp), 0);

        for ts in [claims.exp, claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1] {
            state.now_unix.store(ts, Ordering::Relaxed);
            let resp = send(&app, get_bearer("/leeway-me", token.as_str())).await;
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "revoked token must stay rejected at timestamp {ts}"
            );
        }
    }

    #[tokio::test]
    async fn app_state_implements_zeroize_on_drop_and_redacts_debug() {
        rl_test_utils::assert_zeroize_on_drop::<AppState>();

        let state = AppState::in_memory_for_tests().await.unwrap();
        let rendered = format!("{state:?}");
        assert!(rendered.contains("AppState"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("90, 90, 90"));
        assert!(!rendered.contains("0x5A"));
    }

    #[tokio::test]
    async fn get_item_enforces_authentication_and_owner_scoped_anti_enumeration() {
        let state = AppState::in_memory_for_tests().await.unwrap();
        let alice_token = signed_bearer_for(&state, "alice", "jti-bola-alice");
        let bob_token = signed_bearer_for(&state, "bob", "jti-bola-bob");
        let blank_sub_token = signed_bearer_for(&state, "   ", "jti-bola-blank");
        let app = build_router(Arc::clone(&state));

        let create_resp = send(
            &app,
            post_json_bearer("/items", &alice_token, r#"{"name":"alice-secret"}"#),
        )
        .await;
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        let created: Item = read_json(create_resp).await;
        let path = format!("/items/{}", created.id);

        // 1. Unauthenticated -> 401 Unauthorized
        assert_eq!(
            send(&app, get_req(&path)).await.status(),
            StatusCode::UNAUTHORIZED
        );

        // 2. Empty/whitespace subject -> 401 Unauthorized
        assert_eq!(
            send(&app, get_bearer(&path, &blank_sub_token))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 3. Another authenticated user -> 404 Not Found (never 403, anti-enumeration)
        assert_eq!(
            send(&app, get_bearer(&path, &bob_token)).await.status(),
            StatusCode::NOT_FOUND
        );

        // 4. Owner -> 200 OK
        let owner_resp = send(&app, get_bearer(&path, &alice_token)).await;
        assert_eq!(owner_resp.status(), StatusCode::OK);
        let fetched: Item = read_json(owner_resp).await;
        assert_eq!(fetched, created);
    }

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
        let gate = Arc::new(tokio::sync::Notify::new());
        let entered = Arc::new(tokio::sync::Notify::new());
        let gate_bg = Arc::clone(&gate);
        let entered_bg = Arc::clone(&entered);

        let slow_readyz = with_load_shed_middleware(
            Router::new().route(
                "/readyz",
                get(move || {
                    let gate = Arc::clone(&gate_bg);
                    let entered = Arc::clone(&entered_bg);
                    async move {
                        entered.notify_one();
                        gate.notified().await;
                        StatusCode::OK
                    }
                }),
            ),
            Duration::from_secs(5),
            1,
        );
        let probes = Router::new()
            .route("/healthz", get(health))
            .merge(slow_readyz);

        let first = tokio::spawn({
            let probes = probes.clone();
            async move { send(&probes, get_req("/readyz")).await.status() }
        });
        entered.notified().await;

        assert_eq!(
            send(&probes, get_req("/readyz")).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            send(&probes, get_req("/healthz")).await.status(),
            StatusCode::OK
        );

        gate.notify_waiters();
        assert_eq!(first.await.unwrap(), StatusCode::OK);
    }
}
