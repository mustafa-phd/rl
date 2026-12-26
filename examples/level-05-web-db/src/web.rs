//! درسا 5.1 و 5.1ب: خادم `Axum` بحالة مشتركة `Arc` ومستخرجات مقيّدة بالأنواع
//! (`Json`/`Path`/`State`) مع سقف حجم الجسم (`DefaultBodyLimit`) وطبقات وسيط `tower`
//! (`LoadShedLayer` و `ConcurrencyLimitLayer` و `TimeoutLayer`).

use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use zeroize::ZeroizeOnDrop;

use axum::{
    BoxError, Json, Router,
    body::Body,
    error_handling::HandleErrorLayer,
    extract::{DefaultBodyLimit, FromRequestParts, Path, State},
    http::{Request, StatusCode, header, request::Parts},
    response::Response,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tower::{
    Service, ServiceBuilder, buffer::BufferLayer, limit::ConcurrencyLimitLayer,
    load_shed::LoadShedLayer, timeout::TimeoutLayer,
};

mod prefix;
#[cfg(test)]
use prefix::rewrite_uri_with_prefix;
pub use prefix::{
    MAX_REWRITTEN_URI_LEN, PrefixError, PrefixFuture, PrefixLayer, PrefixService,
    RejectedBadRequestFuture,
};

use crate::auth::{Hs256Key, RevocationList};
pub use crate::bearer_auth::{
    AuthenticatedUser, BearerAuthError, BearerAuthenticator, DEFAULT_AUTH_NOW_UNIX,
};
#[cfg(test)]
use crate::libsql_store::LibsqlError;
use crate::libsql_store::{Item, LibsqlStore};

/// حالة التطبيق المشتركة عبر `State<Arc<AppState>>`.
///
/// جميع الحقول خاصة لمنع تسريب محقّق التوقيع السري (`auth`) أو تعديل التهيئة من الخارج:
///
/// ```compile_fail,E0616
/// use level_05_web_db::web::AppState;
///
/// fn leak_auth(state: &AppState) {
///     // ❌ خطأ ترجمة E0616: الحقل `auth` خاص داخل وحدة `web`
///     let _ = &state.auth;
/// }
/// ```
pub struct AppState {
    db: LibsqlStore,
    auth: Arc<BearerAuthenticator>,
}

impl ZeroizeOnDrop for AppState {}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("auth", &self.auth)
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
        Self::with_authenticator(
            db,
            Arc::new(BearerAuthenticator::new(
                auth_key,
                auth_issuer,
                auth_audience,
                revocations,
            )),
        )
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
        Self::with_authenticator(
            db,
            Arc::new(BearerAuthenticator::with_fixed_clock(
                auth_key,
                auth_issuer,
                auth_audience,
                revocations,
                now_unix,
            )),
        )
    }

    /// إنشاء حالة تطبيق باستخدام محقّق [`BearerAuthenticator`] مشترك بين `Axum` و`tonic`.
    pub fn with_authenticator(db: LibsqlStore, auth: Arc<BearerAuthenticator>) -> Self {
        Self { db, auth }
    }

    /// إنشاء حالة اختبارية فقط بقاعدة بيانات `libsql` محلية في الذاكرة ومفتاح حتمي
    /// (`[0x5A; 32]`) محصور داخل `#[cfg(test)]` حتى لا يُستخدم أبدًا في الإنتاج.
    #[cfg(test)]
    pub async fn in_memory_for_tests() -> Result<Arc<Self>, LibsqlError> {
        Ok(Arc::new(Self::with_authenticator(
            LibsqlStore::open_in_memory().await?,
            Arc::new(BearerAuthenticator::for_tests()),
        )))
    }

    /// يعيد مرجعًا للقراءة فقط إلى مخزن `libsql`.
    pub fn db(&self) -> &LibsqlStore {
        &self.db
    }

    /// يعيد مقبضًا مشتركًا لمحقّق [`BearerAuthenticator`] لمشاركته مع مسارات `gRPC`.
    pub fn authenticator(&self) -> Arc<BearerAuthenticator> {
        Arc::clone(&self.auth)
    }

    /// يعيد مُصدِر الرموز المعتمد (`iss`).
    pub fn auth_issuer(&self) -> &str {
        self.auth.auth_issuer()
    }

    /// يعيد الجمهور المعتمد للرموز (`aud`).
    pub fn auth_audience(&self) -> &str {
        self.auth.auth_audience()
    }

    /// يعيد مرجعًا للقراءة فقط إلى قائمة إلغاء الرموز (`jti`).
    pub fn revocations(&self) -> &RevocationList {
        self.auth.revocations()
    }

    /// يعيد الوقت الحالي المعتمد للتحقق من صلاحية الرموز (`exp`/`nbf`).
    pub fn now_unix(&self) -> u64 {
        self.auth.now_unix()
    }

    /// يضبط ساعة التحقق الحتمية عند استخدام [`AppState::with_fixed_clock`] فقط،
    /// ولا يعدّل حالة الساعة الإنتاجية (`SystemTime`).
    pub fn set_now_unix(&self, now_unix: u64) {
        self.auth.set_now_unix(now_unix);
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

        state
            .auth
            .authenticate_header(auth_header)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    }
}

async fn me(user: AuthenticatedUser) -> Json<MeResponse> {
    let claims = user.into_claims();
    Json(MeResponse {
        sub: claims.sub,
        iss: claims.iss,
        aud: claims.aud.as_display_string().into_owned(),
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

    let actor = user.subject().ok_or(StatusCode::UNAUTHORIZED)?;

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
    let actor = user.subject().ok_or(StatusCode::UNAUTHORIZED)?;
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

fn wrap_server_wide_load_shed(
    router: Router,
    timeout: Duration,
    max_concurrency: usize,
) -> impl Service<Request<Body>, Response = Response, Error = Infallible, Future: Send + 'static>
+ Clone
+ Send
+ Sync
+ 'static {
    ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_middleware_error))
        .layer(LoadShedLayer::new())
        .layer(ConcurrencyLimitLayer::new(max_concurrency))
        .layer(TimeoutLayer::new(timeout))
        .service(router.with_state(()))
}

/// تطبيق طبقات وسيط `tower` (معالجة الأخطاء، المهلة الزمنية، مخزن صف محدود `BufferLayer`،
/// وحدّ التزامن) بحيث يحتسب `TimeoutLayer` زمن الانتظار في صف التزامن إضافةً إلى زمن التنفيذ.
pub fn with_bounded_queue_middleware(
    router: Router,
    timeout: Duration,
    max_concurrency: usize,
    max_queue: usize,
) -> Router {
    let service = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_middleware_error))
        .layer(TimeoutLayer::new(timeout))
        .layer(BufferLayer::new(max_queue.max(1)))
        .layer(ConcurrencyLimitLayer::new(max_concurrency.max(1)))
        .service(router.with_state(()));

    Router::new().fallback_service(service)
}

/// تطبيق طبقات وسيط `tower` (معالجة الأخطاء، المهلة الزمنية، وحدّ التزامن عبر صف محدود)
/// على مستوى الخادم كاملًا بحيث يُحتسب زمن الانتظار ضمن المهلة الزمنية.
#[cfg(test)]
fn with_middleware(router: Router, timeout: Duration, max_concurrency: usize) -> Router {
    with_bounded_queue_middleware(router, timeout, max_concurrency, max_concurrency.max(8))
}

/// تطبيق طبقات وسيط `tower` مع الرفض الفوري (`LoadShedLayer`) فوق حدّ التزامن والمهلة الزمنية
/// بنطاق شامل للخادم (`server-wide`) يغطّي جميع المسارات بسيمافور واحد مشترك.
pub fn with_load_shed_middleware(
    router: Router,
    timeout: Duration,
    max_concurrency: usize,
) -> Router {
    Router::new().fallback_service(wrap_server_wide_load_shed(router, timeout, max_concurrency))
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
    let readiness_service = wrap_server_wide_load_shed(
        Router::new()
            .route("/readyz", get(readyz))
            .with_state(state),
        probe_timeout,
        probe_max_concurrency,
    );
    liveness.route_service("/readyz", readiness_service)
}

/// يدمج موجّه الفحوصات المعزول مع موجّه مسارات العمل المغلَّف كخدمة واحدة شاملة للخادم
/// (`server-wide`) بطبقات الرفض الفوري وحدّ التزامن والمهلة بحيث تشترك كل المسارات في السيمافور نفسه.
fn assemble_router(
    probes: Router,
    business: Router,
    timeout: Duration,
    max_concurrency: usize,
) -> Router {
    probes.fallback_service(wrap_server_wide_load_shed(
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
mod tests;
