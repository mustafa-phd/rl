//! درسا 5.1 و 5.1ب: خادم `Axum` بحالة مشتركة `Arc` ومستخرجات مقيّدة بالأنواع
//! (`Json`/`Path`/`State`) مع سقف حجم الجسم (`DefaultBodyLimit`) وطبقات وسيط `tower`
//! (`LoadShedLayer` و `ConcurrencyLimitLayer` و `TimeoutLayer`).

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use zeroize::ZeroizeOnDrop;

use axum::{
    BoxError, Json, Router,
    body::Body,
    error_handling::HandleErrorLayer,
    extract::{DefaultBodyLimit, FromRequestParts, Path, State},
    http::{Request, StatusCode, Uri, header, request::Parts, uri::PathAndQuery},
    response::Response,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tower::{
    Layer, Service, ServiceBuilder, limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer,
    timeout::TimeoutLayer, util::Either, util::future::EitherResponseFuture,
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

/// خطأ تهيئة بادئة المسار في [`PrefixLayer::try_new`] عند الإقلاع.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PrefixError {
    /// تحتوي البادئة على بايت غير مسموح به في مسار URI (مثل المسافات أو `?` أو `#` أو بايتات التحكم).
    #[error("prefix contains an invalid URI path byte")]
    InvalidByte,
    /// تحتوي البادئة على مقطع اجتياز مسار (`..`).
    #[error("prefix must not contain '..' path segments")]
    ParentDirSegment,
}

fn is_valid_prefix_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'/' | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'%'
        )
}

/// طبقة وسيط `tower::Layer` حقيقية تضيف بادئة مسار مُتحقَّق منها عند الإقلاع (مثل `"/api/v1"`)
/// إلى URI كل طلب وارد مع الحفاظ على سلسلة الاستعلام (`?query`)، وتفشل بشكل مغلق (`400 Bad Request`)
/// عند تعذّر تركيب URI صالح دون استدعاء الخدمة الداخلية.
#[derive(Debug, Clone)]
pub struct PrefixLayer {
    prefix: Arc<str>,
}

impl PrefixLayer {
    /// يتحقّق من بادئة المسار عند الإقلاع ويطبّعها في تخصيص `Arc<str>` واحد.
    ///
    /// يرفض المسافات و `?` و `#` وبايتات التحكم ASCII وأي بايت غير صالح في مسار URI،
    /// كما يرفض مقاطع `..` لمنع اجتياز المسار (`Path Traversal`).
    pub fn try_new(prefix: impl AsRef<str>) -> Result<Self, PrefixError> {
        let raw = prefix.as_ref();
        if raw
            .bytes()
            .any(|b| b.is_ascii_control() || !is_valid_prefix_byte(b))
        {
            return Err(PrefixError::InvalidByte);
        }
        if raw.split('/').any(|seg| seg == "..") {
            return Err(PrefixError::ParentDirSegment);
        }

        let trimmed = raw.trim_end_matches('/');
        let normalized: Arc<str> = if trimmed.is_empty() {
            Arc::from("")
        } else if trimmed.starts_with('/') {
            Arc::from(trimmed)
        } else if trimmed.len() < 256 {
            let mut stack_buf = [0u8; 256];
            stack_buf[0] = b'/';
            stack_buf[1..1 + trimmed.len()].copy_from_slice(trimmed.as_bytes());
            let s = std::str::from_utf8(&stack_buf[..1 + trimmed.len()])
                .map_err(|_| PrefixError::InvalidByte)?;
            Arc::from(s)
        } else {
            let mut owned = String::with_capacity(1 + trimmed.len());
            owned.push('/');
            owned.push_str(trimmed);
            Arc::from(owned)
        };

        Ok(Self { prefix: normalized })
    }

    /// يعيد بادئة المسار المطبَّعة التي تضيفها هذه الطبقة.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }
}

/// مستقبل رفض فوري (`400 Bad Request`) دون تخصيص كومة عند فشل إعادة كتابة URI في [`PrefixService`].
#[derive(Debug)]
pub struct RejectedBadRequestFuture<E = Infallible>(PhantomData<fn() -> E>);

impl<E> Future for RejectedBadRequestFuture<E> {
    type Output = Result<Response, E>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::BAD_REQUEST;
        Poll::Ready(Ok(resp))
    }
}

/// مستقبل ملموس بلا `Box::pin` لخدمة [`PrefixService`]: إمّا رفض مغلق فوري (`400 Bad Request`)
/// أو تفويض مباشر لمستقبل الخدمة الداخلية `F`.
pub type PrefixFuture<F, E = Infallible> = EitherResponseFuture<RejectedBadRequestFuture<E>, F>;

struct BadRequestAdapter<E>(PhantomData<fn() -> E>);

impl<B, E> Service<Request<B>> for BadRequestAdapter<E> {
    type Response = Response;
    type Error = E;
    type Future = RejectedBadRequestFuture<E>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<B>) -> Self::Future {
        RejectedBadRequestFuture(PhantomData)
    }
}

struct InnerPrefixRefSvc<'a, S>(&'a mut S);

impl<S, B> Service<Request<B>> for InnerPrefixRefSvc<'_, S>
where
    S: Service<Request<B>, Response = Response>,
{
    type Response = Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        self.0.call(req)
    }
}

/// السقف الأقصى لطول `PathAndQuery` المعاد كتابته داخل [`PrefixService`] (8 KiB)
/// لمنع تخصيصات الذاكرة غير المحصورة أو فيضان الحساب عند معالجة عناوين URI غير موثوقة.
pub const MAX_REWRITTEN_URI_LEN: usize = 8 * 1024;

fn rewrite_uri_with_prefix(uri: &Uri, prefix: &str) -> Result<Uri, ()> {
    // Authority-form URIs (e.g. `CONNECT host:443`) have an authority without a scheme,
    // so attaching a `PathAndQuery` cannot produce a valid `Uri` via `Uri::from_parts`.
    if uri.authority().is_some() && uri.scheme().is_none() {
        return Err(());
    }

    let orig_path = uri.path();
    let orig_query = uri.query();
    let needs_sep = !orig_path.starts_with('/');

    let query_len = match orig_query {
        Some(q) => q.len().checked_add(1).ok_or(())?,
        None => 0,
    };
    let total_len = prefix
        .len()
        .checked_add(usize::from(needs_sep))
        .and_then(|n| n.checked_add(orig_path.len()))
        .and_then(|n| n.checked_add(query_len))
        .ok_or(())?;

    if total_len > MAX_REWRITTEN_URI_LEN {
        return Err(());
    }

    let mut raw = Vec::new();
    raw.try_reserve_exact(total_len).map_err(|_| ())?;
    raw.extend_from_slice(prefix.as_bytes());
    if needs_sep {
        raw.push(b'/');
    }
    raw.extend_from_slice(orig_path.as_bytes());
    if let Some(q) = orig_query {
        raw.push(b'?');
        raw.extend_from_slice(q.as_bytes());
    }

    let parsed_pq =
        PathAndQuery::from_maybe_shared(axum::body::Bytes::from(raw)).map_err(|_| ())?;
    let mut parts = axum::http::uri::Parts::default();
    parts.scheme = uri.scheme().cloned();
    parts.authority = uri.authority().cloned();
    parts.path_and_query = Some(parsed_pq);
    Uri::from_parts(parts).map_err(|_| ())
}

/// خدمة `tower::Service` التي ينتجها [`PrefixLayer`] لإعادة كتابة مسار كل طلب بإضافة البادئة
/// في مخزن `BytesMut` واحد وبفشل مغلق (`400 Bad Request`) دون إفساد URI الأصلي.
#[derive(Debug, Clone)]
pub struct PrefixService<S> {
    inner: S,
    prefix: Arc<str>,
}

impl<S> Layer<S> for PrefixLayer {
    type Service = PrefixService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PrefixService {
            inner,
            prefix: Arc::clone(&self.prefix),
        }
    }
}

impl<S, B> Service<Request<B>> for PrefixService<S>
where
    S: Service<Request<B>, Response = Response>,
{
    type Response = Response;
    type Error = S::Error;
    type Future = PrefixFuture<S::Future, S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        if !self.prefix.is_empty() {
            match rewrite_uri_with_prefix(req.uri(), &self.prefix) {
                Ok(new_uri) => *req.uri_mut() = new_uri,
                Err(()) => {
                    return Either::<BadRequestAdapter<S::Error>, InnerPrefixRefSvc<'_, S>>::Left(
                        BadRequestAdapter(PhantomData),
                    )
                    .call(req);
                }
            }
        }
        Either::<BadRequestAdapter<S::Error>, InnerPrefixRefSvc<'_, S>>::Right(InnerPrefixRefSvc(
            &mut self.inner,
        ))
        .call(req)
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

/// تطبيق طبقات وسيط `tower` (معالجة الأخطاء، المهلة الزمنية، وحدّ التزامن) على مستوى
/// الخادم كاملًا عبر تغليف الـ `Router` كخدمة واحدة بدل `Router::layer` (الذي يطبّقه لكل مسار على حدة).
#[cfg(test)]
fn with_middleware(router: Router, timeout: Duration, max_concurrency: usize) -> Router {
    let service = ServiceBuilder::new()
        .layer(HandleErrorLayer::new(handle_middleware_error))
        .layer(TimeoutLayer::new(timeout))
        .layer(ConcurrencyLimitLayer::new(max_concurrency))
        .service(router.with_state(()));

    Router::new().fallback_service(service)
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
