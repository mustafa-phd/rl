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
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::auth::{
        Audience, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, JwtClaims, JwtValidationPolicy,
        verify_jwt_hs256_with_revocation,
    };
    use crate::bearer_auth::{extract_bearer_token, system_time_to_unix_fail_closed};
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
        crate::auth::sign_jwt_hs256(state.auth.auth_key_for_tests(), &claims)
            .unwrap()
            .as_str()
            .to_string()
    }

    async fn send(app: &Router, req: Request<Body>) -> axum::response::Response {
        app.clone().oneshot(req).await.unwrap()
    }

    async fn send_status(app: &Router, req: Request<Body>) -> StatusCode {
        send(app, req).await.status()
    }

    fn sign_claims(state: &AppState, claims: &JwtClaims) -> String {
        crate::auth::sign_jwt_hs256(state.auth.auth_key_for_tests(), claims)
            .unwrap()
            .as_str()
            .to_string()
    }

    fn expired_bearer_for(state: &AppState, sub: &str, jti: &str) -> String {
        let claims = JwtClaims {
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            exp: DEFAULT_AUTH_NOW_UNIX - 1,
            ..state_claims(state, sub, jti)
        };
        sign_claims(state, &claims)
    }

    fn gated_route(path: &str) -> (Router, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let router = Router::new().route(
            path,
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
        (router, entered, release)
    }

    fn bearer_from_parts(parts: &Parts) -> Result<&str, StatusCode> {
        parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(extract_bearer_token)
            .ok_or(StatusCode::UNAUTHORIZED)
    }

    struct TestJwksState<P: crate::auth::JwksProvider> {
        verifier: crate::auth::JwksVerifier<P>,
        revocations: RevocationList,
        now_unix: AtomicU64,
    }

    struct TestJwksUser(crate::auth::AuthToken<crate::auth::Verified>);

    impl<P: crate::auth::JwksProvider + Send + Sync + 'static>
        FromRequestParts<Arc<TestJwksState<P>>> for TestJwksUser
    {
        type Rejection = StatusCode;

        async fn from_request_parts(
            parts: &mut Parts,
            state: &Arc<TestJwksState<P>>,
        ) -> Result<Self, Self::Rejection> {
            let raw = bearer_from_parts(parts)?;
            let policy = JwtValidationPolicy::strict(
                "https://auth.example.test",
                "level-05-api",
                Some("JWT"),
                state.now_unix.load(Ordering::Relaxed),
                0,
                Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
            );
            let verified = crate::auth::AuthToken::from_raw(raw)
                .verify_with_jwks(&state.verifier, &policy, Some(&state.revocations))
                .await
                .map_err(|_| StatusCode::UNAUTHORIZED)?;
            Ok(Self(verified))
        }
    }

    fn build_jwks_router<P: crate::auth::JwksProvider + Send + Sync + 'static>(
        state: Arc<TestJwksState<P>>,
    ) -> Router {
        Router::new()
            .route(
                "/secure",
                get(|TestJwksUser(tok): TestJwksUser| async move { tok.claims().sub.to_owned() }),
            )
            .with_state(state)
    }

    fn test_jwks_state<P: crate::auth::JwksProvider>(
        initial_key: &crate::auth::Ed25519SigningKey,
        provider: P,
    ) -> Arc<TestJwksState<P>> {
        Arc::new(TestJwksState {
            verifier: crate::auth::JwksVerifier::new(
                vec![
                    crate::auth::JwkEntry::try_ed25519("k1", initial_key.verifying_key()).unwrap(),
                ],
                60,
                provider,
            )
            .unwrap(),
            revocations: RevocationList::try_new().unwrap(),
            now_unix: AtomicU64::new(DEFAULT_AUTH_NOW_UNIX),
        })
    }

    fn jwks_claims(sub: &str, jti: &str) -> JwtClaims {
        JwtClaims {
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 10),
            exp: DEFAULT_AUTH_NOW_UNIX + 600,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 10),
            ..test_claims(sub, "https://auth.example.test", "level-05-api", jti)
        }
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
        test_claims(sub, state.auth_issuer(), state.auth_audience(), jti)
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
            .revoke_until("jti-post-revoked", revoked_claims.exp);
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
            .revoke_until("jti-session-1", valid_claims.exp);
        assert_eq!(
            send_status(&app, get_bearer("/me", &valid_token)).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn axum_jwks_extractor_supports_dynamic_key_rotation_and_cooldown() {
        use std::sync::Mutex;
        use std::sync::atomic::AtomicUsize;

        use crate::auth::{
            Ed25519SigningKey, Ed25519VerifyingKey, JwkEntry, JwksError, JwksProvider,
            sign_jwt_eddsa_with_kid, sign_jwt_hs256_with_kid,
        };

        struct DynamicProvider {
            fetches: AtomicUsize,
            keys: Mutex<Vec<(Ed25519VerifyingKey, &'static str)>>,
        }

        impl JwksProvider for DynamicProvider {
            async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
                self.fetches.fetch_add(1, Ordering::SeqCst);
                self.keys
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|&(vk, kid)| JwkEntry::try_ed25519(kid, vk))
                    .collect()
            }
        }

        let sk1 = Ed25519SigningKey::from_bytes(&[0xA1; 32]);
        let sk2 = Ed25519SigningKey::from_bytes(&[0xB2; 32]);
        let state = test_jwks_state(
            &sk1,
            DynamicProvider {
                fetches: AtomicUsize::new(0),
                keys: Mutex::new(vec![
                    (sk1.verifying_key(), "k1"),
                    (sk2.verifying_key(), "k2"),
                ]),
            },
        );
        let app = build_jwks_router(Arc::clone(&state));
        let claims = jwks_claims("bob-7", "jti-rot-1");

        // 1. مفتاح k2 غير موجود في الكاش الأولي -> تحديث واحد -> 200 OK
        let tok_k2 = sign_jwt_eddsa_with_kid(&sk2, "k2", &claims).unwrap();
        let resp = send(&app, get_bearer("/secure", tok_k2.as_str())).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"bob-7");

        // 2-3. رفض خلط الخوارزميات EdDSA -> HS256 ورفض kid مجهول أثناء التبريد -> 401
        let confused_hs_tok = sign_jwt_hs256_with_kid(
            &Hs256Key::new(sk2.verifying_key().to_bytes()),
            "k2",
            &claims,
        )
        .unwrap();
        let tok_unknown = sign_jwt_eddsa_with_kid(&sk2, "k-evil", &claims).unwrap();
        for tok in [confused_hs_tok.as_str(), tok_unknown.as_str()] {
            assert_eq!(
                send_status(&app, get_bearer("/secure", tok)).await,
                StatusCode::UNAUTHORIZED
            );
        }

        // 4. إلغاء jti -> 401 حتى لو كان المفتاح والتوقيع سليمين
        state
            .revocations
            .revoke_until(claims.jti.as_deref().unwrap(), claims.exp);
        assert_eq!(
            send_status(&app, get_bearer("/secure", tok_k2.as_str())).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn axum_jwks_extractor_deduplicates_refresh_and_serves_cached_keys_during_slow_fetch() {
        use std::sync::atomic::AtomicUsize;
        use tokio::sync::Notify;

        use crate::auth::{
            Ed25519SigningKey, Ed25519VerifyingKey, JwkEntry, JwksError, JwksProvider,
            sign_jwt_eddsa_with_kid,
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

        let sk1 = Ed25519SigningKey::from_bytes(&[0xC1; 32]);
        let sk2 = Ed25519SigningKey::from_bytes(&[0xC2; 32]);
        let fetches = Arc::new(AtomicUsize::new(0));
        let fetch_started = Arc::new(Notify::new());
        let release_fetch = Arc::new(Notify::new());

        let state = test_jwks_state(
            &sk1,
            SlowProvider {
                fetches: Arc::clone(&fetches),
                fetch_started: Arc::clone(&fetch_started),
                release_fetch: Arc::clone(&release_fetch),
                keys: vec![(sk1.verifying_key(), "k1"), (sk2.verifying_key(), "k2")],
            },
        );
        let app = build_jwks_router(state);
        let claims = jwks_claims("carol-9", "jti-slow-1");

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
        let state = AppState::in_memory_for_tests().await.unwrap();
        let probes = build_probes_router(state);
        let (business, entered, release) = gated_route("/gated");
        let app = assemble_router(probes, business, Duration::from_secs(5), 1);

        // 1. نشبع مسار العمل بطلب واحد يستنفد حد التزامن (max_concurrency = 1).
        let busy_req = spawn_get_status(&app, "/gated", None);
        entered.notified().await;

        // 2. طلب عمل ثانٍ يُرفض فورًا بـ 503 Service Unavailable عبر LoadShedLayer.
        assert_eq!(
            send_status(&app, get_req("/gated")).await,
            StatusCode::SERVICE_UNAVAILABLE
        );

        // 3. فحوصات الحياة والجاهزية المعزولة (/healthz و /readyz) تبقى 200 OK رغم تشبّع مسارات العمل!
        for probe in ["/healthz", "/readyz"] {
            assert_eq!(
                send_status(&app, get_req(probe)).await,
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
        let token = sign_jwt_hs256(state.auth.auth_key_for_tests(), &claims).unwrap();

        for scheme in ["Bearer", "bearer", "BEARER", "BeArEr"] {
            assert_eq!(
                send_status(
                    &app,
                    get_with_auth("/me", format!("{scheme} {}", token.as_str())),
                )
                .await,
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
            assert_eq!(
                send_status(&app, post_json_bearer("/items", &token, payload)).await,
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
                let raw = bearer_from_parts(parts)?;
                let policy = JwtValidationPolicy::strict(
                    "https://auth.example.test",
                    "level-05-api",
                    Some("JWT"),
                    state.now_unix.load(Ordering::Relaxed),
                    DEFAULT_JWT_MAX_LEEWAY_SECS,
                    Some(DEFAULT_JWT_MAX_TOKEN_AGE_SECS),
                );
                verify_jwt_hs256_with_revocation(raw, &state.auth_key, &policy, &state.revocations)
                    .map(Self)
                    .map_err(|_| StatusCode::UNAUTHORIZED)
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
            send_status(&app, get_bearer("/leeway-me", token.as_str())).await,
            StatusCode::OK
        );

        // بعد الإلغاء بـ claims.exp وتشغيل prune_expired(claims.exp): لا يُبعَث الرمز أبدًا خلال [exp, exp + 30)
        state
            .revocations
            .revoke_until(claims.jti.as_deref().unwrap(), claims.exp);
        assert_eq!(state.revocations.prune_expired(claims.exp), 0);

        for ts in [claims.exp, claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1] {
            state.now_unix.store(ts, Ordering::Relaxed);
            assert_eq!(
                send_status(&app, get_bearer("/leeway-me", token.as_str())).await,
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

        // 1-3. Unauthenticated / blank subject -> 401; another user -> 404 (anti-enumeration)
        for (req, expected) in [
            (get_req(&path), StatusCode::UNAUTHORIZED),
            (
                get_bearer(&path, &blank_sub_token),
                StatusCode::UNAUTHORIZED,
            ),
            (get_bearer(&path, &bob_token), StatusCode::NOT_FOUND),
        ] {
            assert_eq!(send_status(&app, req).await, expected);
        }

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
}
