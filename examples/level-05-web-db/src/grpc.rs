//! الدرس 5.1ب: خدمة وعميل `gRPC` عبر `tonic` و `prost` بـ Rust نقي (دون `tonic-build` ولا `protoc`)
//! مع طبقات وسيط `tower` (`TimeoutLayer` و `ConcurrencyLimitLayer` و `LoadShedLayer`)
//! وتكييف أخطاء `BoxError` إلى رموز `tonic::Status` مع احترام عقد `poll_ready`.

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tonic::body::BoxBody;
use tonic::client::Grpc as ClientGrpc;
use tonic::codec::ProstCodec;
use tonic::codegen::http::{self, uri::PathAndQuery};
use tonic::server::{Grpc as ServerGrpc, NamedService, UnaryService};
use tonic::{IntoRequest, Request, Response, Status};
use tower::{
    BoxError, Layer, Service,
    util::{
        Either, MapErr, MapResult,
        future::{EitherResponseFuture, MapErrFuture, MapResultFuture},
    },
};

use crate::bearer_auth::{AuthenticatedUser, BearerAuthenticator};
use crate::libsql_store::LibsqlStore;

/// المسار القياسي لنداء `gRPC` الأحادي لجلب عنصر بالمعرّف.
pub const GET_ITEM_PATH: &str = "/level05.Items/GetItem";

/// طلب `Protobuf` لجلب عنصر بالمعرّف (معرَّف مباشرة بـ `prost::Message` دون `protoc`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GetItemRequest {
    #[prost(int64, tag = "1")]
    pub id: i64,
}

/// استجابة `Protobuf` لعنصر مخزّن.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct GetItemResponse {
    #[prost(int64, tag = "1")]
    pub id: i64,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub role: String,
}

/// سمة خدمة `Items` الأحادية عبر `tonic`.
///
/// يفرض التوقيع استلام [`AuthenticatedUser`] الذي لا يُبنى إلا عبر [`BearerAuthenticator`]
/// عند حدّ [`ItemsServer`]، مما يمنع تنفيذ أي معالج `gRPC` غير مصادق عليه وقت الترجمة:
///
/// ```compile_fail,E0050
/// use level_05_web_db::grpc::{GetItemRequest, GetItemResponse, ItemsService};
/// use tonic::{Request, Response, Status};
///
/// struct UnauthenticatedSvc;
///
/// impl ItemsService for UnauthenticatedSvc {
///     // ❌ خطأ ترجمة E0050: لا يمكن إغفال معامل `user: AuthenticatedUser`
///     async fn get_item(
///         &self,
///         _request: Request<GetItemRequest>,
///     ) -> Result<Response<GetItemResponse>, Status> {
///         Err(Status::unimplemented("unimplemented"))
///     }
/// }
/// ```
pub trait ItemsService: Send + Sync + 'static {
    fn get_item(
        &self,
        user: AuthenticatedUser,
        request: Request<GetItemRequest>,
    ) -> impl Future<Output = Result<Response<GetItemResponse>, Status>> + Send;
}

/// تنفيذ خدمة `Items` فوق مخزن [`LibsqlStore`] مع عزل ملكية (`BOLA`) على مستوى SQL
/// ومنع تعداد المعرّفات (`Code::NotFound` موحّدة)، مع الاعتماد على [`AuthenticatedUser`]
/// الموثَّق عند حدّ [`ItemsServer`].
#[derive(Clone)]
pub struct LibsqlItemsService {
    store: Arc<LibsqlStore>,
}

impl fmt::Debug for LibsqlItemsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LibsqlItemsService").finish_non_exhaustive()
    }
}

impl LibsqlItemsService {
    /// ينشئ خدمة `gRPC` مربوطة بمخزن `libsql`.
    pub fn new(store: Arc<LibsqlStore>) -> Self {
        Self { store }
    }
}

impl ItemsService for LibsqlItemsService {
    async fn get_item(
        &self,
        user: AuthenticatedUser,
        request: Request<GetItemRequest>,
    ) -> Result<Response<GetItemResponse>, Status> {
        let actor = user
            .subject()
            .ok_or_else(|| Status::unauthenticated("unauthenticated"))?;

        let id = request.into_inner().id;
        if id <= 0 {
            return Err(Status::invalid_argument("item id must be positive"));
        }

        let item = self
            .store
            .get_by_id_for_owner(id, actor)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, item_id = id, "failed to load item from libsql");
                Status::internal("internal error")
            })?
            .ok_or_else(|| Status::not_found("item not found"))?;

        Ok(Response::new(GetItemResponse {
            id: item.id,
            name: item.name,
            role: item.role,
        }))
    }
}

/// محوّل أحادي بمستقبل ملموس واحد (دون `Box::pin` داخلي ودون `Option::take` مع ذعر عند الاستدعاء المتكرر).
struct GetItemUnarySvc<F>(F);

impl<F, Fut> UnaryService<GetItemRequest> for GetItemUnarySvc<F>
where
    F: FnMut(Request<GetItemRequest>) -> Fut,
    Fut: Future<Output = Result<Response<GetItemResponse>, Status>> + Send,
{
    type Response = GetItemResponse;
    type Future = Fut;

    fn call(&mut self, request: Request<GetItemRequest>) -> Self::Future {
        (self.0)(request)
    }
}

#[derive(Debug, Clone, Copy)]
enum StaticGrpcRejection {
    Unauthenticated,
    Unimplemented,
}

impl StaticGrpcRejection {
    fn into_http(self) -> http::Response<BoxBody> {
        match self {
            Self::Unauthenticated => Status::unauthenticated("unauthenticated").into_http(),
            Self::Unimplemented => Status::unimplemented("unimplemented gRPC method").into_http(),
        }
    }
}

enum ItemsServerFutureInner {
    Ready(StaticGrpcRejection),
    Unary(Pin<Box<dyn Future<Output = Result<http::Response<BoxBody>, Infallible>> + Send>>),
}

/// مستقبل خادم [`ItemsServer`]: يرفض المسارات غير المعروفة والمصادقة الفاشلة فورًا
/// دون تخصيص `Box::pin`، وينفّذ النداء الأحادي الصالح بصندوق واحد فقط دون تغليف مزدوج.
pub struct ItemsServerFuture(ItemsServerFutureInner);

impl Future for ItemsServerFuture {
    type Output = Result<http::Response<BoxBody>, Infallible>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut self.get_mut().0 {
            ItemsServerFutureInner::Ready(rejection) => Poll::Ready(Ok(rejection.into_http())),
            ItemsServerFutureInner::Unary(fut) => fut.as_mut().poll(cx),
        }
    }
}

/// خادم `tonic` مبني يدويًا بـ `ProstCodec` و `tonic::server::Grpc` دون الحاجة إلى `protoc`.
///
/// يملك الخادم حدّ المصادقة (`BearerAuthenticator`) بحيث لا يمكن إنشاء خادم أو تنفيذ
/// أي خدمة [`ItemsService`] دون التحقق المسبق من رمز `Bearer`:
///
/// ```compile_fail,E0061
/// use std::sync::Arc;
/// use level_05_web_db::grpc::{ItemsServer, LibsqlItemsService};
/// use level_05_web_db::libsql_store::LibsqlStore;
///
/// fn build_without_auth(store: Arc<LibsqlStore>) {
///     // ❌ خطأ ترجمة E0061: يتطلب ItemsServer::new محقّق Arc<BearerAuthenticator> صراحةً
///     let _server = ItemsServer::new(LibsqlItemsService::new(store));
/// }
/// ```
pub struct ItemsServer<T> {
    inner: Arc<T>,
    auth: Arc<BearerAuthenticator>,
}

impl<T> fmt::Debug for ItemsServer<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemsServer")
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl<T> Clone for ItemsServer<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            auth: Arc::clone(&self.auth),
        }
    }
}

impl<T: ItemsService> ItemsServer<T> {
    /// يغلّف أي تنفيذ لـ [`ItemsService`] مع محقّق [`BearerAuthenticator`] في خدمة `tower::Service`
    /// متوافقة مع `tonic` تفرض المصادقة عند حدّ الخادم قبل استدعاء منطق الخدمة.
    pub fn new(inner: T, auth: Arc<BearerAuthenticator>) -> Self {
        Self {
            inner: Arc::new(inner),
            auth,
        }
    }
}

impl<T> NamedService for ItemsServer<T> {
    const NAME: &'static str = "level05.Items";
}

impl<T: ItemsService> Service<http::Request<BoxBody>> for ItemsServer<T> {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = ItemsServerFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        if req.uri().path() != GET_ITEM_PATH {
            return ItemsServerFuture(ItemsServerFutureInner::Ready(
                StaticGrpcRejection::Unimplemented,
            ));
        }

        let Some(auth_header) = req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
        else {
            return ItemsServerFuture(ItemsServerFutureInner::Ready(
                StaticGrpcRejection::Unauthenticated,
            ));
        };

        let Ok(user) = self.auth.authenticate_header(auth_header) else {
            return ItemsServerFuture(ItemsServerFutureInner::Ready(
                StaticGrpcRejection::Unauthenticated,
            ));
        };

        let inner = Arc::clone(&self.inner);
        ItemsServerFuture(ItemsServerFutureInner::Unary(Box::pin(run_get_item_unary(
            inner, user, req,
        ))))
    }
}

async fn run_get_item_unary<T: ItemsService>(
    inner: Arc<T>,
    user: AuthenticatedUser,
    req: http::Request<BoxBody>,
) -> Result<http::Response<BoxBody>, Infallible> {
    // نُصرّح بـ `+ Send + 'a` بدل `async fn` لتثبيت عمر الاستعارة قبل `Box::pin`.
    #[allow(clippy::manual_async_fn)]
    fn dispatch<'a, T: ItemsService>(
        inner: &'a T,
        user: AuthenticatedUser,
        req: http::Request<BoxBody>,
    ) -> impl Future<Output = http::Response<BoxBody>> + Send + 'a {
        async move {
            let method = GetItemUnarySvc(move |request| inner.get_item(user.clone(), request));
            let codec = ProstCodec::<GetItemResponse, GetItemRequest>::default();
            let mut grpc = ServerGrpc::new(codec);
            grpc.unary(method, req).await
        }
    }

    Ok(dispatch(&*inner, user, req).await)
}

/// عميل `tonic` يستخدم `tonic::client::Grpc` و `ProstCodec` دون توليد شيفرة `protoc`.
pub struct ItemsClient<T> {
    inner: ClientGrpc<T>,
}

impl<T> ItemsClient<T>
where
    T: tonic::client::GrpcService<BoxBody>,
    T::Error: Into<BoxError>,
    T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as tonic::codegen::Body>::Error: Into<BoxError> + Send,
{
    /// ينشئ عميل `ItemsClient` فوق أي خدمة نقل أو سلسلة وسيط `tower`.
    pub fn new(inner: T) -> Self {
        Self {
            inner: ClientGrpc::new(inner),
        }
    }

    /// يستدعي RPC الأحادي `GetItem` ويعيد الاستجابة أو `tonic::Status`.
    #[allow(clippy::result_large_err)]
    pub async fn get_item(
        &mut self,
        request: impl IntoRequest<GetItemRequest>,
    ) -> Result<Response<GetItemResponse>, Status> {
        self.inner.ready().await.map_err(|err| {
            let err = err.into();
            tracing::error!(error = %err, "gRPC client transport not ready");
            Status::unavailable("gRPC service not ready")
        })?;
        let codec = ProstCodec::<GetItemRequest, GetItemResponse>::default();
        let path = PathAndQuery::from_static(GET_ITEM_PATH);
        self.inner.unary(request.into_request(), path, codec).await
    }
}

/// طبقة `tower::Layer` تحوّل أخطاء `BoxError` من `TimeoutLayer`/`LoadShedLayer` إلى `tonic::Status`
/// مع تخزين أخطاء الجاهزية في `poll_ready` واختصار `call` دون استدعاء الخدمة الداخلية الفاشلة.
#[derive(Debug, Clone, Copy, Default)]
pub struct GrpcStatusErrorLayer;

impl<S> Layer<S> for GrpcStatusErrorLayer {
    type Service = GrpcStatusError<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GrpcStatusError {
            inner,
            pending_err: None,
        }
    }
}

/// خدمة وسيط تحوّل `BoxError` إلى استجابة `gRPC` (`tonic::Status`) وتُرجع `Error = Infallible`.
pub struct GrpcStatusError<S> {
    inner: S,
    pending_err: Option<BoxError>,
}

impl<S: Clone> Clone for GrpcStatusError<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            pending_err: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum MappedGrpcStatus {
    DeadlineExceeded,
    ResourceExhausted,
    Internal,
}

impl MappedGrpcStatus {
    fn from_box_error(err: BoxError) -> Self {
        if err.is::<tower::timeout::error::Elapsed>() {
            Self::DeadlineExceeded
        } else if err.is::<tower::load_shed::error::Overloaded>() {
            Self::ResourceExhausted
        } else {
            tracing::error!(error = %err, "unexpected internal gRPC middleware error");
            Self::Internal
        }
    }

    fn into_status(self) -> Status {
        match self {
            Self::DeadlineExceeded => Status::deadline_exceeded("gRPC request timed out"),
            Self::ResourceExhausted => Status::resource_exhausted("gRPC service overloaded"),
            Self::Internal => Status::internal("internal error"),
        }
    }
}

#[cfg(test)]
fn map_box_error_to_status(err: BoxError) -> Status {
    MappedGrpcStatus::from_box_error(err).into_status()
}

/// مستقبل جاهز فورًا لتحويل خطأ جاهزية `poll_ready` إلى استجابة `tonic::Status` دون `Box::pin`.
#[derive(Debug)]
pub struct ReadyStatusFuture {
    status: MappedGrpcStatus,
}

impl Future for ReadyStatusFuture {
    type Output = Result<http::Response<BoxBody>, Infallible>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(Ok(self.status.into_status().into_http()))
    }
}

type MapInnerResultFn =
    fn(Result<http::Response<BoxBody>, BoxError>) -> Result<http::Response<BoxBody>, BoxError>;
type MapErrNeverFn = fn(BoxError) -> Infallible;

fn map_inner_result(
    res: Result<http::Response<BoxBody>, BoxError>,
) -> Result<http::Response<BoxBody>, BoxError> {
    match res {
        Ok(resp) => Ok(resp),
        Err(err) => Ok(MappedGrpcStatus::from_box_error(err)
            .into_status()
            .into_http()),
    }
}

// `map_inner_result` converts every `Err(BoxError)` into `Ok(Status::into_http())`,
// so `MapErr` never invokes this error-mapping function on any reachable execution path.
fn map_err_never(_err: BoxError) -> Infallible {
    loop {
        std::hint::spin_loop();
    }
}

/// مستقبل ملموس بلا `Box::pin` لخدمة [`GrpcStatusError`]: يعيد أخطاء الجاهزية فورًا عبر
/// [`ReadyStatusFuture`] أو يطوي أخطاء المستقبل الداخلي `F` في مكانه بصفر تخصيص على الكومة.
pub type GrpcStatusErrorFuture<F> = EitherResponseFuture<
    ReadyStatusFuture,
    MapErrFuture<MapResultFuture<F, MapInnerResultFn>, MapErrNeverFn>,
>;

struct ReadyStatusAdapter(MappedGrpcStatus);

impl Service<http::Request<BoxBody>> for ReadyStatusAdapter {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = ReadyStatusFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: http::Request<BoxBody>) -> Self::Future {
        ReadyStatusFuture { status: self.0 }
    }
}

struct InnerGrpcRefSvc<'a, S>(&'a mut S);

impl<S> Service<http::Request<BoxBody>> for InnerGrpcRefSvc<'_, S>
where
    S: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>, Error = BoxError>,
{
    type Response = http::Response<BoxBody>;
    type Error = BoxError;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        self.0.call(req)
    }
}

impl<S> Service<http::Request<BoxBody>> for GrpcStatusError<S>
where
    S: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>, Error = BoxError>,
{
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = GrpcStatusErrorFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.pending_err.is_some() {
            return Poll::Ready(Ok(()));
        }
        match self.inner.poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => {
                self.pending_err = Some(err);
                Poll::Ready(Ok(()))
            }
        }
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        if let Some(err) = self.pending_err.take() {
            let mapped = MappedGrpcStatus::from_box_error(err);
            return Either::<
                ReadyStatusAdapter,
                MapErr<MapResult<InnerGrpcRefSvc<'_, S>, MapInnerResultFn>, MapErrNeverFn>,
            >::Left(ReadyStatusAdapter(mapped))
            .call(req);
        }

        Either::<
            ReadyStatusAdapter,
            MapErr<MapResult<InnerGrpcRefSvc<'_, S>, MapInnerResultFn>, MapErrNeverFn>,
        >::Right(MapErr::new(
            MapResult::new(
                InnerGrpcRefSvc(&mut self.inner),
                map_inner_result as MapInnerResultFn,
            ),
            map_err_never as MapErrNeverFn,
        ))
        .call(req)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::Notify;
    use tonic::Code;
    use tower::{
        ServiceBuilder, limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer,
        timeout::TimeoutLayer,
    };

    use super::*;
    use crate::auth::{Audience, Hs256Key, JwtClaims, sign_jwt_hs256};
    use crate::bearer_auth::DEFAULT_AUTH_NOW_UNIX;
    use tonic::metadata::MetadataValue;

    fn test_claims(auth: &BearerAuthenticator, sub: &str, jti: &str) -> JwtClaims {
        JwtClaims {
            sub: sub.to_string(),
            iss: auth.auth_issuer().to_string(),
            aud: Audience::Single(auth.auth_audience().to_string()),
            jti: Some(jti.to_string()),
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 30),
            exp: DEFAULT_AUTH_NOW_UNIX + 300,
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 30),
        }
    }

    fn signed_bearer_for(auth: &BearerAuthenticator, sub: &str, jti: &str) -> String {
        let claims = test_claims(auth, sub, jti);
        sign_jwt_hs256(auth.auth_key_for_tests(), &claims)
            .unwrap()
            .as_str()
            .to_string()
    }

    fn request_with_auth(id: i64, auth_value: &str) -> Request<GetItemRequest> {
        let mut req = Request::new(GetItemRequest { id });
        req.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(auth_value).unwrap(),
        );
        req
    }

    fn request_with_bearer(id: i64, token: &str) -> Request<GetItemRequest> {
        request_with_auth(id, &format!("Bearer {token}"))
    }

    async fn assert_unauthenticated<T>(
        client: &mut ItemsClient<T>,
        req: impl IntoRequest<GetItemRequest>,
    ) where
        T: tonic::client::GrpcService<BoxBody>,
        T::Error: Into<BoxError>,
        T::ResponseBody: tonic::codegen::Body<Data = tonic::codegen::Bytes> + Send + 'static,
        <T::ResponseBody as tonic::codegen::Body>::Error: Into<BoxError> + Send,
    {
        let err = client.get_item(req).await.unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
        assert_eq!(err.message(), "unauthenticated");
    }

    #[tokio::test]
    async fn unary_rpc_roundtrip_and_status_error_mapping() {
        let store = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
        let auth = Arc::new(BearerAuthenticator::for_tests());
        let id = store.insert_item("nadia", "architect").await.unwrap();
        let owner_token = signed_bearer_for(&auth, "architect", "jti-grpc-roundtrip");

        let server = ItemsServer::new(LibsqlItemsService::new(store), auth);
        let mut client = ItemsClient::new(server);

        // 1. نداء أحادي ناجح للمالك الموثَّق عبر ProstCodec + tonic::server::Grpc + tonic::client::Grpc
        let resp = client
            .get_item(request_with_bearer(id, &owner_token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            resp,
            GetItemResponse {
                id,
                name: "nadia".to_string(),
                role: "architect".to_string(),
            }
        );

        // 2. معرّف غير صالح -> Status::InvalidArgument
        let invalid = client
            .get_item(request_with_bearer(0, &owner_token))
            .await
            .unwrap_err();
        assert_eq!(invalid.code(), Code::InvalidArgument);

        // 3. عنصر غير موجود -> Status::NotFound برسالة موحّدة
        let missing = client
            .get_item(request_with_bearer(9999, &owner_token))
            .await
            .unwrap_err();
        assert_eq!(missing.code(), Code::NotFound);
        assert_eq!(missing.message(), "item not found");
    }

    #[tokio::test]
    async fn get_item_enforces_bearer_auth_revocation_and_bola_anti_enumeration() {
        let store = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
        let auth = Arc::new(BearerAuthenticator::for_tests());
        let alice_item_id = store.insert_item("alice-secret", "alice").await.unwrap();

        let alice_token = signed_bearer_for(&auth, "alice", "jti-grpc-alice");
        let bob_token = signed_bearer_for(&auth, "bob", "jti-grpc-bob");
        let blank_sub_token = signed_bearer_for(&auth, "   ", "jti-grpc-blank-sub");

        let server = ItemsServer::new(
            LibsqlItemsService::new(Arc::clone(&store)),
            Arc::clone(&auth),
        );
        let mut client = ItemsClient::new(server);

        let queries_before_unauth = store.query_count();

        // 1. غياب ترويسة authorization في MetadataMap -> Code::Unauthenticated دون لمس قاعدة البيانات
        assert_unauthenticated(&mut client, GetItemRequest { id: alice_item_id }).await;

        // 2. مخطط خاطئ أو رمز غير صالح أو alg: none -> Code::Unauthenticated
        let valid_claims = test_claims(&auth, "alice", "jti-grpc-alg-none");
        let none_header = token_primitives::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload_b64 =
            token_primitives::base64url_encode(&serde_json::to_vec(&valid_claims).unwrap());
        let alg_none_token = format!("{none_header}.{payload_b64}.sig");

        for bad_auth in [
            format!("Basic {alice_token}"),
            "Bearer ".to_string(),
            "Bearer not-a-jwt".to_string(),
            format!("Bearer {alg_none_token}"),
        ] {
            assert_unauthenticated(&mut client, request_with_auth(alice_item_id, &bad_auth)).await;
        }

        // 3-6. توقيع خاطئ، رمز منتهي، sub فارغ، أو رمز مُلغى -> Code::Unauthenticated
        let bad_sig_token = sign_jwt_hs256(
            &Hs256Key::new([0x99; 32]),
            &test_claims(&auth, "alice", "jti-grpc-bad-sig"),
        )
        .unwrap();
        let expired_claims = JwtClaims {
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            exp: DEFAULT_AUTH_NOW_UNIX - 1,
            ..test_claims(&auth, "alice", "jti-grpc-expired")
        };
        let expired_token = sign_jwt_hs256(auth.auth_key_for_tests(), &expired_claims).unwrap();
        let revoked_claims = test_claims(&auth, "alice", "jti-grpc-revoked");
        let revoked_token = sign_jwt_hs256(auth.auth_key_for_tests(), &revoked_claims).unwrap();
        auth.revocations()
            .revoke_until("jti-grpc-revoked", revoked_claims.exp);

        for tok in [
            bad_sig_token.as_str(),
            expired_token.as_str(),
            blank_sub_token.as_str(),
            revoked_token.as_str(),
        ] {
            assert_unauthenticated(&mut client, request_with_bearer(alice_item_id, tok)).await;
        }

        // لم يُنفَّذ أي استعلام SQL طوال جميع محاولات المصادقة الفاشلة (فشل مغلق).
        assert_eq!(store.query_count(), queries_before_unauth);

        // 7. مستخدم موثَّق آخر (bob) يطلب عنصر alice -> Code::NotFound برسالة مطابقة لمعرّف غير موجود (لا PermissionDenied)
        let cross_owner_err = client
            .get_item(request_with_bearer(alice_item_id, &bob_token))
            .await
            .unwrap_err();
        let non_existent_err = client
            .get_item(request_with_bearer(99_999, &bob_token))
            .await
            .unwrap_err();
        assert_eq!(cross_owner_err.code(), Code::NotFound);
        assert_eq!(non_existent_err.code(), Code::NotFound);
        assert_eq!(cross_owner_err.message(), non_existent_err.message());
        assert_eq!(cross_owner_err.message(), "item not found");

        // 8. قراءة المالك الصالح (alice) مع دعم مطابقة Bearer غير حساسة لحالة الأحرف (RFC 9110)
        let owner_resp = client
            .get_item(request_with_auth(
                alice_item_id,
                &format!("bearer {alice_token}"),
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            owner_resp,
            GetItemResponse {
                id: alice_item_id,
                name: "alice-secret".to_string(),
                role: "alice".to_string(),
            }
        );
    }

    #[tokio::test]
    async fn tower_timeout_and_load_shed_middleware_map_to_grpc_status() {
        struct GatedItemsService {
            entered: Arc<Notify>,
            release: Arc<Notify>,
        }

        impl ItemsService for GatedItemsService {
            async fn get_item(
                &self,
                _user: AuthenticatedUser,
                request: Request<GetItemRequest>,
            ) -> Result<Response<GetItemResponse>, Status> {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(Response::new(GetItemResponse {
                    id: request.into_inner().id,
                    name: "gated".to_string(),
                    role: "worker".to_string(),
                }))
            }
        }

        let auth = Arc::new(BearerAuthenticator::for_tests());
        let worker_token = signed_bearer_for(&auth, "worker", "jti-grpc-gated");

        // 1. اختبار TimeoutLayer -> Code::DeadlineExceeded
        let slow_entered = Arc::new(Notify::new());
        let slow_release = Arc::new(Notify::new());
        let timeout_svc = ServiceBuilder::new()
            .layer(GrpcStatusErrorLayer)
            .layer(TimeoutLayer::new(Duration::from_millis(25)))
            .service(ItemsServer::new(
                GatedItemsService {
                    entered: Arc::clone(&slow_entered),
                    release: Arc::clone(&slow_release),
                },
                Arc::clone(&auth),
            ));
        let mut timeout_client = ItemsClient::new(timeout_svc);
        let timed_out = timeout_client
            .get_item(request_with_bearer(1, &worker_token))
            .await
            .unwrap_err();
        assert_eq!(timed_out.code(), Code::DeadlineExceeded);

        // 2. اختبار LoadShedLayer + ConcurrencyLimitLayer(1) -> Code::ResourceExhausted
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let limited_svc = ServiceBuilder::new()
            .layer(GrpcStatusErrorLayer)
            .layer(LoadShedLayer::new())
            .layer(ConcurrencyLimitLayer::new(1))
            .layer(TimeoutLayer::new(Duration::from_secs(5)))
            .service(ItemsServer::new(
                GatedItemsService {
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                },
                Arc::clone(&auth),
            ));

        let mut client1 = ItemsClient::new(limited_svc.clone());
        let worker_token: Arc<str> = Arc::from(worker_token);
        let tok1 = Arc::clone(&worker_token);
        let req1 =
            tokio::spawn(async move { client1.get_item(request_with_bearer(7, &tok1)).await });

        // انتظر حتى يحجز الطلب الأول التصريح الوحيد في ConcurrencyLimitLayer.
        entered.notified().await;

        // الطلب الثاني يُرفَض فورًا عبر LoadShedLayer بـ ResourceExhausted دون انتظار الأول.
        let mut client2 = ItemsClient::new(limited_svc);
        let shed_err = client2
            .get_item(request_with_bearer(8, &worker_token))
            .await
            .unwrap_err();
        assert_eq!(shed_err.code(), Code::ResourceExhausted);

        // أطلق الطلب الأول وتحقّق من نجاحه.
        release.notify_one();
        let ok_resp = req1.await.unwrap().unwrap().into_inner();
        assert_eq!(ok_resp.id, 7);
        assert_eq!(ok_resp.name, "gated");
    }

    #[tokio::test]
    async fn buffered_rate_limit_stack_satisfies_tonic_serve_clone_bounds() {
        fn assert_tonic_serve_bounds<L, S>(layer: L, service: S) -> L::Service
        where
            L: Layer<S> + Clone,
            L::Service: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>>
                + Clone
                + Send
                + 'static,
        {
            layer.layer(service)
        }

        let store = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
        let auth = Arc::new(BearerAuthenticator::for_tests());
        let id = store.insert_item("salma", "engineer").await.unwrap();
        let owner_token = signed_bearer_for(&auth, "engineer", "jti-grpc-buffered");
        let server = ItemsServer::new(LibsqlItemsService::new(store), auth);

        // يجب تشغيل هذا داخل وقت تشغيل Tokio لأن tower::buffer::Buffer يستدعي tokio::spawn.
        let layers = ServiceBuilder::new()
            .layer(LoadShedLayer::new())
            .timeout(Duration::from_secs(3))
            .buffer(1024)
            .rate_limit(100, Duration::from_secs(1));

        let layered = assert_tonic_serve_bounds(layers, server);
        let mut client = ItemsClient::new(layered);
        let resp = client
            .get_item(request_with_bearer(id, &owner_token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.id, id);
        assert_eq!(resp.name, "salma");
        assert_eq!(resp.role, "engineer");
    }

    #[tokio::test]
    async fn internal_errors_do_not_leak_sensitive_details_in_status_message() {
        fn assert_redacted_internal(status: &Status, forbidden: &[&str]) {
            assert_eq!(status.code(), Code::Internal);
            assert_eq!(status.message(), "internal error");
            for secret in forbidden {
                assert!(!status.message().contains(secret));
            }
        }

        // 1. خطأ وسيط غير متوقّع يحتوي على مسارات وأسماء جداول حساسة
        let sensitive_err: BoxError =
            std::io::Error::other("sqlite error: table secret_users at /var/lib/db/prod.sqlite")
                .into();
        assert_redacted_internal(
            &map_box_error_to_status(sensitive_err),
            &["secret_users", "/var/lib/db/prod.sqlite"],
        );

        // 2. خطأ طبقة الوسيط عبر GrpcStatusErrorLayer لا يسرّب تفاصيل الخطأ الداخلي
        let failing_svc =
            ServiceBuilder::new()
                .layer(GrpcStatusErrorLayer)
                .service(tower::service_fn(|_req: http::Request<BoxBody>| async {
                    Err::<http::Response<BoxBody>, BoxError>(
                        std::io::Error::other("db panic: /srv/secrets/main.db").into(),
                    )
                }));
        let mut failing_client = ItemsClient::new(failing_svc);
        let middleware_err = failing_client
            .get_item(GetItemRequest { id: 1 })
            .await
            .unwrap_err();
        assert_redacted_internal(&middleware_err, &["/srv/secrets/main.db"]);

        // 3. خطأ قاعدة بيانات في LibsqlItemsService::get_item لا يسرّب اسم الجدول أو رسالة SQLite
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("grpc_err_leak.db");
        let store = Arc::new(LibsqlStore::open_file(&db_path).await.unwrap());
        let conn = store.open_connection().await.unwrap();
        conn.execute("DROP TABLE items", ()).await.unwrap();

        let auth = Arc::new(BearerAuthenticator::for_tests());
        let owner_token = signed_bearer_for(&auth, "alice", "jti-grpc-db-err");
        let server = ItemsServer::new(LibsqlItemsService::new(store), Arc::clone(&auth));
        let debug_repr = format!("{server:?}");
        assert!(debug_repr.contains("[REDACTED]"));
        assert!(!debug_repr.contains("90, 90, 90"));

        let mut db_client = ItemsClient::new(server);
        let db_err = db_client
            .get_item(request_with_bearer(1, &owner_token))
            .await
            .unwrap_err();
        assert_redacted_internal(&db_err, &["items", "no such table"]);
    }

    #[tokio::test]
    async fn mock_items_service_rejects_missing_expired_and_revoked_tokens_at_server_boundary() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct StaticMockItemsService {
            calls: Arc<AtomicUsize>,
        }

        impl ItemsService for StaticMockItemsService {
            async fn get_item(
                &self,
                user: AuthenticatedUser,
                request: Request<GetItemRequest>,
            ) -> Result<Response<GetItemResponse>, Status> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(Response::new(GetItemResponse {
                    id: request.into_inner().id,
                    name: "static-item".to_string(),
                    role: user.subject().unwrap_or_default().to_string(),
                }))
            }
        }

        let auth = Arc::new(BearerAuthenticator::for_tests());
        let calls = Arc::new(AtomicUsize::new(0));
        let server = ItemsServer::new(
            StaticMockItemsService {
                calls: Arc::clone(&calls),
            },
            Arc::clone(&auth),
        );
        let mut client = ItemsClient::new(server);

        // 1. غياب الترويسة ورمز غير صالح
        assert_unauthenticated(&mut client, GetItemRequest { id: 42 }).await;
        assert_unauthenticated(&mut client, request_with_auth(42, "Bearer not-a-jwt")).await;

        // 2. رمز منتهي الصلاحية
        let expired_claims = JwtClaims {
            iat: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            nbf: Some(DEFAULT_AUTH_NOW_UNIX - 50),
            exp: DEFAULT_AUTH_NOW_UNIX - 1,
            ..test_claims(&auth, "carol", "jti-mock-expired")
        };
        let expired_token = sign_jwt_hs256(auth.auth_key_for_tests(), &expired_claims).unwrap();
        assert_unauthenticated(&mut client, request_with_bearer(42, expired_token.as_str())).await;

        // 3. رمز مُلغى في قائمة RevocationList
        let revoked_claims = test_claims(&auth, "carol", "jti-mock-revoked");
        let revoked_token = sign_jwt_hs256(auth.auth_key_for_tests(), &revoked_claims).unwrap();
        auth.revocations()
            .revoke_until("jti-mock-revoked", revoked_claims.exp);
        assert_unauthenticated(&mut client, request_with_bearer(42, revoked_token.as_str())).await;

        // لم تُستدعَ الخدمة الوهمية إطلاقًا قبل نجاح المصادقة عند حدّ ItemsServer.
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 4. رمز صالح يمرّر AuthenticatedUser الموثَّق مباشرةً إلى الخدمة
        let valid_token = signed_bearer_for(&auth, "carol", "jti-mock-valid");
        let resp = client
            .get_item(request_with_bearer(42, &valid_token))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(resp.id, 42);
        assert_eq!(resp.name, "static-item");
        assert_eq!(resp.role, "carol");
    }

    #[tokio::test]
    async fn unknown_grpc_path_returns_static_unimplemented_without_reflecting_path() {
        use tower::ServiceExt;

        struct NoopItemsService;
        impl ItemsService for NoopItemsService {
            async fn get_item(
                &self,
                _user: AuthenticatedUser,
                _request: Request<GetItemRequest>,
            ) -> Result<Response<GetItemResponse>, Status> {
                unreachable!("unknown path must never invoke ItemsService")
            }
        }

        let auth = Arc::new(BearerAuthenticator::for_tests());
        let server = ItemsServer::new(NoopItemsService, auth);

        let untrusted_path = "/evil.Probe/LeakSecretPath";
        let req = http::Request::builder()
            .uri(untrusted_path)
            .body(tonic::body::empty_body())
            .unwrap();
        let resp = server.oneshot(req).await.unwrap();
        let status = Status::from_header_map(resp.headers()).expect("grpc-status header");

        assert_eq!(status.code(), Code::Unimplemented);
        assert_eq!(status.message(), "unimplemented gRPC method");
        assert!(!status.message().contains("evil"));
        assert!(!status.message().contains("LeakSecretPath"));
    }

    #[tokio::test]
    async fn build_retry_client_stack_compiles_and_retries_idempotent_requests() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::ServiceExt;
        use tower::retry::{Policy, RetryLayer};

        #[derive(Clone)]
        struct RetryOncePolicy {
            remaining: usize,
        }

        impl Policy<http::Request<BoxBody>, http::Response<BoxBody>, BoxError> for RetryOncePolicy {
            type Future = std::future::Ready<()>;

            fn retry(
                &mut self,
                _req: &mut http::Request<BoxBody>,
                result: &mut Result<http::Response<BoxBody>, BoxError>,
            ) -> Option<Self::Future> {
                if result.is_err() && self.remaining > 0 {
                    self.remaining -= 1;
                    Some(std::future::ready(()))
                } else {
                    None
                }
            }

            fn clone_request(
                &mut self,
                req: &http::Request<BoxBody>,
            ) -> Option<http::Request<BoxBody>> {
                let mut cloned = http::Request::builder()
                    .method(req.method().clone())
                    .uri(req.uri().clone())
                    .body(tonic::body::empty_body())
                    .ok()?;
                *cloned.headers_mut() = req.headers().clone();
                Some(cloned)
            }
        }

        fn build_retry_client<S, P>(
            channel: S,
            policy: P,
        ) -> impl Service<http::Request<BoxBody>, Response = http::Response<BoxBody>, Error = BoxError>
        where
            S: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>> + Clone,
            S::Error: Into<BoxError>,
            P: Policy<http::Request<BoxBody>, http::Response<BoxBody>, BoxError> + Clone,
        {
            ServiceBuilder::new()
                .layer(TimeoutLayer::new(Duration::from_secs(5)))
                .layer(RetryLayer::new(policy))
                .layer(TimeoutLayer::new(Duration::from_secs(1)))
                .service(channel)
        }

        let attempts = Arc::new(AtomicUsize::new(0));
        let flaky_channel = tower::service_fn({
            let attempts = Arc::clone(&attempts);
            move |_req: http::Request<BoxBody>| {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err::<http::Response<BoxBody>, std::io::Error>(std::io::Error::other(
                            "transient transport error",
                        ))
                    } else {
                        Ok(http::Response::new(tonic::body::empty_body()))
                    }
                }
            }
        });

        let mut client = build_retry_client(flaky_channel, RetryOncePolicy { remaining: 1 });
        let req = http::Request::builder()
            .uri(GET_ITEM_PATH)
            .body(tonic::body::empty_body())
            .unwrap();
        let resp = client.ready().await.unwrap().call(req).await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn grpc_adapters_are_panic_free_on_repeated_calls_and_polls() {
        use std::task::Waker;

        // 1. Repeated `UnaryService::call` on `GetItemUnarySvc` does not panic.
        let mut unary = GetItemUnarySvc(|req: Request<GetItemRequest>| {
            let id = req.into_inner().id;
            async move {
                Ok(Response::new(GetItemResponse {
                    id,
                    name: "ok".to_string(),
                    role: "owner".to_string(),
                }))
            }
        });
        let first = unary
            .call(Request::new(GetItemRequest { id: 1 }))
            .await
            .unwrap();
        let second = unary
            .call(Request::new(GetItemRequest { id: 2 }))
            .await
            .unwrap();
        assert_eq!(first.into_inner().id, 1);
        assert_eq!(second.into_inner().id, 2);

        // 2. Repeated polls of `ReadyStatusFuture` and `ItemsServerFuture::Ready` do not panic.
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let mut ready_fut = ReadyStatusFuture {
            status: MappedGrpcStatus::ResourceExhausted,
        };
        for _ in 0..2 {
            let Poll::Ready(Ok(resp)) = Pin::new(&mut ready_fut).poll(&mut cx) else {
                panic!("expected immediate Ready response");
            };
            assert_eq!(
                Status::from_header_map(resp.headers()).unwrap().code(),
                Code::ResourceExhausted
            );
        }

        let mut server_fut = ItemsServerFuture(ItemsServerFutureInner::Ready(
            StaticGrpcRejection::Unauthenticated,
        ));
        for _ in 0..2 {
            let Poll::Ready(Ok(resp)) = Pin::new(&mut server_fut).poll(&mut cx) else {
                panic!("expected immediate Ready rejection");
            };
            assert_eq!(
                Status::from_header_map(resp.headers()).unwrap().code(),
                Code::Unauthenticated
            );
        }
    }
}
