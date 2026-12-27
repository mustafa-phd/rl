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
#[cfg_attr(not(test), allow(dead_code))]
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

/// محوّل أحادي بمستقبل ملموس واحد ينقل [`AuthenticatedUser`] مرة واحدة دون استنساخ ودون ذعر.
struct SingleShotGetItemUnarySvc<F> {
    user: Option<AuthenticatedUser>,
    handler: F,
}

impl<F, Fut> UnaryService<GetItemRequest> for SingleShotGetItemUnarySvc<F>
where
    F: FnMut(Option<AuthenticatedUser>, Request<GetItemRequest>) -> Fut,
    Fut: Future<Output = Result<Response<GetItemResponse>, Status>> + Send,
{
    type Response = GetItemResponse;
    type Future = Fut;

    fn call(&mut self, request: Request<GetItemRequest>) -> Self::Future {
        (self.handler)(self.user.take(), request)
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
            let method = SingleShotGetItemUnarySvc {
                user: Some(user),
                handler: move |user, request| async move {
                    let Some(user) = user else {
                        return Err(Status::internal("unary handler already consumed"));
                    };
                    inner.get_item(user, request).await
                },
            };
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
mod tests;
