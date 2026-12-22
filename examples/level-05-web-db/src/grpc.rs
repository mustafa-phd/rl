//! الدرس 5.1ب: خدمة وعميل `gRPC` عبر `tonic` و `prost` بـ Rust نقي (دون `tonic-build` ولا `protoc`)
//! مع طبقات وسيط `tower` (`TimeoutLayer` و `ConcurrencyLimitLayer` و `LoadShedLayer`)
//! وتكييف أخطاء `BoxError` إلى رموز `tonic::Status` مع احترام عقد `poll_ready`.

use std::convert::Infallible;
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
use tower::{BoxError, Layer, Service};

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
pub trait ItemsService: Send + Sync + 'static {
    fn get_item(
        &self,
        request: Request<GetItemRequest>,
    ) -> impl Future<Output = Result<Response<GetItemResponse>, Status>> + Send;
}

/// تنفيذ خدمة `Items` فوق مخزن [`LibsqlStore`] مع تحويل أخطاء المدخلات إلى `tonic::Status`.
#[derive(Clone)]
pub struct LibsqlItemsService {
    store: Arc<LibsqlStore>,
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
        request: Request<GetItemRequest>,
    ) -> Result<Response<GetItemResponse>, Status> {
        let id = request.into_inner().id;
        if id <= 0 {
            return Err(Status::invalid_argument("item id must be positive"));
        }

        let item = self
            .store
            .get_by_id(id)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, item_id = id, "failed to load item from libsql");
                Status::internal("internal error")
            })?
            .ok_or_else(|| Status::not_found(format!("item {id} not found")))?;

        Ok(Response::new(GetItemResponse {
            id: item.id,
            name: item.name,
            role: item.role,
        }))
    }
}

struct GetItemUnarySvc<T>(Arc<T>);

impl<T: ItemsService> UnaryService<GetItemRequest> for GetItemUnarySvc<T> {
    type Response = GetItemResponse;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;

    fn call(&mut self, request: Request<GetItemRequest>) -> Self::Future {
        let inner = Arc::clone(&self.0);
        Box::pin(async move { inner.get_item(request).await })
    }
}

/// خادم `tonic` مبني يدويًا بـ `ProstCodec` و `tonic::server::Grpc` دون الحاجة إلى `protoc`.
pub struct ItemsServer<T> {
    inner: Arc<T>,
}

impl<T> Clone for ItemsServer<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T: ItemsService> ItemsServer<T> {
    /// يغلّف أي تنفيذ لـ [`ItemsService`] في خدمة `tower::Service` متوافقة مع `tonic`.
    pub fn new(inner: T) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

impl<T> NamedService for ItemsServer<T> {
    const NAME: &'static str = "level05.Items";
}

impl<T: ItemsService> Service<http::Request<BoxBody>> for ItemsServer<T> {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let inner = Arc::clone(&self.inner);
        match req.uri().path() {
            GET_ITEM_PATH => Box::pin(async move {
                let method = GetItemUnarySvc(inner);
                let codec = ProstCodec::<GetItemResponse, GetItemRequest>::default();
                let mut grpc = ServerGrpc::new(codec);
                Ok(grpc.unary(method, req).await)
            }),
            path => {
                let status = Status::unimplemented(format!("unknown gRPC path: {path}"));
                Box::pin(async move { Ok(status.into_http()) })
            }
        }
    }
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
            Status::unavailable(format!("gRPC service not ready: {}", err.into()))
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

fn map_box_error_to_status(err: BoxError) -> Status {
    if err.is::<tower::timeout::error::Elapsed>() {
        Status::deadline_exceeded("gRPC request timed out")
    } else if err.is::<tower::load_shed::error::Overloaded>() {
        Status::resource_exhausted("gRPC service overloaded")
    } else {
        tracing::error!(error = %err, "unexpected internal gRPC middleware error");
        Status::internal("internal error")
    }
}

impl<S> Service<http::Request<BoxBody>> for GrpcStatusError<S>
where
    S: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>, Error = BoxError>,
    S::Future: Send + 'static,
{
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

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
            let status = map_box_error_to_status(err);
            return Box::pin(async move { Ok(status.into_http()) });
        }

        let fut = self.inner.call(req);
        Box::pin(async move {
            match fut.await {
                Ok(resp) => Ok(resp),
                Err(err) => Ok(map_box_error_to_status(err).into_http()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::Notify;
    use tonic::Code;
    use tower::{
        limit::ConcurrencyLimitLayer, load_shed::LoadShedLayer, timeout::TimeoutLayer,
        ServiceBuilder,
    };

    use super::*;

    #[tokio::test]
    async fn unary_rpc_roundtrip_and_status_error_mapping() {
        let store = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
        let id = store.insert_item("nadia", "architect").await.unwrap();

        let server = ItemsServer::new(LibsqlItemsService::new(store));
        let mut client = ItemsClient::new(server);

        // 1. نداء أحادي ناجح عبر ProstCodec + tonic::server::Grpc + tonic::client::Grpc
        let resp = client
            .get_item(GetItemRequest { id })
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
        let invalid = client.get_item(GetItemRequest { id: 0 }).await.unwrap_err();
        assert_eq!(invalid.code(), Code::InvalidArgument);

        // 3. عنصر غير موجود -> Status::NotFound
        let missing = client
            .get_item(GetItemRequest { id: 9999 })
            .await
            .unwrap_err();
        assert_eq!(missing.code(), Code::NotFound);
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

        // 1. اختبار TimeoutLayer -> Code::DeadlineExceeded
        let slow_entered = Arc::new(Notify::new());
        let slow_release = Arc::new(Notify::new());
        let timeout_svc = ServiceBuilder::new()
            .layer(GrpcStatusErrorLayer)
            .layer(TimeoutLayer::new(Duration::from_millis(25)))
            .service(ItemsServer::new(GatedItemsService {
                entered: Arc::clone(&slow_entered),
                release: Arc::clone(&slow_release),
            }));
        let mut timeout_client = ItemsClient::new(timeout_svc);
        let timed_out = timeout_client
            .get_item(GetItemRequest { id: 1 })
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
            .service(ItemsServer::new(GatedItemsService {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }));

        let mut client1 = ItemsClient::new(limited_svc.clone());
        let req1 = tokio::spawn(async move { client1.get_item(GetItemRequest { id: 7 }).await });

        // انتظر حتى يحجز الطلب الأول التصريح الوحيد في ConcurrencyLimitLayer.
        entered.notified().await;

        // الطلب الثاني يُرفَض فورًا عبر LoadShedLayer بـ ResourceExhausted دون انتظار الأول.
        let mut client2 = ItemsClient::new(limited_svc);
        let shed_err = client2
            .get_item(GetItemRequest { id: 8 })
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
        fn assert_tonic_serve_bounds<L, S>(layer: &L, service: S) -> L::Service
        where
            L: Layer<S> + Clone,
            L::Service: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>>
                + Clone
                + Send
                + 'static,
        {
            layer.clone().layer(service)
        }

        let store = Arc::new(LibsqlStore::open_in_memory().await.unwrap());
        let id = store.insert_item("salma", "engineer").await.unwrap();
        let server = ItemsServer::new(LibsqlItemsService::new(store));

        // يجب تشغيل هذا داخل وقت تشغيل Tokio لأن tower::buffer::Buffer يستدعي tokio::spawn.
        let layers = ServiceBuilder::new()
            .layer(LoadShedLayer::new())
            .timeout(Duration::from_secs(3))
            .buffer(1024)
            .rate_limit(100, Duration::from_secs(1));

        let layered = assert_tonic_serve_bounds(&layers, server);
        let mut client = ItemsClient::new(layered.clone());
        let resp = client
            .get_item(GetItemRequest { id })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.id, id);
        assert_eq!(resp.name, "salma");
        assert_eq!(resp.role, "engineer");
    }

    #[tokio::test]
    async fn internal_errors_do_not_leak_sensitive_details_in_status_message() {
        // 1. خطأ وسيط غير متوقّع يحتوي على مسارات وأسماء جداول حساسة
        let sensitive_err: BoxError =
            std::io::Error::other("sqlite error: table secret_users at /var/lib/db/prod.sqlite")
                .into();
        let status = map_box_error_to_status(sensitive_err);
        assert_eq!(status.code(), Code::Internal);
        assert_eq!(status.message(), "internal error");
        assert!(!status.message().contains("secret_users"));
        assert!(!status.message().contains("/var/lib/db/prod.sqlite"));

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
        assert_eq!(middleware_err.code(), Code::Internal);
        assert_eq!(middleware_err.message(), "internal error");
        assert!(!middleware_err.message().contains("/srv/secrets/main.db"));

        // 3. خطأ قاعدة بيانات في LibsqlItemsService::get_item لا يسرّب اسم الجدول أو رسالة SQLite
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("grpc_err_leak.db");
        let store = Arc::new(LibsqlStore::open_file(&db_path).await.unwrap());
        let conn = store.open_connection().await.unwrap();
        conn.execute("DROP TABLE items", ()).await.unwrap();

        let svc = LibsqlItemsService::new(store);
        let db_err = svc
            .get_item(Request::new(GetItemRequest { id: 1 }))
            .await
            .unwrap_err();
        assert_eq!(db_err.code(), Code::Internal);
        assert_eq!(db_err.message(), "internal error");
        assert!(!db_err.message().contains("items"));
        assert!(!db_err.message().contains("no such table"));
    }

    #[tokio::test]
    async fn build_retry_client_stack_compiles_and_retries_idempotent_requests() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::retry::{Policy, RetryLayer};
        use tower::ServiceExt;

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
}
