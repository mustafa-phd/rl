use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use http_body_util::{BodyExt, Full};
use level_05_web_db::auth::{Audience, Hs256Key, JwtClaims, RevocationList, sign_jwt_hs256};
use level_05_web_db::bearer_auth::{AuthenticatedUser, BearerAuthenticator, DEFAULT_AUTH_NOW_UNIX};
use level_05_web_db::grpc::{
    GET_ITEM_PATH, GetItemRequest, GetItemResponse, GrpcStatusErrorLayer, ItemsServer, ItemsService,
};
use level_05_web_db::web::{MAX_REWRITTEN_URI_LEN, PrefixError, PrefixLayer};
use rl_alloc_counter::{AllocDelta, assert_allocs_eq, assert_max_allocs, assert_zero_allocs};
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::codegen::{Bytes, http};
use tonic::server::{Grpc as ServerGrpc, UnaryService};
use tonic::{Code, Request, Response, Status};
use tower::{BoxError, Layer, Service};

use super::ALLOC;

struct StaticZeroAllocItemsService;

impl ItemsService for StaticZeroAllocItemsService {
    async fn get_item(
        &self,
        _user: AuthenticatedUser,
        request: Request<GetItemRequest>,
    ) -> Result<Response<GetItemResponse>, Status> {
        Ok(Response::new(GetItemResponse {
            id: request.into_inner().id,
            name: String::new(),
            role: String::new(),
        }))
    }
}

// Reference double-boxed unary adapter mirroring the previous nested Box::pin dispatch.
struct DoubleBoxedUnarySvc<T>(Arc<T>, Option<AuthenticatedUser>);

impl<T: ItemsService> UnaryService<GetItemRequest> for DoubleBoxedUnarySvc<T> {
    type Response = GetItemResponse;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Self::Response>, Status>> + Send>>;

    fn call(&mut self, request: Request<GetItemRequest>) -> Self::Future {
        let inner = Arc::clone(&self.0);
        let user = self.1.take().expect("called once");
        Box::pin(async move { inner.get_item(user, request).await })
    }
}

struct DoubleBoxedItemsServer<T> {
    inner: Arc<T>,
    auth: Arc<BearerAuthenticator>,
}

impl<T: ItemsService> Service<http::Request<BoxBody>> for DoubleBoxedItemsServer<T> {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let auth_header = req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .expect("auth header");
        let user = self
            .auth
            .authenticate_header(auth_header)
            .expect("valid jwt");
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let method = DoubleBoxedUnarySvc(inner, Some(user));
            let codec = ProstCodec::<GetItemResponse, GetItemRequest>::default();
            let mut grpc = ServerGrpc::new(codec);
            Ok(grpc.unary(method, req).await)
        })
    }
}

struct ZeroAllocGrpcInner {
    fail_ready: bool,
    calls: Arc<AtomicUsize>,
}

impl Service<http::Request<BoxBody>> for ZeroAllocGrpcInner {
    type Response = http::Response<BoxBody>;
    type Error = BoxError;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.fail_ready {
            Poll::Ready(Err(Box::new(tower::load_shed::error::Overloaded::new())))
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn call(&mut self, _req: http::Request<BoxBody>) -> Self::Future {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(http::Response::new(tonic::body::empty_body())))
    }
}

struct DeferredOkResponseFuture;

impl Future for DeferredOkResponseFuture {
    type Output = Result<axum::response::Response, Infallible>;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(Ok(axum::response::Response::new(axum::body::Body::empty())))
    }
}

struct CaptureUriSvc {
    calls: Arc<AtomicUsize>,
    expected_pq: &'static str,
    matched: Arc<AtomicBool>,
}

impl Service<axum::http::Request<axum::body::Body>> for CaptureUriSvc {
    type Response = axum::response::Response;
    type Error = Infallible;
    type Future = DeferredOkResponseFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: axum::http::Request<axum::body::Body>) -> Self::Future {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let actual = req.uri().path_and_query().map_or("", |pq| pq.as_str());
        self.matched
            .store(actual == self.expected_pq, Ordering::SeqCst);
        DeferredOkResponseFuture
    }
}

fn assert_grpc_server_zero_alloc_rejections(
    server: &mut ItemsServer<StaticZeroAllocItemsService>,
    rt: &tokio::runtime::Runtime,
) {
    // 1. Unknown gRPC path dispatch performs zero heap allocations (AllocDelta::ZERO)
    //    and polling allocates identically regardless of untrusted path length.
    let short_unknown_req = http::Request::builder()
        .uri("/unknown.Svc/Op")
        .body(tonic::body::empty_body())
        .unwrap();
    let long_unknown_uri = format!("/evil.Probe/{}", "a".repeat(2048));
    let long_unknown_req = http::Request::builder()
        .uri(long_unknown_uri)
        .body(tonic::body::empty_body())
        .unwrap();

    let short_fut = assert_zero_allocs(&ALLOC, "ItemsServer::call (unknown path)", || {
        server.call(short_unknown_req)
    });
    let long_fut = assert_zero_allocs(&ALLOC, "ItemsServer::call (long untrusted path)", || {
        server.call(long_unknown_req)
    });

    let (short_resp, long_resp) = assert_allocs_eq(
        &ALLOC,
        "unknown-path response allocations independent of path length",
        || rt.block_on(short_fut).unwrap(),
        || rt.block_on(long_fut).unwrap(),
    );
    let short_status = Status::from_header_map(short_resp.headers()).unwrap();
    let long_status = Status::from_header_map(long_resp.headers()).unwrap();
    assert_eq!(short_status.code(), Code::Unimplemented);
    assert_eq!(long_status.code(), Code::Unimplemented);
    assert_eq!(long_status.message(), "unimplemented gRPC method");
    assert!(!long_status.message().contains("evil"));

    // 2. Missing authorization header dispatch performs zero heap allocations (AllocDelta::ZERO).
    let missing_auth_req = http::Request::builder()
        .uri(GET_ITEM_PATH)
        .body(tonic::body::empty_body())
        .unwrap();
    let unauth_fut = assert_zero_allocs(&ALLOC, "ItemsServer::call (missing auth header)", || {
        server.call(missing_auth_req)
    });
    let unauth_resp = rt.block_on(unauth_fut).unwrap();
    let unauth_status = Status::from_header_map(unauth_resp.headers()).unwrap();
    assert_eq!(unauth_status.code(), Code::Unauthenticated);
    assert_eq!(unauth_status.message(), "unauthenticated");
}

pub(crate) fn assert_grpc_server_zero_alloc_rejections_and_single_box_dispatch() {
    let key = Hs256Key::new([0x5A; 32]);
    let auth = Arc::new(BearerAuthenticator::with_fixed_clock(
        Hs256Key::new([0x5A; 32]),
        "https://auth.example.test",
        "level-05-api",
        RevocationList::try_new().unwrap(),
        DEFAULT_AUTH_NOW_UNIX,
    ));
    let claims = JwtClaims {
        sub: "alice".to_string(),
        iss: auth.auth_issuer().to_string(),
        aud: Audience::Single(auth.auth_audience().to_string()),
        jti: Some("jti-grpc-alloc".to_string()),
        iat: Some(DEFAULT_AUTH_NOW_UNIX - 30),
        exp: DEFAULT_AUTH_NOW_UNIX + 300,
        nbf: Some(DEFAULT_AUTH_NOW_UNIX - 30),
    };
    let token = sign_jwt_hs256(&key, &claims).unwrap();
    let bearer_header = format!("Bearer {}", token.as_str());

    let mut server = ItemsServer::new(StaticZeroAllocItemsService, Arc::clone(&auth));
    let mut double_boxed = DoubleBoxedItemsServer {
        inner: Arc::new(StaticZeroAllocItemsService),
        auth: Arc::clone(&auth),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    assert_grpc_server_zero_alloc_rejections(&mut server, &rt);

    // 3. Valid unary call eliminates the inner Box::pin allocation compared to double-boxed dispatch.
    let make_valid_req = || {
        // gRPC frame: compressed=0, len=2, protobuf GetItemRequest { id: 7 } (tag 1 varint = 0x08, 0x07)
        let body = Full::new(Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x07]))
            .map_err(|never| match never {})
            .boxed_unsync();
        http::Request::builder()
            .method(http::Method::POST)
            .uri(GET_ITEM_PATH)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header(http::header::AUTHORIZATION, &bearer_header)
            .body(body)
            .unwrap()
    };

    let single_req = make_valid_req();
    let double_req = make_valid_req();

    let (single_resp, single_delta) =
        ALLOC.measure_allocs(|| rt.block_on(server.call(single_req)).unwrap());
    let (double_resp, double_delta) =
        ALLOC.measure_allocs(|| rt.block_on(double_boxed.call(double_req)).unwrap());

    assert_eq!(single_resp.status(), http::StatusCode::OK);
    assert_eq!(double_resp.status(), http::StatusCode::OK);
    assert!(
        single_delta.allocs < double_delta.allocs,
        "single-concrete unary dispatch must allocate strictly less than double-boxed dispatch: single={single_delta:?}, double={double_delta:?}"
    );
}

pub(crate) fn assert_grpc_status_error_zero_allocs() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // 1. Readiness rejection path: GrpcStatusError::call must perform zero heap allocations
    //    and never invoke the inner service.
    let reject_calls = Arc::new(AtomicUsize::new(0));
    let mut rejecting_svc = GrpcStatusErrorLayer.layer(ZeroAllocGrpcInner {
        fail_ready: true,
        calls: Arc::clone(&reject_calls),
    });
    rt.block_on(std::future::poll_fn(|cx| rejecting_svc.poll_ready(cx)))
        .unwrap();

    let reject_req = http::Request::builder()
        .uri(GET_ITEM_PATH)
        .body(tonic::body::empty_body())
        .unwrap();
    let reject_fut = assert_zero_allocs(
        &ALLOC,
        "GrpcStatusError::call (readiness rejection)",
        || rejecting_svc.call(reject_req),
    );
    let reject_resp = rt.block_on(reject_fut).unwrap();
    let reject_status = Status::from_header_map(reject_resp.headers()).unwrap();
    assert_eq!(reject_status.code(), Code::ResourceExhausted);
    assert_eq!(reject_calls.load(Ordering::SeqCst), 0);

    // 2. Normal request path: GrpcStatusError::call must perform zero heap allocations.
    let ok_calls = Arc::new(AtomicUsize::new(0));
    let mut ok_svc = GrpcStatusErrorLayer.layer(ZeroAllocGrpcInner {
        fail_ready: false,
        calls: Arc::clone(&ok_calls),
    });
    rt.block_on(std::future::poll_fn(|cx| ok_svc.poll_ready(cx)))
        .unwrap();

    let ok_req = http::Request::builder()
        .uri(GET_ITEM_PATH)
        .body(tonic::body::empty_body())
        .unwrap();
    let ok_fut = assert_zero_allocs(&ALLOC, "GrpcStatusError::call (normal request)", || {
        ok_svc.call(ok_req)
    });
    let ok_resp = rt.block_on(ok_fut).unwrap();
    assert_eq!(ok_resp.status(), http::StatusCode::OK);
    assert_eq!(ok_calls.load(Ordering::SeqCst), 1);
}

fn assert_prefix_layer_try_new_budgets() -> PrefixLayer {
    let one_alloc = AllocDelta {
        allocs: 1,
        reallocs: 0,
    };

    let layer_slash = assert_max_allocs(
        &ALLOC,
        "PrefixLayer::try_new('/api/v1/')",
        one_alloc,
        || PrefixLayer::try_new("/api/v1/").unwrap(),
    );
    assert_eq!(layer_slash.prefix(), "/api/v1");

    let layer_noslash =
        assert_max_allocs(&ALLOC, "PrefixLayer::try_new('api/v1/')", one_alloc, || {
            PrefixLayer::try_new("api/v1/").unwrap()
        });
    assert_eq!(layer_noslash.prefix(), "/api/v1");

    let bad_traversal =
        assert_zero_allocs(&ALLOC, "PrefixLayer::try_new parent-dir rejection", || {
            PrefixLayer::try_new("/api/../admin")
        });
    assert_eq!(bad_traversal.unwrap_err(), PrefixError::ParentDirSegment);

    let bad_query = assert_zero_allocs(&ALLOC, "PrefixLayer::try_new query rejection", || {
        PrefixLayer::try_new("/api?x=1")
    });
    assert_eq!(bad_query.unwrap_err(), PrefixError::InvalidByte);

    layer_slash
}

pub(crate) fn assert_prefix_service_bounded_single_buffer_allocs() {
    let one_alloc = AllocDelta {
        allocs: 1,
        reallocs: 0,
    };
    let layer_slash = assert_prefix_layer_try_new_budgets();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    // PrefixService::call performs <= 1 heap allocation (single BytesMut buffer, 0 reallocs)
    // for both plain paths and paths with query strings.
    let calls = Arc::new(AtomicUsize::new(0));
    let matched = Arc::new(AtomicBool::new(false));
    let mut svc = layer_slash.layer(CaptureUriSvc {
        calls: Arc::clone(&calls),
        expected_pq: "/api/v1/hello",
        matched: Arc::clone(&matched),
    });

    let req_plain = axum::http::Request::builder()
        .uri("/hello")
        .body(axum::body::Body::empty())
        .unwrap();
    let plain_fut = assert_max_allocs(&ALLOC, "PrefixService::call (/hello)", one_alloc, || {
        svc.call(req_plain)
    });
    let plain_resp = rt.block_on(plain_fut).unwrap();
    assert_eq!(plain_resp.status(), axum::http::StatusCode::OK);
    assert!(matched.load(Ordering::SeqCst));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let query_calls = Arc::new(AtomicUsize::new(0));
    let query_matched = Arc::new(AtomicBool::new(false));
    let mut query_svc = layer_slash.layer(CaptureUriSvc {
        calls: Arc::clone(&query_calls),
        expected_pq: "/api/v1/hello?lang=rust&page=2",
        matched: Arc::clone(&query_matched),
    });
    let req_query = axum::http::Request::builder()
        .uri("/hello?lang=rust&page=2")
        .body(axum::body::Body::empty())
        .unwrap();
    let query_fut = assert_max_allocs(
        &ALLOC,
        "PrefixService::call (/hello?lang=rust&page=2)",
        one_alloc,
        || query_svc.call(req_query),
    );
    let query_resp = rt.block_on(query_fut).unwrap();
    assert_eq!(query_resp.status(), axum::http::StatusCode::OK);
    assert!(query_matched.load(Ordering::SeqCst));
    assert_eq!(query_calls.load(Ordering::SeqCst), 1);

    // Empty prefix performs zero allocations.
    let empty_layer = PrefixLayer::try_new("/").unwrap();
    let empty_calls = Arc::new(AtomicUsize::new(0));
    let empty_matched = Arc::new(AtomicBool::new(false));
    let mut empty_svc = empty_layer.layer(CaptureUriSvc {
        calls: Arc::clone(&empty_calls),
        expected_pq: "/health",
        matched: Arc::clone(&empty_matched),
    });
    let req_empty = axum::http::Request::builder()
        .uri("/health")
        .body(axum::body::Body::empty())
        .unwrap();
    let empty_fut = assert_zero_allocs(&ALLOC, "PrefixService::call (empty prefix)", || {
        empty_svc.call(req_empty)
    });
    assert_eq!(
        rt.block_on(empty_fut).unwrap().status(),
        axum::http::StatusCode::OK
    );
    assert!(empty_matched.load(Ordering::SeqCst));

    // Fail-closed 400 Bad Request on authority-form URI without calling inner service.
    let fail_req = axum::http::Request::builder()
        .method("CONNECT")
        .uri("example.com:443")
        .body(axum::body::Body::empty())
        .unwrap();
    let fail_fut = assert_max_allocs(
        &ALLOC,
        "PrefixService::call (authority-form rejection)",
        one_alloc,
        || svc.call(fail_req),
    );
    let fail_resp = rt.block_on(fail_fut).unwrap();
    assert_eq!(fail_resp.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Oversized URI exceeding MAX_REWRITTEN_URI_LEN rejects with 400 Bad Request and zero heap allocations.
    let oversized_path = format!("/{}", "a".repeat(MAX_REWRITTEN_URI_LEN));
    let oversized_req = axum::http::Request::builder()
        .uri(oversized_path)
        .body(axum::body::Body::empty())
        .unwrap();
    let oversized_fut = assert_zero_allocs(&ALLOC, "PrefixService::call (oversized URI)", || {
        svc.call(oversized_req)
    });
    let oversized_resp = rt.block_on(oversized_fut).unwrap();
    assert_eq!(oversized_resp.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
