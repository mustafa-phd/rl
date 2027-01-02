use super::*;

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
        std::io::Error::other("sqlite error: table secret_users at /var/lib/db/prod.sqlite").into();
    assert_redacted_internal(
        &map_box_error_to_status(sensitive_err),
        &["secret_users", "/var/lib/db/prod.sqlite"],
    );

    // 2. خطأ طبقة الوسيط عبر GrpcStatusErrorLayer لا يسرّب تفاصيل الخطأ الداخلي
    let failing_svc = ServiceBuilder::new()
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
        .revoke_until("jti-mock-revoked", revoked_claims.exp)
        .unwrap();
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
