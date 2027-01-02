use super::*;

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
        .revoke_until("jti-grpc-revoked", revoked_claims.exp)
        .unwrap();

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
    let req1 = tokio::spawn(async move { client1.get_item(request_with_bearer(7, &tok1)).await });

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
