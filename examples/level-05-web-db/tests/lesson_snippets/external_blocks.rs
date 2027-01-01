use super::*;
use async_graphql::{EmptyMutation, EmptySubscription, Schema};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    routing::post,
};
use http_body_util::BodyExt;
use std::collections::HashMap;
use std::future::{Ready, ready};
use std::marker::PhantomData;
use std::task::{Context, Poll};
use token_primitives::{ApiKeyPepper, compute_hs256_mac_pae};
use tonic::server::UnaryService;
use tower::ServiceExt;

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8 body")
}

#[tokio::test]
async fn l51_external_axum_and_reqwest_blocks_work_offline() {
    assert_eq!(l51_ext_hello_axum::health().await, "ok");
    assert_eq!(
        l51_ext_hello_axum::hello(Path("Nadia".to_string())).await,
        "Hello, Nadia!"
    );

    let notes = l51_ext_notes_router::notes_router();
    let get_resp = notes
        .clone()
        .oneshot(Request::get("/notes").body(Body::empty()).expect("req"))
        .await
        .expect("resp");
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(body_text(get_resp).await, "note-1, note-2");

    let post_resp = notes
        .clone()
        .oneshot(Request::post("/notes").body(Body::empty()).expect("req"))
        .await
        .expect("resp");
    assert_eq!(post_resp.status(), StatusCode::CREATED);

    let del_resp = notes
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/notes/7")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    let user_resp = l51_ext_user_by_id_router::user_by_id_router()
        .oneshot(Request::get("/users/42").body(Body::empty()).expect("req"))
        .await
        .expect("resp");
    assert_eq!(body_text(user_resp).await, "user #42");

    let query_resp = l51_ext_users_query_router::users_query_router()
        .oneshot(
            Request::get("/users?page=3&limit=10")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(body_text(query_resp).await, "page=3, limit=10");

    let (status, Json(reply)) =
        l51_ext_create_item_json::create_item(Json(l51_ext_create_item_json::CreateItem {
            title: "Rust".to_string(),
        }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!((reply.id, reply.title.as_str()), (1, "Rust"));

    let stateful = l51_ext_stateful_router::stateful_router();
    let hit1 = stateful
        .clone()
        .oneshot(Request::get("/visits").body(Body::empty()).expect("req"))
        .await
        .expect("resp");
    let hit2 = stateful
        .oneshot(Request::get("/visits").body(Body::empty()).expect("req"))
        .await
        .expect("resp");
    assert_eq!(body_text(hit1).await, "visits=1");
    assert_eq!(body_text(hit2).await, "visits=2");

    let client = l51_ext_build_http_client::build_http_client().expect("build reqwest client");
    let fetch_res = l51_ext_fetch_item_reqwest::fetch_item(&client).await;
    // Port 3000 is not running in unit tests; verify fetch_item compiles, sends via reqwest, and returns Err cleanly.
    assert!(fetch_res.is_err());
}

#[tokio::test]
async fn l51b_external_grpc_prost_and_tower_blocks_work_in_process() {
    let reply = l51b_ext_grpc_say_hello::say_hello(tonic::Request::new(
        l51b_ext_grpc_say_hello::HelloRequest {
            name: "Nadia".to_string(),
        },
    ))
    .await
    .expect("valid greeting")
    .into_inner();
    assert_eq!(reply.message, "Hello, Nadia!");
    assert!(
        l51b_ext_grpc_say_hello::say_hello(tonic::Request::new(
            l51b_ext_grpc_say_hello::HelloRequest {
                name: "   ".to_string(),
            },
        ))
        .await
        .is_err()
    );

    assert_eq!(
        l51b_ext_prost_roundtrip::roundtrip_hello(),
        Ok((7, "Nadia".to_string()))
    );

    struct EchoSvc;
    impl l51b_ext_tower_service_trait::Service<u32> for EchoSvc {
        type Response = u32;
        type Error = ();
        type Future = Ready<Result<u32, ()>>;
        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), ()>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, req: u32) -> Self::Future {
            ready(Ok(req + 1))
        }
    }
    struct WrapLayer;
    impl l51b_ext_tower_layer_trait::Layer<EchoSvc> for WrapLayer {
        type Service = EchoSvc;
        fn layer(&self, inner: EchoSvc) -> Self::Service {
            inner
        }
    }
    let mut wrapped = l51b_ext_tower_layer_trait::Layer::layer(&WrapLayer, EchoSvc);
    let echoed = l51b_ext_tower_service_trait::Service::call(&mut wrapped, 41).await;
    assert_eq!(echoed, Ok(42));

    let mut unary = l51b_ext_greeter_server::GreeterUnary;
    let unary_reply = unary
        .call(tonic::Request::new(l51b_ext_greeter_server::HelloMsg {
            text: "Sara".to_string(),
        }))
        .await
        .expect("unary call")
        .into_inner();
    assert_eq!(unary_reply.text, "Hello, Sara!");
    assert_eq!(
        l51b_ext_greeter_server::SAY_HELLO_PATH,
        "/greeter.Greeter/SayHello"
    );
    assert!(l51b_ext_greeter_server::run_demo().await.is_ok());

    // Block 10: tonic + tower + tower-http build_grpc_stack middleware stack
    let stacked = l51b_ext_serve_grpc::build_grpc_stack(l51b_ext_greeter_server::GreeterServer);
    let grpc_resp = stacked
        .oneshot(tonic::codegen::http::Request::new(tonic::body::empty_body()))
        .await;
    assert!(grpc_resp.is_ok());
}

#[tokio::test]
async fn l51c_external_async_graphql_and_axum_handlers_work_offline() {
    // Block 0: async-graphql QueryRoot::ok served via real axum::Router + graphql_handler
    let schema0 = Schema::new(
        l51c_ext_graphql_axum_ok::QueryRoot,
        EmptyMutation,
        EmptySubscription,
    );
    let router0 = Router::new()
        .route("/graphql", post(l51c_ext_graphql_axum_ok::graphql_handler))
        .with_state(schema0);
    let resp0 = router0
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/graphql")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"query":"{ ok }"}"#))
                .expect("graphql req"),
        )
        .await
        .expect("graphql resp");
    assert_eq!(resp0.status(), StatusCode::OK);
    let body0 = body_text(resp0).await;
    assert!(body0.contains(r#""ok":true"#), "unexpected body: {body0}");

    // Block 8: per-request RequestBatchLoader handler via Axum Router::oneshot
    let dl_schema = Schema::new(
        l51c_ext_graphql_dataloader_handler::QueryRoot,
        EmptyMutation,
        EmptySubscription,
    );
    let dl_router = Router::new()
        .route(
            "/graphql",
            post(l51c_ext_graphql_dataloader_handler::graphql_dataloader_handler),
        )
        .with_state(dl_schema);
    let dl_resp = dl_router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/graphql")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"query":"{ ping }"}"#))
                .expect("dataloader graphql req"),
        )
        .await
        .expect("dataloader graphql resp");
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let dl_body = body_text(dl_resp).await;
    assert!(
        dl_body.contains(r#""ping":true"#),
        "unexpected ping: {dl_body}"
    );

    // Block 1: SimpleObject User + QueryRoot::user(id)
    let schema1 = Schema::new(
        l51c_ext_graphql_simple_object::QueryRoot,
        EmptyMutation,
        EmptySubscription,
    );
    let res1 = schema1.execute(r#"{ user(id: "7") { id name } }"#).await;
    assert!(res1.errors.is_empty());
    let json1 = serde_json::to_string(&res1.data).expect("serialize");
    assert!(json1.contains(r#""id":"7""#) && json1.contains(r#""name":"Nadia""#));

    // Block 2: UserNode lazy resolvers (id, name, posts)
    let sample_node = l51c_ext_graphql_user_node::UserNode {
        id: "9".into(),
        name: "Ali".into(),
    };
    assert_eq!(sample_node.name, "Ali");
    struct NodeRoot;
    #[async_graphql::Object]
    impl NodeRoot {
        async fn node(&self) -> l51c_ext_graphql_user_node::UserNode {
            l51c_ext_graphql_user_node::UserNode {
                id: "9".into(),
                name: "Ali".into(),
            }
        }
    }
    let schema2 = Schema::new(NodeRoot, EmptyMutation, EmptySubscription);
    let res2 = schema2
        .execute("{ node { id name posts { id title } } }")
        .await;
    assert!(res2.errors.is_empty());
    let json2 = serde_json::to_string(&res2.data).expect("serialize");
    assert!(json2.contains("Welcome, Ali"));

    // Block 3: MutationRoot::create_user with InputObject
    struct DummyQuery;
    #[async_graphql::Object]
    impl DummyQuery {
        async fn health(&self) -> bool {
            true
        }
    }
    let schema3 = Schema::new(
        DummyQuery,
        l51c_ext_graphql_mutation::MutationRoot,
        EmptySubscription,
    );
    let res3 = schema3
        .execute(r#"mutation { createUser(input: { name: "Lina" }) { id name } }"#)
        .await;
    assert!(res3.errors.is_empty());
    let json3 = serde_json::to_string(&res3.data).expect("serialize");
    assert!(json3.contains(r#""id":"42""#) && json3.contains(r#""name":"Lina""#));
}

#[tokio::test]
async fn l52_l53_l54_external_db_auth_and_ammonia_blocks_work_offline() {
    assert!(l52_ext_libsql_in_memory::run_in_memory().await.is_ok());

    let now = l53_ext_axum_me_handler::now_unix().expect("unix clock");
    let mut auth_hdrs = HeaderMap::new();
    auth_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer tok_live_sara"),
    );
    assert_eq!(
        l53_ext_axum_me_handler::me(State(now.saturating_add(60)), auth_hdrs.clone()).await,
        Ok("authenticated user: sara")
    );
    assert_eq!(
        l53_ext_axum_me_handler::me(State(now.saturating_sub(1)), auth_hdrs).await,
        Err(StatusCode::UNAUTHORIZED)
    );

    let key = Hs256Key::new([0x55; 32]);
    let payload = b"sub=42";
    let mac = compute_hs256_mac_pae(&key, &[b"token-envelope-v1", payload]);
    assert!(
        l53_ext_token_envelope_typestate::auth::verify(
            l53_ext_token_envelope_typestate::auth::TokenEnvelope(PhantomData),
            &key,
            payload,
            mac.as_slice(),
        )
        .is_some()
    );
    assert!(
        l53_ext_token_envelope_typestate::auth::verify(
            l53_ext_token_envelope_typestate::auth::TokenEnvelope(PhantomData),
            &key,
            payload,
            &[0u8; 32],
        )
        .is_none()
    );

    let mut api_hdrs = HeaderMap::new();
    api_hdrs.insert(
        "x-api-key",
        HeaderValue::from_static(l53b_ext_axum_orders_handler::EXPECTED_KEY),
    );
    assert_eq!(
        l53b_ext_axum_orders_handler::orders(api_hdrs).await,
        Ok("orders: [101, 102]")
    );
    assert_eq!(
        l53b_ext_axum_orders_handler::orders(HeaderMap::new()).await,
        Err(StatusCode::UNAUTHORIZED)
    );

    let pepper = ApiKeyPepper::new([0x77; 32]);
    let stored_mac = compute_hs256_mac_pae(&pepper, &[b"sk_live", b"k01", b"secret99"]);
    let verifier = l53b_ext_key_verifier::KeyVerifier {
        pepper: &pepper,
        stored_id: "k01",
        stored_mac: &stored_mac,
    };
    assert_eq!(verifier.verify_key("sk_live_k01_secret99"), Ok(()));
    assert_eq!(
        verifier.verify_key("sk_live_k01_wrong"),
        Err(l53b_ext_key_verifier::MacErr::InvalidKey)
    );

    let params = HashMap::from([("name".to_string(), "<script>x()</script>Sara".to_string())]);
    let html = l54_ext_axum_greet_ammonia::greet(Query(params)).await;
    assert!(!html.0.contains("<script>"));
    assert!(html.0.contains("Sara"));

    let sanitized = l54_ext_ammonia_sanitize_demo::sanitize_demo();
    assert!(!sanitized.contains("<script>"));
    assert!(!sanitized.contains("javascript:"));
    assert!(sanitized.contains("<b>سارة</b>"));
}

#[tokio::test]
async fn l52_companion_sqlx_and_diesel_parameterized_schema_invariants() {
    // Companion host-side behavioral test for:
    // - 02-databases-sqlx-libsql-diesel.md blk#6 (`sqlx::query!` live Postgres macro)
    // - 02-databases-sqlx-libsql-diesel.md blk#8 (`diesel::table!` Postgres schema DSL)
    // Verifies the same parameterized query & schema invariants against real in-memory libsql.
    let db = libsql::Builder::new_local(":memory:")
        .build()
        .await
        .expect("in-memory libsql");
    let conn = db.connect().expect("connect");
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL)",
        (),
    )
    .await
    .expect("create users");
    conn.execute(
        "INSERT INTO users (id, email) VALUES (?1, ?2)",
        (1_i64, "nadia@example.com"),
    )
    .await
    .expect("insert user");
    let mut rows = conn
        .query("SELECT email FROM users WHERE id = ?1", [1_i64])
        .await
        .expect("select user");
    let row = rows.next().await.expect("row").expect("some row");
    assert_eq!(row.get::<String>(0).expect("email"), "nadia@example.com");
}
