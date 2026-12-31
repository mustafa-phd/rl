use rl_snippet_harness::SnippetSpec;

pub fn specs() -> Vec<SnippetSpec<'static>> {
    let mut out = web_api_and_grpc_specs();
    out.extend(graphql_db_auth_upload_specs());
    out
}

fn web_api_and_grpc_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l51_ext_hello_axum",
            "01-web-apis-axum-hyper-reqwest.md",
            &[
                "async fn health()",
                "async fn hello(Path(name): Path<String>)",
            ],
        )
        .with_replacements(&[
            ("#[tokio::main]", ""),
            ("async fn health()", "pub(crate) async fn health()"),
            ("async fn hello(", "pub(crate) async fn hello("),
        ]),
        SnippetSpec::new(
            "l51_ext_notes_router",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn notes_router() -> Router"],
        )
        .with_replacements(&[("fn notes_router()", "pub(crate) fn notes_router()")]),
        SnippetSpec::new(
            "l51_ext_user_by_id_router",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn user_by_id_router() -> Router"],
        )
        .with_replacements(&[(
            "fn user_by_id_router()",
            "pub(crate) fn user_by_id_router()",
        )]),
        SnippetSpec::new(
            "l51_ext_users_query_router",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn users_query_router() -> Router"],
        )
        .with_replacements(&[(
            "fn users_query_router()",
            "pub(crate) fn users_query_router()",
        )]),
        SnippetSpec::new(
            "l51_ext_create_item_json",
            "01-web-apis-axum-hyper-reqwest.md",
            &["struct CreateItem {", "async fn create_item("],
        )
        .with_replacements(&[
            ("struct CreateItem {", "pub(crate) struct CreateItem {"),
            ("    title: String,", "    pub(crate) title: String,"),
            ("struct ItemReply {", "pub(crate) struct ItemReply {"),
            ("    id: u64,", "    pub(crate) id: u64,"),
            ("async fn create_item(", "pub(crate) async fn create_item("),
        ]),
        SnippetSpec::new(
            "l51_ext_stateful_router",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn stateful_router() -> Router", "struct VisitCounter"],
        )
        .with_replacements(&[("fn stateful_router()", "pub(crate) fn stateful_router()")]),
        SnippetSpec::new(
            "l51_ext_build_http_client",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn build_http_client() -> Result<reqwest::Client"],
        )
        .with_replacements(&[(
            "fn build_http_client()",
            "pub(crate) fn build_http_client()",
        )]),
        SnippetSpec::new(
            "l51_ext_fetch_item_reqwest",
            "01-web-apis-axum-hyper-reqwest.md",
            &["async fn fetch_item(client: &reqwest::Client)"],
        )
        .with_replacements(&[
            ("struct ItemReply {", "pub(crate) struct ItemReply {"),
            ("    id: u64,", "    pub(crate) id: u64,"),
            ("    title: String,", "    pub(crate) title: String,"),
            ("async fn fetch_item(", "pub(crate) async fn fetch_item("),
        ]),
        SnippetSpec::new(
            "l51b_ext_grpc_say_hello",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["async fn say_hello(request: Request<HelloRequest>)"],
        )
        .with_replacements(&[
            ("#[tokio::main]", ""),
            ("struct HelloRequest {", "pub(crate) struct HelloRequest {"),
            ("    name: String,", "    pub(crate) name: String,"),
            ("struct HelloReply {", "pub(crate) struct HelloReply {"),
            ("    message: String,", "    pub(crate) message: String,"),
            ("async fn say_hello(", "pub(crate) async fn say_hello("),
        ]),
        SnippetSpec::new(
            "l51b_ext_prost_roundtrip",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["pub fn roundtrip_hello() -> Result<(usize, String), prost::DecodeError>"],
        ),
        SnippetSpec::new(
            "l51b_ext_tower_service_trait",
            "01b-grpc-tonic-and-tower-middleware.md",
            &[
                "// [خارجي: التعريف الحقيقي لسمة tower::Service]",
                "pub trait Service<Request>",
            ],
        ),
        SnippetSpec::new(
            "l51b_ext_tower_layer_trait",
            "01b-grpc-tonic-and-tower-middleware.md",
            &[
                "// [خارجي: التعريف الحقيقي لسمة tower::Layer]",
                "pub trait Layer<S>",
            ],
        ),
        SnippetSpec::new(
            "l51b_ext_greeter_server",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["const SAY_HELLO_PATH: &str", "struct GreeterServer;"],
        )
        .with_replacements(&[
            ("#[tokio::main]", ""),
            (
                "async fn main() -> Result<(), Box<dyn std::error::Error>>",
                "pub(crate) async fn run_demo() -> Result<(), Box<dyn std::error::Error>>",
            ),
            ("const SAY_HELLO_PATH:", "pub(crate) const SAY_HELLO_PATH:"),
            ("struct HelloMsg {", "pub(crate) struct HelloMsg {"),
            ("    text: String,", "    pub(crate) text: String,"),
            ("struct GreeterUnary;", "pub(crate) struct GreeterUnary;"),
            ("struct GreeterServer;", "pub(crate) struct GreeterServer;"),
        ]),
        SnippetSpec::new(
            "l51b_ext_serve_grpc",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["fn build_grpc_stack<S>(", "TraceLayer::new_for_grpc()"],
        )
        .with_replacements(&[("fn build_grpc_stack<S>(", "pub(crate) fn build_grpc_stack<S>(")]),
    ]
}

fn graphql_db_auth_upload_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l51c_ext_graphql_axum_ok",
            "01c-graphql-in-rust-and-security.md",
            &["async fn graphql_handler(", "async fn ok(&self) -> bool"],
        )
        .with_replacements(&[
            ("#[tokio::main]", ""),
            ("struct QueryRoot;", "pub(crate) struct QueryRoot;"),
            ("type AppSchema =", "pub(crate) type AppSchema ="),
            ("async fn graphql_handler(", "pub(crate) async fn graphql_handler("),
        ]),
        SnippetSpec::new(
            "l51c_ext_graphql_dataloader_handler",
            "01c-graphql-in-rust-and-security.md",
            &["async fn graphql_dataloader_handler(", "DataLoader::with_cache(load_authors"],
        )
        .with_replacements(&[
            ("struct QueryRoot;", "pub(crate) struct QueryRoot;"),
            ("type AppSchema =", "pub(crate) type AppSchema ="),
            (
                "async fn graphql_dataloader_handler(",
                "pub(crate) async fn graphql_dataloader_handler(",
            ),
        ]),
        SnippetSpec::new(
            "l51c_ext_graphql_simple_object",
            "01c-graphql-in-rust-and-security.md",
            &["#[derive(SimpleObject)]", "async fn user(&self, id: String) -> User"],
        )
        .with_replacements(&[
            ("struct User {", "pub(crate) struct User {"),
            ("struct QueryRoot;", "pub(crate) struct QueryRoot;"),
        ]),
        SnippetSpec::new(
            "l51c_ext_graphql_user_node",
            "01c-graphql-in-rust-and-security.md",
            &["struct UserNode {", "async fn posts(&self) -> Vec<Post>"],
        )
        .with_replacements(&[
            ("struct Post {", "pub(crate) struct Post {"),
            ("struct UserNode {", "pub(crate) struct UserNode {"),
            ("    id: String,", "    pub(crate) id: String,"),
            ("    name: String,", "    pub(crate) name: String,"),
        ]),
        SnippetSpec::new(
            "l51c_ext_graphql_mutation",
            "01c-graphql-in-rust-and-security.md",
            &["struct MutationRoot;", "async fn create_user("],
        )
        .with_replacements(&[
            ("struct CreateUserInput {", "pub(crate) struct CreateUserInput {"),
            ("struct CreatedUser {", "pub(crate) struct CreatedUser {"),
            ("struct MutationRoot;", "pub(crate) struct MutationRoot;"),
        ]),
        SnippetSpec::new(
            "l52_ext_libsql_in_memory",
            "02-databases-sqlx-libsql-diesel.md",
            &["libsql::Builder::new_local(\":memory:\")", "INSERT INTO users"],
        )
        .with_replacements(&[
            ("#[tokio::main]", ""),
            (
                "async fn main() -> Result<(), Box<dyn std::error::Error>>",
                "pub(crate) async fn run_in_memory() -> Result<(), Box<dyn std::error::Error>>",
            ),
        ]),
        SnippetSpec::new(
            "l53_ext_axum_me_handler",
            "03-auth-oauth2-oidc-jwt-paseto.md",
            &["async fn me(State(expires_at): State<u64>"],
        )
        .with_replacements(&[
            ("#[tokio::main]", ""),
            ("fn now_unix()", "pub(crate) fn now_unix()"),
            ("async fn me(", "pub(crate) async fn me("),
        ]),
        SnippetSpec::new(
            "l53_ext_token_envelope_typestate",
            "03-auth-oauth2-oidc-jwt-paseto.md",
            &["pub struct TokenEnvelope<S: Stage>", "compute_hs256_mac_pae"],
        )
        .with_replacements(&[
            ("mod auth {", "pub(crate) mod auth {"),
            (
                "pub struct TokenEnvelope<S: Stage>(PhantomData<fn() -> S>);",
                "pub struct TokenEnvelope<S: Stage>(pub(crate) PhantomData<fn() -> S>);",
            ),
        ]),
        SnippetSpec::new(
            "l53b_ext_axum_orders_handler",
            "03b-api-keys-and-modern-access-methods.md",
            &["const EXPECTED_KEY: &str", "async fn orders(headers: HeaderMap)"],
        )
        .with_replacements(&[
            ("#[tokio::main]", ""),
            ("const EXPECTED_KEY:", "pub(crate) const EXPECTED_KEY:"),
            ("async fn orders(", "pub(crate) async fn orders("),
        ]),
        SnippetSpec::new(
            "l53b_ext_key_verifier",
            "03b-api-keys-and-modern-access-methods.md",
            &["struct KeyVerifier<'a> {", "fn verify_key(&self, raw: &str)"],
        )
        .with_replacements(&[
            ("enum MacErr {", "pub(crate) enum MacErr {"),
            ("struct KeyVerifier<'a> {", "pub(crate) struct KeyVerifier<'a> {"),
            ("    pepper: &'a ApiKeyPepper,", "    pub(crate) pepper: &'a ApiKeyPepper,"),
            ("    stored_id: &'a str,", "    pub(crate) stored_id: &'a str,"),
            ("    stored_mac: &'a CtDigest32,", "    pub(crate) stored_mac: &'a CtDigest32,"),
            ("fn verify_key(", "pub(crate) fn verify_key("),
        ]),
        SnippetSpec::new(
            "l54_ext_axum_greet_ammonia",
            "04-templates-uploads-and-sessions.md",
            &["async fn greet(Query(params): Query<HashMap<String, String>>)"],
        )
        .with_replacements(&[
            ("#[tokio::main]", ""),
            ("async fn greet(", "pub(crate) async fn greet("),
        ]),
        SnippetSpec::new(
            "l54_ext_ammonia_sanitize_demo",
            "04-templates-uploads-and-sessions.md",
            &["pub fn sanitize_demo() -> String", "ammonia::clean(raw)"],
        ),
    ]
}
