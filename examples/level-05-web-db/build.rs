#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-05-web-and-databases");

    let mut specs = web_and_db_specs();
    specs.extend(auth_and_hardening_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn web_and_db_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l51_conditional_etag",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn conditional_get("],
        )
        .with_replacements(&[
            ("fn conditional_get(", "pub(crate) fn conditional_get("),
            ("fn conditional_put(", "pub(crate) fn conditional_put("),
        ])
        .with_module_and_run_from("let get_status ="),
        SnippetSpec::new(
            "l51b_validate_raw_prefix",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["pub fn validate_raw_prefix("],
        ),
        SnippetSpec::new(
            "l51b_prefix_service",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["struct PrefixService {"],
        )
        .with_replacements(&[
            (
                "struct PrefixService {",
                "pub(crate) struct PrefixService {",
            ),
            ("prefix: &'static str,", "pub(crate) prefix: &'static str,"),
            ("call_count: usize,", "pub(crate) call_count: usize,"),
            ("fn handle(", "pub(crate) fn handle("),
        ])
        .with_module_and_run_from("let mut svc ="),
        SnippetSpec::new(
            "l51b_ext_tower_router",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["async fn route_a()", "fn build_server_wide_app("],
        )
        .with_replacements(&[(
            "fn build_server_wide_app(",
            "pub(crate) fn build_server_wide_app(",
        )]),
        SnippetSpec::new(
            "l51c_plan_batch_fetch",
            "01c-graphql-in-rust-and-security.md",
            &["fn plan_batch_fetch("],
        )
        .with_replacements(&[
            ("enum BatchPlanError {", "pub(crate) enum BatchPlanError {"),
            ("fn plan_batch_fetch(", "pub(crate) fn plan_batch_fetch("),
        ])
        .with_module_and_run_from("assert_eq!(plan_batch_fetch("),
        SnippetSpec::new(
            "l52_build_filter",
            "02-databases-sqlx-libsql-diesel.md",
            &["fn build_filter("],
        )
        .with_replacements(&[("fn build_filter(", "pub(crate) fn build_filter(")])
        .with_module_and_run_from("let (both_sql,"),
        SnippetSpec::new(
            "l52_ext_libsql_insert_user",
            "02-databases-sqlx-libsql-diesel.md",
            &["async fn insert_user("],
        )
        .with_replacements(&[("async fn insert_user(", "pub(crate) async fn insert_user(")]),
        SnippetSpec::new(
            "l52_ext_redb_put_user",
            "02-databases-sqlx-libsql-diesel.md",
            &["const USERS_KV:", "fn put_user("],
        )
        .with_replacements(&[
            ("const USERS_KV:", "pub(crate) const USERS_KV:"),
            ("fn put_user(", "pub(crate) fn put_user("),
        ]),
    ]
}

fn auth_and_hardening_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l53_ct_match",
            "03-auth-oauth2-oidc-jwt-paseto.md",
            &["fn ct_match("],
        )
        .with_replacements(&[("fn ct_match(", "pub(crate) fn ct_match(")])
        .with_module_and_run_from("let challenge ="),
        SnippetSpec::new(
            "l53_ext_token_primitives_claims",
            "03-auth-oauth2-oidc-jwt-paseto.md",
            &["fn sign_claims(", "fn verify_claims("],
        )
        .with_replacements(&[
            ("fn sign_claims(", "pub(crate) fn sign_claims("),
            ("fn verify_claims(", "pub(crate) fn verify_claims("),
            ("fn demo()", "pub(crate) fn demo()"),
        ]),
        SnippetSpec::new(
            "l53b_check_state",
            "03b-api-keys-and-modern-access-methods.md",
            &["pub fn check_state("],
        ),
        SnippetSpec::new(
            "l54_is_safe_pdf_upload",
            "04-templates-uploads-and-sessions.md",
            &["fn is_safe_pdf_upload("],
        )
        .with_replacements(&[
            ("enum PdfUploadError {", "pub(crate) enum PdfUploadError {"),
            (
                "fn is_safe_pdf_upload(",
                "pub(crate) fn is_safe_pdf_upload(",
            ),
        ])
        .with_module_and_run_from("assert_eq!(\n    is_safe_pdf_upload("),
        SnippetSpec::new(
            "l5_adv_frame_audit_pair",
            "advanced-hardening.md",
            &["fn frame_audit_pair("],
        )
        .with_replacements(&[("fn frame_audit_pair(", "pub(crate) fn frame_audit_pair(")])
        .with_module_and_run_from("let left ="),
        SnippetSpec::new(
            "l51b_dispatch",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["fn dispatch("],
        )
        .with_replacements(&[
            ("enum DispatchError {", "pub(crate) enum DispatchError {"),
            ("fn dispatch(", "pub(crate) fn dispatch("),
        ])
        .with_module_and_run_from("assert_eq!(dispatch("),
        SnippetSpec::new(
            "l53b_mini_vault",
            "03b-api-keys-and-modern-access-methods.md",
            &["pub struct MiniVault"],
        )
        .with_replacements(&[("mod vault {", "pub(crate) mod vault {")])
        .with_module_and_run_from("let mut store = vault::MiniVault::with_capacity(2);"),
        SnippetSpec::new(
            "l53b_mini_vault_raw",
            "03b-api-keys-and-modern-access-methods.md",
            &["pub struct MiniVault"],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l51_keyset_page",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn keyset_page("],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l51_route_path",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn route_path(method: &str, path: &str) -> (u16, String) {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l51_record_visit",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn record_visit(counter: &Arc<AtomicU64>, name: &str) -> String {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l51_admit",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn admit(in_flight: usize, max: usize) -> u16 {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l51_require_json_ct",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn require_json_content_type(header: Option<&str>) -> Result<(), u16> {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l51b_rewrite_path",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["fn rewrite_path(prefix: &str, uri: &str) -> Option<String> {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l51b_grpc_status",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["enum GrpcStatus {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l51b_call_res",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["enum CallRes {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l51b_run_retries",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["fn run_retries(max_retries: usize, fail_count: usize) -> usize {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l5_adv_stack_label",
            "advanced-hardening.md",
            &["struct StackLabel {"],
        )
        .with_replacements(&[
            ("struct StackLabel {", "pub(crate) struct StackLabel {"),
            ("fn from_trunc(", "pub(crate) fn from_trunc("),
            ("fn as_str(", "pub(crate) fn as_str("),
            ("fn main()", "pub(crate) fn main()"),
        ]),
    ]
}
