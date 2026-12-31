#![forbid(unsafe_code)]

#[path = "build_specs/external_blocks.rs"]
mod external_blocks;

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-05-web-and-databases");
    println!("cargo::rerun-if-changed=build_specs/external_blocks.rs");

    let mut specs = web_and_db_specs();
    specs.extend(auth_and_hardening_specs());
    specs.extend(expanded_web_specs());
    specs.extend(expanded_auth_and_hardening_specs());
    specs.extend(external_blocks::specs());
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
            "l53b_expiry_vault",
            "03b-api-keys-and-modern-access-methods.md",
            &["pub struct ExpiryVault"],
        )
        .with_replacements(&[("mod expiry_vault {", "pub(crate) mod expiry_vault {")])
        .with_module_and_run_from("let mut leases = expiry_vault::ExpiryVault::new();"),
    ]
}

fn expanded_web_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l51_keyset_page",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn keyset_page("],
        )
        .with_run_fn_return("(page1, page2)", "(Vec<(u64, u64)>, Vec<(u64, u64)>)"),
        SnippetSpec::new(
            "l51_route_path",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn route_path(method: &str, path: &str) -> (u16, String) {"],
        )
        .with_run_fn_return(
            "(route_path(\"GET\", \"/health\"), route_path(\"GET\", \"/hello/Nadia\"), route_path(\"POST\", \"/health\"))",
            "((u16, String), (u16, String), (u16, String))",
        ),
        SnippetSpec::new(
            "l51_record_visit",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn record_visit(counter: &Arc<AtomicU64>, name: &str) -> String {"],
        )
        .with_run_fn_return(
            "(record_visit(&hits, \"Ali\"), hits.load(Ordering::Relaxed))",
            "(String, u64)",
        ),
        SnippetSpec::new(
            "l51_admit",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn admit(in_flight: usize, max: usize) -> u16 {"],
        )
        .with_run_fn_return("(admit(0, 1), admit(1, 1))", "(u16, u16)"),
        SnippetSpec::new(
            "l51_require_json_ct",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn require_json_content_type(header: Option<&str>) -> Result<(), u16> {"],
        )
        .with_run_fn_return(
            "(require_json_content_type(Some(\"Application/JSON; charset=utf-8\")).is_ok(), require_json_content_type(Some(\"text/plain\")).unwrap_err())",
            "(bool, u16)",
        ),
        SnippetSpec::new(
            "l51b_rewrite_path",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["fn rewrite_path(prefix: &str, uri: &str) -> Option<String> {"],
        )
        .with_run_fn_return(
            "(rewrite_path(\"/api/v1\", \"/hello?lang=rust\"), rewrite_path(\"/api/v1\", \"example.com:443\"))",
            "(Option<String>, Option<String>)",
        ),
        SnippetSpec::new(
            "l51b_grpc_status",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["enum GrpcStatus {"],
        )
        .with_run_fn_return(
            "(admit_rpc(&mut tokens, \"/pay\", 20) == GrpcStatus::DeadlineExceeded, admit_rpc(&mut tokens, \"/pay\", 80) == GrpcStatus::ResourceExhausted)",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l51b_call_res",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["enum CallRes {"],
        )
        .with_run_fn_return("call_with_retry(&mut true, 2) == (CallRes::Ok, 2)", "bool"),
        SnippetSpec::new(
            "l51b_run_retries",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["fn run_retries(max_retries: usize, fail_count: usize) -> usize {"],
        )
        .with_run_fn_return("(run_retries(2, 1), run_retries(2, 5))", "(usize, usize)"),
        SnippetSpec::new(
            "l51b_remaining_attempt_budget",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["fn remaining_attempt_budget_ms("],
        )
        .with_run_fn_return(
            "(remaining_attempt_budget_ms(500, 120, 200), remaining_attempt_budget_ms(500, 450, 200), remaining_attempt_budget_ms(500, 500, 200))",
            "(Option<u64>, Option<u64>, Option<u64>)",
        ),
        SnippetSpec::new(
            "l51c_collect_missing",
            "01c-graphql-in-rust-and-security.md",
            &["fn collect_missing(keys: &[u64], cached: &HashSet<u64>) -> Vec<u64> {"],
        )
        .with_run_fn_return("collect_missing(&[1, 2, 1, 3, 2], &cached)", "Vec<u64>"),
        SnippetSpec::new(
            "l51c_dataloader_queries",
            "01c-graphql-in-rust-and-security.md",
            &["let without_dataloader = 1 + orders;", "let with_dataloader = 1 + 1;"],
        )
        .with_run_fn_return("(without_dataloader, with_dataloader)", "(usize, usize)"),
    ]
}

fn expanded_auth_and_hardening_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l52_query_vulnerable",
            "02-databases-sqlx-libsql-diesel.md",
            &["fn query_vulnerable<'a>(users: &[&'a str], input: &str) -> Vec<&'a str> {"],
        )
        .with_run_fn_return("leaked.len()", "usize"),
        SnippetSpec::new(
            "l52_query_parameterized",
            "02-databases-sqlx-libsql-diesel.md",
            &["fn query_parameterized<'a>(users: &[&'a str], param: &str) -> Vec<&'a str> {"],
        )
        .with_run_fn_return("(safe.len(), query_parameterized(&table, \"alice\").len())", "(usize, usize)"),
        SnippetSpec::new(
            "l53_encode_claims",
            "03-auth-oauth2-oidc-jwt-paseto.md",
            &["fn encode_claims(fields: &[&str]) -> String {"],
        )
        .with_run_fn_return("encoded", "String"),
        SnippetSpec::new(
            "l53_is_valid_verifier",
            "03-auth-oauth2-oidc-jwt-paseto.md",
            &["fn is_valid_verifier(verifier: &str) -> bool {"],
        )
        .with_run_fn_return(
            "(is_valid_verifier(valid_verifier), is_valid_verifier(\"short\"))",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l53_check_scope",
            "03-auth-oauth2-oidc-jwt-paseto.md",
            &["fn check_scope(granted: &[&str], required: &str) -> Result<(), u16> {"],
        )
        .with_run_fn_return(
            "(check_scope(&[], \"orders:write\"), check_scope(&[\"orders:read\"], \"orders:write\"), check_scope(&[\"orders:write\"], \"orders:write\"))",
            "(Result<(), u16>, Result<(), u16>, Result<(), u16>)",
        ),
        SnippetSpec::new(
            "l54_validate_upload",
            "04-templates-uploads-and-sessions.md",
            &["fn validate_image_upload(", "enum UploadError {"],
        )
        .with_run_fn_return(
            "(validate_image_upload(\"image/png\", png, \"9f8e7d6c\").is_ok(), validate_image_upload(\"image/png\", b\"<svg>\", \"11aa\").is_err())",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l54_session_rotation",
            "04-templates-uploads-and-sessions.md",
            &["let mut sessions = HashMap::from([(\"sid_old\", \"guest\")]);"],
        )
        .with_run_fn_return(
            "(sessions.get(\"sid_old\").copied(), sessions.get(\"sid_new\").copied())",
            "(Option<&'static str>, Option<&'static str>)",
        ),
        SnippetSpec::new(
            "l5_adv_can_admit",
            "advanced-hardening.md",
            &["fn can_admit(active_count: usize, max_entries: usize) -> bool {"],
        )
        .with_run_fn_return("(admit, overlap)", "(bool, bool)"),
        SnippetSpec::new(
            "l5_adv_pae",
            "advanced-hardening.md",
            &["fn pae(parts: &[&[u8]]) -> Vec<u8> {"],
        )
        .with_run_fn_return("pae(&[b\"ab\", b\"c\"]) != pae(&[b\"a\", b\"bc\"])", "bool"),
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
