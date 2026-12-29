#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-05-web-and-databases");

    let specs = [
        SnippetSpec::new(
            "l51_conditional_etag",
            "01-web-apis-axum-hyper-reqwest.md",
            &["fn conditional_get("],
        ),
        SnippetSpec::new(
            "l51b_validate_raw_prefix",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["pub fn validate_raw_prefix("],
        ),
        SnippetSpec::new(
            "l51b_prefix_service",
            "01b-grpc-tonic-and-tower-middleware.md",
            &["struct PrefixService {"],
        ),
        SnippetSpec::new(
            "l51c_plan_batch_fetch",
            "01c-graphql-in-rust-and-security.md",
            &["fn plan_batch_fetch("],
        ),
        SnippetSpec::new(
            "l52_build_filter",
            "02-databases-sqlx-libsql-diesel.md",
            &["fn build_filter("],
        ),
        SnippetSpec::new(
            "l53_ct_match",
            "03-auth-oauth2-oidc-jwt-paseto.md",
            &["fn ct_match("],
        ),
        SnippetSpec::new(
            "l53b_check_state",
            "03b-api-keys-and-modern-access-methods.md",
            &["pub fn check_state("],
        ),
        SnippetSpec::new(
            "l54_is_safe_pdf_upload",
            "04-templates-uploads-and-sessions.md",
            &["fn is_safe_pdf_upload("],
        ),
        SnippetSpec::new(
            "l5_adv_frame_audit_pair",
            "advanced-hardening.md",
            &["fn frame_audit_pair("],
        ),
        SnippetSpec::new(
            "l5_adv_stack_label",
            "advanced-hardening.md",
            &["struct StackLabel {"],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
