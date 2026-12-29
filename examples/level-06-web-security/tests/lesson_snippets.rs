#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات الدروس الخارجية في المستوى 6 (الدروس 6.1ب، 6.2، 6.2ب، 6.3، 6.4، 6.5ب، 6.5ج، و6.6).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::post,
};
use level_06_web_security::access::{AuthIssuer, Role};
use serde::Deserialize;
use tower::{ServiceBuilder, ServiceExt, limit::ConcurrencyLimitLayer};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

// --- مقتطفات الدروس المستخرجة حيًّا وقت البناء عبر rl-snippet-harness في build.rs ---

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

fn level_06_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../level-06-web-and-application-security")
}

fn read_l06_lesson(file: &str) -> String {
    rl_snippet_harness::read_lesson(&level_06_dir(), file)
}

fn extract_l06_rust_block(md: &str, needle: &str) -> String {
    rl_snippet_harness::extract_first_rust_block_by_needle(md, needle)
}

fn compile_and_run_l06_std_snippet(tag: &str, snippet: &str, extra_asserts: &str) {
    rl_snippet_harness::compile_and_run_std_snippet(tag, snippet, extra_asserts);
}

fn compile_and_run_l06_lib_consumer(tag: &str, lib_snippet: &str, consumer_main: &str) {
    rl_snippet_harness::compile_and_run_lib_consumer(
        tag,
        "l06_snippet",
        lib_snippet,
        consumer_main,
    );
}

fn compile_and_run_l06_cargo_snippet(
    tag: &str,
    snippet: &str,
    extra_test_body: &str,
    deps_toml: &str,
) {
    rl_snippet_harness::compile_and_run_cargo_snippet(tag, snippet, extra_test_body, deps_toml);
}

fn assert_l06_std_snippet_compile_fails(tag: &str, snippet: &str, extra_forged: &str) {
    rl_snippet_harness::assert_std_snippet_compile_fails(tag, snippet, extra_forged, None);
}

fn assert_l06_std_snippet_compile_fails_with_code(
    tag: &str,
    snippet: &str,
    extra_forged: &str,
    expected_code: &str,
) {
    rl_snippet_harness::assert_std_snippet_compile_fails(
        tag,
        snippet,
        extra_forged,
        Some(expected_code),
    );
}

#[path = "lesson_snippets/audit_parity_guards.rs"]
mod audit_parity_guards;
#[path = "lesson_snippets/axum_and_core_parity.rs"]
mod axum_and_core_parity;
#[path = "lesson_snippets/extracted_security_protections.rs"]
mod extracted_security_protections;
#[path = "lesson_snippets/h2_and_webhook_parity.rs"]
mod h2_and_webhook_parity;
#[path = "lesson_snippets/hardening_guards.rs"]
mod hardening_guards;
#[path = "lesson_snippets/live_extra_snippets.rs"]
mod live_extra_snippets;
#[path = "lesson_snippets/policy_rebac_parity.rs"]
mod policy_rebac_parity;
#[path = "lesson_snippets/protocol_and_media_parity.rs"]
mod protocol_and_media_parity;
#[path = "lesson_snippets/redteam_l65_parity.rs"]
mod redteam_l65_parity;
#[path = "lesson_snippets/redteam_l65c_to_l67_parity.rs"]
mod redteam_l65c_to_l67_parity;
#[path = "lesson_snippets/section0_axum_handlers.rs"]
mod section0_axum_handlers;
#[path = "lesson_snippets/seven_bypass_guards.rs"]
mod seven_bypass_guards;
#[path = "lesson_snippets/snippet_compile_guards.rs"]
mod snippet_compile_guards;
#[path = "lesson_snippets/wave10a_adversarial_parity.rs"]
mod wave10a_adversarial_parity;
#[path = "lesson_snippets/wave5_invariants.rs"]
mod wave5_invariants;
#[path = "lesson_snippets/wave9i_hardening_guards.rs"]
mod wave9i_hardening_guards;
