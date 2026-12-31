use rl_snippet_harness::SnippetSpec;

pub(crate) fn extra_specs() -> Vec<SnippetSpec<'static>> {
    let mut specs = level3_extra_specs();
    specs.extend(pj_extra_specs());
    specs
}

fn level3_extra_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l31_parent_child_super",
            "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            &["mod parent {", "pub(super) fn secret() -> u32"],
        )
        .with_run_fn_return("parent::read()", "u32"),
        SnippetSpec::new(
            "l31_storage_codec_super",
            "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            &["mod storage {", "pub(super) fn encode(id: u32) -> String"],
        )
        .with_run_fn_return("storage::save(9)", "String"),
        SnippetSpec::new(
            "l32_timeout_error_source",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            &["struct TimeoutError(ParseIntError);"],
        )
        .with_run_fn_return(
            "err.source().unwrap().downcast_ref::<ParseIntError>().is_some()",
            "bool",
        ),
        SnippetSpec::new(
            "l32_port_err_from",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            &["enum PortErr {", "fn parse_bind_port("],
        )
        .with_run_fn_return(
            "(parse_bind_port(\"8080\").ok(), parse_bind_port(\"80\").is_err(), parse_bind_port(\"abc\").is_err())",
            "(Option<u16>, bool, bool)",
        ),
        SnippetSpec::new(
            "l32_ext_thiserror_transparent",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            &["#[derive(Debug, thiserror::Error)]", "#[error(transparent)]"],
        ),
        SnippetSpec::new(
            "l32_ext_thiserror_parse_port",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            &["#[derive(Debug, thiserror::Error)]", "pub fn parse_port("],
        ),
        SnippetSpec::new(
            "l32_ext_anyhow_context",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            &["use anyhow::Context;", "fn run_app("],
        )
        .with_replacements(&[("fn run_app(", "pub(crate) fn run_app(")]),
        SnippetSpec::new(
            "l32b_service_error_source",
            "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md",
            &["struct ServiceError {", "source: io::Error,"],
        )
        .with_run_fn_return("err.source().unwrap().to_string()", "String"),
        SnippetSpec::new(
            "l32b_backtrace_capture",
            "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md",
            &["use std::backtrace::{Backtrace, BacktraceStatus};"],
        )
        .with_run_fn_return("bt_state", "&'static str"),
        SnippetSpec::new(
            "l33_fake_clock_boundary",
            "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md",
            &["struct FakeClock(u64);", "fn token_valid_before_boundary()"],
        )
        .with_replacements(&[
            ("struct FakeClock(u64);", "pub(crate) struct FakeClock(pub(crate) u64);"),
            ("fn is_expired(", "pub(crate) fn is_expired("),
            ("#[test]\n", ""),
        ]),
        SnippetSpec::new(
            "l33_mem_store_trait",
            "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md",
            &["trait Store {", "fn get_or_zero("],
        )
        .with_replacements(&[
            ("trait Store {", "pub(crate) trait Store {"),
            ("fn get_or_zero(", "pub(crate) fn get_or_zero("),
            ("struct MemStore;", "pub(crate) struct MemStore;"),
            ("#[test]\n", ""),
        ]),
        SnippetSpec::new(
            "l34_flag_spec_muncher",
            "level-03-tooling-errors-testing-macros/04-declarative-macros.md",
            &["macro_rules! flag_spec {"],
        )
        .with_run_fn_return("flag_spec!(flag tls; flag http2;)", "Vec<&'static str>"),
        SnippetSpec::new(
            "l34b_ext_syn_route_table",
            "level-03-tooling-errors-testing-macros/04b-procedural-macros.md",
            &["pub struct RouteEntry {", "pub struct RouteTable("],
        ),
        SnippetSpec::new(
            "l35_bounded_read_until_crlf",
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
            &["let mut reader = BufReader::new(&b\"12345\\r\\n\"[..]);"],
        )
        .with_run_fn_return("line.to_vec()", "Vec<u8>"),
        SnippetSpec::new(
            "l35_ext_clap_serde_report",
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
            &["use clap::Parser;", "struct Report {"],
        )
        .with_replacements(&[
            ("struct Cli {", "pub(crate) struct Cli {"),
            ("input: std::path::PathBuf,", "pub(crate) input: std::path::PathBuf,"),
            ("json: bool,", "pub(crate) json: bool,"),
            ("struct Report {", "pub(crate) struct Report {"),
            ("matched: usize,", "pub(crate) matched: usize,"),
            ("status: String,", "pub(crate) status: String,"),
        ]),
        SnippetSpec::new(
            "l36_api_error_non_exhaustive",
            "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md",
            &["#[non_exhaustive]", "pub enum ApiError {"],
        )
        .with_run_fn_return("ApiError::Timeout != ApiError::Unauthorized", "bool"),
        SnippetSpec::new(
            "l36_sealed_hash_alg",
            "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md",
            &["mod crypto_api {", "println!(\"alg={}\""],
        )
        .with_run_fn_return(
            "crypto_api::HashAlg::alg_name(&crypto_api::Sha256)",
            "&'static str",
        ),
    ]
}

fn pj_extra_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "pj03_ext_subtle_fetch_tenant_document",
            "principal-judgment/03-principal-code-review.md",
            &[
                "pub struct TenantDocument {",
                "pub fn fetch_tenant_document<",
            ],
        ),
        SnippetSpec::new(
            "pj03_ext_subtle_rejects_cross_tenant_idor",
            "principal-judgment/03-principal-code-review.md",
            &["enum TenantDocError {", "fn rejects_cross_tenant_idor()"],
        )
        .with_replacements(&[
            ("enum TenantDocError {", "pub(crate) enum TenantDocError {"),
            ("fn fetch(", "pub(crate) fn fetch("),
            ("#[test]\n", ""),
        ]),
        SnippetSpec::new(
            "pj06_bounded_cap",
            "principal-judgment/06-load-balancing-and-traffic-management.md",
            &["fn bounded_cap(total_in_flight: u64"],
        )
        .with_run_fn_return("(cap, bounded_cap(0, 0, 0.25))", "(u64, u64)"),
        SnippetSpec::new(
            "pj06_circuit_breaker",
            "principal-judgment/06-load-balancing-and-traffic-management.md",
            &["enum CircuitBreaker {", "fn transition_breaker("],
        )
        .with_replacements(&[
            ("enum CircuitBreaker {", "pub(crate) enum CircuitBreaker {"),
            (
                "fn transition_breaker(",
                "pub(crate) fn transition_breaker(",
            ),
            ("#[test]\n", ""),
        ]),
        SnippetSpec::new(
            "pj07_little_mm1",
            "principal-judgment/07-capacity-planning-and-cms-scale-architecture.md",
            &["fn little_mm1(lambda_rps: f64", "let (r60, wq60, w60, l60)"],
        )
        .with_first_match()
        .with_run_fn_return(
            "(l60, l95, little_mm1(30.0, 0.04).is_none())",
            "(f64, f64, bool)",
        ),
        SnippetSpec::new(
            "pj07_mm1_times_ms",
            "principal-judgment/07-capacity-planning-and-cms-scale-architecture.md",
            &["fn mm1_times_ms(service_ms: f64, rho: f64)"],
        )
        .with_run_fn_return("(wq, sojourn)", "(f64, f64)"),
    ]
}
