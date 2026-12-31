#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

mod build_specs {
    pub(crate) mod external_and_extra;
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let repo_root = manifest_dir.join("../..");

    let mut specs = level3_specs();
    specs.extend(level3_extended_specs());
    specs.extend(principal_judgment_specs());
    specs.extend(build_specs::external_and_extra::extra_specs());
    emit_snippet_modules(&repo_root, &out_dir, &specs);
}

fn level3_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        // Level 3: Tooling, Errors, Testing, Macros
        SnippetSpec::new(
            "l31_emit_build_directives",
            "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            &["fn emit_build_directives("],
        )
        .with_replacements(&[(
            "fn emit_build_directives(",
            "pub(crate) fn emit_build_directives(",
        )])
        .with_module_and_run_from("let tag ="),
        SnippetSpec::new(
            "l32_auth_error_validate",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            &["pub enum AuthError", "pub fn validate_token("],
        )
        .with_module_and_run_from("println!("),
        SnippetSpec::new(
            "l32b_run_isolated",
            "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md",
            &["fn run_isolated<"],
        )
        .with_replacements(&[("fn run_isolated<", "pub(crate) fn run_isolated<")])
        .with_module_and_run_from("println!(\"ok="),
        SnippetSpec::new(
            "l33_normalize_percent",
            "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md",
            &["fn normalize_percent("],
        )
        .with_replacements(&[("fn normalize_percent(", "pub(crate) fn normalize_percent(")])
        .with_module_and_run_from("let mut rng ="),
        SnippetSpec::new(
            "l34_sum_all_macro",
            "level-03-tooling-errors-testing-macros/04-declarative-macros.md",
            &["macro_rules! sum_all"],
        )
        .with_run_fn_return(
            "(sum_all!(), sum_all!(100, 200, 300), sum_all!(u64::MAX, 1))",
            "(Option<u64>, Option<u64>, Option<u64>)",
        ),
        SnippetSpec::new(
            "l34b_validate_route",
            "level-03-tooling-errors-testing-macros/04b-procedural-macros.md",
            &["fn validate_route("],
        )
        .with_replacements(&[("fn validate_route(", "pub(crate) fn validate_route(")])
        .with_module_and_run_from("assert_eq!(validate_route("),
        SnippetSpec::new(
            "l35_filter_log",
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
            &["fn filter_log<"],
        )
        .with_replacements(&[("fn filter_log<", "pub(crate) fn filter_log<")])
        .with_module_and_run_from("let reader ="),
        SnippetSpec::new(
            "l35_ext_bounded_io_primitives",
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
            &["fn bounded_io_primitives_demo()"],
        )
        .with_replacements(&[
            ("#[test]\nfn bounded_io_primitives_demo()", "pub(crate) fn bounded_io_primitives_demo() -> usize"),
            (
                "assert!(read_to_end_bounded(&b\"123456\"[..], 4).is_err());",
                "assert!(read_to_end_bounded(&b\"123456\"[..], 4).is_err());\n    lines.len()",
            ),
        ]),
        SnippetSpec::new(
            "l35_filter_zero_alloc",
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
            &["pub fn filter_zero_alloc<R: BufRead, W: Write>("],
        ),
        SnippetSpec::new(
            "l35_write_audit",
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
            &["fn write_audit(sink: &mut dyn Write, msg: &str) -> io::Result<()> {"],
        )
        .with_run_fn_return("(file_buf, stdout_buf.is_empty())", "(Vec<u8>, bool)"),
        SnippetSpec::new(
            "l35_write_msg",
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
            &["fn write_msg() -> io::Result<Vec<u8>> {"],
        )
        .with_run_fn_return("String::from_utf8(write_msg().unwrap()).unwrap()", "String"),
        SnippetSpec::new(
            "l35_count_non_empty",
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
            &["fn count_non_empty<R: BufRead>(reader: R) -> io::Result<usize> {"],
        )
        .with_run_fn_return("non_empty", "usize"),
        SnippetSpec::new(
            "l31_core_auth_mod",
            "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            &["mod core_auth {"],
        )
        .with_run_fn_return("tok", "String"),
        SnippetSpec::new(
            "l31_release_gate_mod",
            "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            &["mod release_gate {"],
        )
        .with_run_fn_return(
            "std::mem::size_of::<release_gate::Gate<release_gate::Approved>>() == std::mem::size_of::<String>()",
            "bool",
        ),
        SnippetSpec::new(
            "l32_safe_div",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            &["fn safe_div(numerator: i32, denominator: i32) -> Result<i32, &'static str> {"],
        )
        .with_run_fn_return(
            "(divide_and_double(10, 2), divide_and_double(10, 0))",
            "(Result<i32, &'static str>, Result<i32, &'static str>)",
        ),
        SnippetSpec::new(
            "l32_bind_port_error",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            &["enum BindPortError {"],
        )
        .with_run_fn_return("(ok, out == BindPortError::OutOfRange(80))", "(bool, bool)"),
        SnippetSpec::new(
            "l32b_catch_unwind",
            "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md",
            &["let result = panic::catch_unwind(|| {"],
        )
        .with_replacements(&[("result.ok()", "result.as_ref().ok()")])
        .with_run_fn_return("result.ok()", "Option<u32>"),
    ]
}

fn level3_extended_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l32b_extract_panic_msg",
            "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md",
            &["fn extract_panic_msg(payload: &dyn Any) -> &str {"],
        )
        .with_run_fn_return("extract_panic_msg(err.as_ref()).to_string()", "String"),
        SnippetSpec::new(
            "l32b_collect_chain",
            "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md",
            &["fn collect_chain(err: &(dyn Error + 'static)) -> Vec<String> {"],
        )
        .with_run_fn_return("collect_chain(&err)", "Vec<String>"),
        SnippetSpec::new(
            "l33_apply_discount",
            "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md",
            &["pub fn apply_discount(price: u64, percent: u64) -> u64 {"],
        )
        .with_run_fn_return("(apply_discount(1000, 15), apply_discount(1000, 150))", "(u64, u64)"),
        SnippetSpec::new(
            "l33_unprivileged_port",
            "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md",
            &["fn is_unprivileged_port(port: u16) -> bool {"],
        )
        .with_run_fn_return("(is_unprivileged_port(1024), is_unprivileged_port(1023))", "(bool, bool)"),
        SnippetSpec::new(
            "l33_clock_is_expired",
            "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md",
            &["trait Clock {", "fn is_expired(expires_at: u64, clock: &dyn Clock) -> bool {"],
        )
        .with_run_fn_return(
            "(!is_expired(100, &FakeClock(99)), is_expired(100, &FakeClock(100)))",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l34_double_macro",
            "level-03-tooling-errors-testing-macros/04-declarative-macros.md",
            &["macro_rules! double {"],
        )
        .with_run_fn_return("double!(21)", "i32"),
        SnippetSpec::new(
            "l34_twice_sum_macro",
            "level-03-tooling-errors-testing-macros/04-declarative-macros.md",
            &["macro_rules! twice_sum {"],
        )
        .with_run_fn_return("(res, count)", "(i32, i32)"),
        SnippetSpec::new(
            "l34_str_map_macro",
            "level-03-tooling-errors-testing-macros/04-declarative-macros.md",
            &["macro_rules! str_map {"],
        )
        .with_run_fn_return("(ports[\"http\"], ports[\"https\"])", "(u16, u16)"),
        SnippetSpec::new(
            "l34_policy_macro",
            "level-03-tooling-errors-testing-macros/04-declarative-macros.md",
            &["macro_rules! policy {"],
        )
        .with_run_fn_return(
            "(allow(\"admin\", \"write\"), allow(\"guest\", \"read\"), allow(\"guest\", \"write\"))",
            "(bool, bool, bool)",
        ),
        SnippetSpec::new(
            "l34b_clean_ident",
            "level-03-tooling-errors-testing-macros/04b-procedural-macros.md",
            &["fn clean_ident(raw: &str) -> &str {"],
        )
        .with_run_fn_return(
            "(clean_ident(\"r#type\"), clean_ident(\"Policy\"))",
            "(&'static str, &'static str)",
        ),
        SnippetSpec::new(
            "l34b_strip_raw_ident",
            "level-03-tooling-errors-testing-macros/04b-procedural-macros.md",
            &["fn strip_raw_ident(raw: &str) -> &str {"],
        )
        .with_run_fn_return(
            "(strip_raw_ident(\"r#type\"), strip_raw_ident(\"Policy\"))",
            "(&'static str, &'static str)",
        ),
        SnippetSpec::new(
            "l36_cargo_compat",
            "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md",
            &["fn cargo_compat(old: (u32, u32, u32), new: (u32, u32, u32)) -> bool {"],
        )
        .with_run_fn_return(
            "(cargo_compat((0, 2, 1), (0, 2, 5)), cargo_compat((0, 2, 1), (0, 3, 0)))",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l36_request_id_copy_clone",
            "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md",
            &["pub struct RequestId {", "fn assert_copy_clone<T: Copy + Clone>() {"],
        )
        .with_run_fn_return("std::mem::size_of::<RequestId>()", "usize"),
        SnippetSpec::new(
            "l36_port_list_display",
            "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md",
            &["struct PortList(Vec<u16>);", "impl fmt::Display for PortList {"],
        )
        .with_run_fn_return("PortList(vec![8080, 8443]).to_string()", "String"),
        SnippetSpec::new(
            "l36_semver_compatible",
            "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md",
            &["struct SemVer", "fn compatible("],
        )
        .with_replacements(&[
            ("struct SemVer {", "pub(crate) struct SemVer {"),
            ("major: u32,", "pub(crate) major: u32,"),
            ("minor: u32,", "pub(crate) minor: u32,"),
            ("patch: u32,", "pub(crate) patch: u32,"),
            ("fn compatible(", "pub(crate) fn compatible("),
        ])
        .with_module_and_run_from("let current ="),
    ]
}

fn principal_judgment_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        // Principal Judgment track
        SnippetSpec::new(
            "pj01_needs_revisit",
            "principal-judgment/01-adr-writing.md",
            &["fn needs_revisit("],
        )
        .with_replacements(&[("fn needs_revisit(", "pub(crate) fn needs_revisit(")])
        .with_module_and_run_from("let today ="),
        SnippetSpec::new(
            "pj02_choose_policy",
            "principal-judgment/02-tradeoff-analysis.md",
            &["fn choose_policy("],
        )
        .with_replacements(&[
            ("enum Policy {", "pub(crate) enum Policy {"),
            ("fn choose_policy(", "pub(crate) fn choose_policy("),
        ])
        .with_module_and_run_from("let (wallet_pol,"),
        SnippetSpec::new(
            "pj03_lock_order",
            "principal-judgment/03-principal-code-review.md",
            &["fn lock_order("],
        )
        .with_replacements(&[("fn lock_order(", "pub(crate) fn lock_order(")])
        .with_module_and_run_from("assert_eq!(lock_order("),
        SnippetSpec::new(
            "pj03_get_disjoint_mut",
            "principal-judgment/03-principal-code-review.md",
            &[
                "nums.get_disjoint_mut([0, 2])",
                "nums.get_disjoint_mut([1, 1])",
            ],
        )
        .with_run_fn_return("(nums, same_idx)", "([i32; 3], bool)"),
        SnippetSpec::new(
            "pj04_allow_retry",
            "principal-judgment/04-incident-postmortem.md",
            &["fn allow_retry("],
        )
        .with_replacements(&[("fn allow_retry(", "pub(crate) fn allow_retry(")])
        .with_module_and_run_from("let calm ="),
        SnippetSpec::new(
            "pj05_should_page",
            "principal-judgment/05-slos-slis-and-error-budgets.md",
            &["fn should_page("],
        )
        .with_replacements(&[("fn should_page(", "pub(crate) fn should_page(")])
        .with_module_and_run_from("let budget ="),
        SnippetSpec::new(
            "pj06_pick_p2c",
            "principal-judgment/06-load-balancing-and-traffic-management.md",
            &["fn pick_p2c<"],
        )
        .with_replacements(&[
            (
                "struct BackendCandidate<'a> {",
                "pub(crate) struct BackendCandidate<'a> {",
            ),
            ("name: &'a str,", "pub(crate) name: &'a str,"),
            ("in_flight: u32,", "pub(crate) in_flight: u32,"),
            ("ewma_ms: f64,", "pub(crate) ewma_ms: f64,"),
            ("fn pick_p2c<", "pub(crate) fn pick_p2c<"),
        ])
        .with_module_and_run_from("let node_a ="),
        SnippetSpec::new(
            "pj07_origin_rps",
            "principal-judgment/07-capacity-planning-and-cms-scale-architecture.md",
            &["fn origin_rps("],
        )
        .with_replacements(&[("fn origin_rps(", "pub(crate) fn origin_rps(")])
        .with_module_and_run_from("let total ="),
        SnippetSpec::new(
            "pj04_amplified_pool",
            "principal-judgment/04-incident-postmortem.md",
            &["fn amplified_pool_overload("],
        )
        .with_run_fn_return(
            "(amplified_pool_overload(500, 0, 1_000), amplified_pool_overload(500, 3, 1_000))",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "pj05_consumed_budget",
            "principal-judgment/05-slos-slis-and-error-budgets.md",
            &["fn consumed_budget_pct("],
        )
        .with_run_fn_return("pct", "f64"),
        SnippetSpec::new(
            "pj06_shed_priority",
            "principal-judgment/06-load-balancing-and-traffic-management.md",
            &["fn shed_priority("],
        )
        .with_run_fn_return(
            "(shed_priority(85, 3), shed_priority(85, 2), shed_priority(99, 1))",
            "(bool, bool, bool)",
        ),
        SnippetSpec::new(
            "pj08_serial_availability",
            "principal-judgment/08-principal-design-reviews-and-rfc-defense.md",
            &["fn serial_availability("],
        )
        .with_run_fn_return("(down_4 > 170.0, down_2 < 90.0)", "(bool, bool)"),
        SnippetSpec::new(
            "pj08_canary_decision",
            "principal-judgment/08-principal-design-reviews-and-rfc-defense.md",
            &["fn canary_decision("],
        )
        .with_replacements(&[("fn canary_decision(", "pub(crate) fn canary_decision(")])
        .with_module_and_run_from("println!(\"step_5pct="),
    ]
}
