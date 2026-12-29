#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let repo_root = manifest_dir.join("../..");

    let specs = [
        // Level 3: Tooling, Errors, Testing, Macros
        SnippetSpec::new(
            "l31_emit_build_directives",
            "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            &["fn emit_build_directives("],
        ),
        SnippetSpec::new(
            "l32_auth_error_validate",
            "level-03-tooling-errors-testing-macros/02-error-engineering.md",
            &["pub enum AuthError", "pub fn validate_token("],
        ),
        SnippetSpec::new(
            "l32b_run_isolated",
            "level-03-tooling-errors-testing-macros/02b-panic-containment-and-diagnostics.md",
            &["fn run_isolated<"],
        ),
        SnippetSpec::new(
            "l33_normalize_percent",
            "level-03-tooling-errors-testing-macros/03-testing-and-documentation.md",
            &["fn normalize_percent("],
        ),
        SnippetSpec::new(
            "l34_sum_all_macro",
            "level-03-tooling-errors-testing-macros/04-declarative-macros.md",
            &["macro_rules! sum_all"],
        ),
        SnippetSpec::new(
            "l34b_validate_route",
            "level-03-tooling-errors-testing-macros/04b-procedural-macros.md",
            &["fn validate_route("],
        ),
        SnippetSpec::new(
            "l35_filter_log",
            "level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md",
            &["fn filter_log<"],
        ),
        SnippetSpec::new(
            "l36_semver_compatible",
            "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md",
            &["struct SemVer", "fn compatible("],
        ),
        // Principal Judgment track
        SnippetSpec::new(
            "pj01_needs_revisit",
            "principal-judgment/01-adr-writing.md",
            &["fn needs_revisit("],
        ),
        SnippetSpec::new(
            "pj02_choose_policy",
            "principal-judgment/02-tradeoff-analysis.md",
            &["fn choose_policy("],
        ),
        SnippetSpec::new(
            "pj03_lock_order",
            "principal-judgment/03-principal-code-review.md",
            &["fn lock_order("],
        ),
        SnippetSpec::new(
            "pj04_allow_retry",
            "principal-judgment/04-incident-postmortem.md",
            &["fn allow_retry("],
        ),
        SnippetSpec::new(
            "pj05_should_page",
            "principal-judgment/05-slos-slis-and-error-budgets.md",
            &["fn should_page("],
        ),
        SnippetSpec::new(
            "pj06_pick_p2c",
            "principal-judgment/06-load-balancing-and-traffic-management.md",
            &["fn pick_p2c<"],
        ),
        SnippetSpec::new(
            "pj07_origin_rps",
            "principal-judgment/07-capacity-planning-and-cms-scale-architecture.md",
            &["fn origin_rps("],
        ),
        SnippetSpec::new(
            "pj08_canary_decision",
            "principal-judgment/08-principal-design-reviews-and-rfc-defense.md",
            &["fn canary_decision("],
        ),
    ];

    emit_snippet_modules(&repo_root, &out_dir, &specs);
}
