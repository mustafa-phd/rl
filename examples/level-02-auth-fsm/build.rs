#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-02-domain-and-abstractions");

    let specs = [
        SnippetSpec::new(
            "l21_api_error_adt",
            "01-structs-enums-and-adts.md",
            &["enum ApiError", "fn handle(err: &ApiError)"],
        ),
        SnippetSpec::new(
            "l22_vecn_const_generics",
            "02-generics-and-trait-bounds.md",
            &["struct VecN<const N: usize>", "let d = VecN::<2>"],
        ),
        SnippetSpec::new(
            "l23_access_rule_dyn",
            "03-associated-types-and-trait-objects.md",
            &["trait AccessRule", "fn any_allows("],
        ),
        SnippetSpec::new(
            "l24_sanitize_log_line",
            "04-smart-pointers-and-interior-mutability.md",
            &["fn sanitize_log_line("],
        ),
        SnippetSpec::new(
            "l25_step_range",
            "05-iterators-and-closures.md",
            &["struct StepRange"],
        ),
        SnippetSpec::new(
            "l26_sealed_typestate",
            "06-typestate-and-invariants.md",
            &[
                "pub trait State: sealed::Sealed",
                "pub fn manifest(plan: &Plan<Approved>)",
            ],
        ),
        SnippetSpec::new(
            "l26b_valid_port_try_from",
            "06b-typestate-hardening-and-type-level-programming.md",
            &[
                "struct ValidPort(u16);",
                "impl std::str::FromStr for ValidPort",
            ],
        ),
        SnippetSpec::new(
            "l27_sliding_window_max_sum",
            "07-collections-complexity-and-hashing.md",
            &["fn sliding_window_max_sum("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
