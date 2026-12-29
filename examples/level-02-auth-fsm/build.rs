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
        )
        .with_replacements(&[
            ("enum ApiError {", "pub(crate) enum ApiError {"),
            (
                "fn handle(err: &ApiError)",
                "pub(crate) fn handle(err: &ApiError)",
            ),
        ])
        .with_module_and_run_from("let timeout_err ="),
        SnippetSpec::new(
            "l22_vecn_const_generics",
            "02-generics-and-trait-bounds.md",
            &["struct VecN<const N: usize>", "let d = VecN::<2>"],
        )
        .with_replacements(&[
            (
                "struct VecN<const N: usize> {",
                "pub(crate) struct VecN<const N: usize> {",
            ),
            ("vals: [f64; N],", "pub(crate) vals: [f64; N],"),
            (
                "fn add(self, rhs: Self)",
                "pub(crate) fn add(self, rhs: Self)",
            ),
        ])
        .with_module_and_run_from("let d = VecN::<2>"),
        SnippetSpec::new(
            "l23_access_rule_dyn",
            "03-associated-types-and-trait-objects.md",
            &["trait AccessRule", "fn any_allows("],
        )
        .with_replacements(&[
            ("trait AccessRule {", "pub(crate) trait AccessRule {"),
            (
                "struct PrefixRule(&'static str);",
                "pub(crate) struct PrefixRule(pub(crate) &'static str);",
            ),
            (
                "struct ExactRule(&'static str);",
                "pub(crate) struct ExactRule(pub(crate) &'static str);",
            ),
            ("fn any_allows(", "pub(crate) fn any_allows("),
        ])
        .with_module_and_run_from("let api_rule ="),
        SnippetSpec::new(
            "l24_sanitize_log_line",
            "04-smart-pointers-and-interior-mutability.md",
            &["fn sanitize_log_line("],
        )
        .with_replacements(&[("fn sanitize_log_line(", "pub(crate) fn sanitize_log_line(")])
        .with_module_and_run_from("let clean ="),
        SnippetSpec::new(
            "l25_step_range",
            "05-iterators-and-closures.md",
            &["struct StepRange"],
        )
        .with_replacements(&[
            ("struct StepRange {", "pub(crate) struct StepRange {"),
            ("cur: u32,", "pub(crate) cur: u32,"),
            ("end: u32,", "pub(crate) end: u32,"),
            ("step: u32,", "pub(crate) step: u32,"),
        ])
        .with_module_and_run_from("println!(\"{:?}\""),
        SnippetSpec::new(
            "l26_sealed_typestate",
            "06-typestate-and-invariants.md",
            &[
                "pub trait State: sealed::Sealed",
                "pub fn manifest(plan: &Plan<Approved>)",
            ],
        )
        .with_replacements(&[("mod release {", "pub(crate) mod release {")])
        .with_module_and_run_from("println!(\"ready="),
        SnippetSpec::new(
            "l26_sealed_typestate_raw",
            "06-typestate-and-invariants.md",
            &[
                "pub trait State: sealed::Sealed",
                "pub fn manifest(plan: &Plan<Approved>)",
            ],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l26b_valid_port_try_from",
            "06b-typestate-hardening-and-type-level-programming.md",
            &[
                "struct ValidPort(u16);",
                "impl std::str::FromStr for ValidPort",
            ],
        )
        .with_replacements(&[(
            "struct ValidPort(u16);",
            "pub(crate) struct ValidPort(pub(crate) u16);",
        )])
        .with_module_and_run_from("println!(\"parsed="),
        SnippetSpec::new(
            "l27_sliding_window_max_sum",
            "07-collections-complexity-and-hashing.md",
            &["fn sliding_window_max_sum("],
        )
        .with_replacements(&[(
            "fn sliding_window_max_sum(",
            "pub(crate) fn sliding_window_max_sum(",
        )])
        .with_module_and_run_from("let ok ="),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
