#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-01-foundations");

    let specs = [
        SnippetSpec::new(
            "l11_constants_and_tuples",
            "01-cargo-variables-and-types.md",
            &["const TIMEOUT_MS: u32", "static APP_NAME: &str"],
        )
        .with_run_fn_return("(service, retries, total)", "(&'static str, u32, u32)"),
        SnippetSpec::new(
            "l12_first_multiple_of_7",
            "02-functions-and-control-flow.md",
            &["fn first_multiple_of_7("],
        )
        .with_replacements(&[(
            "fn first_multiple_of_7(",
            "pub(crate) fn first_multiple_of_7(",
        )])
        .with_module_and_run_from("let out ="),
        SnippetSpec::new(
            "l13_append_tag",
            "03-memory-model-and-ownership.md",
            &["fn append_tag("],
        )
        .with_replacements(&[("fn append_tag(", "pub(crate) fn append_tag(")])
        .with_module_and_run_from("let scratch ="),
        SnippetSpec::new(
            "l14_trim_bearer",
            "04-borrowing-and-slices.md",
            &["fn trim_bearer("],
        )
        .with_replacements(&[("fn trim_bearer(", "pub(crate) fn trim_bearer(")])
        .with_module_and_run_from("let header ="),
        SnippetSpec::new("l15_take_word", "05-lifetimes.md", &["fn take_word<"])
            .with_replacements(&[("fn take_word<", "pub(crate) fn take_word<")])
            .with_module_and_run_from("let mut rest ="),
        SnippetSpec::new(
            "l16_safe_path",
            "06-utf8-strings-and-os-paths.md",
            &["fn safe_path("],
        )
        .with_replacements(&[("fn safe_path(", "pub(crate) fn safe_path(")])
        .with_module_and_run_from("let (ok_good, good_path) ="),
        SnippetSpec::new(
            "l17_next_retry",
            "07-day-one-tooling-and-debugging.md",
            &["fn next_retry("],
        )
        .with_replacements(&[("fn next_retry(", "pub(crate) fn next_retry(")])
        .with_module_and_run_from("let task_name ="),
        SnippetSpec::new(
            "l18_pick_longer_lived",
            "08-lifetime-variance.md",
            &["fn pick_longer_lived<"],
        )
        .with_replacements(&[("fn pick_longer_lived<", "pub(crate) fn pick_longer_lived<")])
        .with_module_and_run_from("let static_s:"),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
