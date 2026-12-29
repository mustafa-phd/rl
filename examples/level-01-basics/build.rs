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
        ),
        SnippetSpec::new(
            "l12_first_multiple_of_7",
            "02-functions-and-control-flow.md",
            &["fn first_multiple_of_7("],
        ),
        SnippetSpec::new(
            "l13_append_tag",
            "03-memory-model-and-ownership.md",
            &["fn append_tag("],
        ),
        SnippetSpec::new(
            "l14_trim_bearer",
            "04-borrowing-and-slices.md",
            &["fn trim_bearer("],
        ),
        SnippetSpec::new("l15_take_word", "05-lifetimes.md", &["fn take_word<"]),
        SnippetSpec::new(
            "l16_safe_path",
            "06-utf8-strings-and-os-paths.md",
            &["fn safe_path("],
        ),
        SnippetSpec::new(
            "l17_next_retry",
            "07-day-one-tooling-and-debugging.md",
            &["fn next_retry("],
        ),
        SnippetSpec::new(
            "l18_pick_longer_lived",
            "08-lifetime-variance.md",
            &["fn pick_longer_lived<"],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
