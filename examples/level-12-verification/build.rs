#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-12-formal-verification-and-capstone");

    let specs = [
        SnippetSpec::new(
            "l121_canonicalize_slug",
            "01-property-based-testing-proptest.md",
            &["fn canonicalize_slug("],
        ),
        SnippetSpec::new(
            "l125_parse_header",
            "05-capstone-principal-systems-architecture.md",
            &["fn parse_header("],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")]),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
