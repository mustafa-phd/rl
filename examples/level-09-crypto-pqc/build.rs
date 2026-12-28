#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-09-networking-crypto-and-pqc");

    let specs = [
        SnippetSpec::new(
            "l91_parse_frame",
            "01-binary-protocols-and-zero-copy.md",
            &["fn parse_frame("],
        ),
        SnippetSpec::new(
            "l95_phdr_wx_and_nx_ok",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["fn phdr_wx_and_nx_ok("],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")]),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
