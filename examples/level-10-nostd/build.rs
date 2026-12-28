#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-10-os-nostd-and-ebpf");

    let specs = [SnippetSpec::new(
        "l103_is_valid_fd",
        "03-syscalls-and-sandboxing.md",
        &["fn is_valid_fd("],
    )];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
