#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    println!("cargo::rerun-if-changed=csrc/ffi_demo.c");
    println!("cargo::rerun-if-changed=csrc/ffi_demo.h");

    cc::Build::new()
        .file("csrc/ffi_demo.c")
        .include("csrc")
        .warnings(true)
        .warnings_into_errors(true)
        .compile("ffi_demo");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-07-unsafe-ffi-and-miri");

    let specs = [
        SnippetSpec::new(
            "l71_copy_prefix_into_uninit",
            "01-raw-pointers-and-soundness.md",
            &["fn copy_prefix_into_uninit<"],
        ),
        SnippetSpec::new(
            "l72_tagged_ref",
            "02-aliasing-and-stacked-borrows.md",
            &["struct TaggedRef<'a, T> {"],
        ),
        SnippetSpec::new(
            "l73_codec_mode",
            "03-c-ffi-and-abi.md",
            &["pub enum CodecMode"],
        ),
        SnippetSpec::new(
            "l74_dealloc_guard",
            "04-custom-allocators-and-miri.md",
            &["struct DeallocGuard {"],
        ),
        SnippetSpec::new(
            "l74_stage_guard",
            "04-custom-allocators-and-miri.md",
            &["struct StageGuard<'a, A> {"],
        ),
        SnippetSpec::new(
            "l75_check_range",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["fn check_range("],
        ),
        SnippetSpec::new(
            "l76_read_i32",
            "06-rust-2024-edition-features.md",
            &["unsafe fn read_i32("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
