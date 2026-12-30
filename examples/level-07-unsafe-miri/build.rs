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
        )
        .with_replacements(&[(
            "fn copy_prefix_into_uninit<",
            "pub(crate) fn copy_prefix_into_uninit<",
        )])
        .with_module_and_run_from("let mut buf ="),
        SnippetSpec::new(
            "l72_tagged_ref",
            "02-aliasing-and-stacked-borrows.md",
            &["struct TaggedRef<'a, T> {"],
        )
        .with_run_fn_return("(recovered_tag, *target)", "(usize, u64)"),
        SnippetSpec::new(
            "l73_codec_mode",
            "03-c-ffi-and-abi.md",
            &["pub enum CodecMode"],
        ),
        SnippetSpec::new(
            "l74_dealloc_guard",
            "04-custom-allocators-and-miri.md",
            &["struct DeallocGuard {"],
        )
        .with_replacements(&[("unsafe fn drop_slot<", "pub(crate) unsafe fn drop_slot<")])
        .with_module_and_run_from("// SAFETY: `()`"),
        SnippetSpec::new(
            "l74_stage_guard",
            "04-custom-allocators-and-miri.md",
            &["struct StageGuard<'a, A> {"],
        )
        .with_run_fn_return("(pair, drops.get())", "((u8, u8), usize)"),
        SnippetSpec::new(
            "l75_check_range",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["fn check_range("],
        )
        .with_replacements(&[("fn check_range(", "pub(crate) fn check_range(")])
        .with_module_and_run_from("assert_eq!(check_range("),
        SnippetSpec::new(
            "l71_null_ptr_size",
            "01-raw-pointers-and-soundness.md",
            &["let null_ptr: *const i32 = ptr::null();"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l72_update_and_read",
            "02-aliasing-and-stacked-borrows.md",
            &["pub fn update_and_read(target: &mut u64, source: &u64) -> u64 {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l73_offset_of_layout",
            "03-c-ffi-and-abi.md",
            &["use std::mem::{offset_of, size_of};"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l73_ffi_size_of",
            "03-c-ffi-and-abi.md",
            &["use std::mem::size_of;"],
        )
        .with_first_match()
        .with_run_fn(),
        SnippetSpec::new(
            "l75_get_mut_bounds",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["if let Some(slot) = buf.get_mut(3) {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l75_atomic_race_free",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["use std::sync::{Arc, atomic::{AtomicU64, Ordering}};"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l75_checked_slice",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["fn checked_slice<'a>(buf: &'a [u8], offset: usize, len: usize) -> Option<&'a [u8]> {"],
        )
        .with_run_fn(),
        SnippetSpec::new(
            "l76_read_i32",
            "06-rust-2024-edition-features.md",
            &["unsafe fn read_i32("],
        )
        .with_replacements(&[("unsafe fn read_i32(", "pub(crate) unsafe fn read_i32(")])
        .with_module_and_run_from("let source = 77;"),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
