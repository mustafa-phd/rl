#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

mod build_specs {
    pub(crate) mod extra;
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-08-performance-profiling-simd");

    let mut specs = cache_and_hotpath_specs();
    specs.extend(simd_and_scanner_specs());
    specs.extend(build_specs::extra::extra_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn cache_and_hotpath_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l81_unique_sets_touched",
            "01-memory-layout-and-cache-locality.md",
            &["fn unique_sets_touched("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            (
                "fn unique_sets_touched(",
                "pub(crate) fn unique_sets_touched(",
            ),
        ])
        .with_module_and_run_from("assert_eq!(unique_sets_touched("),
        SnippetSpec::new(
            "l81_transpose_tiled",
            "01-memory-layout-and-cache-locality.md",
            &["fn transpose_tiled("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn transpose_tiled(", "pub(crate) fn transpose_tiled("),
        ])
        .with_module_and_run_from("let src: Vec<u32> ="),
        SnippetSpec::new(
            "l81_aligned_ring_desc",
            "01-memory-layout-and-cache-locality.md",
            &["struct AlignedRingDesc"],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            (
                "struct AlignedRingDesc {",
                "pub(crate) struct AlignedRingDesc {",
            ),
        ])
        .with_module_and_run_from("let desc = AlignedRingDesc"),
        SnippetSpec::new(
            "l82_median_ns",
            "02-profiling-and-benchmarking.md",
            &["fn median_ns<"],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn median_ns<", "pub(crate) fn median_ns<"),
        ])
        .with_module_and_run_from("let data: Vec<u64> ="),
        SnippetSpec::new(
            "l82_p99_latency_ns",
            "02-profiling-and-benchmarking.md",
            &["fn p99_latency_ns("],
        )
        .with_replacements(&[("fn p99_latency_ns(", "pub(crate) fn p99_latency_ns(")])
        .with_module_and_run_from("assert_eq!(p99_latency_ns("),
        SnippetSpec::new(
            "l83_normalize_path",
            "03-zero-allocation-and-hot-paths.md",
            &["pub fn normalize_path("],
        ),
        SnippetSpec::new(
            "l83_stack_buf",
            "03-zero-allocation-and-hot-paths.md",
            &["fn push_str(&mut self, text: &str)"],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            (
                "struct StackBuf<const N: usize> {",
                "pub(crate) struct StackBuf<const N: usize> {",
            ),
            ("buf: [u8; N],", "pub(crate) buf: [u8; N],"),
            ("len: usize,", "pub(crate) len: usize,"),
            ("const fn new()", "pub(crate) const fn new()"),
            ("fn push_str(", "pub(crate) fn push_str("),
            ("fn as_str(", "pub(crate) fn as_str("),
        ])
        .with_module_and_run_from("let mut key = StackBuf"),
        SnippetSpec::new(
            "l83_sum_u64_ilp4",
            "03-zero-allocation-and-hot-paths.md",
            &["fn sum_u64_ilp4("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn sum_u64_ilp4(", "pub(crate) fn sum_u64_ilp4("),
        ])
        .with_module_and_run_from("let data: Vec<u64> ="),
        SnippetSpec::new(
            "l83_next_aligned_range",
            "03-zero-allocation-and-hot-paths.md",
            &["fn next_aligned_range<T>("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            (
                "fn next_aligned_range<T>(",
                "pub(crate) fn next_aligned_range<T>(",
            ),
        ])
        .with_module_and_run_from("let buf = [0u8; 64];"),
        SnippetSpec::new(
            "l83_ext_demo_bump_arena",
            "03-zero-allocation-and-hot-paths.md",
            &["fn demo_bump_arena()"],
        )
        .with_replacements(&[("fn demo_bump_arena()", "pub(crate) fn demo_bump_arena()")]),
    ]
}

fn simd_and_scanner_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l84_dot_product_auto_simd",
            "04-simd-vectorization-and-intrinsics.md",
            &["fn dot_product_auto_simd("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            (
                "fn dot_product_auto_simd(",
                "pub(crate) fn dot_product_auto_simd(",
            ),
        ])
        .with_module_and_run_from("let dot = dot_product_auto_simd("),
        SnippetSpec::new(
            "l84_xor_slices_fast",
            "04-simd-vectorization-and-intrinsics.md",
            &["fn xor_slices_fast("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn xor_slices_fast(", "pub(crate) fn xor_slices_fast("),
        ])
        .with_module_and_run_from("let mut buf = [0xAAu8; 19];"),
        SnippetSpec::new(
            "l84_add_chunks8",
            "04-simd-vectorization-and-intrinsics.md",
            &["fn add_chunks8("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn add_chunks8(", "pub(crate) fn add_chunks8("),
        ])
        .with_module_and_run_from("let mut out = [-1i32; 16];"),
        SnippetSpec::new(
            "l85_byte_lane_mask_u64",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn byte_lane_mask_u64("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            (
                "fn byte_lane_mask_u64(",
                "pub(crate) fn byte_lane_mask_u64(",
            ),
        ])
        .with_module_and_run_from("let mut prev_cr = 0u8;"),
        SnippetSpec::new(
            "l85_compute_escaped_mask_u64",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn compute_escaped_mask_u64("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            (
                "fn compute_escaped_mask_u64(",
                "pub(crate) fn compute_escaped_mask_u64(",
            ),
        ])
        .with_module_and_run_from("let mut carry = 0u64;"),
        SnippetSpec::new(
            "l85_prefix_xor_u64",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn prefix_xor_u64("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn prefix_xor_u64(", "pub(crate) fn prefix_xor_u64("),
        ])
        .with_module_and_run_from("let quotes ="),
        SnippetSpec::new(
            "l85_cdata_end_mask",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn cdata_end_mask("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn cdata_end_mask(", "pub(crate) fn cdata_end_mask("),
        ])
        .with_module_and_run_from("let mut carry = 0u64;"),
        SnippetSpec::new(
            "l85_crlf_positions",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["pub fn crlf_positions("],
        ),
        SnippetSpec::new(
            "l81_nonzero_option",
            "01-memory-layout-and-cache-locality.md",
            &["use std::num::NonZeroU32;"],
        )
        .with_run_fn_return(
            "(size_of::<Option<u32>>(), size_of::<Option<NonZeroU32>>())",
            "(usize, usize)",
        ),
        SnippetSpec::new(
            "l82_black_box_compute",
            "02-profiling-and-benchmarking.md",
            &["fn compute(val: u64) -> u64 {"],
        )
        .with_run_fn_return("acc", "u64"),
        SnippetSpec::new(
            "l83_build_exact_page",
            "03-zero-allocation-and-hot-paths.md",
            &["fn build_exact_page(src: &[u64], limit: usize) -> Vec<u64> {"],
        )
        .with_run_fn_return(
            "(page.len(), page.capacity(), page)",
            "(usize, usize, Vec<u64>)",
        ),
        SnippetSpec::new(
            "l84_add_scalar",
            "04-simd-vectorization-and-intrinsics.md",
            &["fn add_scalar(lhs: &[i32], rhs: &[i32], out: &mut [i32]) {"],
        )
        .with_run_fn_return("out", "[i32; 5]"),
        SnippetSpec::new(
            "l85_bitmask_tzcnt",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["let mut mask: u8 = 0b0010_1000;"],
        )
        .with_run_fn_return("(first, mask.trailing_zeros())", "(u32, u32)"),
        SnippetSpec::new(
            "l85_is_ascii_swar",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn is_ascii_swar(block: &[u8]) -> bool {"],
        )
        .with_replacements(&[("fn is_ascii_swar(", "pub(crate) fn is_ascii_swar(")])
        .with_module_and_run_from("assert!(is_ascii_swar("),
        SnippetSpec::new(
            "l85_ext_scanner_forbid_unsafe",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn scanner_runs_under_forbid_unsafe()"],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            (
                "fn scanner_runs_under_forbid_unsafe()",
                "pub(crate) fn scanner_runs_under_forbid_unsafe()",
            ),
        ]),
    ]
}
