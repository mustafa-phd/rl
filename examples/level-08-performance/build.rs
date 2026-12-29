#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

const STRIP_FORBID_UNSAFE: &[(&str, &str)] = &[("#![forbid(unsafe_code)]\n", "")];

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-08-performance-profiling-simd");

    let specs = [
        SnippetSpec::new(
            "l81_unique_sets_touched",
            "01-memory-layout-and-cache-locality.md",
            &["fn unique_sets_touched("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l81_transpose_tiled",
            "01-memory-layout-and-cache-locality.md",
            &["fn transpose_tiled("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l81_aligned_ring_desc",
            "01-memory-layout-and-cache-locality.md",
            &["struct AlignedRingDesc"],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l82_median_ns",
            "02-profiling-and-benchmarking.md",
            &["fn median_ns<"],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l82_p99_latency_ns",
            "02-profiling-and-benchmarking.md",
            &["fn p99_latency_ns("],
        ),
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
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l83_sum_u64_ilp4",
            "03-zero-allocation-and-hot-paths.md",
            &["fn sum_u64_ilp4("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l83_next_aligned_range",
            "03-zero-allocation-and-hot-paths.md",
            &["fn next_aligned_range<T>("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l84_dot_product_auto_simd",
            "04-simd-vectorization-and-intrinsics.md",
            &["fn dot_product_auto_simd("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l84_xor_slices_fast",
            "04-simd-vectorization-and-intrinsics.md",
            &["fn xor_slices_fast("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l84_add_chunks8",
            "04-simd-vectorization-and-intrinsics.md",
            &["fn add_chunks8("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l85_byte_lane_mask_u64",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn byte_lane_mask_u64("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l85_compute_escaped_mask_u64",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn compute_escaped_mask_u64("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l85_prefix_xor_u64",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn prefix_xor_u64("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l85_cdata_end_mask",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn cdata_end_mask("],
        )
        .with_replacements(STRIP_FORBID_UNSAFE),
        SnippetSpec::new(
            "l85_crlf_positions",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["pub fn crlf_positions("],
        ),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
