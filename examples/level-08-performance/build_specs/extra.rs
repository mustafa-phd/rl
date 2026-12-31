use rl_snippet_harness::SnippetSpec;

pub(crate) fn extra_specs() -> Vec<SnippetSpec<'static>> {
    let mut specs = extra_specs_part1();
    specs.extend(extra_specs_part2());
    specs
}

fn extra_specs_part1() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l81_padded_vs_compact_header",
            "01-memory-layout-and-cache-locality.md",
            &["struct PaddedHeader {", "struct CompactHeader {"],
        )
        .with_replacements(&[
            ("fn main()", "pub(crate) fn main() -> (usize, usize)"),
            (
                "println!(\"C={}B, Rust={}B\", size_of::<PaddedHeader>(), size_of::<CompactHeader>());",
                "(size_of::<PaddedHeader>(), size_of::<CompactHeader>())",
            ),
        ]),
        SnippetSpec::new(
            "l81_loose_vs_auto_ring_desc",
            "01-memory-layout-and-cache-locality.md",
            &["struct LooseRingDesc {", "struct AutoRingDesc {"],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")])
        .with_run_fn_return(
            "(size_of::<LooseRingDesc>(), size_of::<AutoRingDesc>(), queue_id.0)",
            "(usize, usize, u32)",
        ),
        SnippetSpec::new(
            "l82_black_box_wrapping_sum",
            "02-profiling-and-benchmarking.md",
            &["let total = black_box(&data)", "let elapsed = start.elapsed();"],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn main()", "pub(crate) fn main() -> u64"),
            (
                "println!(\"result={result}, elapsed={elapsed:?}\");",
                "let _ = elapsed;\n    result",
            ),
        ]),
        SnippetSpec::new(
            "l82_ext_criterion_sum_squares",
            "02-profiling-and-benchmarking.md",
            &["use criterion::{criterion_group, criterion_main, Criterion};", "fn sum_squares("],
        )
        .with_replacements(&[
            ("use criterion::{criterion_group, criterion_main, Criterion};", "use criterion::Criterion;"),
            ("fn sum_squares(", "pub(crate) fn sum_squares("),
            ("criterion_group!(benches, bench_sum);\ncriterion_main!(benches);", ""),
        ]),
        SnippetSpec::new(
            "l83_scratch_buffer_reuse",
            "03-zero-allocation-and-hot-paths.md",
            &["let mut scratch = String::with_capacity(32);", "for id in [7u32, 42, 108]"],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn main()", "pub(crate) fn main() -> (usize, usize)"),
            (
                "println!(\"total_bytes={total_bytes}, cap={}\", scratch.capacity());",
                "(total_bytes, scratch.capacity())",
            ),
        ]),
        SnippetSpec::new(
            "l83_check_line_len",
            "03-zero-allocation-and-hot-paths.md",
            &["fn check_line_len(line: &[u8], max_bytes: usize)"],
        )
        .with_run_fn_return(
            "(err.kind() == ErrorKind::InvalidData, check_line_len(b\"ok\", 5).is_ok())",
            "(bool, bool)",
        ),
        SnippetSpec::new(
            "l83_vec_clear_keeps_cap",
            "03-zero-allocation-and-hot-paths.md",
            &["let mut buffer = Vec::with_capacity(100);", "buffer.clear();"],
        )
        .with_run_fn_return("(buffer.len(), buffer.capacity())", "(usize, usize)"),
        SnippetSpec::new(
            "l83_ext_zeroize_session_key",
            "03-zero-allocation-and-hot-paths.md",
            &["use zeroize::{Zeroize, ZeroizeOnDrop};", "struct SessionKey([u8; 32]);"],
        )
        .with_replacements(&[(
            "struct SessionKey([u8; 32]);",
            "pub(crate) struct SessionKey(pub(crate) [u8; 32]);",
        )]),
        SnippetSpec::new(
            "l83_stack_buf_write",
            "03-zero-allocation-and-hot-paths.md",
            &["pub struct StackBuf<const N: usize> {", "impl<const N: usize> Write for StackBuf<N>"],
        )
        .with_replacements(&[
            ("buf: [u8; N],", "pub(crate) buf: [u8; N],"),
            ("len: usize,", "pub(crate) len: usize,"),
        ]),
        SnippetSpec::new(
            "l83_bump_cursor_cell",
            "03-zero-allocation-and-hot-paths.md",
            &["struct BumpCursor {", "fn reserve_bytes(&self, len: usize)"],
        )
        .with_run_fn_return("(bump.reserve_bytes(65), bump.used())", "(Option<usize>, usize)"),
    ]
}

fn extra_specs_part2() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l84_as_chunks_autovec",
            "04-simd-vectorization-and-intrinsics.md",
            &["let (lhs_chunks, lhs_tail) = lhs.as_chunks::<8>();"],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn main()", "pub(crate) fn main() -> [i32; 10]"),
            (
                "println!(\"first4={:?}, tail={:?}\", &out[..4], &out[8..]);",
                "out",
            ),
        ]),
        SnippetSpec::new(
            "l84_as_chunks_4",
            "04-simd-vectorization-and-intrinsics.md",
            &["let data = [1u32, 2, 3, 4, 5, 6, 7, 8, 9, 10];"],
        )
        .with_run_fn_return("(chunks.len(), remainder.to_vec())", "(usize, Vec<u32>)"),
        SnippetSpec::new(
            "l85_swar_commas_in_word",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["let word = u64::from_le_bytes(*b\"[1,-2,3]\");"],
        )
        .with_replacements(&[
            ("fn main()", "pub(crate) fn main() -> Vec<u32>"),
            ("println!(\"commas_at={hits:?}\");", "hits"),
        ]),
        SnippetSpec::new(
            "l85_crlf_mask_lines",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["let hdrs = b\"Host: a\\r\\nOk: 1\\r\\n\";"],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")])
        .with_run_fn_return("lines.len()", "usize"),
        SnippetSpec::new(
            "l85_classify_struct_64_portable",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn classify_struct_64_portable(block: &[u8; 64]) -> u64"],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")])
        .with_run_fn_return("classify_struct_64_portable(&block)", "u64"),
        SnippetSpec::new(
            "l85_utf8_word_boundaries",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["let input = \"مرحبا 2026!\".as_bytes();"],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")])
        .with_run_fn_return("cuts", "Vec<usize>"),
        SnippetSpec::new(
            "l85_first_colon_before_cr",
            "05-simd-parsers-bitmasks-and-branchless-scanners.md",
            &["fn first_colon_before_cr(chunk: [u8; 8]) -> Option<usize>"],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")])
        .with_run_fn_return(
            "(first_colon_before_cr(*b\"Host:a\\r\\n\"), first_colon_before_cr(*b\"OK\\r\\nK:v \"))",
            "(Option<usize>, Option<usize>)",
        ),
    ]
}
