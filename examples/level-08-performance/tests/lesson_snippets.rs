#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 8 المستخرجة حيًّا عبر `rl-snippet-harness`.

const UNIQUE_SETS_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l81_unique_sets_touched.rs"));
const TRANSPOSE_TILED_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l81_transpose_tiled.rs"));
const ALIGNED_RING_DESC_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l81_aligned_ring_desc.rs"));
const MEDIAN_NS_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l82_median_ns.rs"));
const P99_LATENCY_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l82_p99_latency_ns.rs"));
const NORMALIZE_PATH_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l83_normalize_path.rs"));
const STACK_BUF_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l83_stack_buf.rs"));
const SUM_U64_ILP4_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l83_sum_u64_ilp4.rs"));
const NEXT_ALIGNED_RANGE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l83_next_aligned_range.rs"));
const DOT_PRODUCT_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l84_dot_product_auto_simd.rs"));
const XOR_SLICES_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l84_xor_slices_fast.rs"));
const ADD_CHUNKS8_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l84_add_chunks8.rs"));
const BYTE_LANE_MASK_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l85_byte_lane_mask_u64.rs"));
const ESCAPED_MASK_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l85_compute_escaped_mask_u64.rs"));
const PREFIX_XOR_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l85_prefix_xor_u64.rs"));
const CDATA_END_MASK_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l85_cdata_end_mask.rs"));
const CRLF_POSITIONS_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l85_crlf_positions.rs"));

#[test]
fn l81_extracted_cache_layout_snippets_behave_accurately() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l81_unique_sets_touched",
        UNIQUE_SETS_SNIPPET,
        r#"
        assert_eq!(unique_sets_touched(4096, 16), 1);
        assert_eq!(unique_sets_touched(64, 64), 64);
        assert_eq!(unique_sets_touched(64, 0), 0);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l81_transpose_tiled",
        TRANSPOSE_TILED_SNIPPET,
        r#"
        let src = [1u32, 2, 3, 4, 5, 6, 7, 8, 9];
        let mut dst = [0u32; 9];
        transpose_tiled(&src, &mut dst, 3, 2);
        assert_eq!(dst, [1, 4, 7, 2, 5, 8, 3, 6, 9]);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l81_aligned_ring_desc",
        ALIGNED_RING_DESC_SNIPPET,
        r#"
        assert_eq!(core::mem::align_of::<AlignedRingDesc>(), 64);
        assert!(core::mem::size_of::<AlignedRingDesc>() >= 64);
        "#,
    );
}

#[test]
fn l82_extracted_profiling_snippets_compute_median_and_p99() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l82_median_ns",
        MEDIAN_NS_SNIPPET,
        r#"
        let mut count = 0u64;
        let _elapsed = median_ns(2, 5, || {
            count += 1;
            count
        });
        assert_eq!(count, 7);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l82_p99_latency_ns",
        P99_LATENCY_SNIPPET,
        r#"
        assert_eq!(p99_latency_ns(&mut []), None);
        assert_eq!(p99_latency_ns(&mut [42]), Some(42));
        let mut data: Vec<u64> = (1..=100).rev().collect();
        assert_eq!(p99_latency_ns(&mut data), Some(99));
        "#,
    );
}

#[test]
fn l83_extracted_zero_allocation_snippets_preserve_hot_path_invariants() {
    rl_snippet_harness::compile_and_run_lib_consumer(
        "l83_normalize_path",
        "l83_normalize_path_lib",
        NORMALIZE_PATH_SNIPPET,
        r#"
        use std::borrow::Cow;
        assert!(matches!(
            l83_normalize_path_lib::normalize_path("/api/v1"),
            Cow::Borrowed("/api/v1")
        ));
        let owned = l83_normalize_path_lib::normalize_path("/api//v1///users");
        assert!(matches!(owned, Cow::Owned(_)));
        assert_eq!(owned.as_ref(), "/api/v1/users");
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l83_stack_buf",
        STACK_BUF_SNIPPET,
        r#"
        let mut small = StackBuf::<4> { buf: [0; 4], len: 0 };
        assert!(small.push_str("ab"));
        assert!(small.push_str("cd"));
        assert!(!small.push_str("e"));
        assert_eq!(small.as_str(), "abcd");
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l83_sum_u64_ilp4",
        SUM_U64_ILP4_SNIPPET,
        r#"
        assert_eq!(sum_u64_ilp4(&[]), 0);
        assert_eq!(sum_u64_ilp4(&[10, 20, 30]), 60);
        assert_eq!(sum_u64_ilp4(&[1, 2, 3, 4, 5, 6, 7, 8, 9]), 45);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l83_next_aligned_range",
        NEXT_ALIGNED_RANGE_SNIPPET,
        r#"
        let buf = [0u8; 16];
        assert_eq!(next_aligned_range::<u32>(&buf, 0), Some((0, 4)));
        assert_eq!(next_aligned_range::<u32>(&buf, 1), Some((4, 8)));
        assert_eq!(next_aligned_range::<u32>(&buf, 13), None);
        "#,
    );
}

#[test]
fn l84_extracted_simd_snippets_match_scalar_semantics() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l84_dot_product_auto_simd",
        DOT_PRODUCT_SNIPPET,
        r#"
        let result = dot_product_auto_simd(&[1.0, 2.0, 3.0, 4.0], &[5.0, 6.0, 7.0, 8.0]);
        assert!((result - 70.0).abs() < 1e-5);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l84_xor_slices_fast",
        XOR_SLICES_SNIPPET,
        r#"
        let mut payload = vec![0xAAu8; 19];
        let key = vec![0x55u8; 19];
        xor_slices_fast(&mut payload, &key);
        assert!(payload.iter().all(|&b| b == 0xFF));
        xor_slices_fast(&mut payload, &key);
        assert!(payload.iter().all(|&b| b == 0xAA));
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l84_add_chunks8",
        ADD_CHUNKS8_SNIPPET,
        r#"
        let lhs = [1i32; 11];
        let rhs = [2i32; 11];
        let mut out = [0i32; 11];
        add_chunks8(&lhs, &rhs, &mut out);
        assert_eq!(out, [3; 11]);
        "#,
    );
}

#[test]
fn l85_extracted_bitmask_scanner_snippets_handle_boundaries_and_escapes() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l85_byte_lane_mask_u64",
        BYTE_LANE_MASK_SNIPPET,
        r#"
        let word = u64::from_le_bytes(*b"a,b,c,d,");
        assert_eq!(byte_lane_mask_u64(word, b','), 0b1010_1010);
        assert_eq!(byte_lane_mask_u64(word, b'z'), 0);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l85_compute_escaped_mask_u64",
        ESCAPED_MASK_SNIPPET,
        r#"
        let mut carry = 0u64;
        assert_eq!(compute_escaped_mask_u64(0b0001_0000, &mut carry), 0b0010_0000);
        assert_eq!(carry, 0);
        assert_eq!(compute_escaped_mask_u64(1u64 << 63, &mut carry), 0);
        assert_eq!(carry, 1);
        assert_eq!(compute_escaped_mask_u64(0, &mut carry), 1);
        assert_eq!(carry, 0);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l85_prefix_xor_u64",
        PREFIX_XOR_SNIPPET,
        r#"
        assert_eq!(prefix_xor_u64(0b0010_0010), 0b0001_1110);
        assert_eq!(prefix_xor_u64(0), 0);
        "#,
    );

    rl_snippet_harness::compile_and_run_std_snippet(
        "l85_cdata_end_mask",
        CDATA_END_MASK_SNIPPET,
        r#"
        let mut prev_hi2 = 0u64;
        // "]]>" across block boundary: ']' at bit 62 & 63 of block 0, '>' at bit 0 of block 1
        assert_eq!(cdata_end_mask(0, (1u64 << 62) | (1u64 << 63), &mut prev_hi2), 0);
        assert_eq!(cdata_end_mask(1u64, 0, &mut prev_hi2), 1u64);
        "#,
    );

    rl_snippet_harness::compile_and_run_lib_consumer(
        "l85_crlf_positions",
        "l85_crlf_positions_lib",
        CRLF_POSITIONS_SNIPPET,
        r#"
        assert_eq!(
            l85_crlf_positions_lib::crlf_positions(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
            vec![15, 24, 26]
        );
        assert_eq!(
            l85_crlf_positions_lib::crlf_positions(b"no crlf here\n\r"),
            Vec::<usize>::new()
        );
        "#,
    );
}
