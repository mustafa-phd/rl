#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 8 المستخرجة حيًّا عبر `rl-snippet-harness`.

use std::borrow::Cow;

use level_08_performance::{BumpArena, sum_squares};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/extra.rs"]
mod extra;

#[test]
fn l81_extracted_cache_layout_snippets_behave_accurately() {
    l81_unique_sets_touched::run();
    assert_eq!(l81_unique_sets_touched::unique_sets_touched(4096, 16), 1);
    assert_eq!(l81_unique_sets_touched::unique_sets_touched(64, 64), 64);
    assert_eq!(l81_unique_sets_touched::unique_sets_touched(64, 0), 0);

    l81_transpose_tiled::run();
    let src = [1u32, 2, 3, 4, 5, 6, 7, 8, 9];
    let mut dst = [0u32; 9];
    l81_transpose_tiled::transpose_tiled(&src, &mut dst, 3, 2);
    assert_eq!(dst, [1, 4, 7, 2, 5, 8, 3, 6, 9]);

    l81_aligned_ring_desc::run();
    assert_eq!(
        core::mem::align_of::<l81_aligned_ring_desc::AlignedRingDesc>(),
        64
    );
    assert!(core::mem::size_of::<l81_aligned_ring_desc::AlignedRingDesc>() >= 64);
}

#[test]
fn l82_extracted_profiling_snippets_compute_median_and_p99() {
    l82_median_ns::run();
    let mut count = 0u64;
    let elapsed = l82_median_ns::median_ns(2, 5, || {
        count += 1;
        count
    });
    assert_eq!(count, 7);
    assert!(elapsed < 60_000_000_000);

    l82_p99_latency_ns::run();
    assert_eq!(l82_p99_latency_ns::p99_latency_ns(&mut []), None);
    assert_eq!(l82_p99_latency_ns::p99_latency_ns(&mut [42]), Some(42));
    let mut data: Vec<u64> = (1..=100).rev().collect();
    assert_eq!(l82_p99_latency_ns::p99_latency_ns(&mut data), Some(99));
}

#[test]
fn l83_extracted_zero_allocation_snippets_preserve_hot_path_invariants() {
    assert!(matches!(
        l83_normalize_path::normalize_path("/api/v1"),
        Cow::Borrowed("/api/v1")
    ));
    let owned = l83_normalize_path::normalize_path("/api//v1///users");
    assert!(matches!(owned, Cow::Owned(_)));
    assert_eq!(owned.as_ref(), "/api/v1/users");

    l83_stack_buf::run();
    let mut small = l83_stack_buf::StackBuf::<4> {
        buf: [0; 4],
        len: 0,
    };
    assert!(small.push_str("ab"));
    assert!(small.push_str("cd"));
    assert!(!small.push_str("e"));
    assert_eq!(small.as_str(), "abcd");

    l83_sum_u64_ilp4::run();
    assert_eq!(l83_sum_u64_ilp4::sum_u64_ilp4(&[]), 0);
    assert_eq!(l83_sum_u64_ilp4::sum_u64_ilp4(&[10, 20, 30]), 60);
    assert_eq!(
        l83_sum_u64_ilp4::sum_u64_ilp4(&[1, 2, 3, 4, 5, 6, 7, 8, 9]),
        45
    );

    l83_next_aligned_range::run();
    let buf = [0u8; 16];
    assert_eq!(
        l83_next_aligned_range::next_aligned_range::<u32>(&buf, 0),
        Some((0, 4))
    );
    assert_eq!(
        l83_next_aligned_range::next_aligned_range::<u32>(&buf, 1),
        Some((4, 8))
    );
    assert_eq!(
        l83_next_aligned_range::next_aligned_range::<u32>(&buf, 13),
        None
    );

    assert_eq!(l83_ext_demo_bump_arena::demo_bump_arena(), ());
}

#[test]
fn l84_extracted_simd_snippets_match_scalar_semantics() {
    l84_dot_product_auto_simd::run();
    let result = l84_dot_product_auto_simd::dot_product_auto_simd(
        &[1.0, 2.0, 3.0, 4.0],
        &[5.0, 6.0, 7.0, 8.0],
    );
    assert!((result - 70.0).abs() < 1e-5);

    l84_xor_slices_fast::run();
    let mut payload = vec![0xAAu8; 19];
    let key = vec![0x55u8; 19];
    l84_xor_slices_fast::xor_slices_fast(&mut payload, &key);
    assert!(payload.iter().all(|&b| b == 0xFF));
    l84_xor_slices_fast::xor_slices_fast(&mut payload, &key);
    assert!(payload.iter().all(|&b| b == 0xAA));

    l84_add_chunks8::run();
    let lhs = [1i32; 11];
    let rhs = [2i32; 11];
    let mut out = [0i32; 11];
    l84_add_chunks8::add_chunks8(&lhs, &rhs, &mut out);
    assert_eq!(out, [3; 11]);
}

#[test]
fn l85_extracted_bitmask_scanner_snippets_handle_boundaries_and_escapes() {
    l85_byte_lane_mask_u64::run();
    let word = u64::from_le_bytes(*b"a,b,c,d,");
    assert_eq!(
        l85_byte_lane_mask_u64::byte_lane_mask_u64(word, b','),
        0b1010_1010
    );
    assert_eq!(l85_byte_lane_mask_u64::byte_lane_mask_u64(word, b'z'), 0);

    l85_compute_escaped_mask_u64::run();
    let mut carry = 0u64;
    assert_eq!(
        l85_compute_escaped_mask_u64::compute_escaped_mask_u64(0b0001_0000, &mut carry),
        0b0010_0000
    );
    assert_eq!(carry, 0);
    assert_eq!(
        l85_compute_escaped_mask_u64::compute_escaped_mask_u64(1u64 << 63, &mut carry),
        0
    );
    assert_eq!(carry, 1);
    assert_eq!(
        l85_compute_escaped_mask_u64::compute_escaped_mask_u64(0, &mut carry),
        1
    );
    assert_eq!(carry, 0);

    l85_prefix_xor_u64::run();
    assert_eq!(l85_prefix_xor_u64::prefix_xor_u64(0b0010_0010), 0b0001_1110);
    assert_eq!(l85_prefix_xor_u64::prefix_xor_u64(0), 0);

    l85_cdata_end_mask::run();
    let mut prev_hi2 = 0u64;
    assert_eq!(
        l85_cdata_end_mask::cdata_end_mask(0, (1u64 << 62) | (1u64 << 63), &mut prev_hi2),
        0
    );
    assert_eq!(
        l85_cdata_end_mask::cdata_end_mask(1u64, 0, &mut prev_hi2),
        1
    );

    assert_eq!(
        l85_crlf_positions::crlf_positions(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        vec![15, 24, 26]
    );
    assert_eq!(
        l85_crlf_positions::crlf_positions(b"no crlf here\n\r"),
        Vec::<usize>::new()
    );

    assert_eq!(
        l85_ext_scanner_forbid_unsafe::scanner_runs_under_forbid_unsafe(),
        ()
    );
}

#[test]
fn l8_companion_crate_parity_and_expanded_snippets() {
    assert_eq!(l81_nonzero_option::run(), (8, 4));
    assert_eq!(l82_black_box_compute::run(), 14_950);
    let (page_len, page_cap, page_vals) = l83_build_exact_page::run();
    assert_eq!((page_len, page_cap), (5, 5));
    assert_eq!(page_vals, vec![50, 40, 30, 20, 10]);
    assert_eq!(l84_add_scalar::run(), [i32::MIN, 11, 22, -1, -1]);
    assert_eq!(l85_bitmask_tzcnt::run(), (3, 5));
    l85_is_ascii_swar::run();
    assert!(l85_is_ascii_swar::is_ascii_swar(b"GET /ok HTTP/1.1\r\n"));
    assert!(!l85_is_ascii_swar::is_ascii_swar("مرحبا".as_bytes()));

    // Parity with `level_08_performance` companion crate APIs.
    assert_eq!(sum_squares(&[1, 2, 3, 4]), 30);
    let arena = BumpArena::with_capacity(64);
    let slice = arena
        .alloc_bytes(b"hot-path", 1)
        .expect("arena fits 8 bytes");
    assert_eq!(slice, b"hot-path");
}
