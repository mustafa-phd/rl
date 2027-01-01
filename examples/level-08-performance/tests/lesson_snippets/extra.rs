use std::fmt::Write as _;

use zeroize::Zeroize;

use super::*;

#[test]
fn l8_extra_performance_and_simd_snippets() {
    assert_eq!(
        l81_padded_vs_compact_header::run_captured(),
        vec!["C=24B, Rust=16B"]
    );
    assert_eq!(l81_loose_vs_auto_ring_desc::run(), (24, 16, 7));

    let black_box_out = l82_black_box_wrapping_sum::run_captured();
    assert_eq!(black_box_out.len(), 1);
    assert!(
        black_box_out[0].starts_with("result=333383335000, elapsed="),
        "unexpected output: {black_box_out:?}"
    );
    assert_eq!(
        l82_ext_criterion_sum_squares::sum_squares(&[1, 2, 3, 4]),
        30
    );

    assert_eq!(
        l83_scratch_buffer_reuse::run_captured(),
        vec!["total_bytes=18, cap=32"]
    );
    assert_eq!(l83_check_line_len::run(), (true, true));
    assert_eq!(l83_vec_clear_keeps_cap::run(), (0, 100));

    let mut key = l83_ext_zeroize_session_key::SessionKey([0xAA; 32]);
    key.zeroize();
    assert_eq!(key.0, [0u8; 32]);

    let mut sbuf = l83_stack_buf::StackBuf::<8>::new();
    assert!(write!(&mut sbuf, "ok:{}", 42).is_ok());
    assert_eq!(sbuf.as_str(), "ok:42");
    assert!(write!(&mut sbuf, "overflow").is_err());

    assert_eq!(l83_bump_cursor_cell::run(), (None, 0));
    assert_eq!(l83_append_csv::run(), (true, "10,20,30".to_string()));

    assert_eq!(
        l84_as_chunks_autovec::run_captured(),
        vec!["first4=[11, 21, 31, 41], tail=[91, 101]"]
    );
    assert_eq!(l84_as_chunks_4::run(), (2, vec![9, 10]));

    assert_eq!(
        l85_swar_commas_in_word::run_captured(),
        vec!["commas_at=[2, 5]"]
    );
    assert_eq!(l85_crlf_mask_lines::run(), 2);
    assert_eq!(
        l85_classify_struct_64_portable::run(),
        0xc000_0001_8000_8001
    );
    assert_eq!(l85_utf8_word_boundaries::run(), vec![0, 10]);
    assert_eq!(l85_first_colon_before_cr::run(), (Some(4), None));
}
