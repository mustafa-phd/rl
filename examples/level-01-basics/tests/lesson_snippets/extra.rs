use super::*;

#[test]
fn l1_extra_snippets_behavior() {
    assert_eq!(l11_numeric_literals::run(), (300, 3, 4_096, 255));
    let (ratio, active) = l11_float_and_bool::run();
    assert!((ratio - 0.75).abs() < 1e-9);
    assert!(active);
    assert_eq!(l11_char_and_str::run(), ('م', 7));
    assert_eq!(l11_const_and_static::run(), (4_096, "core-rx"));
    assert_eq!(l11_fixed_array::run(), [65, 66, 67]);
    assert_eq!(l11_tuple_unpack::run(), (8080, true));
    let (wide, as_float, trimmed) = l11_as_casts::run();
    assert_eq!(wide, 42);
    assert!((as_float - 7.0).abs() < 1e-9);
    assert_eq!(trimmed, 3);
    assert_eq!(l11_size_and_align::run(), (8, 8, 4, 3, 8, 4));

    assert_eq!(l12_mut_score::run(), 12);
    assert_eq!(l12_loop_break_value::run(), 5);
    assert_eq!(l12_match_port_tier::run(), ('S', true));
    assert_eq!(l12_labeled_block_matrix::run(), (true, 1, 1));
    assert_eq!(l12_block_expr_and_search::run(), (10, 10));

    assert_eq!(l13_copy_primitive::run(), (42, 42));
    assert_eq!(l14_split_tuple_and_slice::run(), ((15, 30), [5, 2, 5, 4]));
    assert_eq!(l14_two_phase_borrow::run(), vec![6, 20, 2, 3]);

    assert_eq!(l15_pick_or_fallback::run(), ("prod", String::from("short")));
    assert_eq!(l15_first_only::run(), "ثابت");

    assert_eq!(l16_utf8_boundaries::run(), (0, 0b110, 0x80, false, 3, true));
    assert_eq!(l16_cstr_and_cstring::run(), (10, true));
    assert_eq!(l16_path_join_absolute_override::run(), "/etc/passwd");

    assert_eq!(l17_clamp_port::run(), (1024, 8080));
}
