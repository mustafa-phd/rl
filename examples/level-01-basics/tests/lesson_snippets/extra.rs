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

#[test]
fn l1_foundations_01_to_04_full_coverage() {
    assert_eq!(l11_hello_rust::run_captured(), vec!["Hello, Rust!"]);
    assert_eq!(l11_let_count::run_captured(), vec!["count = 5"]);
    assert_eq!(
        l11_scope_shadow_narrow_cast::run(),
        (10, (10, 260), 4, 65_535)
    );
    assert_eq!(l11_hello_main::run_captured(), vec!["Hello, Rust!"]);

    l12_never_continue_sum::run();
    let panic_res = std::panic::catch_unwind(|| l12_never_continue_sum::abort_invalid(7));
    assert!(panic_res.is_err());
    assert_eq!(l12_array_for_loops::run(), (12, [81, 444, 8081]));

    assert_eq!(l13_move_clone_consume::run(), "kernel");
    assert_eq!(
        l13_scope_copy_and_drop::run(),
        (10, String::from("db-conn"))
    );

    assert_eq!(
        l14_shared_borrows_len::run(),
        (String::from("Rust Systems"), 12)
    );
    assert_eq!(l14_iter_ref_and_mut_ports::run(), (2, [81, 444, 8081]));
    assert_eq!(l14_vec_nll_push_len::run(), vec![10, 20, 2]);
}

#[test]
fn l1_foundations_05_to_08_full_coverage() {
    use std::sync::atomic::{AtomicBool, Ordering};

    assert_eq!(l15_nll_scores_push::run(), vec![10, 20, 30, 40]);
    l15_pick_first_env::run();
    assert_eq!(l15_pick_first_env::pick_first("", "prod"), "prod");
    assert_eq!(l15_pick_first_env::pick_first("staging", "prod"), "staging");

    assert_eq!(
        l16_utf8_sample_char_indices::run(),
        (6, 2, vec![(0, 'ع'), (2, '🦀')])
    );
    assert_eq!(l16_arabic_diacritic_boundaries::run(), (4, 2, false, true));

    l17_expect_unused_dispatch_job::run();
    assert_eq!(
        l17_expect_unused_dispatch_job::dispatch_job(21, "req-001"),
        42
    );
    assert_eq!(l17_dbg_borrows_name::run(), "Rust");

    assert_eq!(l18_covariant_print_two::run(), "Variance");

    static SAW_STATIC_TEXT: AtomicBool = AtomicBool::new(false);
    fn record_static(text: &str) {
        if text == "ثابت" {
            SAW_STATIC_TEXT.store(true, Ordering::SeqCst);
        }
    }
    l18_contravariant_fn_ptr::run();
    let invoked_with_static = {
        l18_contravariant_fn_ptr::use_with_static(record_static);
        SAW_STATIC_TEXT.load(Ordering::SeqCst)
    };
    assert!(invoked_with_static);

    l18_invariant_push_item::run();
    let mut items: Vec<&str> = Vec::new();
    let label = String::from("ok");
    l18_invariant_push_item::push_item(&mut items, &label);
    assert_eq!(items, vec!["ok"]);
}
