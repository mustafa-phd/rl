#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 7 المستخرجة حيًّا عبر `rl-snippet-harness`.

const CHECK_RANGE_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l75_check_range.rs"));
const READ_I32_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l76_read_i32.rs"));

#[test]
fn l75_extracted_check_range_blocks_overflow_and_out_of_bounds() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l75_check_range",
        CHECK_RANGE_SNIPPET,
        r#"
        assert_eq!(check_range(16, 12, 4), Some(16));
        assert_eq!(check_range(16, 12, 5), None);
        assert_eq!(check_range(16, usize::MAX - 2, 3), None);
        "#,
    );
}

#[test]
fn l76_extracted_read_i32_uses_rust_2024_raw_const_pointer() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l76_read_i32",
        READ_I32_SNIPPET,
        r#"
        assert_eq!(v, 77);
        "#,
    );
}
