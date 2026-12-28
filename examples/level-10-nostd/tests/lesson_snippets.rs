#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 10 المستخرجة حيًّا عبر `rl-snippet-harness`.
//! تبقى مكتبة `level-10-nostd` نفسها `#![no_std]` بالكامل.

const IS_VALID_FD_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l103_is_valid_fd.rs"));

#[test]
fn l103_extracted_is_valid_fd_verifies_io_safety_owned_and_borrowed_fd() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l103_is_valid_fd",
        IS_VALID_FD_SNIPPET,
        r#"
        assert!(is_valid_fd(owned.as_fd()));
        "#,
    );
}
