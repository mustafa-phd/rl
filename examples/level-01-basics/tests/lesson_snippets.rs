#![forbid(unsafe_code)]

//! اختبارات سلوكية مترجمة لمقتطفات دروس المستوى 1 المستخرجة حيًّا عبر `rl-snippet-harness`.

const L11_CONSTANTS_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l11_constants_and_tuples.rs"));
const L12_MULTIPLE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l12_first_multiple_of_7.rs"));
const L13_APPEND_TAG_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l13_append_tag.rs"));
const L14_TRIM_BEARER_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l14_trim_bearer.rs"));
const L15_TAKE_WORD_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l15_take_word.rs"));
const L16_SAFE_PATH_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l16_safe_path.rs"));
const L17_NEXT_RETRY_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l17_next_retry.rs"));
const L18_VARIANCE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l18_pick_longer_lived.rs"));

#[test]
fn l11_extracted_constants_and_tuples_compute_total_timeout() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l11_constants_and_tuples",
        L11_CONSTANTS_SNIPPET,
        r#"
        assert_eq!(service, "edge-gw");
        assert_eq!(retries, 3);
        assert_eq!(total, 4_500);
        "#,
    );
}

#[test]
fn l12_extracted_first_multiple_of_7_handles_normal_and_max_boundary() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l12_first_multiple_of_7",
        L12_MULTIPLE_SNIPPET,
        r#"
        assert_eq!(out, [28, 35, 42]);
        assert_eq!(first_multiple_of_7(0), (true, 0));
        assert_eq!(first_multiple_of_7(u32::MAX), (false, 0));
        "#,
    );
}

#[test]
fn l13_extracted_append_tag_transfers_and_returns_owned_string() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l13_append_tag",
        L13_APPEND_TAG_SNIPPET,
        r#"
        assert_eq!(name, "service-v1");
        assert_eq!(append_tag(String::from("worker")), "worker-v1");
        "#,
    );
}

#[test]
fn l14_extracted_trim_bearer_returns_borrowed_subslice_without_allocating() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l14_trim_bearer",
        L14_TRIM_BEARER_SNIPPET,
        r#"
        assert_eq!(token, "token123");
        assert!(double_width);
        assert_eq!(trim_bearer("raw-token"), "raw-token");
        "#,
    );
}

#[test]
fn l15_extracted_take_word_advances_slice_cursor_with_explicit_lifetime() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l15_take_word",
        L15_TAKE_WORD_SNIPPET,
        r#"
        assert_eq!(method, "GET");
        assert_eq!(path, "/health");
        assert_eq!(rest, "HTTP/1.1");
        let mut s = "  solo";
        assert_eq!(take_word(&mut s), "solo");
        assert_eq!(s, "");
        "#,
    );
}

#[test]
fn l16_extracted_safe_path_rejects_parent_dir_traversal_and_joins_normal_paths() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l16_safe_path",
        L16_SAFE_PATH_SNIPPET,
        r#"
        assert!(ok_good);
        assert_eq!(good_path, std::path::PathBuf::from("/srv/app.txt"));
        assert!(!ok_bad);
        let (ok_abs, _) = safe_path(std::path::Path::new("/srv"), std::path::Path::new("/etc/hosts"));
        assert!(!ok_abs);
        "#,
    );
}

#[test]
fn l17_extracted_next_retry_caps_attempts_at_three() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l17_next_retry",
        L17_NEXT_RETRY_SNIPPET,
        r#"
        assert_eq!(first, (true, 3));
        assert_eq!(second, (false, 3));
        assert_eq!(retries, 3);
        "#,
    );
}

#[test]
fn l18_extracted_pick_longer_lived_coerces_static_str_covariantly() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l18_pick_longer_lived",
        L18_VARIANCE_SNIPPET,
        r#"
        assert_eq!(chosen, "principal-rust");
        let longer_local = String::from("much-longer-local-string");
        assert_eq!(pick_longer_lived("short", &longer_local), "much-longer-local-string");
        "#,
    );
}
