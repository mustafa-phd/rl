#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 12 المستخرجة حيًّا عبر `rl-snippet-harness`.

const CANONICALIZE_SLUG_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l121_canonicalize_slug.rs"));
const PARSE_HEADER_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l125_parse_header.rs"));

#[test]
fn l121_extracted_canonicalize_slug_is_idempotent_and_ascii_lowercase() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l121_canonicalize_slug",
        CANONICALIZE_SLUG_SNIPPET,
        r#"
        assert_eq!(canonicalize_slug("  Rust__2024!! "), "rust-2024");
        assert_eq!(canonicalize_slug(""), "");
        "#,
    );
}

#[test]
fn l125_extracted_parse_header_rejects_truncated_and_oversized_frames() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l125_parse_header",
        PARSE_HEADER_SNIPPET,
        r#"
        assert!(matches!(parse_header(b"RL\x00"), Err(ProtoErr::Truncated)));
        assert!(matches!(parse_header(b"XX\x00\x01\x00\x00"), Err(ProtoErr::Invalid)));
        assert!(matches!(parse_header(b"RL\x00\x01\x00\x41"), Err(ProtoErr::Invalid)));
        "#,
    );
}
