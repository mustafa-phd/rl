#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 5 المستخرجة حيًّا عبر `rl-snippet-harness`.

#[allow(dead_code, unused_imports)]
mod l51b_validate_raw_prefix {
    include!(concat!(env!("OUT_DIR"), "/l51b_validate_raw_prefix.rs"));
}

const FRAME_AUDIT_PAIR_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l5_adv_frame_audit_pair.rs"));

#[test]
fn l51b_extracted_validate_raw_prefix_rejects_traversal_and_control_bytes() {
    use l51b_validate_raw_prefix::{PrefixError, validate_raw_prefix};

    assert_eq!(validate_raw_prefix("/api/v1/items"), Ok(()));
    assert_eq!(
        validate_raw_prefix("/api/../admin"),
        Err(PrefixError::ParentDirSegment)
    );
    assert_eq!(
        validate_raw_prefix("/api/v1?x=1"),
        Err(PrefixError::InvalidByte)
    );
    assert_eq!(
        validate_raw_prefix("/api/v1\r\nX-Injected: 1"),
        Err(PrefixError::InvalidByte)
    );
}

#[test]
fn l5_adv_extracted_frame_audit_pair_prevents_concatenation_ambiguity() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l5_adv_frame_audit_pair",
        FRAME_AUDIT_PAIR_SNIPPET,
        r#"
        assert_ne!(frame_audit_pair("ab", "c"), frame_audit_pair("a", "bc"));
        assert_eq!(frame_audit_pair("k1", "s"), "2:k1|1:s");
        "#,
    );
}
