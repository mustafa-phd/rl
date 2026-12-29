#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 5 المستخرجة حيًّا عبر `rl-snippet-harness`.

#[allow(dead_code, unused_imports)]
mod l51b_validate_raw_prefix {
    include!(concat!(env!("OUT_DIR"), "/l51b_validate_raw_prefix.rs"));
}

#[allow(dead_code, unused_imports)]
mod l53b_check_state {
    include!(concat!(env!("OUT_DIR"), "/l53b_check_state.rs"));
}

const L51_CONDITIONAL_ETAG: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l51_conditional_etag.rs"));
const L51B_PREFIX_SERVICE: &str = include_str!(concat!(env!("OUT_DIR"), "/l51b_prefix_service.rs"));
const L51C_PLAN_BATCH_FETCH: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l51c_plan_batch_fetch.rs"));
const L52_BUILD_FILTER: &str = include_str!(concat!(env!("OUT_DIR"), "/l52_build_filter.rs"));
const L53_CT_MATCH: &str = include_str!(concat!(env!("OUT_DIR"), "/l53_ct_match.rs"));
const L54_SAFE_PDF_UPLOAD: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l54_is_safe_pdf_upload.rs"));
const FRAME_AUDIT_PAIR_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l5_adv_frame_audit_pair.rs"));
const L5_ADV_STACK_LABEL: &str = include_str!(concat!(env!("OUT_DIR"), "/l5_adv_stack_label.rs"));

#[test]
fn l51_extracted_conditional_etag_enforces_strong_if_match_for_writes() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l51_conditional_etag",
        L51_CONDITIONAL_ETAG,
        r#"
        assert_eq!(get_status, 304);
        assert_eq!(weak_put, 412);
        assert_eq!(strong_put, 200);
        assert_eq!(conditional_get("v3", Some("v2")), 200);
        assert_eq!(conditional_put("v3", None), 412);
        "#,
    );
}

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
fn l51b_extracted_prefix_service_rejects_non_origin_form_without_incrementing_calls() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l51b_prefix_service",
        L51B_PREFIX_SERVICE,
        r#"
        assert_eq!(svc.call_count, 1);
        assert_eq!(svc.handle("/items"), Ok(String::from("/api/v1/items")));
        assert_eq!(svc.call_count, 2);
        assert_eq!(svc.handle("http://evil.example"), Err(400));
        assert_eq!(svc.call_count, 2);
        "#,
    );
}

#[test]
fn l51c_extracted_plan_batch_fetch_deduplicates_and_enforces_cap() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l51c_plan_batch_fetch",
        L51C_PLAN_BATCH_FETCH,
        r#"
        assert_eq!(plan_batch_fetch(&[], 2), Ok(vec![]));
        assert_eq!(plan_batch_fetch(&[7, 7, 7], 1), Ok(vec![7]));
        assert_eq!(plan_batch_fetch(&[7, 8], 1), Err(BatchPlanError::LimitExceeded));
        "#,
    );
}

#[test]
fn l52_extracted_build_filter_binds_positional_placeholders_safely() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l52_build_filter",
        L52_BUILD_FILTER,
        r#"
        let (empty_sql, empty_params) = build_filter(None, None);
        assert_eq!(empty_sql, "");
        assert!(empty_params.is_empty());
        let (sql, params) = build_filter(Some(30), Some("admin' OR '1'='1"));
        assert_eq!(sql, "age >= $1 AND role = $2");
        assert_eq!(params, vec!["30".to_string(), "admin' OR '1'='1".to_string()]);
        "#,
    );
}

#[test]
fn l53_extracted_ct_match_verifies_equal_and_rejects_mismatched_lengths() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l53_ct_match",
        L53_CT_MATCH,
        r#"
        assert!(ct_match(challenge, challenge));
        assert!(!ct_match(challenge, "wrong"));
        assert!(!ct_match("abc", "abcd"));
        assert!(!ct_match("abc", "abd"));
        "#,
    );
}

#[test]
fn l53b_extracted_check_state_prioritizes_revocation_expiry_and_scope() {
    use l53b_check_state::{StateErr, check_state};

    assert_eq!(
        check_state(true, 100, 50, "read", "read"),
        Err(StateErr::Revoked)
    );
    assert_eq!(
        check_state(false, 100, 100, "read", "read"),
        Err(StateErr::Expired)
    );
    assert_eq!(
        check_state(false, 200, 100, "read", "write"),
        Err(StateErr::MissingScope)
    );
    assert_eq!(check_state(false, 200, 100, "write", "write"), Ok(()));
}

#[test]
fn l54_extracted_is_safe_pdf_upload_checks_size_magic_bytes_and_mime() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l54_is_safe_pdf_upload",
        L54_SAFE_PDF_UPLOAD,
        r#"
        assert_eq!(
            is_safe_pdf_upload("application/pdf", b"", 1024),
            Err(PdfUploadError::InvalidSize)
        );
        assert_eq!(
            is_safe_pdf_upload("text/plain", b"%PDF-1.7", 1024),
            Err(PdfUploadError::UnsupportedContentType)
        );
        "#,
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

#[test]
fn l5_adv_extracted_stack_label_truncates_utf8_safely_on_stack() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l5_adv_stack_label",
        L5_ADV_STACK_LABEL,
        r#"
        main();
        let exact = StackLabel::from_trunc("alg:none_attack");
        assert_eq!(exact.as_str(), "alg:none_attack");
        let truncated = StackLabel::from_trunc("🦀🦀🦀🦀🦀");
        assert_eq!(truncated.as_str(), "🦀🦀🦀🦀");
        "#,
    );
}
