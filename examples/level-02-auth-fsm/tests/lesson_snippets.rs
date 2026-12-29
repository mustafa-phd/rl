#![forbid(unsafe_code)]

//! اختبارات سلوكية مترجمة لمقتطفات دروس المستوى 2 المستخرجة حيًّا عبر `rl-snippet-harness`.

const L21_API_ERROR_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l21_api_error_adt.rs"));
const L22_VECN_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l22_vecn_const_generics.rs"));
const L23_ACCESS_RULE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l23_access_rule_dyn.rs"));
const L24_SANITIZE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l24_sanitize_log_line.rs"));
const L25_STEP_RANGE_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l25_step_range.rs"));
const L26_TYPESTATE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l26_sealed_typestate.rs"));
const L26B_VALID_PORT_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l26b_valid_port_try_from.rs"));
const L27_SLIDING_WINDOW_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l27_sliding_window_max_sum.rs"));

#[test]
fn l21_extracted_api_error_adt_handles_all_variants_exhaustively() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l21_api_error_adt",
        L21_API_ERROR_SNIPPET,
        r#"
        assert_eq!(handle(&ApiError::Timeout), "أعد المحاولة");
        assert_eq!(handle(&ApiError::RateLimited(45)), "انتظر 45ث");
        assert_eq!(handle(&ApiError::Internal), "خطأ جديد");
        "#,
    );
}

#[test]
fn l22_extracted_vecn_const_generics_adds_vectors_elementwise() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l22_vecn_const_generics",
        L22_VECN_SNIPPET,
        r#"
        assert_eq!(d.vals, [4.0, 6.0]);
        let tri = VecN::<3> { vals: [1.0, 2.0, 3.0] }.add(VecN { vals: [4.0, 5.0, 6.0] });
        assert_eq!(tri.vals, [5.0, 7.0, 9.0]);
        "#,
    );
}

#[test]
fn l23_extracted_access_rule_dyn_dispatches_heterogeneous_rules() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l23_access_rule_dyn",
        L23_ACCESS_RULE_SNIPPET,
        r#"
        assert!(any_allows(&rules, "/api/v2/items"));
        assert!(any_allows(&rules, "/health"));
        assert!(!any_allows(&rules, "/healthz"));
        assert!(!any_allows(&rules, "/admin"));
        assert_eq!(api_rule.labeled(9), "rule:9");
        "#,
    );
}

#[test]
fn l24_extracted_sanitize_log_line_borrows_clean_and_allocates_dirty() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l24_sanitize_log_line",
        L24_SANITIZE_SNIPPET,
        r#"
        assert!(matches!(clean, std::borrow::Cow::Borrowed("GET /health 200")));
        assert!(matches!(dirty, std::borrow::Cow::Owned(ref s) if s == "a b"));
        let tabbed = sanitize_log_line("k\tv\r\n");
        assert_eq!(tabbed.as_ref(), "k v  ");
        "#,
    );
}

#[test]
fn l25_extracted_step_range_yields_expected_stepped_sequence() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l25_step_range",
        L25_STEP_RANGE_SNIPPET,
        r#"
        let collected: Vec<u32> = StepRange { cur: 1, end: 8, step: 2 }.collect();
        assert_eq!(collected, vec![1, 3, 5, 7]);
        let empty: Vec<u32> = StepRange { cur: 8, end: 8, step: 2 }.collect();
        assert!(empty.is_empty());
        "#,
    );
}

#[test]
fn l26_extracted_sealed_typestate_renders_approved_manifest_and_blocks_forging() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l26_sealed_typestate",
        L26_TYPESTATE_SNIPPET,
        r#"
        let approved = release::approve("billing-core");
        assert_eq!(release::manifest(&approved), "ok:billing-core");
        "#,
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l26_sealed_typestate_forged",
        L26_TYPESTATE_SNIPPET,
        r#"
        struct Forged;
        impl release::State for Forged {}
        "#,
        Some("E0277"),
    );
}

#[test]
fn l26b_extracted_valid_port_enforces_unprivileged_boundary() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l26b_valid_port_try_from",
        L26B_VALID_PORT_SNIPPET,
        r#"
        assert_eq!("8443".parse::<ValidPort>(), Ok(ValidPort(8443)));
        assert_eq!("1024".parse::<ValidPort>(), Ok(ValidPort(1024)));
        assert!("1023".parse::<ValidPort>().is_err());
        assert!("not-a-port".parse::<ValidPort>().is_err());
        "#,
    );
}

#[test]
fn l27_extracted_sliding_window_max_sum_handles_overflow_and_bounds() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l27_sliding_window_max_sum",
        L27_SLIDING_WINDOW_SNIPPET,
        r#"
        assert_eq!(ok, Some(19));
        assert_eq!(max_edge, Some(u64::from(u32::MAX)));
        assert_eq!(zero, None);
        assert_eq!(over, None);
        assert_eq!(sliding_window_max_sum(&[u32::MAX, u32::MAX], 2), Some(2 * u64::from(u32::MAX)));
        "#,
    );
}
