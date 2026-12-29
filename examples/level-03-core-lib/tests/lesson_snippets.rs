#![forbid(unsafe_code)]

//! اختبارات سلوكية مترجمة لمقتطفات دروس المستوى 3 ومسار `principal-judgment/` عبر `rl-snippet-harness`.

const L31_BUILD_DIRECTIVES: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l31_emit_build_directives.rs"));
const L32_AUTH_ERROR: &str = include_str!(concat!(env!("OUT_DIR"), "/l32_auth_error_validate.rs"));
const L32B_RUN_ISOLATED: &str = include_str!(concat!(env!("OUT_DIR"), "/l32b_run_isolated.rs"));
const L33_NORMALIZE_PERCENT: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l33_normalize_percent.rs"));
const L34_SUM_ALL: &str = include_str!(concat!(env!("OUT_DIR"), "/l34_sum_all_macro.rs"));
const L34B_VALIDATE_ROUTE: &str = include_str!(concat!(env!("OUT_DIR"), "/l34b_validate_route.rs"));
const L35_FILTER_LOG: &str = include_str!(concat!(env!("OUT_DIR"), "/l35_filter_log.rs"));
const L36_SEMVER: &str = include_str!(concat!(env!("OUT_DIR"), "/l36_semver_compatible.rs"));

const PJ01_NEEDS_REVISIT: &str = include_str!(concat!(env!("OUT_DIR"), "/pj01_needs_revisit.rs"));
const PJ02_CHOOSE_POLICY: &str = include_str!(concat!(env!("OUT_DIR"), "/pj02_choose_policy.rs"));
const PJ03_LOCK_ORDER: &str = include_str!(concat!(env!("OUT_DIR"), "/pj03_lock_order.rs"));
const PJ04_ALLOW_RETRY: &str = include_str!(concat!(env!("OUT_DIR"), "/pj04_allow_retry.rs"));
const PJ05_SHOULD_PAGE: &str = include_str!(concat!(env!("OUT_DIR"), "/pj05_should_page.rs"));
const PJ06_PICK_P2C: &str = include_str!(concat!(env!("OUT_DIR"), "/pj06_pick_p2c.rs"));
const PJ07_ORIGIN_RPS: &str = include_str!(concat!(env!("OUT_DIR"), "/pj07_origin_rps.rs"));
const PJ08_CANARY_DECISION: &str =
    include_str!(concat!(env!("OUT_DIR"), "/pj08_canary_decision.rs"));

#[test]
fn l31_extracted_emit_build_directives_rejects_empty_tag_and_formats_const() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l31_emit_build_directives",
        L31_BUILD_DIRECTIVES,
        r#"
        assert_eq!(emit_build_directives("   "), Err("empty_tag"));
        assert_eq!(
            emit_build_directives("prod"),
            Ok(String::from("pub const BUILD_TAG: &str = \"prod\";\n"))
        );
        "#,
    );
}

#[test]
fn l32_extracted_auth_error_validate_token_checks_empty_short_and_valid() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l32_auth_error_validate",
        L32_AUTH_ERROR,
        r#"
        assert_eq!(validate_token(""), Err(AuthError::EmptyToken));
        assert_eq!(validate_token("1234567"), Err(AuthError::TooShort(7)));
        assert_eq!(validate_token("12345678"), Ok("12345678"));
        "#,
    );
}

#[test]
fn l32b_extracted_run_isolated_contains_panics_and_preserves_ok_values() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l32b_run_isolated",
        L32B_RUN_ISOLATED,
        r#"
        assert_eq!(run_isolated(|| 99u32), Ok(99));
        assert_eq!(run_isolated(|| -> u32 { panic!("fault") }), Err(String::from("fault")));
        "#,
    );
}

#[test]
fn l33_extracted_normalize_percent_handles_zero_total_and_full_range() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l33_normalize_percent",
        L33_NORMALIZE_PERCENT,
        r#"
        assert_eq!(normalize_percent(1, 0), None);
        assert_eq!(normalize_percent(25, 100), Some(25));
        assert_eq!(normalize_percent(u64::MAX, u64::MAX), Some(100));
        "#,
    );
}

#[test]
fn l34_extracted_sum_all_macro_handles_empty_values_and_overflow() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l34_sum_all_macro",
        L34_SUM_ALL,
        r#"
        assert_eq!(sum_all!(), Some(0));
        assert_eq!(sum_all!(100, 200, 300), Some(600));
        assert_eq!(sum_all!(u64::MAX, 1), None);
        "#,
    );
}

#[test]
fn l34b_extracted_validate_route_checks_http_method_and_leading_slash() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l34b_validate_route",
        L34B_VALIDATE_ROUTE,
        r#"
        assert_eq!(validate_route("DELETE", "/items/1"), Ok(()));
        assert_eq!(validate_route("TRACE", "/items/1"), Err("unsupported_method"));
        assert_eq!(validate_route("GET", "relative"), Err("missing_leading_slash"));
        "#,
    );
}

#[test]
fn l35_extracted_filter_log_counts_and_writes_matching_lines() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l35_filter_log",
        L35_FILTER_LOG,
        r#"
        assert_eq!(matched, 2);
        let mut out = Vec::new();
        let count = filter_log(BufReader::new(&b"WARN a\nINFO b\nWARN c\n"[..]), &mut out, "WARN").unwrap();
        assert_eq!(count, 2);
        assert_eq!(String::from_utf8(out).unwrap(), "WARN a\nWARN c\n");
        "#,
    );
}

#[test]
fn l36_extracted_semver_compatible_enforces_major_zero_and_stable_rules() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l36_semver_compatible",
        L36_SEMVER,
        r#"
        assert!(!compatible(SemVer { major: 1, minor: 2, patch: 0 }, SemVer { major: 2, minor: 0, patch: 0 }));
        assert!(compatible(SemVer { major: 0, minor: 4, patch: 1 }, SemVer { major: 0, minor: 4, patch: 9 }));
        assert!(!compatible(SemVer { major: 0, minor: 4, patch: 1 }, SemVer { major: 0, minor: 5, patch: 0 }));
        assert!(compatible(SemVer { major: 0, minor: 0, patch: 3 }, SemVer { major: 0, minor: 0, patch: 3 }));
        assert!(!compatible(SemVer { major: 0, minor: 0, patch: 3 }, SemVer { major: 0, minor: 0, patch: 4 }));
        "#,
    );
}

#[test]
fn pj01_extracted_needs_revisit_triggers_on_wps_threshold_or_multi_region() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "pj01_needs_revisit",
        PJ01_NEEDS_REVISIT,
        r#"
        assert!(!today);
        assert!(next_year);
        assert!(needs_revisit(10, 2_000, true));
        assert!(needs_revisit(2_000, 2_000, false));
        "#,
    );
}

#[test]
fn pj02_extracted_choose_policy_separates_financial_acid_from_eventual_batch() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "pj02_choose_policy",
        PJ02_CHOOSE_POLICY,
        r#"
        assert!(matches!(wallet_pol, Policy::StrongAcid));
        assert_eq!(wallet_ms, 35);
        assert!(matches!(views_pol, Policy::EventualBatch));
        assert_eq!(views_ms, 2);
        "#,
    );
}

#[test]
fn pj03_extracted_lock_order_canonicalizes_distinct_ids_and_rejects_self_lock() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "pj03_lock_order",
        PJ03_LOCK_ORDER,
        r#"
        assert_eq!(lock_order(1, 1), None);
        assert_eq!(lock_order(3, 8), Some((3, 8)));
        assert_eq!(lock_order(8, 3), Some((3, 8)));
        "#,
    );
}

#[test]
fn pj04_extracted_allow_retry_enforces_retry_budget_and_handles_zero_base() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "pj04_allow_retry",
        PJ04_ALLOW_RETRY,
        r#"
        assert!(calm);
        assert!(!storm);
        assert!(!allow_retry(0, 0, 10));
        assert!(allow_retry(1_000, 100, 10));
        assert!(!allow_retry(1_000, 101, 10));
        "#,
    );
}

#[test]
fn pj05_extracted_should_page_requires_both_long_and_short_burn_windows() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "pj05_should_page",
        PJ05_SHOULD_PAGE,
        r#"
        assert!(!should_page(budget, 0.020, 0.0005, 0.004, 0.0005));
        assert!(should_page(budget, 0.016, 0.018, 0.003, 0.004));
        assert!(should_page(budget, 0.001, 0.001, 0.006, 0.006));
        "#,
    );
}

#[test]
fn pj06_extracted_pick_p2c_selects_lower_inflight_ewma_product() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "pj06_pick_p2c",
        PJ06_PICK_P2C,
        r#"
        assert_eq!(pick_p2c(&node_a, &node_b), "node-a");
        let fast = BackendCandidate { name: "fast", in_flight: 0, ewma_ms: 5.0 };
        let slow = BackendCandidate { name: "slow", in_flight: 1, ewma_ms: 15.0 };
        assert_eq!(pick_p2c(&slow, &fast), "fast");
        "#,
    );
}

#[test]
fn pj07_extracted_origin_rps_computes_cache_miss_amplification() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "pj07_origin_rps",
        PJ07_ORIGIN_RPS,
        r#"
        assert!((healthy - 1_000.0).abs() < 1e-6);
        assert!((degraded - 10_000.0).abs() < 1e-6);
        assert!((origin_rps(50_000.0, 0.98) - 1_000.0).abs() < 1e-6);
        "#,
    );
}

#[test]
fn pj08_extracted_canary_decision_rolls_back_on_error_or_latency_breach() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "pj08_canary_decision",
        PJ08_CANARY_DECISION,
        r#"
        assert_eq!(canary_decision(0.0004, 85, 0.001, 120), "PROMOTE");
        assert_eq!(canary_decision(0.001, 120, 0.001, 120), "PROMOTE");
        assert_eq!(canary_decision(0.002, 80, 0.001, 120), "ROLLBACK");
        assert_eq!(canary_decision(0.0001, 121, 0.001, 120), "ROLLBACK");
        "#,
    );
}
