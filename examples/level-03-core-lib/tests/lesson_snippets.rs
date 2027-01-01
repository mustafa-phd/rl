#![forbid(unsafe_code)]
#![allow(macro_expanded_macro_exports_accessed_by_absolute_paths)]
//! اختبارات سلوكية مترجمة لمقتطفات دروس المستوى 3 ومسار `principal-judgment/` عبر `rl-snippet-harness`.

use level_03_core_lib::{FixedClock, filter_lines, is_expired, parse_port, percent};
use std::io::BufReader;

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));
pub use l34_tagged_crate_path::tag_value;

#[path = "lesson_snippets/external_and_extra.rs"]
mod external_and_extra;

#[test]
fn l31_extracted_emit_build_directives_rejects_empty_tag_and_formats_const() {
    l31_emit_build_directives::run();
    assert_eq!(
        l31_emit_build_directives::emit_build_directives("   "),
        Err("empty_tag")
    );
    assert_eq!(
        l31_emit_build_directives::emit_build_directives("prod"),
        Ok(String::from("pub const BUILD_TAG: &str = \"prod\";\n"))
    );
}

#[test]
fn l32_extracted_auth_error_validate_token_checks_empty_short_and_valid() {
    use l32_auth_error_validate::{AuthError, validate_token};

    l32_auth_error_validate::run();
    assert_eq!(validate_token(""), Err(AuthError::EmptyToken));
    assert_eq!(validate_token("1234567"), Err(AuthError::TooShort(7)));
    assert_eq!(validate_token("12345678"), Ok("12345678"));
}

#[test]
fn l32b_extracted_run_isolated_contains_panics_and_preserves_ok_values() {
    l32b_run_isolated::run();
    assert_eq!(l32b_run_isolated::run_isolated(|| 99u32), Ok(99));
    assert_eq!(
        l32b_run_isolated::run_isolated(|| -> u32 { panic!("fault") }),
        Err(String::from("fault"))
    );
}

#[test]
fn l33_extracted_normalize_percent_handles_zero_total_and_full_range() {
    l33_normalize_percent::run();
    assert_eq!(l33_normalize_percent::normalize_percent(1, 0), None);
    assert_eq!(l33_normalize_percent::normalize_percent(25, 100), Some(25));
    assert_eq!(
        l33_normalize_percent::normalize_percent(u64::MAX, u64::MAX),
        Some(100)
    );
}

#[test]
fn l34_extracted_sum_all_macro_handles_empty_values_and_overflow() {
    let (empty, summed, overflow) = l34_sum_all_macro::run();
    assert_eq!(empty, Some(0));
    assert_eq!(summed, Some(600));
    assert_eq!(overflow, None);
}

#[test]
fn l34b_extracted_validate_route_checks_http_method_and_leading_slash() {
    l34b_validate_route::run();
    assert_eq!(
        l34b_validate_route::validate_route("DELETE", "/items/1"),
        Ok(())
    );
    assert_eq!(
        l34b_validate_route::validate_route("TRACE", "/items/1"),
        Err("unsupported_method")
    );
    assert_eq!(
        l34b_validate_route::validate_route("GET", "relative"),
        Err("missing_leading_slash")
    );
}

#[test]
fn l35_extracted_filter_log_counts_and_writes_matching_lines() {
    l35_filter_log::run();
    let mut out = Vec::new();
    let count = l35_filter_log::filter_log(
        BufReader::new(&b"WARN a\nINFO b\nWARN c\n"[..]),
        &mut out,
        "WARN",
    )
    .unwrap();
    assert_eq!(count, 2);
    assert_eq!(String::from_utf8(out).unwrap(), "WARN a\nWARN c\n");
}

#[test]
fn l35_ext_bounded_io_primitives_enforces_line_and_byte_caps() {
    assert_eq!(
        l35_ext_bounded_io_primitives::bounded_io_primitives_demo(),
        2
    );
}

#[test]
fn l36_extracted_semver_compatible_enforces_major_zero_and_stable_rules() {
    use l36_semver_compatible::{SemVer, compatible};

    l36_semver_compatible::run();
    assert!(!compatible(
        SemVer {
            major: 1,
            minor: 2,
            patch: 0
        },
        SemVer {
            major: 2,
            minor: 0,
            patch: 0
        }
    ));
    assert!(compatible(
        SemVer {
            major: 0,
            minor: 4,
            patch: 1
        },
        SemVer {
            major: 0,
            minor: 4,
            patch: 9
        }
    ));
    assert!(!compatible(
        SemVer {
            major: 0,
            minor: 4,
            patch: 1
        },
        SemVer {
            major: 0,
            minor: 5,
            patch: 0
        }
    ));
    assert!(compatible(
        SemVer {
            major: 0,
            minor: 0,
            patch: 3
        },
        SemVer {
            major: 0,
            minor: 0,
            patch: 3
        }
    ));
    assert!(!compatible(
        SemVer {
            major: 0,
            minor: 0,
            patch: 3
        },
        SemVer {
            major: 0,
            minor: 0,
            patch: 4
        }
    ));
}

#[test]
fn pj01_extracted_needs_revisit_triggers_on_wps_threshold_or_multi_region() {
    pj01_needs_revisit::run();
    assert!(!pj01_needs_revisit::needs_revisit(30, 2_000, false));
    assert!(pj01_needs_revisit::needs_revisit(2_400, 2_000, false));
    assert!(pj01_needs_revisit::needs_revisit(10, 2_000, true));
    assert!(pj01_needs_revisit::needs_revisit(2_000, 2_000, false));
}

#[test]
fn pj02_extracted_choose_policy_separates_financial_acid_from_eventual_batch() {
    use pj02_choose_policy::{Policy, choose_policy};

    pj02_choose_policy::run();
    let (wallet_pol, wallet_ms) = choose_policy(true);
    let (views_pol, views_ms) = choose_policy(false);
    assert!(matches!(wallet_pol, Policy::StrongAcid));
    assert_eq!(wallet_ms, 35);
    assert!(matches!(views_pol, Policy::EventualBatch));
    assert_eq!(views_ms, 2);
}

#[test]
fn pj03_extracted_lock_order_canonicalizes_distinct_ids_and_rejects_self_lock() {
    pj03_lock_order::run();
    assert_eq!(pj03_lock_order::lock_order(1, 1), None);
    assert_eq!(pj03_lock_order::lock_order(3, 8), Some((3, 8)));
    assert_eq!(pj03_lock_order::lock_order(8, 3), Some((3, 8)));
}

#[test]
fn pj04_extracted_allow_retry_enforces_retry_budget_and_handles_zero_base() {
    pj04_allow_retry::run();
    assert!(pj04_allow_retry::allow_retry(1_000, 80, 10));
    assert!(!pj04_allow_retry::allow_retry(1_000, 450, 10));
    assert!(!pj04_allow_retry::allow_retry(0, 0, 10));
    assert!(pj04_allow_retry::allow_retry(1_000, 100, 10));
    assert!(!pj04_allow_retry::allow_retry(1_000, 101, 10));
}

#[test]
fn pj05_extracted_should_page_requires_both_long_and_short_burn_windows() {
    pj05_should_page::run();
    let budget = 0.001;
    assert!(!pj05_should_page::should_page(
        budget, 0.020, 0.0005, 0.004, 0.0005
    ));
    assert!(pj05_should_page::should_page(
        budget, 0.016, 0.018, 0.003, 0.004
    ));
    assert!(pj05_should_page::should_page(
        budget, 0.001, 0.001, 0.006, 0.006
    ));
}

#[test]
fn pj06_extracted_pick_p2c_selects_lower_inflight_ewma_product() {
    use pj06_pick_p2c::{BackendCandidate, pick_p2c};

    pj06_pick_p2c::run();
    let node_a = BackendCandidate {
        name: "node-a",
        in_flight: 4,
        ewma_ms: 12.0,
    };
    let node_b = BackendCandidate {
        name: "node-b",
        in_flight: 2,
        ewma_ms: 45.0,
    };
    assert_eq!(pick_p2c(&node_a, &node_b), "node-a");
    let fast = BackendCandidate {
        name: "fast",
        in_flight: 0,
        ewma_ms: 5.0,
    };
    let slow = BackendCandidate {
        name: "slow",
        in_flight: 1,
        ewma_ms: 15.0,
    };
    assert_eq!(pick_p2c(&slow, &fast), "fast");
}

#[test]
fn pj07_extracted_origin_rps_computes_cache_miss_amplification() {
    pj07_origin_rps::run();
    assert!((pj07_origin_rps::origin_rps(100_000.0, 0.99) - 1_000.0).abs() < 1e-6);
    assert!((pj07_origin_rps::origin_rps(100_000.0, 0.90) - 10_000.0).abs() < 1e-6);
    assert!((pj07_origin_rps::origin_rps(50_000.0, 0.98) - 1_000.0).abs() < 1e-6);
}

#[test]
fn pj08_extracted_canary_decision_rolls_back_on_error_or_latency_breach() {
    pj08_canary_decision::run();
    assert_eq!(
        pj08_canary_decision::canary_decision(0.0004, 85, 0.001, 120),
        "PROMOTE"
    );
    assert_eq!(
        pj08_canary_decision::canary_decision(0.001, 120, 0.001, 120),
        "PROMOTE"
    );
    assert_eq!(
        pj08_canary_decision::canary_decision(0.002, 80, 0.001, 120),
        "ROLLBACK"
    );
    assert_eq!(
        pj08_canary_decision::canary_decision(0.0001, 121, 0.001, 120),
        "ROLLBACK"
    );
}

#[test]
fn l3_companion_crate_parity_and_expanded_snippets() {
    assert_eq!(l31_core_auth_mod::run(), "tok:admin");
    assert!(l31_release_gate_mod::run());
    assert_eq!(l32_safe_div::run(), (Ok(10), Err("قسمة على صفر")));
    assert_eq!(l32_bind_port_error::run(), (true, true));
    assert_eq!(l32b_catch_unwind::run(), Some(30));
    assert_eq!(l32b_extract_panic_msg::run(), "فشل معالجة مدخل شاذ");
    assert_eq!(l32b_collect_chain::run(), vec![String::from("انقطع")]);
    assert_eq!(l33_apply_discount::run(), (850, 0));
    assert_eq!(l33_unprivileged_port::run(), (true, false));
    assert_eq!(l33_clock_is_expired::run(), (true, true));
    assert_eq!(l34_double_macro::run(), 42);
    assert_eq!(l34_twice_sum_macro::run(), (3, 2));
    assert_eq!(l34_str_map_macro::run(), (80, 443));
    assert_eq!(l34_policy_macro::run(), (true, true, false));
    assert_eq!(l34b_clean_ident::run(), ("type", "Policy"));
    assert_eq!(l34b_strip_raw_ident::run(), ("type", "Policy"));

    let mut zero_out = Vec::new();
    let zero_n = l35_filter_zero_alloc::filter_zero_alloc(
        BufReader::new(&b"INFO a\nERR b\nERR c\n"[..]),
        &mut zero_out,
        "ERR",
    )
    .unwrap();
    assert_eq!(zero_n, 2);
    assert_eq!(zero_out, b"ERR b\nERR c\n");
    assert_eq!(
        l35_write_audit::run(),
        (b"AUDIT: login_ok\n".to_vec(), true)
    );
    assert_eq!(l35_write_msg::run(), "rust-io");
    assert_eq!(l35_count_non_empty::run(), 3);

    assert_eq!(l36_cargo_compat::run(), (true, false));
    assert_eq!(l36_request_id_copy_clone::run(), 8);
    assert_eq!(l36_port_list_display::run(), "8080,8443");

    assert_eq!(pj03_get_disjoint_mut::run(), ([15, 20, 35], true));
    assert_eq!(pj04_amplified_pool::run(), (false, true));
    assert!((pj05_consumed_budget::run() - 2.0).abs() < 1e-9);
    assert_eq!(pj06_shed_priority::run(), (true, false, false));
    assert_eq!(pj08_serial_availability::run(), (true, true));

    // Parity between lesson snippets and `level_03_core_lib` companion crate APIs.
    for (part, total) in [(1, 0), (25, 100), (u64::MAX, u64::MAX)] {
        assert_eq!(
            l33_normalize_percent::normalize_percent(part, total),
            percent(part, total)
        );
    }
    let mut lesson_out = Vec::new();
    let mut crate_out = Vec::new();
    let sample = b"WARN a\nINFO b\nWARN c\n";
    let lesson_n =
        l35_filter_log::filter_log(BufReader::new(&sample[..]), &mut lesson_out, "WARN").unwrap();
    let crate_n = filter_lines(BufReader::new(&sample[..]), &mut crate_out, "WARN").unwrap();
    assert_eq!(lesson_n, crate_n);
    assert_eq!(lesson_out, crate_out);
    assert_eq!(parse_port("8080").unwrap(), 8080);
    assert!(parse_port("0").is_err());
    let clock = FixedClock::new(1_000);
    assert!(is_expired(999, &clock));
    assert!(!is_expired(1_001, &clock));
}
