use super::*;

#[test]
fn l2_extra_snippets_behavior() {
    assert_eq!(
        l21_endpoint_and_port::run(),
        (String::from("127.0.0.1"), 443, 443)
    );
    assert_eq!(
        l21_auth_event_audit::run(),
        (String::from("زائر"), String::from("مشرف #7"))
    );
    assert_eq!(
        l21_parse_bind_addr::run(),
        (Some((String::from("localhost"), 8080)), true)
    );
    assert_eq!(l21_niche_sizes::run(), (16, 8, 1));

    assert_eq!(
        l22_blanket_audit_log::run(),
        "audit :: Alert(\"disk_full\")"
    );
    assert_eq!(l22_print_audit_summarize::run(), "disk_full");
    assert_eq!(l22_precise_capture_use_t::run(), "request-1-done -> 8080");
    assert_eq!(l22_quota_ord::run(), 1024);
    assert_eq!(l22_display_list::run(), "[auth, tls]");

    assert_eq!(l23_ufcs_text_codec::run(), (7, String::from("T7")));
    assert_eq!(l23_xor_hasher::run(), (0, 3));
    assert_eq!(
        l23_plugin_sized_method::run(),
        ("auth", String::from("auth:2026"))
    );

    let (fat_bigger, lean_sz) = l24_fat_vs_lean_event::run();
    assert!(fat_bigger);
    assert!(lean_sz <= 16);
    assert_eq!(l24_deref_mut_guard::run(), (3, String::from("ok!")));
    assert!(l24_rc_weak_upgrade::run());
    assert_eq!(l24_cell_retry_budget::run(), (1, String::from("retry")));

    assert_eq!(l25_fn_and_fnmut_closures::run(), (true, 2));
    assert_eq!(l25_latencies_filter_map_sum::run(), (135, 3));
    assert_eq!(
        l25_move_fn_and_fn_ptr::run(),
        (String::from("srv:a"), String::from("srv:b"), 5)
    );
    assert_eq!(l25_from_iterator_sum_stats::run(), (4, 16));
    assert_eq!(
        l25_collect_result_short_circuit::run(),
        (true, 3, vec![80, 443])
    );
    assert_eq!(l25_inspect_find_lazy::run(), Some(10));

    assert_eq!(l26_covariant_plan::run(), "edge@staging");
    assert_eq!(l26_tagged_port_transparent::run(), (443, 2, 2));
    assert_eq!(l26_pipeline_debug::run(), "Pipeline { svc: \"api\", .. }");
    let (str_sz, plan_sz) = l26_plan_size_zero_overhead::run();
    assert_eq!(str_sz, plan_sz);

    assert_eq!(l26b_sealed_release_state_zst::run(), 0);
    assert_eq!(l26b_deploy_approve_manifest::run(), "rel:edge-api");
    assert_eq!(l26b_cfg_builder_slot::run(), "api.internal");

    assert_eq!(l27_hashmap_word_freq::run(), (3, 3));
    assert_eq!(l27_borrow_str_lookup::run(), Some(8443));
}

thread_local! {
    static L2_CAPTURED_LINES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(super) fn record_l2_line(line: String) {
    L2_CAPTURED_LINES.with(|buf| buf.borrow_mut().push(line));
}

pub(super) fn take_l2_lines() -> Vec<String> {
    L2_CAPTURED_LINES.with(|buf| std::mem::take(&mut *buf.borrow_mut()))
}

#[test]
fn l2_domain_01_to_03_full_coverage() {
    assert_eq!(l21_endpoint_describe::run(), "127.0.0.1:443");

    l21_endpoint_into_host::run();
    let ep = l21_endpoint_into_host::Endpoint {
        host: String::from("127.0.0.1"),
        port: 443,
    };
    assert_eq!(ep.into_host(), "127.0.0.1");

    assert_eq!(
        l21_tuple_endpoint_auth_event::run(),
        ("127.0.0.1", 443, String::from("مشرف #7"))
    );
    assert_eq!(l21_packet_ref_mut_match::run(), "not-found!");

    let _ = take_l2_lines();
    assert_eq!(
        l22_log_if_present::run(),
        vec![String::from("first=node-1 | second=Some(404)")]
    );

    l22_config_error_from::run();
    assert_eq!(
        l22_config_error_from::parse_bind_addr("localhost:8080").ok(),
        Some(("localhost", 8080))
    );
    assert!(matches!(
        l22_config_error_from::parse_bind_addr("no-colon"),
        Err(l22_config_error_from::ConfigError::MissingDelimiter)
    ));
    assert!(matches!(
        l22_config_error_from::parse_bind_addr("a:x"),
        Err(l22_config_error_from::ConfigError::BadPort(_))
    ));

    assert_eq!(l22_tag_default_method::run(), ("default", "custom"));
    assert_eq!(
        l22_scorable_blanket_report::run(),
        (75, true, String::from("score=75 pass=true"))
    );

    assert_eq!(l23_dyn_hasher_slice::run(), (0, 2));
    assert_eq!(
        l23_supertrait_upcast::run(),
        (String::from("CpuLoad(85)"), 85)
    );
    let (thin, fat) = l23_dyn_hasher_fat_pointer_size::run();
    assert_eq!(fat, 2 * thin);
}

#[test]
fn l2_domain_04_to_07_full_coverage() {
    assert_eq!(l24_box_dyn_rule_vec::run(), ("allow", "deny-root"));

    let _ = take_l2_lines();
    l24_guard_drop_order::run();
    assert_eq!(
        take_l2_lines(),
        vec![String::from("drop first"), String::from("drop second")]
    );
    let extra_guard = l24_guard_drop_order::Guard("extra");
    assert_eq!(extra_guard.0, "extra");
    drop(extra_guard);
    assert_eq!(take_l2_lines(), vec![String::from("drop extra")]);

    assert_eq!(l24_tree_weak_parent_node::run(), "root");
    let _ = take_l2_lines();
    assert_eq!(
        l24_rc_strong_count_scope::run(),
        vec![
            String::from("1) 1"),
            String::from("2) 2"),
            String::from("3) 1"),
        ]
    );

    assert_eq!(l25_vecn_array_from_fn::run(), [4.0, 6.0]);
    assert_eq!(
        l25_disjoint_closure_capture::run(),
        "inc=1 | orig_count=0 | host=127.0.0.1:tls port=8080"
    );

    l25_hrtb_transform_local::run();
    assert_eq!(
        l25_hrtb_transform_local::transform_local(|text| text.trim()),
        "rust-systems"
    );

    l26b_cfg_host_result_builder::run();
    assert_eq!(
        l26b_cfg_host_result_builder::cfg::host("api.local")
            .map(l26b_cfg_host_result_builder::cfg::build)
            .ok(),
        Some(String::from("api.local"))
    );
    assert!(l26b_cfg_host_result_builder::cfg::host("   ").is_err());

    l27_bounded_registry_entry_api::run();
    let mut reg = l27_bounded_registry_entry_api::BoundedRegistry::with_capacity(2);
    assert_eq!(reg.insert(1, "alice"), Ok(()));
    assert_eq!(reg.insert(2, "bob"), Ok(()));
    assert_eq!(
        reg.insert(1, "dup"),
        Err(l27_bounded_registry_entry_api::StoreError::Duplicate(1))
    );
    assert_eq!(
        reg.insert(3, "charlie"),
        Err(l27_bounded_registry_entry_api::StoreError::CapacityExceeded { max: 2 })
    );

    assert_eq!(l27_id_hasher_build_default::run(), Some("worker-a"));
}
