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
