#![cfg(test)]
#![forbid(unsafe_code)]
//! اختبارات سلوكية مترجمة لمقتطفات دروس المستوى 2 المستخرجة حيًّا عبر `rl-snippet-harness`.

use level_02_auth_fsm::{AuditLog, AuthError, AuthStore, Role, Session, UserId, normalize_label};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/extra.rs"]
mod extra;

const L26_TYPESTATE_RAW: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l26_sealed_typestate_raw.rs"));

#[test]
fn l21_extracted_api_error_adt_handles_all_variants_exhaustively() {
    use l21_api_error_adt::{ApiError, handle};

    l21_api_error_adt::run();
    assert_eq!(handle(&ApiError::Timeout), "أعد المحاولة");
    assert_eq!(handle(&ApiError::RateLimited(45)), "انتظر 45ث");
    assert_eq!(handle(&ApiError::Internal), "خطأ جديد");
}

#[test]
fn l22_extracted_vecn_const_generics_adds_vectors_elementwise() {
    use l22_vecn_const_generics::VecN;

    l22_vecn_const_generics::run();
    let d = VecN::<2> { vals: [1.0, 2.0] }.add(VecN { vals: [3.0, 4.0] });
    assert_eq!(d.vals, [4.0, 6.0]);
    let tri = VecN::<3> {
        vals: [1.0, 2.0, 3.0],
    }
    .add(VecN {
        vals: [4.0, 5.0, 6.0],
    });
    assert_eq!(tri.vals, [5.0, 7.0, 9.0]);
}

#[test]
fn l23_extracted_access_rule_dyn_dispatches_heterogeneous_rules() {
    use l23_access_rule_dyn::{AccessRule, ExactRule, PrefixRule, any_allows};

    l23_access_rule_dyn::run();
    let api_rule = PrefixRule("/api");
    let health_rule = ExactRule("/health");
    let rules: [&dyn AccessRule; 2] = [&api_rule, &health_rule];
    assert!(any_allows(&rules, "/api/v2/items"));
    assert!(any_allows(&rules, "/health"));
    assert!(!any_allows(&rules, "/healthz"));
    assert!(!any_allows(&rules, "/admin"));
    assert_eq!(api_rule.labeled(9), "rule:9");
}

#[test]
fn l24_extracted_sanitize_log_line_borrows_clean_and_allocates_dirty() {
    use l24_sanitize_log_line::sanitize_log_line;

    l24_sanitize_log_line::run();
    let clean = sanitize_log_line("GET /health 200");
    let dirty = sanitize_log_line("a\nb");
    assert!(matches!(
        clean,
        std::borrow::Cow::Borrowed("GET /health 200")
    ));
    assert!(matches!(dirty, std::borrow::Cow::Owned(ref s) if s == "a b"));
    let tabbed = sanitize_log_line("k\tv\r\n");
    assert_eq!(tabbed.as_ref(), "k v  ");
}

#[test]
fn l25_extracted_step_range_yields_expected_stepped_sequence() {
    use l25_step_range::StepRange;

    l25_step_range::run();
    let collected: Vec<u32> = StepRange {
        cur: 1,
        end: 8,
        step: 2,
    }
    .collect();
    assert_eq!(collected, vec![1, 3, 5, 7]);
    let empty: Vec<u32> = StepRange {
        cur: 8,
        end: 8,
        step: 2,
    }
    .collect();
    assert!(empty.is_empty());
}

#[test]
fn l26_extracted_sealed_typestate_renders_approved_manifest_and_blocks_forging() {
    l26_sealed_typestate::run();
    let approved = l26_sealed_typestate::release::approve("billing-core");
    assert_eq!(
        l26_sealed_typestate::release::manifest(&approved),
        "ok:billing-core"
    );
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l26_sealed_typestate_forged",
        L26_TYPESTATE_RAW,
        r#"
        struct Forged;
        impl release::State for Forged {}
        "#,
        Some("E0277"),
    );
}

#[test]
fn l26b_extracted_valid_port_enforces_unprivileged_boundary() {
    use l26b_valid_port_try_from::ValidPort;

    l26b_valid_port_try_from::run();
    assert_eq!("8443".parse::<ValidPort>(), Ok(ValidPort(8443)));
    assert_eq!("1024".parse::<ValidPort>(), Ok(ValidPort(1024)));
    assert!("1023".parse::<ValidPort>().is_err());
    assert!("not-a-port".parse::<ValidPort>().is_err());
}

#[test]
fn l27_extracted_sliding_window_max_sum_handles_overflow_and_bounds() {
    use l27_sliding_window_max_sum::sliding_window_max_sum;

    l27_sliding_window_max_sum::run();
    assert_eq!(sliding_window_max_sum(&[2, 5, 1, 8, 2, 9, 1], 3), Some(19));
    assert_eq!(
        sliding_window_max_sum(&[u32::MAX, 1], 1),
        Some(u64::from(u32::MAX))
    );
    assert_eq!(sliding_window_max_sum(&[2, 5], 0), None);
    assert_eq!(sliding_window_max_sum(&[2, 5], 3), None);
    assert_eq!(
        sliding_window_max_sum(&[u32::MAX, u32::MAX], 2),
        Some(2 * u64::from(u32::MAX))
    );
}

#[test]
fn l2_companion_crate_parity_and_expanded_snippets() {
    assert_eq!(l21_port_or_default::run(), (443, 8080, 30));
    assert_eq!(
        l21_classify_port::run(),
        ("غير صالح", "محجوز للنظام", "محجوز للنظام", "مخصص")
    );
    assert_eq!(
        l21_summarize_slice::run(),
        (
            301,
            String::from("not-found!"),
            String::from("empty"),
            String::from("single=7"),
            String::from("range=10..30"),
        )
    );
    assert_eq!(l21_format_addr::run(), "127.0.0.1:443");
    assert_eq!(l21_rust_vs_c_layout::run(), (16, 24));
    assert_eq!(l21_wire_status_repr::run(), (1, 0, 1));
    l21_command_execute::run();
    assert_eq!(
        l21_command_execute::execute(&l21_command_execute::Command::Ping),
        "PONG"
    );
    assert_eq!(
        l21_command_execute::execute(&l21_command_execute::Command::Set {
            key: String::from("ttl"),
            value: 60,
        }),
        "SET ttl=60"
    );
    assert_eq!(
        l21_command_execute::execute(&l21_command_execute::Command::Quit),
        "BYE"
    );

    assert_eq!(l22_count_nonzero::run(), (4, 2));
    assert_eq!(l22_byte_size_of_val::run(), (4, 3));
    assert_eq!(l22_summarize_alert::run(), "[disk_full]");
    assert_eq!(l22_turbofish_parse::run(), (8080, 0));
    assert_eq!(l22_quota_default_from::run(), 6144);
    assert_eq!(l22_protocol_assoc_const::run(), (1, 4096));

    assert_eq!(l23_hash_static::run(), (4, 0));
    assert_eq!(l23_raw_codec::run(), 7);
    assert_eq!(l23_len_parser_assoc::run(), 4);
    assert_eq!(l23_valid_port_try_from::run(), (true, true));
    assert_eq!(l23_step_meter_dyn::run(), 1);

    assert_eq!(l24_strip_cr::run(), (true, String::from("ab")));
    assert_eq!(l24_clamp_bytes::run(), vec![1, 10, 3]);
    assert_eq!(l24_expr_box_eval::run(), 42);
    assert_eq!(l24_boxed_slice_sizes::run(), (true, 4));
    assert_eq!(
        l24_once_lazy_cell::run(),
        (true, String::from("computed-once"), String::from("sys-v2"))
    );

    assert_eq!(l25_make_scaler::run(), (16, 30));
    assert_eq!(l25_countdown_iter::run(), vec![13, 12, 11]);

    assert_eq!(l26_fs_handle::run(), "hello");
    assert_eq!(l26_valid_port_transparent::run(), (true, 8080));
    assert_eq!(l26_deploy_draft_zst::run(), 0);
    assert_eq!(l26b_secret_gate_byte_seal::run(), (true, false));
    assert_eq!(l26b_zst_slot_sizes::run(), (0, 0, true));

    assert_eq!(l27_btree_ports::run(), (3, Some("req1"), Some((5, "warn"))));
    assert_eq!(l27_min_heap::run(), (true, Some(10)));

    // Parity with `level_02_auth_fsm` sealed typestate Session & domain APIs.
    let uid = UserId::new(42).unwrap();
    let mut store = AuthStore::new();
    store.register(uid, "alice", Role::Admin, "s3cr3t").unwrap();
    let audit = AuditLog::new();
    let unauth = Session::new(uid, " Alice ", &audit).unwrap();
    assert_eq!(
        unauth.authenticate("wrong", &store, &audit).unwrap_err(),
        AuthError::InvalidCredentials
    );
    let authed = Session::new(uid, " Alice ", &audit)
        .unwrap()
        .authenticate("s3cr3t", &store, &audit)
        .expect("valid credentials must authenticate");
    assert_eq!(authed.username(), "alice");
    assert_eq!(authed.role(), Role::Admin);
    let _revoked = authed.revoke(&audit).expect("audit log has capacity");
    assert_eq!(normalize_label("  Auth-API  "), "auth-api");
}
