use clap::Parser;

use super::*;

#[test]
fn l31_extracted_parse_service_record_handles_bounds_and_invalid_ports_without_panic() {
    use l31_parse_service_record::{RecordError, parse_service_record};

    l31_parse_service_record::run();
    let record = ["billing-api", "prod", "8443"];
    assert_eq!(parse_service_record(&record, 1), Ok(("billing-api", 8443)));
    assert_eq!(
        parse_service_record(&record, 5),
        Err(RecordError::MissingField)
    );
    assert_eq!(parse_service_record(&[], 0), Err(RecordError::EmptyInput));
    assert_eq!(
        parse_service_record(&["billing-api", "not-a-port"], 0),
        Err(RecordError::InvalidPort)
    );
}

#[test]
fn l3_and_pj_external_and_extra_snippets_behavior() {
    assert_eq!(l31_parent_child_super::run(), 7);
    assert_eq!(l31_storage_codec_super::run(), "ID-9");
    assert!(l32_timeout_error_source::run());
    assert_eq!(l32_port_err_from::run(), (Some(8080), true, true));

    // thiserror transparent + parse_port
    let invalid_utf8 = vec![0xFFu8];
    let utf8_err = std::str::from_utf8(&invalid_utf8).unwrap_err();
    let cfg_err = l32_ext_thiserror_transparent::ConfigError::from(utf8_err);
    assert!(cfg_err.to_string().contains("invalid utf-8"));
    assert!(matches!(
        l32_ext_thiserror_parse_port::parse_port("  "),
        Err(l32_ext_thiserror_parse_port::ConfigError::EmptyInput)
    ));
    assert_eq!(
        l32_ext_thiserror_parse_port::parse_port(" 8080 ").unwrap(),
        8080
    );

    // anyhow Context
    let (anyhow_ok, anyhow_lines) =
        rl_snippet_harness::capture_stdout(|| l32_ext_anyhow_context::run_app("8080"));
    assert!(anyhow_ok.is_ok());
    assert_eq!(anyhow_lines, vec!["تشغيل الخادم على 8080"]);
    let anyhow_err = l32_ext_anyhow_context::run_app("bad").unwrap_err();
    assert!(format!("{anyhow_err:#}").contains("bad"));

    // panic containment & diagnostics
    assert_eq!(l32b_service_error_source::run(), "انقطع");
    assert!(matches!(
        l32b_backtrace_capture::run(),
        "captured" | "disabled" | "unsupported" | "other"
    ));

    // testing & macros
    assert!(!l33_fake_clock_boundary::FakeClock(99).is_expired(100));
    assert!(l33_fake_clock_boundary::FakeClock(100).is_expired(100));
    assert_eq!(
        l33_mem_store_trait::get_or_zero(&l33_mem_store_trait::MemStore, "hits"),
        42
    );
    assert_eq!(
        l33_mem_store_trait::get_or_zero(&l33_mem_store_trait::MemStore, "miss"),
        0
    );
    assert_eq!(l34_flag_spec_muncher::run(), vec!["tls", "http2"]);

    // syn RouteTable
    let table: l34b_ext_syn_route_table::RouteTable =
        syn::parse_str("GET \"/health\"; POST \"/orders\";").unwrap();
    assert_eq!(table.0.len(), 2);
    assert_eq!(table.0[0].method.to_string(), "GET");
    assert_eq!(table.0[1].path.value(), "/orders");

    // bounded read_until + clap/serde
    assert_eq!(l35_bounded_read_until_crlf::run(), b"12345");
    let cli = l35_ext_clap_serde_report::Cli::parse_from(["tool", "--input", "app.log", "--json"]);
    assert_eq!(cli.input, std::path::PathBuf::from("app.log"));
    assert!(cli.json);
    let report = l35_ext_clap_serde_report::Report {
        matched: 3,
        status: String::from("ok"),
    };
    let json = serde_json::to_string(&report).unwrap();
    let decoded: l35_ext_clap_serde_report::Report = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.matched, 3);
    assert_eq!(decoded.status, "ok");

    // semver & sealed trait
    assert!(l36_api_error_non_exhaustive::run());
    assert_eq!(l36_sealed_hash_alg::run(), "SHA-256");
}

#[test]
fn principal_judgment_external_subtle_and_extra_snippets() {
    let creds = [(1, [1u8; 32]), (2, [2u8; 32])];
    let docs = [l3_doc(10, 1, "a-plan"), l3_doc(20, 2, "b-payroll")];
    assert_eq!(
        pj03_ext_subtle_fetch_tenant_document::fetch_tenant_document(&creds, &[1u8; 32], &docs, 10),
        Some("a-plan")
    );
    assert_eq!(
        pj03_ext_subtle_fetch_tenant_document::fetch_tenant_document(&creds, &[1u8; 32], &docs, 20),
        None
    );
    assert_eq!(
        pj03_ext_subtle_fetch_tenant_document::fetch_tenant_document(&creds, &[9u8; 32], &docs, 10),
        None
    );

    let raw_docs = [(10, 1, "a-plan"), (20, 2, "b-payroll")];
    assert_eq!(
        pj03_ext_subtle_rejects_cross_tenant_idor::fetch(&creds, &raw_docs, &[1u8; 32], 10),
        Ok("a-plan")
    );
    assert_eq!(
        pj03_ext_subtle_rejects_cross_tenant_idor::fetch(&creds, &raw_docs, &[1u8; 32], 20),
        Err(pj03_ext_subtle_rejects_cross_tenant_idor::TenantDocError::NotFound)
    );
    assert_eq!(
        pj03_ext_subtle_rejects_cross_tenant_idor::fetch(&creds, &raw_docs, &[9u8; 32], 10),
        Err(pj03_ext_subtle_rejects_cross_tenant_idor::TenantDocError::InvalidToken)
    );

    assert_eq!(pj06_bounded_cap::run(), (125, 2));

    use pj06_circuit_breaker::{CircuitBreaker, transition_breaker};
    let opened = transition_breaker(CircuitBreaker::Closed, 10, 5, false);
    assert_eq!(opened, CircuitBreaker::Open { opened_at_secs: 10 });
    let half_open = transition_breaker(opened, 40, 0, true);
    assert_eq!(half_open, CircuitBreaker::HalfOpen);
    assert_eq!(
        transition_breaker(half_open, 41, 0, true),
        CircuitBreaker::Closed
    );

    let (l60, l95, unstable) = pj07_little_mm1::run();
    assert!((l60 - 1.5).abs() < 1e-6);
    assert!((l95 - 19.0).abs() < 1e-6);
    assert!(unstable);

    let (wq, sojourn) = pj07_mm1_times_ms::run();
    assert!((wq - 40.0).abs() < 1e-9);
    assert!((sojourn - 50.0).abs() < 1e-9);
}

fn l3_doc(
    id: u64,
    tenant_id: u64,
    body: &'static str,
) -> pj03_ext_subtle_fetch_tenant_document::TenantDocument {
    pj03_ext_subtle_fetch_tenant_document::TenantDocument {
        id,
        tenant_id,
        body,
    }
}

#[test]
fn l3_full_coverage_errors_panics_testing_macros_cli_semver() {
    assert_eq!(
        l32_config_error_display::run(),
        (String::from("فارغ"), String::from("خارج النطاق: 80"))
    );
    {
        let _guard = lock_panic_hook();
        assert_eq!(
            l32b_resume_unwind_audit::run(),
            (true, 1, vec!["panic-recorded"])
        );
        assert!(l32b_custom_panic_hook_restore::run());
    }

    l33_doctest_percent::run();
    assert_eq!(l33_doctest_percent::percent(25, 100), Some(25));
    assert_eq!(l33_doctest_percent::percent(u64::MAX, u64::MAX), Some(100));
    assert_eq!(l33_doctest_percent::percent(1, 0), None);

    l33_doctest_session_token::run();
    assert!(l33_doctest_session_token::SessionToken::new("short").is_none());
    assert_eq!(
        l33_doctest_session_token::SessionToken::new("sec-token-1")
            .unwrap()
            .as_str(),
        "sec-token-1"
    );

    assert_eq!(l33_must_nonzero_should_panic::must_nonzero(5), 5);
    {
        let _guard = lock_panic_hook();
        assert!(
            std::panic::catch_unwind(|| l33_must_nonzero_should_panic::must_nonzero(0)).is_err()
        );
    }

    assert_eq!(l34_tagged_crate_path::tag_value(42), "v=42");
    assert_eq!(crate::tagged!(7), "v=7");
    assert_eq!(
        l34_kv_spec_muncher::demo_kv_spec(),
        vec![
            ("strict_tls", String::from("true")),
            ("max_conns", String::from("128")),
        ]
    );

    l35_emit_report_and_true_cmd::run();
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        l35_emit_report_and_true_cmd::emit_report(&mut out, &mut err),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(String::from_utf8(out).unwrap(), "{\"matched\":2}\n");
    assert_eq!(
        String::from_utf8(err).unwrap(),
        "WARN: skipped 1 malformed line\n"
    );

    l35_temp_file_feed_cat::run();
    assert_eq!(
        l35_temp_file_feed_cat::feed_cat_via_file(b"hello-pipe").unwrap(),
        b"hello-pipe"
    );

    use l36_non_exhaustive_status_describe::{Status, describe};
    assert_eq!(describe(Status::Ok), "ok");
    assert_eq!(describe(Status::RateLimited), "retry");
    assert_eq!(describe(Status::Maintenance), "other");
}
