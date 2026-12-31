use clap::Parser;

use super::*;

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
    assert!(l32_ext_anyhow_context::run_app("8080").is_ok());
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
