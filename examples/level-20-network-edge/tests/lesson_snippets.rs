#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة داخل العملية لمقتطفات دروس المستوى 20 المستخرجة عبر `rl-snippet-harness`.

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[test]
fn l201_extracted_ipv4_prefix_address_count_handles_edge_prefixes() {
    l201_ipv4_prefix_count::run();
    assert_eq!(
        l201_ipv4_prefix_count::ipv4_prefix_address_count(0),
        Some(1u64 << 32)
    );
    assert_eq!(
        l201_ipv4_prefix_count::ipv4_prefix_address_count(32),
        Some(1)
    );
    assert_eq!(l201_ipv4_prefix_count::ipv4_prefix_address_count(33), None);
}

#[test]
fn l202_extracted_rrsig_window_ok_enforces_bounds() {
    l202_rrsig_window::run();
    assert!(l202_rrsig_window::rrsig_window_ok(100, 200, 150));
    assert!(!l202_rrsig_window::rrsig_window_ok(100, 200, 99));
    assert!(!l202_rrsig_window::rrsig_window_ok(100, 200, 201));
}

#[test]
fn l203_extracted_zero_rtt_endpoint_rejects_replay_and_non_idempotent() {
    l203_zero_rtt_endpoint::run();
    assert!(l203_zero_rtt_endpoint::allow_zero_rtt_endpoint(true, false));
    assert!(!l203_zero_rtt_endpoint::allow_zero_rtt_endpoint(
        false, false
    ));
    assert!(!l203_zero_rtt_endpoint::allow_zero_rtt_endpoint(true, true));
}

#[test]
fn l204_extracted_trim_http_ows_trims_spaces_and_tabs_only() {
    l204_trim_http_ows::run();
    assert_eq!(
        l204_trim_http_ows::trim_http_ows(" \t keep-alive \t "),
        "keep-alive"
    );
}

#[test]
fn l205_extracted_tcp_mss_from_mtu_accounts_for_ip_headers() {
    l205_tcp_mss_from_mtu::run();
    assert_eq!(l205_tcp_mss_from_mtu::tcp_mss_from_mtu(1420, false), 1380);
    assert_eq!(l205_tcp_mss_from_mtu::tcp_mss_from_mtu(1420, true), 1360);
}

#[test]
fn l206_extracted_double_encoding_detected_flags_percent25() {
    l206_double_encoding::run();
    assert!(l206_double_encoding::double_encoding_detected(
        "/files/%252e%252e/secret"
    ));
    assert!(!l206_double_encoding::double_encoding_detected(
        "/files/report.pdf"
    ));
}

#[test]
fn l206_extracted_scan_signatures_mask_detects_traversal_and_sqli() {
    l206_scan_signatures_mask::run();
    assert_eq!(
        l206_scan_signatures_mask::scan_signatures_mask(b"/clean/path"),
        0
    );
    assert_eq!(
        l206_scan_signatures_mask::scan_signatures_mask(b"/a/../b?q=union select 1"),
        0b11
    );
}

#[test]
fn l207_extracted_should_retry_rpc_requires_transient_key_and_deadline() {
    l207_should_retry_rpc::run();
    assert!(l207_should_retry_rpc::should_retry_rpc(
        true,
        Some("idem-1"),
        250
    ));
    assert!(!l207_should_retry_rpc::should_retry_rpc(true, None, 250));
    assert!(!l207_should_retry_rpc::should_retry_rpc(
        false,
        Some("idem-1"),
        250
    ));
    assert!(!l207_should_retry_rpc::should_retry_rpc(
        true,
        Some("idem-1"),
        0
    ));
}

#[test]
fn l208_extracted_retry_delay_ms_respects_cap() {
    l208_retry_delay_ms::run();
    assert_eq!(l208_retry_delay_ms::retry_delay_ms(0, 100, 1_000), 100);
    assert_eq!(l208_retry_delay_ms::retry_delay_ms(10, 100, 1_000), 1_000);
}

#[test]
fn l202_extracted_accepts_brotli_enforces_rfc9110_qvalue_grammar() {
    l202_accepts_brotli::run();
    assert!(l202_accepts_brotli::accepts_brotli("br"));
    assert!(l202_accepts_brotli::accepts_brotli("gzip, br ; q=0.8"));
    assert!(l202_accepts_brotli::accepts_brotli("br;q=1"));
    assert!(l202_accepts_brotli::accepts_brotli("br;q=1."));
    assert!(l202_accepts_brotli::accepts_brotli("br;q=1.0"));
    assert!(l202_accepts_brotli::accepts_brotli("br;q=1.000"));
    assert!(l202_accepts_brotli::accepts_brotli("br;q=0.001"));
    assert!(l202_accepts_brotli::accepts_brotli("BR;Q=0.5"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=1e-1"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=.5"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=0.12345"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br ; q = 0.8"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q= 0.8"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=0.000"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=0"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=0."));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=1.0000"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=1.1"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=invalid"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, x-br-custom"));
    assert!(!l202_accepts_brotli::accepts_brotli("gzip, br;q=0.8;q=0"));
}

#[test]
fn l203_extracted_effective_send_window_resets_to_initial_cwnd_per_rfc9000() {
    use l203_effective_send_window::{MigratedPath, effective_send_window};
    l203_effective_send_window::run();
    let unvalidated_cellular = MigratedPath {
        initial_cwnd: 14_400,
        received_on_new_path: 1_200,
        path_validated: false,
    };
    let validated_cellular = MigratedPath {
        path_validated: true,
        ..unvalidated_cellular
    };
    assert_eq!(effective_send_window(&unvalidated_cellular), 3_600);
    assert_eq!(effective_send_window(&validated_cellular), 14_400);
    let large_probe = MigratedPath {
        initial_cwnd: 14_400,
        received_on_new_path: 10_000,
        path_validated: false,
    };
    assert_eq!(effective_send_window(&large_probe), 14_400);
}

#[test]
fn l205_extracted_evaluate_handshake_enforces_rfc8446_downgrade_sentinel() {
    use l205_evaluate_handshake::evaluate_handshake;
    l205_evaluate_handshake::run();
    assert_eq!(
        evaluate_handshake(
            &[0xFAFA, 0x0304, 0x0303],
            &[0xFAFA, 0x0304, 0x0303],
            &[0x0303],
        ),
        Some(0x0303),
    );
    assert_eq!(
        evaluate_handshake(
            &[0xFAFA, 0x0303, 0x0301],
            &[0xFAFA, 0x0303, 0x0301],
            &[0x0304, 0x0303],
        ),
        Some(0x0303),
    );
    assert_eq!(
        evaluate_handshake(
            &[0xFAFA, 0x0304, 0x0303],
            &[0xFAFA, 0x0303],
            &[0x0304, 0x0303],
        ),
        None,
    );
    assert_eq!(
        evaluate_handshake(
            &[0xFAFA, 0x0304, 0x0303],
            &[0xFAFA, 0x0304, 0x0303],
            &[0x0304, 0x0303],
        ),
        Some(0x0304),
    );
    assert_eq!(
        evaluate_handshake(&[0xFAFA, 0x0301], &[0xFAFA, 0x0301], &[0x0304, 0x0303]),
        None,
    );
}
