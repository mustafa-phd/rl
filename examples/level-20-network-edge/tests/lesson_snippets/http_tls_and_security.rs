use super::*;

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
