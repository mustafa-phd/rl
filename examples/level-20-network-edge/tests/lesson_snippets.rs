#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 20 المستخرجة حيًّا عبر `rl-snippet-harness`.

const L201_IPV4_PREFIX_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l201_ipv4_prefix_count.rs"));
const L202_RRSIG_WINDOW_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l202_rrsig_window.rs"));
const L202_ACCEPTS_BROTLI_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l202_accepts_brotli.rs"));
const L203_ZERO_RTT_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l203_zero_rtt_endpoint.rs"));
const L203_SEND_WINDOW_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l203_effective_send_window.rs"));
const L204_TRIM_OWS_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l204_trim_http_ows.rs"));
const L205_TCP_MSS_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l205_tcp_mss_from_mtu.rs"));
const L205_EVAL_HANDSHAKE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l205_evaluate_handshake.rs"));
const L206_DOUBLE_ENC_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l206_double_encoding.rs"));
const L207_RETRY_RPC_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l207_should_retry_rpc.rs"));
const L208_RETRY_DELAY_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l208_retry_delay_ms.rs"));

#[test]
fn l201_extracted_ipv4_prefix_address_count_handles_edge_prefixes() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l201_ipv4_prefix_count",
        L201_IPV4_PREFIX_SNIPPET,
        r#"
        assert_eq!(ipv4_prefix_address_count(0), Some(1u64 << 32));
        assert_eq!(ipv4_prefix_address_count(32), Some(1));
        assert_eq!(ipv4_prefix_address_count(33), None);
        "#,
    );
}

#[test]
fn l202_extracted_rrsig_window_ok_enforces_bounds() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l202_rrsig_window",
        L202_RRSIG_WINDOW_SNIPPET,
        r#"
        assert!(rrsig_window_ok(100, 200, 150));
        assert!(!rrsig_window_ok(100, 200, 99));
        assert!(!rrsig_window_ok(100, 200, 201));
        "#,
    );
}

#[test]
fn l203_extracted_zero_rtt_endpoint_rejects_replay_and_non_idempotent() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l203_zero_rtt_endpoint",
        L203_ZERO_RTT_SNIPPET,
        r#"
        assert!(allow_zero_rtt_endpoint(true, false));
        assert!(!allow_zero_rtt_endpoint(false, false));
        assert!(!allow_zero_rtt_endpoint(true, true));
        "#,
    );
}

#[test]
fn l204_extracted_trim_http_ows_trims_spaces_and_tabs_only() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l204_trim_http_ows",
        L204_TRIM_OWS_SNIPPET,
        r#"
        assert_eq!(trim_http_ows(" \t keep-alive \t "), "keep-alive");
        "#,
    );
}

#[test]
fn l205_extracted_tcp_mss_from_mtu_accounts_for_ip_headers() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l205_tcp_mss_from_mtu",
        L205_TCP_MSS_SNIPPET,
        r#"
        assert_eq!(tcp_mss_from_mtu(1420, false), 1380);
        assert_eq!(tcp_mss_from_mtu(1420, true), 1360);
        "#,
    );
}

#[test]
fn l206_extracted_double_encoding_detected_flags_percent25() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l206_double_encoding",
        L206_DOUBLE_ENC_SNIPPET,
        r#"
        assert!(double_encoding_detected("/files/%252e%252e/secret"));
        assert!(!double_encoding_detected("/files/report.pdf"));
        "#,
    );
}

#[test]
fn l207_extracted_should_retry_rpc_requires_transient_key_and_deadline() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l207_should_retry_rpc",
        L207_RETRY_RPC_SNIPPET,
        r#"
        assert!(should_retry_rpc(true, Some("idem-1"), 250));
        assert!(!should_retry_rpc(true, None, 250));
        assert!(!should_retry_rpc(false, Some("idem-1"), 250));
        assert!(!should_retry_rpc(true, Some("idem-1"), 0));
        "#,
    );
}

#[test]
fn l208_extracted_retry_delay_ms_respects_cap() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l208_retry_delay_ms",
        L208_RETRY_DELAY_SNIPPET,
        r#"
        assert_eq!(retry_delay_ms(0, 100, 1_000), 100);
        assert_eq!(retry_delay_ms(10, 100, 1_000), 1_000);
        "#,
    );
}

#[test]
fn l202_extracted_accepts_brotli_enforces_rfc9110_qvalue_grammar() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l202_accepts_brotli",
        L202_ACCEPTS_BROTLI_SNIPPET,
        r#"
        assert!(accepts_brotli("br"));
        assert!(accepts_brotli("gzip, br ; q=0.8"));
        assert!(accepts_brotli("br;q=1"));
        assert!(accepts_brotli("br;q=1."));
        assert!(accepts_brotli("br;q=1.0"));
        assert!(accepts_brotli("br;q=1.000"));
        assert!(accepts_brotli("br;q=0.001"));
        assert!(accepts_brotli("BR;Q=0.5"));
        assert!(!accepts_brotli("gzip, br;q=1e-1"));
        assert!(!accepts_brotli("gzip, br;q=.5"));
        assert!(!accepts_brotli("gzip, br;q=0.12345"));
        assert!(!accepts_brotli("gzip, br ; q = 0.8"));
        assert!(!accepts_brotli("gzip, br;q= 0.8"));
        assert!(!accepts_brotli("gzip, br;q=0.000"));
        assert!(!accepts_brotli("gzip, br;q=0"));
        assert!(!accepts_brotli("gzip, br;q=0."));
        assert!(!accepts_brotli("gzip, br;q=1.0000"));
        assert!(!accepts_brotli("gzip, br;q=1.1"));
        assert!(!accepts_brotli("gzip, br;q=invalid"));
        assert!(!accepts_brotli("gzip, br;q"));
        assert!(!accepts_brotli("gzip, x-br-custom"));
        assert!(!accepts_brotli("gzip, br;q=0.8;q=0"));
        "#,
    );
}

#[test]
fn l203_extracted_effective_send_window_resets_to_initial_cwnd_per_rfc9000() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l203_effective_send_window",
        L203_SEND_WINDOW_SNIPPET,
        r#"
        assert_eq!(effective_send_window(&unvalidated_cellular), 3_600);
        assert_eq!(effective_send_window(&validated_cellular), 14_400);
        let large_probe = MigratedPath {
            initial_cwnd: 14_400,
            received_on_new_path: 10_000,
            path_validated: false,
        };
        assert_eq!(effective_send_window(&large_probe), 14_400);
        "#,
    );
}

#[test]
fn l205_extracted_evaluate_handshake_enforces_rfc8446_downgrade_sentinel() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l205_evaluate_handshake",
        L205_EVAL_HANDSHAKE_SNIPPET,
        r#"
        assert_eq!(clean_v12, Some(0x0303));
        assert_eq!(legacy_client, Some(0x0303));
        assert_eq!(downgraded, None);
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
        "#,
    );
}
