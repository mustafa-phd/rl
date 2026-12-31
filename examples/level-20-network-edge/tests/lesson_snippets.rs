#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة داخل العملية لمقتطفات دروس المستوى 20 المستخرجة عبر `rl-snippet-harness`.

use std::net::Ipv4Addr;

use level_20_network_edge::{ip_link::Ipv4Cidr, transport::TcpConnection as CrateTcpConn};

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
fn l203_extracted_tcp_fsm_enforces_transitions_and_recovers_on_mismatch() {
    use l203_tcp_fsm::tcp_fsm::{TcpConnection, TransportError};

    l203_tcp_fsm::run();
    let listener = TcpConnection::listen(5_000);
    let (syn_rcvd, syn_ack) = listener.on_syn(1_000);
    assert_eq!(syn_ack, (5_000, 1_001));
    assert_eq!(syn_rcvd.next_expected_client_seq(), 1_001);

    let (syn_rcvd, seq_err) = syn_rcvd.on_handshake_ack(9_999, 5_001).err().unwrap();
    assert_eq!(seq_err, TransportError::SequenceMismatch);
    let (syn_rcvd, ack_err) = syn_rcvd.on_handshake_ack(1_001, 9_999).err().unwrap();
    assert_eq!(ack_err, TransportError::SequenceMismatch);

    let established = syn_rcvd.on_handshake_ack(1_001, 5_001).ok().unwrap();
    let _closed = established.enter_time_wait().expire_time_wait();
}

#[test]
fn l203_extracted_quic_migration_rejects_stale_and_recovers_on_spoof() {
    use std::net::SocketAddr;

    use l203_quic_migration::quic_migration::{MigrationError, QuicEdgeConn};

    l203_quic_migration::run();
    let cid = [1u8; 8];
    let peer_a: SocketAddr = "198.51.100.10:50000".parse().unwrap();
    let peer_b: SocketAddr = "203.0.113.44:61000".parse().unwrap();
    let peer_c: SocketAddr = "203.0.113.55:62000".parse().unwrap();
    let mut conn = QuicEdgeConn::new(cid, peer_a);

    let stale = conn.initiate_path_challenge(peer_b, [0x11; 8]);
    let fresh = conn.initiate_path_challenge(peer_b, [0x22; 8]);

    let stale_err = conn
        .complete_path_migration(stale, cid, [0x22; 8])
        .err()
        .unwrap();
    assert_eq!(stale_err.error, MigrationError::StaleHandle);
    assert!(stale_err.pending.is_none());

    let bad_cid = conn
        .complete_path_migration(fresh, [9u8; 8], [0x22; 8])
        .err()
        .unwrap();
    assert_eq!(bad_cid.error, MigrationError::InvalidPathResponse);
    let recovered = bad_cid.pending.expect("spoofed CID keeps live handle");

    let bad_tok = conn
        .complete_path_migration(recovered, cid, [0xFF; 8])
        .err()
        .unwrap();
    assert_eq!(bad_tok.error, MigrationError::InvalidPathResponse);
    let recovered = bad_tok.pending.expect("spoofed token keeps live handle");

    let validated = conn
        .complete_path_migration(recovered, cid, [0x22; 8])
        .ok()
        .unwrap();
    assert_eq!(validated.validated_peer_addr(), peer_b);

    let second = conn.initiate_path_challenge(peer_c, [0x33; 8]);
    let _ = conn.initiate_path_challenge(peer_c, [0x44; 8]);
    let _ = conn
        .complete_path_migration(second, cid, [0x44; 8])
        .err()
        .unwrap();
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

#[test]
fn l20_companion_crate_parity_and_expanded_network_snippets() {
    l201_effective_v6_path_mtu::run();
    assert_eq!(
        l201_effective_v6_path_mtu::effective_v6_path_mtu(&[1_500, 1_280]),
        Some(1_280)
    );
    assert_eq!(
        l201_effective_v6_path_mtu::effective_v6_path_mtu(&[1_500, 1_200]),
        None
    );

    l201_lease_needs_renewal::run();
    assert!(!l201_lease_needs_renewal::lease_needs_renewal(1_799, 3_600));
    assert!(l201_lease_needs_renewal::lease_needs_renewal(1_800, 3_600));

    l201_count_active_sessions::run();
    assert_eq!(
        l201_count_active_sessions::count_active_sessions(&[120, 45, 300, 60], 60),
        2
    );

    l201_clamp_path_mtu::run();
    assert_eq!(l201_clamp_path_mtu::clamp_path_mtu(false, &[68]), Some(68));
    assert_eq!(l201_clamp_path_mtu::clamp_path_mtu(false, &[67]), None);

    l202_pick_pop::run();
    assert_eq!(l202_pick_pop::pick_pop(42, &["fra", "ruh", "iad"]), "fra");

    l202_has_poisoning_header::run();
    assert!(l202_has_poisoning_header::has_poisoning_header(&[(
        "X-Forwarded-Host",
        "evil.test"
    )]));
    assert!(!l202_has_poisoning_header::has_poisoning_header(&[(
        "Host",
        "example.com"
    )]));

    l202_resolve_cname_ttl::run();
    assert_eq!(
        l202_resolve_cname_ttl::resolve_cname_ttl(&[300, 60], 120, 3),
        Some(60)
    );
    assert_eq!(
        l202_resolve_cname_ttl::resolve_cname_ttl(&[10, 20, 30, 40], 50, 3),
        None
    );

    assert_eq!(l203_rwnd_send_budget::run(), 5_840);
    l203_is_in_time_wait::run();
    assert!(l203_is_in_time_wait::is_in_time_wait(100, 159, 30));
    assert!(!l203_is_in_time_wait::is_in_time_wait(100, 160, 30));

    assert_eq!(l204_ready_h3_streams::run(), 1);
    assert_eq!(l204_can_strip_header::run(), (false, true));
    assert_eq!(l204_accepts_new_traffic::run(), (true, false, false));

    assert_eq!(l205_handshake_round_trips::run(), (Some(1), Some(2), None));
    assert_eq!(
        l205_select_openvpn_transport::run(),
        ("udp", "tcp-fallback", "blocked")
    );

    assert_eq!(l207_xml_depth_within::run(), (true, false));
    assert_eq!(l207_mqtt_packets_per_publish::run(), (1, 2, 4));
    assert_eq!(l207_remaining_deadline::run(), (Some(800), None));

    assert!(l208_backpressure_triggered::run());
    assert_eq!(l208_replay_or_run::run(), ("cached:ok", "execute"));
    assert_eq!(l208_count_steps_to_rollback::run(), (2, 0));

    // Behavioral parity with companion crate `level_20_network_edge`.
    let cidr = Ipv4Cidr::new(Ipv4Addr::new(192, 0, 2, 0), 24).expect("valid /24");
    assert!(cidr.contains(Ipv4Addr::new(192, 0, 2, 42)));
    assert!(!cidr.contains(Ipv4Addr::new(198, 51, 100, 1)));
    assert_eq!(
        l201_ipv4_prefix_count::ipv4_prefix_address_count(cidr.prefix_len()),
        Some(256)
    );

    let crate_listener = CrateTcpConn::listen(5_000, 65_535);
    let (_crate_syn, crate_syn_ack) = crate_listener.on_syn(1_000);
    let snippet_listener = l203_tcp_fsm::tcp_fsm::TcpConnection::listen(5_000);
    let (_snippet_syn, snippet_syn_ack) = snippet_listener.on_syn(1_000);
    assert_eq!(crate_syn_ack, snippet_syn_ack);
}
