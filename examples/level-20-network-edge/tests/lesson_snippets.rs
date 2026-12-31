#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة داخل العملية لمقتطفات دروس المستوى 20 المستخرجة عبر `rl-snippet-harness`.

use std::net::Ipv4Addr;

use level_20_network_edge::{ip_link::Ipv4Cidr, transport::TcpConnection as CrateTcpConn};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/protocol_helpers.rs"]
mod protocol_helpers;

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

    assert_eq!(l201_ipv4_prefix_count::ipv4_usable_host_count(32), Some(1));
    assert_eq!(l201_ipv4_prefix_count::ipv4_usable_host_count(31), Some(2));
    assert_eq!(
        l201_ipv4_prefix_count::ipv4_usable_host_count(24),
        Some(254)
    );
    assert_eq!(
        l201_ipv4_prefix_count::ipv4_usable_host_count(0),
        Some((1u64 << 32) - 2)
    );
    assert_eq!(l201_ipv4_prefix_count::ipv4_usable_host_count(33), None);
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
    let listener = TcpConnection::listen(5_000, 65_535);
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
    assert!(l203_is_in_time_wait::verify_syn_cookie(
        0x4A2B_1000,
        0x4A2B_1001
    ));
    assert!(!l203_is_in_time_wait::verify_syn_cookie(
        0x4A2B_1000,
        0x4A2B_9999
    ));
    assert!(l203_is_in_time_wait::verify_syn_cookie(u32::MAX, 0));
    assert!(!l203_is_in_time_wait::verify_syn_cookie(u32::MAX, 1));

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
    let snippet_listener = l203_tcp_fsm::tcp_fsm::TcpConnection::listen(5_000, 65_535);
    let (_snippet_syn, snippet_syn_ack) = snippet_listener.on_syn(1_000);
    assert_eq!(crate_syn_ack, snippet_syn_ack);
}

#[test]
fn l20_wave42_to_45_lessons_02_to_05_behave_correctly() {
    // 20.2 build_key_into (zero-alloc scratch reuse)
    l202_build_key_into::run();
    let mut scratch = String::with_capacity(128);
    let cap = scratch.capacity();
    assert_eq!(
        l202_build_key_into::build_key_into("CDN.Example", "/app.js", "br", &mut scratch),
        "11:cdn.example|7:/app.js|enc=br"
    );
    assert_eq!(
        l202_build_key_into::build_key_into("CDN.Example", "/style.css", "gzip", &mut scratch),
        "11:cdn.example|10:/style.css|enc=gzip"
    );
    assert_eq!(scratch.capacity(), cap);

    // 20.4 ConnResetGuard (windowed + rollback-resistant), L4/L7 routing, P2C, EWMA quiz
    assert_eq!(l204_conn_reset_guard::run(), (0, false, true, false));
    l204_route_l4_bucket::run();
    assert_eq!(l204_route_l4_bucket::route_l4_bucket(51_420, 4), 0);
    assert_eq!(l204_route_l4_bucket::route_l7_pool("/api/v1/x"), "api-pool");
    assert_eq!(
        l204_route_l4_bucket::route_l7_pool("/img/a.png"),
        "static-pool"
    );
    assert_eq!(l204_p2c_candidate::run(), "app-2");
    assert_eq!(l204_ewma_quiz::run(), ("app-fast", true, false));

    // 20.5 LPM bucket lookup, IPsec NAT-T port, WARP transport & routing
    l205_lpm_bucket_lookup::run();
    let mut buckets: [&[(u32, &str)]; 33] = [&[]; 33];
    buckets[16] = &[(0x0A14_0000, "peer-16")];
    buckets[24] = &[(0x0A14_0500, "peer-24")];
    assert_eq!(
        l205_lpm_bucket_lookup::lpm_bucket_lookup(&buckets, 0x0A14_0509),
        Some("peer-24")
    );
    assert_eq!(
        l205_lpm_bucket_lookup::lpm_bucket_lookup(&buckets, 0x0A14_6301),
        Some("peer-16")
    );
    assert_eq!(
        l205_lpm_bucket_lookup::lpm_bucket_lookup(&buckets, 0xC000_0201),
        None
    );
    l205_ipsec_udp_port::run();
    assert_eq!(l205_ipsec_udp_port::ipsec_udp_port(false), 500);
    assert_eq!(l205_ipsec_udp_port::ipsec_udp_port(true), 4_500);
    l205_select_warp_transport::run();
    assert_eq!(
        l205_select_warp_transport::select_warp_transport(true, true),
        "wireguard"
    );
    assert_eq!(
        l205_select_warp_transport::select_warp_transport(false, true),
        "masque-connect-ip"
    );
    assert_eq!(
        l205_select_warp_transport::select_warp_transport(false, false),
        "unreachable"
    );
    l205_route_warp::run();
    let pop_ip = [162, 159, 192, 1];
    assert_eq!(l205_route_warp::route_warp(pop_ip, pop_ip, true), "bypass");
    assert_eq!(
        l205_route_warp::route_warp([192, 168, 1, 5], pop_ip, true),
        "bypass"
    );
    assert_eq!(
        l205_route_warp::route_warp([93, 184, 216, 34], pop_ip, true),
        "tunnel"
    );
    assert_eq!(
        l205_route_warp::route_warp([93, 184, 216, 34], pop_ip, false),
        "bypass"
    );
}

#[test]
fn l20_wave42_to_45_lessons_06_to_08_behave_correctly() {
    use std::collections::BTreeMap;
    use std::num::NonZeroU16;

    // 20.6 VerifiedPermit, egress target validation, AccessClaim, assertion_window_valid quiz
    assert_eq!(
        l206_verified_permit::run(),
        (false, "eng-42:ops".to_string())
    );
    l206_is_valid_egress_target::run();
    assert!(l206_is_valid_egress_target::is_valid_egress_target(
        "api.corp.internal.",
        443
    ));
    assert!(l206_is_valid_egress_target::is_valid_egress_target(
        "dns.corp.internal",
        853
    ));
    assert!(!l206_is_valid_egress_target::is_valid_egress_target(
        "example.com...",
        443
    ));
    assert!(!l206_is_valid_egress_target::is_valid_egress_target(
        "api.corp.internal",
        80
    ));
    assert_eq!(l206_access_claim::run(), (true, false, false));
    l206_assertion_window_quiz::run();
    assert!(l206_assertion_window_quiz::assertion_window_valid(
        997, 1_000, 1_300, 5
    ));
    assert!(!l206_assertion_window_quiz::assertion_window_valid(
        1_305, 1_000, 1_300, 5
    ));
    assert!(!l206_assertion_window_quiz::assertion_window_valid(
        1_100, 1_300, 1_000, 5
    ));

    // 20.7 match_single_level, device_can_publish, MqttRole ACL quiz
    l207_match_single_level::run();
    assert!(l207_match_single_level::match_single_level(
        &["factory", "+", "temp"],
        &["factory", "line1", "temp"]
    ));
    assert!(!l207_match_single_level::match_single_level(
        &["factory", "+", "temp"],
        &["factory", "line1", "pressure"]
    ));
    l207_device_can_publish::run();
    assert!(l207_device_can_publish::device_can_publish(
        "dev-07",
        "devices/dev-07/temp"
    ));
    assert!(!l207_device_can_publish::device_can_publish(
        "dev-1",
        "devices/dev-10/temp"
    ));
    assert_eq!(l207_mqtt_acl_quiz::run(), (true, false, false, true));

    // 20.8 S3 byte limits, MultipartSlotGuard, MultipartUploadGuard, VerifiedObjectOp, SigV4 quiz
    assert_eq!(l208_s3_byte_limits::run(), (1_024, 32 * 1024 * 1024));
    assert_eq!(l208_multipart_slot_guard::run(), 0);
    l208_multipart_upload_guard::run();
    {
        use l208_multipart_upload_guard::{CloudPrimitivesError, MultipartUploadGuard};
        let mut active = 1usize;
        let mut committed = None;
        let mut guard = MultipartUploadGuard {
            active_multiparts: Some(&mut active),
            committed: Some(&mut committed),
            max_part_bytes: 4,
            max_object_bytes: 6,
            parts: BTreeMap::new(),
        };
        assert_eq!(
            guard.upload_part(NonZeroU16::new(1).unwrap(), vec![0u8; 5]),
            Err(CloudPrimitivesError::PartTooLarge)
        );
        guard
            .upload_part(NonZeroU16::new(1).unwrap(), b"abcd".to_vec())
            .unwrap();
        guard
            .upload_part(NonZeroU16::new(2).unwrap(), b"efg".to_vec())
            .unwrap();
        assert_eq!(guard.complete(), Err(CloudPrimitivesError::ObjectTooLarge));
        assert_eq!(active, 0);
    }
    assert_eq!(
        l208_verified_object_op::run(),
        (false, false, "s3://edge-artifacts/v1.bin".to_string())
    );
    l208_canonical_query_quiz::run();
    assert_eq!(
        l208_canonical_query_quiz::canonical_query_and_ttl(
            &[
                ("X-Amz-Expires", "300"),
                ("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
            ],
            300,
        ),
        Some("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=300".to_string())
    );
    assert!(l208_canonical_query_quiz::canonical_query_and_ttl(&[("a", "1")], 604_800).is_some());
    assert!(l208_canonical_query_quiz::canonical_query_and_ttl(&[("a", "1")], 604_801).is_none());
    assert!(l208_canonical_query_quiz::canonical_query_and_ttl(&[("a", "1")], 0).is_none());
}
