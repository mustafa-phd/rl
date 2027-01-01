use super::*;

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
fn l203_extracted_tcp_handshake_core_enforces_transitions_and_recovers_on_mismatch() {
    use l203_tcp_handshake_core::tcp_handshake::{TcpHandshakeError, TcpListen};

    l203_tcp_handshake_core::run();
    let (syn_rcvd, syn_ack) = TcpListen::new(5_000).on_syn(1_000);
    assert_eq!(syn_ack, (5_000, 1_001));

    let (syn_rcvd, seq_err) = syn_rcvd.on_handshake_ack(9_999, 5_001).err().unwrap();
    assert_eq!(seq_err, TcpHandshakeError::SequenceMismatch);
    let (syn_rcvd, ack_err) = syn_rcvd.on_handshake_ack(1_001, 9_999).err().unwrap();
    assert_eq!(ack_err, TcpHandshakeError::SequenceMismatch);

    let established = syn_rcvd.on_handshake_ack(1_001, 5_001).ok().unwrap();
    assert_eq!(established.server_isn(), 5_000);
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
