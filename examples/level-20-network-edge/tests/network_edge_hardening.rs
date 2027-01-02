#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::ip_link::{
    IpLinkError, Ipv4Class, MacAddr, NeighborCache, classify_ipv4, is_safe_ssrf_ip,
};
use level_20_network_edge::routing_dns_edge::{CacheDirectives, EdgeCache};
use level_20_network_edge::tls_pqc_tunnels::WireGuardCryptokeyRouter;
use level_20_network_edge::transport::QuicConnectionLimits;
use level_20_network_edge::transport::{QuicConnection, SynCookieEngine, TransportError};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn rfc6890_reserved_ranges_and_ssrf_parity_are_enforced() {
    for reserved in [
        Ipv4Addr::new(0, 0, 0, 1),
        Ipv4Addr::new(192, 0, 0, 1),
        Ipv4Addr::new(192, 88, 99, 1),
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 19, 255, 254),
        Ipv4Addr::new(240, 0, 0, 1),
    ] {
        assert_eq!(classify_ipv4(reserved), Ipv4Class::Reserved, "{reserved}");
        assert!(!is_safe_ssrf_ip(IpAddr::V4(reserved)), "{reserved}");
    }

    let sample_ips = [
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 88, 99, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V6("::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        IpAddr::V6("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()),
    ];
    for ip in sample_ips {
        assert_eq!(
            is_safe_ssrf_ip(ip),
            authority_primitives::is_safe_ssrf_ip(ip),
            "SSRF parity mismatch for {ip}"
        );
    }
}

#[test]
fn neighbor_edge_cache_and_quic_enforce_capacity_bounds_under_flood() {
    // 1) NeighborCache rejects new inserts once full
    let mut nbr = NeighborCache::with_capacity(2, ttl_store::OverflowPolicy::RejectOnFull);
    let mac = MacAddr::new_unicast([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]).unwrap();
    nbr.upsert_dynamic(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), mac, 1, 60)
        .unwrap();
    nbr.upsert_dynamic(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), mac, 1, 60)
        .unwrap();
    assert_eq!(
        nbr.upsert_dynamic(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), mac, 1, 60),
        Err(IpLinkError::TableCapacityExceeded { max_entries: 2 })
    );
    assert_eq!(nbr.len(), 2);

    // 2) EdgeCache bounds both objects and in_flight maps
    let mut cdn = EdgeCache::with_limits(2, 2, 30);
    let dirs = CacheDirectives::parse("public, max-age=60");
    assert!(cdn.store("k1".into(), b"v1".to_vec(), dirs, 10));
    assert!(cdn.store("k2".into(), b"v2".to_vec(), dirs, 10));
    assert!(cdn.store("k3".into(), b"v3".to_vec(), dirs, 10));
    assert!(cdn.len() <= 2);

    // 3) QuicConnection bounds streams, per-stream/total bytes, and 0-RTT nonces
    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let mut quic = QuicConnection::with_limits(
        [1; 8],
        client,
        [0x77; 32],
        false,
        QuicConnectionLimits::default()
            .with_max_streams(2)
            .with_max_stream_pending_bytes(16)
            .with_max_stream_delivered_bytes(32)
            .with_max_total_pending_bytes(20)
            .with_max_zero_rtt_nonces(2),
    );
    quic.push_stream_frame(0, 4, b"12345678").unwrap();
    quic.push_stream_frame(4, 4, b"12345678").unwrap();
    assert_eq!(
        quic.push_stream_frame(8, 0, b"x"),
        Err(TransportError::StreamLimitExceeded { max_streams: 2 })
    );
    assert_eq!(
        quic.push_stream_frame(0, 20, b"overflow"),
        Err(TransportError::StreamBufferLimitExceeded {
            stream_id: 0,
            max_bytes: 12,
        })
    );
    assert!(quic.admit_zero_rtt(true, [1; 16]).is_ok());
    assert!(quic.admit_zero_rtt(true, [2; 16]).is_ok());
    assert_eq!(
        quic.admit_zero_rtt(true, [3; 16]),
        Err(TransportError::ZeroRttRejected)
    );
    assert_eq!(quic.zero_rtt_nonce_count(), 2);
}

#[test]
fn secret_holding_edge_types_redact_key_material_in_debug() {
    let raw_key = [0xABu8; 32];
    let engine = SynCookieEngine::new(raw_key);
    let engine_dbg = format!("{engine:?}");
    assert!(
        !engine_dbg.contains("171"),
        "raw key byte leaked: {engine_dbg}"
    );

    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let quic = QuicConnection::new([1; 8], client, raw_key, false);
    let quic_dbg = format!("{quic:?}");
    assert!(!quic_dbg.contains("171"), "raw key byte leaked: {quic_dbg}");

    let wg = WireGuardCryptokeyRouter::new(vec![], raw_key);
    let wg_dbg = format!("{wg:?}");
    assert!(!wg_dbg.contains("171"), "raw key byte leaked: {wg_dbg}");
}
