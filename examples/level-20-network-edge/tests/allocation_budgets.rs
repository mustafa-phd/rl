#![forbid(unsafe_code)]

use level_20_network_edge::ip_link::{
    IcmpMessage, Icmpv6Message, Ipv4Cidr, Ipv4Class, Ipv6Cidr, Ipv6Class, classify_ipv4,
    classify_ipv6, parse_icmpv4, parse_icmpv6,
};
use rl_alloc_counter::CountingAllocator;
use std::net::{Ipv4Addr, Ipv6Addr};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn level_20_network_edge_zero_alloc_hot_paths() {
    let cgnat = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10).expect("valid CIDR");
    let matched = ALLOC.assert_zero_allocs("Ipv4Cidr::contains", || {
        cgnat.contains(Ipv4Addr::new(100, 127, 255, 1))
    });
    assert!(matched);

    let class4 = ALLOC.assert_zero_allocs("classify_ipv4", || {
        classify_ipv4(Ipv4Addr::new(100, 64, 5, 5))
    });
    assert_eq!(class4, Ipv4Class::CgnatRfc6598);

    let ula = Ipv6Cidr::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 8).expect("valid IPv6");
    let matched6 = ALLOC.assert_zero_allocs("Ipv6Cidr::contains", || {
        ula.contains(Ipv6Addr::new(0xfd12, 0, 0, 0, 0, 0, 0, 1))
    });
    assert!(matched6);

    let class6 = ALLOC.assert_zero_allocs("classify_ipv6", || {
        classify_ipv6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))
    });
    assert_eq!(class6, Ipv6Class::LinkLocal);

    let icmp4 = [3u8, 4, 0, 0, 0, 0, 0x05, 0x78];
    let msg4 = ALLOC.assert_zero_allocs("parse_icmpv4", || parse_icmpv4(&icmp4));
    assert_eq!(
        msg4,
        Ok(IcmpMessage::DestUnreachFragNeeded { next_hop_mtu: 1400 })
    );

    let icmp6 = [2u8, 0, 0, 0, 0, 0, 0x05, 0x00];
    let msg6 = ALLOC.assert_zero_allocs("parse_icmpv6", || parse_icmpv6(&icmp6));
    assert_eq!(msg6, Ok(Icmpv6Message::PacketTooBig { mtu: 1280 }));

    let varint = [0x7Bu8, 0xBD];
    let decoded = ALLOC.assert_zero_allocs("decode_quic_varint", || {
        level_20_network_edge::transport::decode_quic_varint(&varint)
    });
    assert_eq!(decoded, Ok((15_293, 2)));

    let framing = ALLOC.assert_zero_allocs("validate_http1_framing", || {
        level_20_network_edge::http_edge::validate_http1_framing(&[("Content-Length", "128")])
    });
    assert_eq!(
        framing,
        Ok(level_20_network_edge::http_edge::Http1BodyFraming::ContentLength(128))
    );

    let rnd = [0x11u8; 32];
    let tls_ok = ALLOC.assert_zero_allocs("verify_tls13_downgrade_sentinel", || {
        level_20_network_edge::tls_pqc_tunnels::verify_tls13_downgrade_sentinel(
            level_20_network_edge::tls_pqc_tunnels::TlsVersion::Tls12,
            &rnd,
        )
    });
    assert!(tls_ok.is_ok());

    let mtu = ALLOC.assert_zero_allocs("calculate_tunnel_mtu", || {
        level_20_network_edge::tls_pqc_tunnels::calculate_tunnel_mtu(
            1500,
            level_20_network_edge::tls_pqc_tunnels::TunnelEncapsulation::WireGuardIpv4,
        )
    });
    assert_eq!(mtu.unwrap().inner_mtu, 1440);

    let proto_bytes = [0xACu8, 0x02];
    let varint_pb = ALLOC.assert_zero_allocs("decode_proto_varint", || {
        level_20_network_edge::rpc_mqtt::decode_proto_varint(&proto_bytes)
    });
    assert_eq!(varint_pb, Ok((300, 2)));

    let mqtt_ok = ALLOC.assert_zero_allocs("mqtt_topic_matches", || {
        level_20_network_edge::rpc_mqtt::mqtt_topic_matches("sensors/+/temp", "sensors/r1/temp")
    });
    assert_eq!(mqtt_ok, Ok(true));

    let backoff = ALLOC.assert_zero_allocs("compute_backoff_ms", || {
        level_20_network_edge::cloud_primitives::compute_backoff_ms(3, 100, 2_000, 17)
    });
    assert!(backoff >= 800);
}
