#![forbid(unsafe_code)]

use core::net::Ipv4Addr;
use ex_20_network_edge::ip_link::{
    PrefixLenV4, ipv4_prefix_contains, is_rfc6598_cgnat, parse_icmp_frag_needed_mtu,
    parse_icmpv6_packet_too_big_mtu,
};
use ex_20_network_edge::routing_dns_edge::{CacheAction, evaluate_cdn_cache_action};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_20_network_edge_allocation_budgets() {
    let is_cgnat = ALLOC.assert_zero_allocs("is_rfc6598_cgnat", || {
        is_rfc6598_cgnat(Ipv4Addr::new(100, 64, 1, 1))
    });
    assert!(is_cgnat);

    let p24 = PrefixLenV4::new(24).expect("/24 valid");
    let matched = ALLOC.assert_zero_allocs("ipv4_prefix_contains", || {
        ipv4_prefix_contains(
            Ipv4Addr::new(192, 0, 2, 0),
            p24,
            Ipv4Addr::new(192, 0, 2, 5),
        )
    });
    assert!(matched);

    let icmp4 = [3u8, 4, 0, 0, 0, 0, 0x05, 0x78];
    let mtu4 = ALLOC.assert_zero_allocs("parse_icmp_frag_needed_mtu", || {
        parse_icmp_frag_needed_mtu(&icmp4)
    });
    assert_eq!(mtu4, Ok(1400));

    let icmp6 = [2u8, 0, 0, 0, 0, 0, 0x05, 0x00];
    let mtu6 = ALLOC.assert_zero_allocs("parse_icmpv6_packet_too_big_mtu", || {
        parse_icmpv6_packet_too_big_mtu(&icmp6)
    });
    assert_eq!(mtu6, Ok(1280));

    let action = ALLOC.assert_zero_allocs("evaluate_cdn_cache_action", || {
        evaluate_cdn_cache_action(30, 60, 120, false)
    });
    assert_eq!(action, CacheAction::ServeFresh);

    let varint = ALLOC.assert_zero_allocs("decode_quic_varint", || {
        ex_20_network_edge::transport::decode_quic_varint(&[0x7B, 0xBD])
    });
    assert_eq!(varint, Ok((15_293, 2)));

    let framing = ALLOC.assert_zero_allocs("validate_http1_framing", || {
        ex_20_network_edge::http_edge::validate_http1_framing(&[("Content-Length", "64")])
    });
    assert_eq!(
        framing,
        Ok(ex_20_network_edge::http_edge::Http1Framing::ContentLength(
            64
        ))
    );

    let inner_mtu = ALLOC.assert_zero_allocs("compute_tunnel_inner_mtu", || {
        ex_20_network_edge::tls_pqc_tunnels::compute_tunnel_inner_mtu(
            1500,
            ex_20_network_edge::tls_pqc_tunnels::TunnelKind::WireGuard,
        )
    });
    assert_eq!(inner_mtu, Ok(1440));
}
