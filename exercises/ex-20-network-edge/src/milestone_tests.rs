use super::*;
use crate::routing_dns_edge::RpkiStatus;

#[test]
fn edge_ingress_combines_dns_bgp_pmtud_and_cdn() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    ast.assert_non_exhaustive("src/milestone.rs", &["EdgeGatewayError"])
        .expect("حارس #[non_exhaustive] على EdgeGatewayError");

    let local = Asn::new(65_100).expect("non-zero ASN");
    let routes = vec![
        BgpCandidate {
            local_pref: 300,
            as_path: vec![64_500],
            med: 10,
            rpki: RpkiStatus::Invalid,
            next_hop_id: 1,
        },
        BgpCandidate {
            local_pref: 150,
            as_path: vec![64_501],
            med: 20,
            rpki: RpkiStatus::Valid,
            next_hop_id: 2,
        },
    ];
    let dns_pkt = [3, b'c', b'd', b'n', 4, b'e', b'd', b'g', b'e', 0];
    let icmp_mtu = [3u8, 4, 0, 0, 0, 0, 0x05, 0x78]; // MTU 1400

    let decision = evaluate_edge_ingress(
        local,
        &routes,
        &dns_pkt,
        0,
        Some(&icmp_mtu),
        1500,
        45,
        60,
        120,
        false,
    )
    .expect("valid edge ingress decision");

    assert_eq!(decision.hostname, "cdn.edge");
    assert_eq!(decision.selected_route_idx, 1);
    assert_eq!(decision.effective_mtu, 1400);
    assert_eq!(decision.cache_action, CacheAction::ServeFresh);

    // None PMTUD preserves default_mtu without error
    let no_pmtud =
        evaluate_edge_ingress(local, &routes, &dns_pkt, 0, None, 1500, 70, 60, 120, false)
            .expect("None PMTUD must keep default_mtu");
    assert_eq!(no_pmtud.effective_mtu, 1500);
    assert_eq!(no_pmtud.cache_action, CacheAction::ServeStaleAndRevalidate);

    // Larger ICMP MTU (1600) must clamp down to default_mtu (1500)
    let icmp_larger = [3u8, 4, 0, 0, 0, 0, 0x06, 0x40]; // MTU 1600
    let clamped = evaluate_edge_ingress(
        local,
        &routes,
        &dns_pkt,
        0,
        Some(&icmp_larger),
        1500,
        10,
        60,
        120,
        true,
    )
    .expect("larger PMTUD must clamp to default_mtu");
    assert_eq!(clamped.effective_mtu, 1500);
    assert_eq!(clamped.cache_action, CacheAction::BypassPrivate);
    // Non-zero dns_offset (offset 5 -> "rust.org" via 1 pointer jump to offset 0)
    let offset_pkt = [
        3, b'o', b'r', b'g', 0, 4, b'r', b'u', b's', b't', 0xC0, 0x00,
    ];
    let at_offset = evaluate_edge_ingress(
        local,
        &routes,
        &offset_pkt,
        5,
        None,
        1500,
        10,
        60,
        120,
        false,
    )
    .expect("non-zero dns_offset must be respected");
    assert_eq!(at_offset.hostname, "rust.org");

    // 4-hop compression chain succeeds at max_jumps = 4; 5-hop chain must fail
    // 0: [3,'c','o','m',0] (len 5)
    // 5: [1,'d', 0xC0, 0]  (len 4, jump 4)
    // 9: [1,'c', 0xC0, 5]  (len 4, jump 3)
    // 13: [1,'b', 0xC0, 9] (len 4, jump 2)
    // 17: [1,'a', 0xC0, 13] (len 4, jump 1 -> 4 total jumps)
    // 21: [1,'x', 0xC0, 17] (5 total jumps -> exceeds max_jumps = 4)
    let chain_pkt = [
        3, b'c', b'o', b'm', 0, 1, b'd', 0xC0, 0, 1, b'c', 0xC0, 5, 1, b'b', 0xC0, 9, 1, b'a',
        0xC0, 13, 1, b'x', 0xC0, 17,
    ];
    let four_hops = evaluate_edge_ingress(
        local, &routes, &chain_pkt, 17, None, 1500, 10, 60, 120, false,
    )
    .expect("4-hop chain must succeed with max_jumps = 4");
    assert_eq!(four_hops.hostname, "a.b.c.d.com");
    let five_hops = evaluate_edge_ingress(
        local, &routes, &chain_pkt, 21, None, 1500, 10, 60, 120, false,
    )
    .expect_err("5-hop chain must fail with CompressionLoop");
    assert_eq!(
        five_hops,
        EdgeGatewayError::Protocol(EdgeProtocolError::CompressionLoop)
    );
}

#[test]
fn edge_ingress_rejects_compression_loop_and_invalid_only_routes() {
    let local = Asn::new(65_100).expect("non-zero ASN");
    let loop_pkt = [0xC0, 0x00];
    let err = evaluate_edge_ingress(local, &[], &loop_pkt, 0, None, 1500, 0, 60, 60, false)
        .expect_err("DNS loop must fail");
    assert_eq!(
        err,
        EdgeGatewayError::Protocol(EdgeProtocolError::CompressionLoop)
    );

    let dns_pkt = [3, b'c', b'd', b'n', 4, b'e', b'd', b'g', b'e', 0];
    let invalid_only = vec![
        BgpCandidate {
            local_pref: 300,
            as_path: vec![64_500],
            med: 10,
            rpki: RpkiStatus::Invalid,
            next_hop_id: 1,
        },
        BgpCandidate {
            local_pref: 200,
            as_path: vec![64_501, 65_100],
            med: 5,
            rpki: RpkiStatus::Valid,
            next_hop_id: 2,
        },
    ];
    let no_route = evaluate_edge_ingress(
        local,
        &invalid_only,
        &dns_pkt,
        0,
        None,
        1500,
        0,
        60,
        60,
        false,
    )
    .expect_err("invalid and looped routes must yield NoValidRoute");
    assert_eq!(no_route, EdgeGatewayError::NoValidRoute);

    let empty_routes = evaluate_edge_ingress(local, &[], &dns_pkt, 0, None, 1500, 0, 60, 60, false)
        .expect_err("empty route slice must yield NoValidRoute");
    assert_eq!(empty_routes, EdgeGatewayError::NoValidRoute);

    // BGP route selection runs before PMTUD: invalid routes + broken ICMP must yield NoValidRoute
    let trunc_icmp = [3u8, 4, 0];
    let bgp_before_pmtud = evaluate_edge_ingress(
        local,
        &invalid_only,
        &dns_pkt,
        0,
        Some(&trunc_icmp),
        1500,
        0,
        60,
        60,
        false,
    )
    .expect_err("BGP NoValidRoute must take precedence over PMTUD error");
    assert_eq!(bgp_before_pmtud, EdgeGatewayError::NoValidRoute);

    let valid_routes = vec![BgpCandidate {
        local_pref: 150,
        as_path: vec![64_501],
        med: 20,
        rpki: RpkiStatus::Valid,
        next_hop_id: 2,
    }];
    let link_trunc = evaluate_edge_ingress(
        local,
        &valid_routes,
        &dns_pkt,
        0,
        Some(&trunc_icmp),
        1500,
        0,
        60,
        60,
        false,
    )
    .expect_err("truncated ICMP packet must fail with Link(TruncatedPacket)");
    assert_eq!(
        link_trunc,
        EdgeGatewayError::Link(IpLinkError::TruncatedPacket)
    );

    let bad_mtu_icmp = [3u8, 4, 0, 0, 0, 0, 0x00, 0x30]; // MTU = 48 < 68
    let link_mtu = evaluate_edge_ingress(
        local,
        &valid_routes,
        &dns_pkt,
        0,
        Some(&bad_mtu_icmp),
        1500,
        0,
        60,
        60,
        false,
    )
    .expect_err("sub-68 ICMP MTU must fail with Link(InvalidMtu(48))");
    assert_eq!(
        link_mtu,
        EdgeGatewayError::Link(IpLinkError::InvalidMtu(48))
    );
}
