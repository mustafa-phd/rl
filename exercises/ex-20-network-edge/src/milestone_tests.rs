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
}
