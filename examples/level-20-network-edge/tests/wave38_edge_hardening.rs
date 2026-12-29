#![forbid(unsafe_code)]

use level_20_network_edge::http_edge::{BackendNode, HttpEdgeError, L7LoadBalancer};
use level_20_network_edge::ip_link::{FiveTuple, Ipv4Cidr, MacAddr, NeighborCache, TransportProto};
use level_20_network_edge::routing_dns_edge::{
    BgpOrigin, BgpRoute, CacheDecision, CacheDirectives, EdgeCache, RoutingEdgeError,
    select_best_bgp_path,
};
use level_20_network_edge::rpc_mqtt::extract_tag_inner;
use level_20_network_edge::zero_trust_security::{
    FirewallAction, FirewallRule, PacketMeta, StatefulFirewall, TrafficDirection,
};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn edge_stores_reject_clock_rollback_and_protocol_edge_cases() {
    // 1) EdgeCache rejects expired entry after backward clock step
    let mut cache = EdgeCache::new();
    let dirs = CacheDirectives::parse("public, max-age=10");
    assert!(cache.store("k".into(), b"v1".to_vec(), dirs, 100));
    assert_eq!(cache.lookup("k", 120), CacheDecision::MissFetchOrigin);
    assert_eq!(cache.lookup("k", 105), CacheDecision::CoalescedInFlight);

    // 2) StatefulFirewall rejects expired flow after backward clock step
    let cidr = Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap();
    let mut fw = StatefulFirewall::new(
        vec![FirewallRule {
            direction: TrafficDirection::Egress,
            proto: TransportProto::Udp,
            dst_cidr: cidr,
            dst_port: 53,
            action: FirewallAction::Allow,
        }],
        10,
    );
    let out = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 0, 5),
        src_port: 40_000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 53,
        proto: TransportProto::Udp,
    };
    let rev = FiveTuple {
        src_ip: out.dst_ip,
        src_port: out.dst_port,
        dst_ip: out.src_ip,
        dst_port: out.src_port,
        proto: TransportProto::Udp,
    };
    let mk_pkt = |direction, tuple| PacketMeta {
        direction,
        tuple,
        tcp_syn: false,
        tcp_ack: false,
        tcp_fin_or_rst: false,
    };
    assert_eq!(
        fw.evaluate(mk_pkt(TrafficDirection::Egress, out), 100),
        FirewallAction::Allow
    );
    assert_eq!(
        fw.evaluate(mk_pkt(TrafficDirection::Ingress, rev), 120),
        FirewallAction::Deny
    );
    assert_eq!(
        fw.evaluate(mk_pkt(TrafficDirection::Ingress, rev), 105),
        FirewallAction::Deny
    );

    // 3) NeighborCache rejects expired entry after backward clock step
    let mut nbr = NeighborCache::new();
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let mac = MacAddr::new_unicast([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]).unwrap();
    nbr.upsert_dynamic(ip, mac, 100, 10).unwrap();
    assert_eq!(nbr.lookup(ip, 120), None);
    assert_eq!(nbr.lookup(ip, 105), None);

    // 4) L7LoadBalancer: try_new fails on duplicate IDs; new deduplicates and drains/ejects cleanly
    assert_eq!(
        L7LoadBalancer::try_new(
            vec![BackendNode::healthy("app-1"), BackendNode::healthy("app-1")],
            2,
            16,
        )
        .unwrap_err(),
        HttpEdgeError::DuplicateBackendId { backend_index: 1 }
    );
    let mut lb_drain = L7LoadBalancer::new(
        vec![BackendNode::healthy("app-1"), BackendNode::healthy("app-1")],
        2,
        16,
    );
    assert!(lb_drain.start_drain("app-1"));
    assert_eq!(
        lb_drain.select_consistent("k"),
        Err(HttpEdgeError::NoHealthyBackend)
    );
    assert_eq!(lb_drain.select_p2c(7), Err(HttpEdgeError::NoHealthyBackend));

    let mut lb_eject = L7LoadBalancer::new(
        vec![BackendNode::healthy("app-1"), BackendNode::healthy("app-1")],
        1,
        16,
    );
    assert!(lb_eject.record_failure("app-1"));
    assert_eq!(
        lb_eject.select_consistent("k"),
        Err(HttpEdgeError::NoHealthyBackend)
    );
    assert_eq!(lb_eject.select_p2c(7), Err(HttpEdgeError::NoHealthyBackend));

    // 5) BGP rejects transit AS 0 (RFC 7607 §3)
    let transit_zero = [BgpRoute {
        prefix: cidr,
        local_pref: 100,
        as_path: vec![65001, 0, 64512],
        origin: BgpOrigin::Igp,
        med: 10,
        peer_id: 1,
    }];
    assert_eq!(
        select_best_bgp_path(64500, &transit_zero, &[]),
        Err(RoutingEdgeError::NoEligibleBgpPath)
    );

    // 6) xmlrpc::extract_tag_inner rejects interior <! markers
    assert_eq!(
        extract_tag_inner("<methodName>edge.ping<!--x--></methodName>", "methodName"),
        None
    );
    assert_eq!(
        extract_tag_inner(
            "<string><!ENTITY xxe SYSTEM \"file:///etc/passwd\"></string>",
            "string"
        ),
        None
    );
}
