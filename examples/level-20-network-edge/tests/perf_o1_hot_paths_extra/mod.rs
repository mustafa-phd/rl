use level_20_network_edge::ip_link::Ipv4Cidr;
use level_20_network_edge::tls_pqc_tunnels::{TunnelRouteDecision, WarpEncapsulationPolicy};
use level_20_network_edge::zero_trust_security::{
    AuditSink, DomainCategory, GatewayAuditRecord, OutboundGateway,
};
use std::net::Ipv4Addr;
use std::time::Instant;

#[test]
fn outbound_gateway_o1_suffix_and_port_scaling_and_semantics() {
    struct LastReasonSink(&'static str);
    impl AuditSink for LastReasonSink {
        fn record(&mut self, entry: GatewayAuditRecord) {
            self.0 = entry.reason;
        }
    }

    let blocked: Vec<String> = (0..5_000)
        .map(|i| format!(".Bad-{i}.Example."))
        .chain(std::iter::once("...".to_string()))
        .collect();
    let ports: Vec<u16> = (10_000..14_000).chain([80, 443, 8443]).collect();
    let mut gw = OutboundGateway::new(blocked, ports, LastReasonSink(""));
    let src = Ipv4Addr::new(10, 0, 1, 7);

    // Exact match, deep subdomain with uppercase + trailing dot, and non-substring near-miss
    assert!(!gw.evaluate_egress(
        1,
        src,
        "bad-0.example",
        443,
        DomainCategory::CorporateAllowed
    ));
    assert_eq!(gw.audit_sink().0, "blocked_domain_suffix");
    assert!(!gw.evaluate_egress(
        2,
        src,
        "A.B.C.BAD-4999.EXAMPLE.",
        8443,
        DomainCategory::CorporateAllowed,
    ));
    assert_eq!(gw.audit_sink().0, "blocked_domain_suffix");
    assert!(gw.evaluate_egress(
        3,
        src,
        "evil-bad-0.example",
        443,
        DomainCategory::CorporateAllowed,
    ));
    assert_eq!(gw.audit_sink().0, "allowed_corporate_egress");
    assert!(!gw.evaluate_egress(4, src, "ok.example", 22, DomainCategory::CorporateAllowed));
    assert_eq!(gw.audit_sink().0, "disallowed_egress_port");
    assert!(!gw.evaluate_egress(5, src, "ok.example", 443, DomainCategory::MalwareC2));
    assert_eq!(gw.audit_sink().0, "blocked_domain_category");
    assert!(!gw.evaluate_egress(6, src, "bad..host", 443, DomainCategory::CorporateAllowed));
    assert_eq!(gw.audit_sink().0, "invalid_dns_name");

    let t0 = Instant::now();
    for i in 0..20_000u64 {
        let ok = gw.evaluate_egress(
            i,
            src,
            "api.svc.corp.example",
            13_999,
            DomainCategory::CorporateAllowed,
        );
        let blk = gw.evaluate_egress(
            i,
            src,
            "x.y.bad-2500.example",
            443,
            DomainCategory::CorporateAllowed,
        );
        assert!(ok && !blk);
    }
    let elapsed = t0.elapsed();
    eprintln!("OUTBOUND_GATEWAY_O1_TIMING: eval_40k_5k_suffixes_4k_ports={elapsed:?}");
    assert!(
        elapsed.as_secs() < 1,
        "OutboundGateway O(1) took too long: {elapsed:?}"
    );
}

#[test]
fn warp_encapsulation_policy_o1_cidr_scaling_and_edge_cases() {
    let pop = Ipv4Addr::new(162, 159, 192, 1);
    let all_v4 = Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 0).unwrap();
    let host_32 = Ipv4Cidr::new(Ipv4Addr::new(203, 0, 113, 9), 32).unwrap();

    // /0 edge case: matches everything except edge_pop_ip (no shift overflow)
    let catch_all = WarpEncapsulationPolicy::try_new(pop, false, vec![], vec![all_v4]).unwrap();
    assert_eq!(catch_all.decide(pop), TunnelRouteDecision::BypassDirect);
    assert_eq!(
        catch_all.decide(Ipv4Addr::new(1, 1, 1, 1)),
        TunnelRouteDecision::EncapsulateInTunnel
    );

    // /32 edge case: exact host match only
    let exact = WarpEncapsulationPolicy::try_new(pop, false, vec![], vec![host_32]).unwrap();
    assert_eq!(
        exact.decide(Ipv4Addr::new(203, 0, 113, 9)),
        TunnelRouteDecision::EncapsulateInTunnel
    );
    assert_eq!(
        exact.decide(Ipv4Addr::new(203, 0, 113, 10)),
        TunnelRouteDecision::BypassDirect
    );

    // 10,000 CIDR rules across /24 and /32 prefixes in both full-tunnel and split-tunnel modes
    let build_rules = || {
        let mut rules = Vec::with_capacity(10_000);
        for i in 0..8_000u32 {
            rules.push(
                Ipv4Cidr::new(Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xFF) as u8, 0), 24).unwrap(),
            );
        }
        for i in 0..2_000u32 {
            rules.push(
                Ipv4Cidr::new(Ipv4Addr::new(172, 16, (i >> 8) as u8, (i & 0xFF) as u8), 32)
                    .unwrap(),
            );
        }
        rules
    };
    let full = WarpEncapsulationPolicy::try_new(pop, true, build_rules(), vec![]).unwrap();
    let split = WarpEncapsulationPolicy::try_new(pop, false, vec![], build_rules()).unwrap();

    let hit_24 = Ipv4Addr::new(10, 31, 63, 42);
    let hit_32 = Ipv4Addr::new(172, 16, 7, 207);
    let miss = Ipv4Addr::new(93, 184, 216, 34);
    let t0 = Instant::now();
    for _ in 0..25_000 {
        assert_eq!(full.decide(pop), TunnelRouteDecision::BypassDirect);
        assert_eq!(full.decide(hit_24), TunnelRouteDecision::BypassDirect);
        assert_eq!(full.decide(miss), TunnelRouteDecision::EncapsulateInTunnel);
        assert_eq!(
            split.decide(hit_32),
            TunnelRouteDecision::EncapsulateInTunnel
        );
        assert_eq!(split.decide(miss), TunnelRouteDecision::BypassDirect);
    }
    let elapsed = t0.elapsed();
    eprintln!("WARP_POLICY_O1_TIMING: decide_125k_10k_cidrs={elapsed:?}");
    assert!(
        elapsed.as_secs() < 1,
        "WarpEncapsulationPolicy O(1) took too long: {elapsed:?}"
    );
}

#[test]
fn nat_o1_exhausted_tcp_with_expired_udp_rejects_without_scan_or_clock_advance() {
    use level_20_network_edge::ip_link::{
        FiveTuple, IpLinkError, NatMode, NatTable, TransportProto,
    };

    let public_ip = Ipv4Addr::new(198, 51, 100, 1);
    let port_start = 20_000u16;
    let port_end = 23_999u16; // 4,000 ports per protocol
    let pool_size = usize::from(port_end - port_start) + 1;
    let mut nat = NatTable::new(public_ip, NatMode::Pat, port_start, port_end, 60).unwrap();

    let make_flow = |idx: usize, proto: TransportProto| FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, (idx >> 8) as u8, (idx & 0xFF) as u8),
        src_port: 1024 + (idx % 60_000) as u16,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto,
    };

    // 1 UDP binding at t=1_000 (expires 1_060) + 4,000 live TCP bindings at t=1_020 (expire 1_080).
    let udp_flow = make_flow(0, TransportProto::Udp);
    let out_udp = nat.translate_outbound(udp_flow, 1_000).unwrap();
    for i in 0..pool_size {
        nat.translate_outbound(make_flow(i, TransportProto::Tcp), 1_020)
            .expect("fill tcp pool");
    }

    // At t=1_070, UDP is expired while TCP is exhausted and live -> 10k rejected TCP calls stay O(1).
    let t0 = Instant::now();
    for i in 0..10_000usize {
        assert_eq!(
            nat.translate_outbound(make_flow(pool_size + i, TransportProto::Tcp), 1_070),
            Err(IpLinkError::PortExhausted)
        );
    }
    let elapsed = t0.elapsed();
    eprintln!("NAT_O1_EXHAUSTED_TCP_EXPIRED_UDP_TIMING: rejected_10k_over_4k_tcp={elapsed:?}");
    assert!(
        elapsed.as_millis() < 500,
        "NatTable rejected TCP hot path took too long ({elapsed:?}), possible O(N) regression"
    );

    // Watermark must remain at 1_020 and UDP binding must still be live at t=1_050.
    let in_udp = FiveTuple {
        src_ip: udp_flow.dst_ip,
        src_port: udp_flow.dst_port,
        dst_ip: out_udp.src_ip,
        dst_port: out_udp.src_port,
        proto: TransportProto::Udp,
    };
    assert!(nat.translate_inbound(in_udp, 1_050).is_some());

    // At t=1_080 all 4,000 TCP ports expire and are reclaimed with zero port leaks.
    for i in 0..pool_size {
        let mapped = nat
            .translate_outbound(
                make_flow(pool_size + 20_000 + i, TransportProto::Tcp),
                1_080,
            )
            .expect("reclaim all 4k tcp ports");
        assert!((port_start..=port_end).contains(&mapped.src_port));
    }
}

#[test]
fn dhcp_o1_exhausted_ipv4_with_expired_ipv6_rejects_without_scan_or_clock_advance() {
    use level_20_network_edge::ip_link::{DhcpLeaseTable, DhcpMode, IpLinkError};
    use std::net::{IpAddr, Ipv6Addr};

    let v4_count = 4_000u32;
    let v6_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
    let mut pool = Vec::with_capacity(v4_count as usize + 1);
    for i in 0..v4_count {
        pool.push(IpAddr::V4(Ipv4Addr::from(0x6440_0001u32 + i)));
    }
    pool.push(v6_ip);

    let mut dhcp = DhcpLeaseTable::new(pool);
    // Allocate the single IPv6 lease at t=1_000 (expires 1_060) and all 4,000 IPv4 at t=1_020 (1_080).
    let v6_lease = dhcp
        .allocate("v6-holder", DhcpMode::Ipv6SarrStateful, 1_000, 60)
        .unwrap();
    assert_eq!(v6_lease.ip(), v6_ip);
    for i in 0..v4_count {
        dhcp.allocate(&format!("v4-{i}"), DhcpMode::Ipv4Dora, 1_020, 60)
            .expect("fill v4 pool");
    }

    // At t=1_050 both families are live and full -> DhcpPoolExhausted without advancing watermark.
    assert_eq!(
        dhcp.allocate("v4-overflow-live", DhcpMode::Ipv4Dora, 1_050, 60),
        Err(IpLinkError::DhcpPoolExhausted)
    );

    // At t=1_070 IPv6 is expired while IPv4 is exhausted -> 10k rejected IPv4 calls stay O(1)
    // and report DhcpAddressFamilyMismatch without advancing the clock watermark.
    let t0 = Instant::now();
    for _ in 0..10_000 {
        assert_eq!(
            dhcp.allocate("v4-overflow-expired-v6", DhcpMode::Ipv4Dora, 1_070, 60),
            Err(IpLinkError::DhcpAddressFamilyMismatch {
                ip: v6_ip,
                mode: DhcpMode::Ipv4Dora,
            })
        );
    }
    let elapsed = t0.elapsed();
    eprintln!("DHCP_O1_EXHAUSTED_V4_EXPIRED_V6_TIMING: rejected_10k_over_4k_v4={elapsed:?}");
    assert!(
        elapsed.as_millis() < 500,
        "DhcpLeaseTable rejected IPv4 hot path took too long ({elapsed:?}), possible O(N) regression"
    );

    // Watermark remained at 1_020, so v6-holder and v4-0 are still live at t=1_050.
    assert_eq!(
        dhcp.active_lease("v6-holder", 1_050).map(|l| l.ip()),
        Some(v6_ip)
    );
    assert!(dhcp.active_lease("v4-0", 1_050).is_some());

    // At t=1_080 expired IPv4 leases are reclaimed normally.
    let reclaimed = dhcp
        .allocate("v4-reclaimed", DhcpMode::Ipv4Dora, 1_080, 60)
        .expect("reclaim expired v4");
    assert!(reclaimed.ip().is_ipv4());
}

#[test]
fn l7_load_balancer_o1_hot_paths_and_incremental_ring_at_2k_backends() {
    use level_20_network_edge::http_edge::{BackendNode, L7LoadBalancer};

    const N: usize = 2_000;
    let ids: Vec<String> = (0..N).map(|i| format!("edge-{i:04}")).collect();
    let backends: Vec<BackendNode> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| BackendNode::healthy_with_inflight(id.as_str(), (i % 17) as u32))
        .collect();
    let mut lb = L7LoadBalancer::new(backends, 2, 16);

    let t_p2c = Instant::now();
    for seed in 0..20_000u64 {
        assert!(
            !lb.select_p2c(seed)
                .expect("healthy backend")
                .id()
                .is_empty()
        );
    }
    let p2c_elapsed = t_p2c.elapsed();

    let t_mut = Instant::now();
    for i in 0..20_000usize {
        let id = &ids[i % N];
        assert!(lb.increment_inflight(id) && lb.decrement_inflight(id));
    }
    let mut_elapsed = t_mut.elapsed();

    let t_ring = Instant::now();
    for i in 0..200usize {
        let id = &ids[i * 10];
        assert!(lb.start_drain(id) && lb.start_drain(id));
        lb.mark_healthy(id);
        lb.mark_healthy(id);
    }
    let ring_elapsed = t_ring.elapsed();

    assert!(lb.start_drain(&ids[N - 1]) && !lb.set_inflight("missing-node", 5));
    assert!(!lb.record_failure(&ids[0]) && lb.record_failure(&ids[0]));
    lb.mark_healthy(&ids[N - 1]);
    lb.mark_healthy(&ids[0]);
    assert!(lb.select_consistent("session:hot-key").is_ok());

    eprintln!(
        "L7_LB_2K_TIMING: p2c_20k={p2c_elapsed:?} inflight_40k={mut_elapsed:?} drain_heal_200={ring_elapsed:?}"
    );
    assert!(p2c_elapsed.as_secs() < 1);
    assert!(mut_elapsed.as_secs() < 1);
    assert!(ring_elapsed.as_secs() < 1);
}
