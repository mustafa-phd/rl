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
