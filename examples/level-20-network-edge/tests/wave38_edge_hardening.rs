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

#[test]
fn edge_cache_evicts_fresh_and_swr_entries_on_uncacheable_responses() {
    let uncacheable_headers = [
        "no-store",
        "private, max-age=60",
        "no-cache, max-age=60",
        "public",
    ];
    for header in uncacheable_headers {
        let mut cache = EdgeCache::new();
        let cacheable = CacheDirectives::parse("public, max-age=10, stale-while-revalidate=20");
        assert!(cache.store("doc".into(), b"v1".to_vec(), cacheable, 100));
        assert!(matches!(
            cache.lookup("doc", 105),
            CacheDecision::HitFresh(_)
        ));

        // Fresh entry must be evicted immediately on an uncacheable response.
        assert!(!cache.store(
            "doc".into(),
            b"secret".to_vec(),
            CacheDirectives::parse(header),
            106,
        ));
        assert_eq!(cache.lookup("doc", 106), CacheDecision::MissFetchOrigin);

        // Re-populate and enter SWR window (210..=230), then store uncacheable response.
        assert!(cache.store("doc".into(), b"v2".to_vec(), cacheable, 200));
        assert!(matches!(
            cache.lookup("doc", 215),
            CacheDecision::HitStaleWhileRevalidate(_)
        ));
        assert!(!cache.store(
            "doc".into(),
            b"secret-2".to_vec(),
            CacheDirectives::parse(header),
            216,
        ));
        assert_eq!(cache.lookup("doc", 216), CacheDecision::MissFetchOrigin);
    }
}

#[test]
fn waf_single_pass_and_roa_table_match_reference_behavior() {
    use level_20_network_edge::routing_dns_edge::{
        RoaRecord, RoaTable, RpkiState, select_best_bgp_path_with_table, validate_rpki_roa,
    };
    use level_20_network_edge::zero_trust_security::inspect_waf_request;

    // Clean input produces Allow with no matches.
    let clean = inspect_waf_request("/api/v1/health?ok=true", 5, 4_096).unwrap();
    assert!(!clean.blocked);
    assert!(clean.matched_rules.is_empty());

    // Every canonical WAF signature (all 10 patterns) is detected in a single pass.
    let malicious_cases = [
        ("..", "PATH_TRAVERSAL"),
        ("/a/b/..", "PATH_TRAVERSAL"),
        ("/files/../../etc/passwd", "PATH_TRAVERSAL"),
        ("/search?q=union%20select%201", "SQLI_SIGNATURE"),
        ("/login?u=' or 1=1--", "SQLI_SIGNATURE"),
        ("/login?u=' or '1'='1", "SQLI_SIGNATURE"),
        ("/q?; drop table users", "SQLI_SIGNATURE"),
        ("/x?p=<script>alert(1)</script>", "XSS_SIGNATURE"),
        ("/x?u=javascript:alert(1)", "XSS_SIGNATURE"),
        ("/x?e=onerror=1", "XSS_SIGNATURE"),
    ];
    for (input, expected_rule) in malicious_cases {
        let verdict = inspect_waf_request(input, 5, 4_096).unwrap();
        assert!(verdict.blocked, "input={input}");
        assert!(
            verdict.matched_rules.contains(&expected_rule),
            "input={input} matched={:?}",
            verdict.matched_rules
        );
    }

    // RoaTable::validate and select_best_bgp_path_with_table match validate_rpki_roa / select_best_bgp_path.
    let p24 = Ipv4Cidr::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap();
    let p25 = Ipv4Cidr::new(Ipv4Addr::new(198, 51, 100, 128), 25).unwrap();
    let p16 = Ipv4Cidr::new(Ipv4Addr::new(203, 0, 0, 0), 16).unwrap();
    let roas = vec![
        RoaRecord {
            prefix: p24,
            max_length: 24,
            origin_asn: 64512,
        },
        RoaRecord {
            prefix: p16,
            max_length: 24,
            origin_asn: 64520,
        },
    ];
    let table = RoaTable::from_records(&roas);
    for (pfx, asn) in [(p24, 64512), (p24, 64599), (p25, 64512), (p16, 64520)] {
        assert_eq!(
            table.validate(pfx, asn),
            validate_rpki_roa(pfx, asn, &roas),
            "mismatch for {pfx:?} asn={asn}"
        );
    }
    assert_eq!(table.validate(p24, 64512), RpkiState::Valid);
    assert_eq!(table.validate(p24, 64599), RpkiState::Invalid);

    let routes = [
        BgpRoute {
            prefix: p24,
            local_pref: 200,
            as_path: vec![65001, 64599],
            origin: BgpOrigin::Igp,
            med: 1,
            peer_id: 1,
        },
        BgpRoute {
            prefix: p24,
            local_pref: 100,
            as_path: vec![65002, 64512],
            origin: BgpOrigin::Igp,
            med: 5,
            peer_id: 2,
        },
    ];
    assert_eq!(
        select_best_bgp_path_with_table(64500, &routes, &table),
        select_best_bgp_path(64500, &routes, &roas)
    );
}

#[test]
fn multipart_upload_guard_drop_and_abort_never_exhaust_capacity() {
    use level_20_network_edge::cloud_primitives::S3BucketStore;
    use std::num::NonZeroU16;

    let mut s3 = S3BucketStore::new("edge-bucket", true);
    let part1 = NonZeroU16::new(1).unwrap();

    // 200 sequential failed/dropped uploads (> DEFAULT_S3_MAX_MULTIPART == 128)
    // must never trigger BucketCapacityExceeded.
    for i in 0..200u32 {
        let mut guard = s3
            .begin_multipart(&format!("objects/file-{i}.bin"))
            .expect("drop must free previous multipart slot");
        guard.upload_part(part1, b"chunk".to_vec()).unwrap();
        // Drop guard without calling complete() or abort() -> simulates early `?` return.
    }
    assert_eq!(s3.multipart_count(), 0);
    assert_eq!(s3.object_count(), 0);

    // Explicit abort() also frees the slot deterministically.
    let mut guard = s3.begin_multipart("objects/aborted.bin").unwrap();
    guard.upload_part(part1, b"partial".to_vec()).unwrap();
    guard.abort();
    assert_eq!(s3.multipart_count(), 0);
}
