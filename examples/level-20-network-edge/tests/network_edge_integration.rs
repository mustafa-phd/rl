#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::ip_link::{
    DhcpLeaseTable, DhcpMode, FiveTuple, IcmpMessage, Icmpv6Message, IpLinkError, Ipv4Cidr,
    Ipv4Class, Ipv6Cidr, Ipv6Class, MacAddr, NatMode, NatTable, NeighborCache, NeighborState,
    TransportProto, classify_ipv4, classify_ipv6, parse_icmpv4, parse_icmpv6,
};
use level_20_network_edge::routing_dns_edge::{
    AnycastPop, BgpOrigin, BgpRoute, CacheDecision, CacheDirectives, DnssecSigningKey, EdgeCache,
    RoaRecord, RoutingEdgeError, RpkiState, compute_ds_digest, decode_dns_qname,
    select_anycast_pop, select_best_bgp_path, validate_rpki_roa, verify_dnssec_chain,
};
use level_20_network_edge::routing_dns_edge::{
    ChildVerifyingKey, DnssecChainVerifyInput, DnssecValidityWindow, ParentDsDigest,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[test]
fn cidr_matching_and_ip_classification_cover_rfc6598_and_ipv6_scopes() {
    let cgnat = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 9, 5), 10).expect("valid /10");
    assert_eq!(cgnat.network(), Ipv4Addr::new(100, 64, 0, 0));
    assert!(cgnat.contains(Ipv4Addr::new(100, 127, 255, 254)));
    assert!(!cgnat.contains(Ipv4Addr::new(100, 128, 0, 1)));
    assert_eq!(
        classify_ipv4(Ipv4Addr::new(100, 64, 1, 10)),
        Ipv4Class::CgnatRfc6598
    );
    assert_eq!(
        classify_ipv4(Ipv4Addr::new(10, 0, 0, 1)),
        Ipv4Class::PrivateRfc1918
    );
    assert_eq!(
        classify_ipv4(Ipv4Addr::new(1, 1, 1, 1)),
        Ipv4Class::GlobalUnicast
    );
    assert!(Ipv4Cidr::new(Ipv4Addr::LOCALHOST, 33).is_err());

    let ula = Ipv6Cidr::new("fd12:3456:789a::1".parse().unwrap(), 48).expect("valid /48");
    assert!(ula.contains("fd12:3456:789a:ffff::2".parse().unwrap()));
    assert!(!ula.contains("fd12:3456:789b::1".parse().unwrap()));
    assert_eq!(
        classify_ipv6("fe80::1".parse::<Ipv6Addr>().unwrap()),
        Ipv6Class::LinkLocal
    );
    assert_eq!(
        classify_ipv6("::ffff:192.0.2.1".parse::<Ipv6Addr>().unwrap()),
        Ipv6Class::Ipv4Mapped
    );
    assert_eq!(
        classify_ipv6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        Ipv6Class::Documentation
    );
}

#[test]
fn neighbor_cache_enforces_ttl_and_rejects_pinned_mac_spoofing() {
    let mut cache = NeighborCache::new();
    let gw_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let real_mac = MacAddr::new_unicast([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]).unwrap();
    let fake_mac = MacAddr::new_unicast([0x02, 0x00, 0x00, 0x00, 0x00, 0x99]).unwrap();
    assert!(MacAddr::new_unicast([0xFF; 6]).is_err());
    assert!(MacAddr::new_unicast([0x00; 6]).is_err());

    cache.pin_static(gw_ip, real_mac).unwrap();
    assert_eq!(
        cache.upsert_dynamic(gw_ip, fake_mac, 10, 60),
        Err(IpLinkError::SpoofedNeighbor { ip: gw_ip })
    );
    let host_ip = IpAddr::V6("fe80::2".parse().unwrap());
    cache.upsert_dynamic(host_ip, fake_mac, 100, 30).unwrap();
    assert_eq!(
        cache.lookup(host_ip, 129),
        Some((fake_mac, NeighborState::Reachable))
    );
    assert_eq!(cache.lookup(host_ip, 130), None);
    assert_eq!(cache.prune_expired(130), 1);
    assert_eq!(
        cache.lookup(gw_ip, 9999),
        Some((real_mac, NeighborState::StaticPinned))
    );
}

#[test]
fn icmp_and_icmpv6_parsers_extract_pmtud_and_ndp() {
    let frag_needed = [3u8, 4, 0, 0, 0, 0, 0x05, 0xDC];
    assert_eq!(
        parse_icmpv4(&frag_needed),
        Ok(IcmpMessage::DestUnreachFragNeeded { next_hop_mtu: 1500 })
    );
    assert!(matches!(
        parse_icmpv4(&[8, 0, 0]),
        Err(IpLinkError::TruncatedIcmp { .. })
    ));

    let ptb = [2u8, 0, 0, 0, 0, 0, 0x05, 0x00];
    assert_eq!(
        parse_icmpv6(&ptb),
        Ok(Icmpv6Message::PacketTooBig { mtu: 1280 })
    );
    let na = [136u8, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(parse_icmpv6(&na), Ok(Icmpv6Message::NeighborAdvertisement));
}

#[test]
fn dhcp_lease_table_and_cgnat_translation_handle_exhaustion_and_eim() {
    let mut dhcp = DhcpLeaseTable::new(vec![
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 11)),
    ]);
    let l1 = dhcp.allocate("sub-a", DhcpMode::Ipv4Dora, 0, 60).unwrap();
    let l2 = dhcp.allocate("sub-b", DhcpMode::Ipv4Dora, 0, 60).unwrap();
    assert_ne!(l1.ip(), l2.ip());
    assert_eq!(
        dhcp.allocate("sub-c", DhcpMode::Ipv4Dora, 10, 60),
        Err(IpLinkError::DhcpPoolExhausted)
    );
    assert!(dhcp.release(l1));
    assert!(dhcp.allocate("sub-c", DhcpMode::Ipv4Dora, 10, 60).is_ok());

    let mut cgnat = NatTable::new(
        Ipv4Addr::new(198, 51, 100, 1),
        NatMode::CgnatRfc6598,
        40_000,
        40_001,
        120,
    )
    .unwrap();
    let bad = FiveTuple {
        src_ip: Ipv4Addr::new(192, 168, 1, 5),
        src_port: 5000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto: TransportProto::Tcp,
    };
    assert!(matches!(
        cgnat.translate_outbound(bad, 1),
        Err(IpLinkError::DisallowedCgnatSource { .. })
    ));

    let f1 = FiveTuple {
        src_ip: Ipv4Addr::new(100, 64, 0, 10),
        src_port: 5000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto: TransportProto::Tcp,
    };
    let out1 = cgnat.translate_outbound(f1, 1).unwrap();
    let f1_other_dst = FiveTuple {
        dst_ip: Ipv4Addr::new(1, 1, 1, 1),
        ..f1
    };
    let out1_eim = cgnat.translate_outbound(f1_other_dst, 2).unwrap();
    assert_eq!(out1.src_port, out1_eim.src_port);

    let reply = FiveTuple {
        src_ip: f1.dst_ip,
        src_port: f1.dst_port,
        dst_ip: out1.src_ip,
        dst_port: out1.src_port,
        proto: TransportProto::Tcp,
    };
    let inbound = cgnat.translate_inbound(reply, 3).expect("active mapping");
    assert_eq!(inbound.dst_ip, f1.src_ip);
    assert_eq!(inbound.dst_port, f1.src_port);

    let f2 = FiveTuple {
        src_port: 5001,
        ..f1
    };
    let _ = cgnat.translate_outbound(f2, 4).unwrap();
    let f3 = FiveTuple {
        src_port: 5002,
        ..f1
    };
    assert_eq!(
        cgnat.translate_outbound(f3, 5),
        Err(IpLinkError::PortExhausted)
    );
}

#[test]
fn bgp_decision_rejects_loops_and_rpki_invalid_and_anycast_is_consistent() {
    let prefix = Ipv4Cidr::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap();
    let roas = [RoaRecord {
        prefix,
        max_length: 24,
        origin_asn: 64512,
    }];
    assert_eq!(validate_rpki_roa(prefix, 64512, &roas), RpkiState::Valid);
    assert_eq!(validate_rpki_roa(prefix, 64599, &roas), RpkiState::Invalid);

    let routes = [
        BgpRoute {
            prefix,
            local_pref: 300,
            as_path: vec![65001, 64500, 64512], // loop: contains local_asn 64500
            origin: BgpOrigin::Igp,
            med: 10,
            peer_id: 1,
        },
        BgpRoute {
            prefix,
            local_pref: 250,
            as_path: vec![65002, 64599], // RPKI Invalid hijack
            origin: BgpOrigin::Igp,
            med: 5,
            peer_id: 2,
        },
        BgpRoute {
            prefix,
            local_pref: 150,
            as_path: vec![65003, 64512], // Valid
            origin: BgpOrigin::Igp,
            med: 20,
            peer_id: 3,
        },
    ];
    let best = select_best_bgp_path(64500, &routes, &roas).expect("valid route");
    assert_eq!(best.peer_id, 3);

    let pops = vec![
        AnycastPop {
            id: "fra-01".into(),
            healthy: true,
            weight: 100,
        },
        AnycastPop {
            id: "ams-01".into(),
            healthy: false,
            weight: 100,
        },
        AnycastPop {
            id: "lhr-01".into(),
            healthy: true,
            weight: 100,
        },
    ];
    let first = select_anycast_pop(0xDEAD_BEEF, &pops).unwrap();
    assert_ne!(first, "ams-01");
    assert_eq!(select_anycast_pop(0xDEAD_BEEF, &pops).unwrap(), first);
}

#[test]
fn dns_qname_guards_compression_loops_and_dnssec_and_cdn_work() {
    // Valid compressed name: offset 0 = "example.com.", offset 13 = "www" + ptr(0)
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    let second_off = pkt.len();
    pkt.extend_from_slice(&[3, b'w', b'w', b'w', 0xC0, 0x00]);
    let (name, next) = decode_dns_qname(&pkt, second_off).unwrap();
    assert_eq!(name, "www.example.com");
    assert_eq!(next, pkt.len());

    // Self-referential pointer loop at offset 0 -> 0xC0 0x00
    let loop_pkt = [0xC0, 0x00];
    assert_eq!(
        decode_dns_qname(&loop_pkt, 0),
        Err(RoutingEdgeError::DnsCompressionLoop { offset: 0 })
    );

    // DNSSEC cryptographic DS + Ed25519 RRSIG verification
    let sk = DnssecSigningKey::from_seed([0x24u8; 32]);
    let vk_bytes = sk.verifying_key_bytes();
    let ds = compute_ds_digest("example.com", &vk_bytes);
    let rdata = [93, 184, 216, 34];
    let sig = sk.sign_rrset("example.com", 1, 1000, 2000, &rdata);
    assert!(
        verify_dnssec_chain(DnssecChainVerifyInput {
            zone_name: "example.com",
            parent_ds_digest: ParentDsDigest::new(ds),
            child_verifying_key: ChildVerifyingKey::new(vk_bytes),
            rrtype: 1,
            validity: DnssecValidityWindow {
                inception: 1000,
                expiration: 2000
            },
            now_secs: 1500,
            canonical_rdata: &rdata,
            rrsig_ed25519: &sig
        })
        .is_ok()
    );
    let mut bad_sig = sig;
    bad_sig[0] ^= 0xFF;
    assert_eq!(
        verify_dnssec_chain(DnssecChainVerifyInput {
            zone_name: "example.com",
            parent_ds_digest: ParentDsDigest::new(ds),
            child_verifying_key: ChildVerifyingKey::new(vk_bytes),
            rrtype: 1,
            validity: DnssecValidityWindow {
                inception: 1000,
                expiration: 2000
            },
            now_secs: 1500,
            canonical_rdata: &rdata,
            rrsig_ed25519: &bad_sig
        }),
        Err(RoutingEdgeError::DnssecSignatureInvalid)
    );
    assert_eq!(
        verify_dnssec_chain(DnssecChainVerifyInput {
            zone_name: "example.com",
            parent_ds_digest: ParentDsDigest::new(ds),
            child_verifying_key: ChildVerifyingKey::new(vk_bytes),
            rrtype: 1,
            validity: DnssecValidityWindow {
                inception: 1000,
                expiration: 2000
            },
            now_secs: 2500,
            canonical_rdata: &rdata,
            rrsig_ed25519: &sig
        }),
        Err(RoutingEdgeError::DnssecSignatureExpired)
    );

    // CDN edge cache: Cache-Control, Vary, SWR, origin shield coalescing, poisoning defense
    let mut poison_hdrs = BTreeMap::new();
    poison_hdrs.insert("X-Forwarded-Host".into(), "evil.test".into());
    assert!(matches!(
        EdgeCache::build_cache_key("cdn.example", "/app.js", &["Accept-Encoding"], &poison_hdrs),
        Err(RoutingEdgeError::CachePoisoningHeader { .. })
    ));

    let mut hdrs = BTreeMap::new();
    hdrs.insert("Accept-Encoding".into(), "gzip".into());
    let key_str =
        EdgeCache::build_cache_key("cdn.example", "/app.js", &["Accept-Encoding"], &hdrs).unwrap();
    let mut cache = EdgeCache::new();
    assert_eq!(cache.lookup(&key_str, 100), CacheDecision::MissFetchOrigin);
    assert_eq!(
        cache.lookup(&key_str, 100),
        CacheDecision::CoalescedInFlight
    );

    let dirs = CacheDirectives::parse("public, s-maxage=60, stale-while-revalidate=30");
    assert!(cache.store(key_str.clone(), b"body".to_vec(), dirs, 100));
    assert_eq!(
        cache.lookup(&key_str, 159),
        CacheDecision::HitFresh(Arc::from(b"body".as_slice()))
    );
    assert_eq!(
        cache.lookup(&key_str, 170),
        CacheDecision::HitStaleWhileRevalidate(Arc::from(b"body".as_slice()))
    );
}
