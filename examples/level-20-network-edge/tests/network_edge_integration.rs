#![forbid(unsafe_code)]

use level_20_network_edge::ip_link::{
    DhcpLeaseTable, DhcpMode, FiveTuple, IcmpMessage, Icmpv6Message, IpLinkError, Ipv4Cidr,
    Ipv4Class, Ipv6Cidr, Ipv6Class, MacAddr, NatMode, NatTable, NeighborCache, NeighborState,
    TransportProto, classify_ipv4, classify_ipv6, is_safe_ssrf_ip, parse_icmpv4, parse_icmpv6,
};
use level_20_network_edge::routing_dns_edge::{
    AnycastPop, BgpOrigin, BgpRoute, CacheDecision, CacheDirectives, EdgeCache, RoaRecord,
    RoutingEdgeError, RpkiState, compute_ds_digest, decode_dns_qname, select_anycast_pop,
    select_best_bgp_path, sign_rrset_mac, validate_rpki_roa, verify_dnssec_chain,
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
    assert_eq!(
        cache.lookup(gw_ip, 9999),
        Some((real_mac, NeighborState::StaticPinned))
    );

    let host_ip = IpAddr::V6("fe80::2".parse().unwrap());
    cache.upsert_dynamic(host_ip, fake_mac, 100, 30).unwrap();
    assert_eq!(
        cache.lookup(host_ip, 129),
        Some((fake_mac, NeighborState::Reachable))
    );
    assert_eq!(cache.lookup(host_ip, 130), None);
    assert_eq!(cache.prune_expired(130), 1);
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
    assert_ne!(l1.ip, l2.ip);
    assert_eq!(
        dhcp.allocate("sub-c", DhcpMode::Ipv4Dora, 10, 60),
        Err(IpLinkError::DhcpPoolExhausted)
    );
    assert!(dhcp.release("sub-a"));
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

    // DNSSEC cryptographic DS + RRSIG verification
    let key = b"child-zone-dnskey-material-32bytes";
    let ds = compute_ds_digest("example.com", key);
    let rdata = [93, 184, 216, 34];
    let sig = sign_rrset_mac(key, "example.com", 1, 1000, 2000, &rdata);
    assert!(
        verify_dnssec_chain("example.com", &ds, key, 1, 1000, 2000, 1500, &rdata, &sig).is_ok()
    );
    let mut bad_sig = sig;
    bad_sig[0] ^= 0xFF;
    assert_eq!(
        verify_dnssec_chain(
            "example.com",
            &ds,
            key,
            1,
            1000,
            2000,
            1500,
            &rdata,
            &bad_sig
        ),
        Err(RoutingEdgeError::DnssecSignatureInvalid)
    );
    assert_eq!(
        verify_dnssec_chain("example.com", &ds, key, 1, 1000, 2000, 2500, &rdata, &sig),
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

#[test]
fn transport_tcp_syn_cookie_udp_guard_and_quic_migration_work() {
    use level_20_network_edge::transport::{
        CongestionController, QuicConnection, SynCookieEngine, TcpHandshake, TcpState,
        TransportError, UdpAmplificationGuard, decode_quic_varint, encode_quic_varint,
    };
    use std::net::SocketAddr;

    let mut tcp = TcpHandshake::listen(5000, 65_535);
    let (srv_isn, ack_num) = tcp.on_syn(1000).unwrap();
    assert_eq!((srv_isn, ack_num), (5000, 1001));
    assert_eq!(tcp.state(), TcpState::SynReceived);
    tcp.on_handshake_ack(1001, 5001).unwrap();
    assert_eq!(tcp.state(), TcpState::Established);
    tcp.enter_time_wait().unwrap();
    assert_eq!(tcp.state(), TcpState::TimeWait);
    tcp.expire_time_wait().unwrap();
    assert_eq!(tcp.state(), TcpState::Closed);

    let mut cc = CongestionController::new(2, 8);
    cc.on_rtt_ack();
    assert_eq!(cc.cwnd_mss(), 4);
    cc.on_rtt_ack();
    assert_eq!(cc.cwnd_mss(), 8);
    cc.on_rtt_ack();
    assert_eq!(cc.cwnd_mss(), 9);
    cc.on_packet_loss();
    assert_eq!(cc.cwnd_mss(), 4);

    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let cookie_key = [0x5Au8; 32];
    let engine = SynCookieEngine::new(cookie_key);
    let cookie = engine.issue(client, 443, 777, 10);
    assert!(
        engine
            .verify(client, 443, 778, cookie.wrapping_add(1), 10)
            .is_ok()
    );
    assert!(
        engine
            .verify(client, 443, 778, cookie.wrapping_add(1), 11)
            .is_ok()
    );
    assert_eq!(
        engine.verify(client, 443, 778, cookie.wrapping_add(2), 11),
        Err(TransportError::InvalidSynCookie)
    );

    let guard = UdpAmplificationGuard::new(1200, 3);
    assert!(guard.check_response(400, 1200, false).is_ok());
    assert!(matches!(
        guard.check_response(100, 600, false),
        Err(TransportError::UdpAmplificationBlocked { .. })
    ));
    assert!(guard.check_response(100, 600, true).is_ok());

    let mut varint_buf = [0u8; 8];
    let len = encode_quic_varint(15_293, &mut varint_buf).unwrap();
    assert_eq!(len, 2);
    assert_eq!(decode_quic_varint(&varint_buf[..len]), Ok((15_293, 2)));

    let mut quic = QuicConnection::new([1, 2, 3, 4, 5, 6, 7, 8], client, [0x77u8; 32], false);
    let token = quic.issue_retry_token(client, 1_000);
    assert!(quic.validate_retry_token(client, &token, 1_010).is_ok());
    assert!(quic.is_address_validated());

    // Stream 0 has a missing gap at offset 0, but Stream 4 delivers independently (no HoL blocking).
    quic.push_stream_frame(0, 5, b"world").unwrap();
    quic.push_stream_frame(4, 0, b"fast").unwrap();
    assert_eq!(quic.stream_delivered(0).unwrap(), b"");
    assert_eq!(quic.stream_delivered(4).unwrap(), b"fast");
    quic.push_stream_frame(0, 0, b"hello").unwrap();
    assert_eq!(quic.stream_delivered(0).unwrap(), b"helloworld");

    let cellular: SocketAddr = "198.51.100.44:60000".parse().unwrap();
    assert!(
        quic.migrate_path([1, 2, 3, 4, 5, 6, 7, 8], cellular, true)
            .is_ok()
    );
    assert_eq!(quic.peer_addr(), cellular);

    // 0-RTT anti-replay & idempotency guard
    assert_eq!(
        quic.admit_zero_rtt(false, [0x11; 16]),
        Err(TransportError::ZeroRttRejected)
    );
    assert!(quic.admit_zero_rtt(true, [0x22; 16]).is_ok());
    assert_eq!(
        quic.admit_zero_rtt(true, [0x22; 16]),
        Err(TransportError::ZeroRttRejected)
    );
}

#[test]
fn http_edge_smuggling_rapid_reset_proxy_and_lb_work() {
    use level_20_network_edge::http_edge::{
        BackendNode, Http1BodyFraming, Http2ResetGuard, HttpEdgeError, L7LoadBalancer,
        ReverseProxySanitizer, validate_http1_framing,
    };

    assert_eq!(
        validate_http1_framing(&[("Content-Length", "42")]),
        Ok(Http1BodyFraming::ContentLength(42))
    );
    assert_eq!(
        validate_http1_framing(&[("Transfer-Encoding", "chunked")]),
        Ok(Http1BodyFraming::Chunked)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "10"), ("Transfer-Encoding", "chunked")]),
        Err(HttpEdgeError::ConflictingFramingHeaders)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "10"), ("Content-Length", "20")]),
        Err(HttpEdgeError::DuplicateContentLength)
    );

    let mut h2 = Http2ResetGuard::new(2, 2, 10);
    assert!(h2.on_stream_open().is_ok());
    assert!(h2.on_stream_open().is_ok());
    assert_eq!(
        h2.on_stream_open(),
        Err(HttpEdgeError::MaxConcurrentStreamsExceeded { limit: 2 })
    );
    assert!(h2.on_rst_stream(100).is_ok());
    assert!(h2.on_rst_stream(100).is_ok());
    assert_eq!(
        h2.on_rst_stream(100),
        Err(HttpEdgeError::Http2RapidResetAbuse { resets: 3 })
    );

    let trusted = vec![Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()];
    let sanitizer = ReverseProxySanitizer::new(trusted);
    let incoming = vec![
        ("Host".into(), "api.example".into()),
        ("Connection".into(), "keep-alive, X-Custom-Hop".into()),
        ("X-Custom-Hop".into(), "secret".into()),
        ("X-Forwarded-For".into(), "1.2.3.4".into()),
    ];
    // Untrusted peer cannot spoof X-Forwarded-For
    let out_untrusted =
        sanitizer.sanitize_request_headers(Ipv4Addr::new(203, 0, 113, 9), &incoming);
    assert!(!out_untrusted.iter().any(|(k, _)| k == "X-Custom-Hop"));
    assert!(
        out_untrusted
            .iter()
            .any(|(k, v)| k == "X-Forwarded-For" && v == "203.0.113.9")
    );
    // Trusted proxy preserves chain and appends peer
    let out_trusted = sanitizer.sanitize_request_headers(Ipv4Addr::new(10, 0, 1, 5), &incoming);
    assert!(
        out_trusted
            .iter()
            .any(|(k, v)| k == "X-Forwarded-For" && v == "1.2.3.4, 10.0.1.5")
    );

    let b1 = BackendNode::healthy_with_inflight("app-1", 50);
    let b2 = BackendNode::healthy_with_inflight("app-2", 2);
    let mut lb = L7LoadBalancer::new(vec![b1, b2], 2, 16);
    assert_eq!(lb.select_p2c(42).unwrap().id(), "app-2");
    let first = lb.select_consistent("user:1001").unwrap().id().to_string();
    assert_eq!(lb.select_consistent("user:1001").unwrap().id(), first);

    assert!(!lb.record_failure("app-1"));
    assert!(lb.record_failure("app-1")); // ejected on 2nd failure
    assert_eq!(lb.select_consistent("user:1001").unwrap().id(), "app-2");
    assert!(lb.start_drain("app-2"));
    assert_eq!(
        lb.select_consistent("user:1001"),
        Err(HttpEdgeError::NoHealthyBackend)
    );
    lb.mark_healthy("app-1");
    assert_eq!(lb.select_p2c(7).unwrap().id(), "app-1");
}

#[test]
fn tls_pqc_wireguard_ipsec_and_warp_work() {
    use level_20_network_edge::tls_pqc_tunnels::{
        TLS13_DOWNGRADE_TLS12_SENTINEL, TlsTunnelError, TlsVersion, TunnelEncapsulation,
        TunnelRouteDecision, WarpEncapsulationPolicy, WireGuardCryptokeyRouter, WireGuardPeer,
        calculate_tunnel_mtu, combine_hybrid_pqc_secrets, verify_tls13_downgrade_sentinel,
    };

    let mut rnd = [0xAAu8; 32];
    rnd[24..32].copy_from_slice(&TLS13_DOWNGRADE_TLS12_SENTINEL);
    assert_eq!(
        verify_tls13_downgrade_sentinel(TlsVersion::Tls12, &rnd),
        Err(TlsTunnelError::TlsDowngradeDetected { target: "TLS 1.2" })
    );
    assert!(verify_tls13_downgrade_sentinel(TlsVersion::Tls13, &rnd).is_ok());

    let x = [0x11u8; 32];
    let pq = [0x22u8; 32];
    let tr = [0x33u8; 32];
    let k1 = combine_hybrid_pqc_secrets(&x, &pq, &tr).unwrap();
    let k2 = combine_hybrid_pqc_secrets(&x, &[0x23u8; 32], &tr).unwrap();
    assert_ne!(k1, k2);
    assert_eq!(
        combine_hybrid_pqc_secrets(&[0u8; 32], &pq, &tr),
        Err(TlsTunnelError::WeakHybridSharedSecret)
    );

    let peer_a = [0xA1u8; 32];
    let peer_b = [0xB2u8; 32];
    let wg = WireGuardCryptokeyRouter::new(
        vec![
            WireGuardPeer {
                public_key: peer_a,
                allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 0, 0), 16).unwrap()],
            },
            WireGuardPeer {
                public_key: peer_b,
                allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 5, 0), 24).unwrap()],
            },
        ],
        [0x44u8; 32],
    );
    // Longest-prefix match selects peer_b (/24) over peer_a (/16)
    assert_eq!(wg.route_outbound(Ipv4Addr::new(10, 20, 5, 9)), Some(peer_b));
    assert!(wg.verify_inbound_source(&peer_b, Ipv4Addr::new(10, 20, 5, 9)));
    assert!(!wg.verify_inbound_source(&peer_a, Ipv4Addr::new(10, 20, 5, 9)));
    let cookie = wg.issue_stateless_cookie(Ipv4Addr::new(198, 51, 100, 7), 50);
    assert!(
        wg.verify_stateless_cookie(Ipv4Addr::new(198, 51, 100, 7), &cookie, 50)
            .is_ok()
    );

    let ipsec_natt = calculate_tunnel_mtu(1500, TunnelEncapsulation::IpsecEspTunnelNatT).unwrap();
    assert_eq!(ipsec_natt.inner_mtu, 1422);
    assert_eq!(ipsec_natt.tcp_mss, 1382);
    let wg_mtu = calculate_tunnel_mtu(1500, TunnelEncapsulation::WireGuardIpv4).unwrap();
    assert_eq!(wg_mtu.inner_mtu, 1440);

    let pop_ip = Ipv4Addr::new(162, 159, 192, 1);
    let warp = WarpEncapsulationPolicy::new(
        pop_ip,
        true,
        vec![Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap()],
        vec![],
    );
    // Edge PoP endpoint must always bypass tunnel to avoid routing loop!
    assert_eq!(warp.decide(pop_ip), TunnelRouteDecision::BypassDirect);
    assert_eq!(
        warp.decide(Ipv4Addr::new(192, 168, 1, 10)),
        TunnelRouteDecision::BypassDirect
    );
    assert_eq!(
        warp.decide(Ipv4Addr::new(93, 184, 216, 34)),
        TunnelRouteDecision::EncapsulateInTunnel
    );
}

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
    use level_20_network_edge::transport::{QuicConnection, TransportError};
    use std::net::SocketAddr;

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
    let mut quic = QuicConnection::with_limits([1; 8], client, [0x77; 32], false, 2, 16, 32, 20, 2);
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
            max_bytes: 20,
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
    use level_20_network_edge::tls_pqc_tunnels::WireGuardCryptokeyRouter;
    use level_20_network_edge::transport::{QuicConnection, SynCookieEngine};
    use std::net::SocketAddr;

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
