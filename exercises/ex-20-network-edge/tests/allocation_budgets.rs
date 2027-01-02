#![cfg(test)]
#![forbid(unsafe_code)]

use core::net::Ipv4Addr;
use ex_20_network_edge::cloud_primitives::S3PresignedScopeTarget;
use ex_20_network_edge::cloud_primitives::{
    CloudDrillError, QueueDisposition, S3PresignSigner, check_s3_presigned_scope,
    decide_queue_disposition,
};
use ex_20_network_edge::http_edge::{
    BackendLoad, Http1BodyFraming, HttpEdgeError, select_p2c_backend, validate_http1_framing,
};
use ex_20_network_edge::ip_link::{
    CgnatPort, IpLinkError, PrefixLenV4, allocate_cgnat_port, ipv4_prefix_contains,
    is_rfc6598_cgnat, parse_icmp_frag_needed_mtu, parse_icmpv6_packet_too_big_mtu,
};
use ex_20_network_edge::routing_dns_edge::{
    Asn, BgpCandidate, CacheAction, EdgeProtocolError, RpkiStatus, decode_dns_name_bounded,
    evaluate_cdn_cache_action, select_bgp_best_route,
};
use ex_20_network_edge::rpc_mqtt::{
    RpcMqttError, decode_proto_varint, mqtt_topic_matches, validate_xmlrpc_no_xxe,
};
use ex_20_network_edge::tls_pqc_tunnels::{
    TLS12_SENTINEL, TlsTunnelDrillError, TlsVersion, TunnelKind, WgAllowedRoute,
    check_tls13_downgrade_sentinel, compute_tunnel_inner_mtu, lookup_wireguard_peer,
};
use ex_20_network_edge::transport::{
    TransportDrillError, admit_quic_zero_rtt, check_udp_amplification, parse_quic_varint,
};
use ex_20_network_edge::zero_trust_security::{
    ConntrackPresence, EgressRule, FirewallAction, TcpHandshakeFlags, ZeroTrustDrillError,
    allow_gateway_egress, evaluate_stateful_egress, score_waf_anomaly,
};
use ttl_store::MonotonicReplayStore;
fn check_ip_link_and_routing_budgets() {
    assert!(ALLOC.assert_zero_allocs("is_rfc6598_cgnat_hit", || {
        is_rfc6598_cgnat(Ipv4Addr::new(100, 64, 1, 1))
    }));
    assert!(!ALLOC.assert_zero_allocs("is_rfc6598_cgnat_miss", || {
        is_rfc6598_cgnat(Ipv4Addr::new(10, 0, 0, 1))
    }));

    let p24 = PrefixLenV4::new(24).expect("/24 valid");
    assert!(ALLOC.assert_zero_allocs("ipv4_prefix_contains", || {
        ipv4_prefix_contains(
            Ipv4Addr::new(192, 0, 2, 0),
            p24,
            Ipv4Addr::new(192, 0, 2, 5),
        )
    }));

    let icmp4 = [3u8, 4, 0, 0, 0, 0, 0x05, 0x78];
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_icmp_frag_needed_mtu_ok", || {
            parse_icmp_frag_needed_mtu(&icmp4)
        }),
        Ok(1400)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_icmp_frag_needed_mtu_trunc", || {
            parse_icmp_frag_needed_mtu(&[3, 4, 0])
        }),
        Err(IpLinkError::TruncatedPacket)
    );
    let icmp4_small = [3u8, 4, 0, 0, 0, 0, 0x00, 0x30];
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_icmp_frag_needed_mtu_err", || {
            parse_icmp_frag_needed_mtu(&icmp4_small)
        }),
        Err(IpLinkError::InvalidMtu(48))
    );

    let icmp6 = [2u8, 0, 0, 0, 0, 0, 0x05, 0x00];
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_icmpv6_packet_too_big_mtu_ok", || {
            parse_icmpv6_packet_too_big_mtu(&icmp6)
        }),
        Ok(1280)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_icmpv6_packet_too_big_mtu_trunc", || {
            parse_icmpv6_packet_too_big_mtu(&[2, 0, 0])
        }),
        Err(IpLinkError::TruncatedPacket)
    );
    let icmp6_small = [2u8, 0, 0, 0, 0, 0, 0x04, 0xFF];
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_icmpv6_packet_too_big_mtu_err", || {
            parse_icmpv6_packet_too_big_mtu(&icmp6_small)
        }),
        Err(IpLinkError::InvalidMtu(1279))
    );

    let base = CgnatPort::new(40_000).expect("valid dynamic port");
    let mut pool = [false, true];
    let alloc_port = ALLOC.assert_zero_allocs("allocate_cgnat_port_ok", || {
        allocate_cgnat_port(&mut pool, base, 0)
    });
    assert_eq!(alloc_port.map(CgnatPort::get), Ok(40_000));
    assert_eq!(
        ALLOC.assert_zero_allocs("allocate_cgnat_port_err", || {
            allocate_cgnat_port(&mut pool, base, 0)
        }),
        Err(IpLinkError::PoolExhausted)
    );

    let local = Asn::new(65_001).expect("non-zero ASN");
    let routes = vec![
        BgpCandidate {
            local_pref: 200,
            as_path: vec![64_512],
            med: 10,
            rpki: RpkiStatus::Invalid,
            next_hop_id: 1,
        },
        BgpCandidate {
            local_pref: 120,
            as_path: vec![64_514],
            med: 20,
            rpki: RpkiStatus::Valid,
            next_hop_id: 2,
        },
    ];
    assert_eq!(
        ALLOC.assert_zero_allocs("select_bgp_best_route_some", || {
            select_bgp_best_route(local, &routes)
        }),
        Some(1)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("select_bgp_best_route_none", || {
            select_bgp_best_route(local, &routes[..1])
        }),
        None
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("evaluate_cdn_cache_action", || {
            evaluate_cdn_cache_action(30, 60, 120, false)
        }),
        CacheAction::ServeFresh
    );

    let loop_pkt = [0xC0u8, 0x00];
    assert_eq!(
        ALLOC.assert_zero_allocs("decode_dns_name_bounded_loop", || {
            decode_dns_name_bounded(&loop_pkt, 0, 4)
        }),
        Err(EdgeProtocolError::CompressionLoop)
    );
    let truncated_pkt = [5u8, b'a', b'b'];
    assert_eq!(
        ALLOC.assert_zero_allocs("decode_dns_name_bounded_truncated", || {
            decode_dns_name_bounded(&truncated_pkt, 0, 4)
        }),
        Err(EdgeProtocolError::TruncatedName)
    );
    let mut long_label_pkt = [b'a'; 66];
    long_label_pkt[0] = 64;
    long_label_pkt[65] = 0;
    assert_eq!(
        ALLOC.assert_zero_allocs("decode_dns_name_bounded_too_long", || {
            decode_dns_name_bounded(&long_label_pkt, 0, 4)
        }),
        Err(EdgeProtocolError::NameTooLong)
    );
}

fn check_quic_zero_rtt_budget() {
    let mut seen_nonces = MonotonicReplayStore::new(4);
    assert_eq!(
        ALLOC.assert_zero_allocs("admit_quic_zero_rtt_reject_non_idempotent", || {
            admit_quic_zero_rtt(false, 10, &mut seen_nonces)
        }),
        Err(TransportDrillError::ZeroRttRejected)
    );
    assert_eq!(admit_quic_zero_rtt(true, 10, &mut seen_nonces), Ok(()));
    assert_eq!(
        ALLOC.assert_zero_allocs("admit_quic_zero_rtt_reject_replay", || {
            admit_quic_zero_rtt(true, 10, &mut seen_nonces)
        }),
        Err(TransportDrillError::ZeroRttRejected)
    );
}

fn check_transport_http_tls_budgets() {
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_quic_varint_ok", || {
            parse_quic_varint(&[0x7B, 0xBD])
        }),
        Ok((15_293, 2))
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_quic_varint_err", || parse_quic_varint(&[0x7B])),
        Err(TransportDrillError::InvalidVarInt)
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("check_udp_amplification_ok", || {
            check_udp_amplification(400, 1200, 1200, 3, false)
        }),
        Ok(())
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("check_udp_amplification_blocked", || {
            check_udp_amplification(100, 600, 1200, 3, false)
        }),
        Err(TransportDrillError::AmplificationBlocked)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("check_udp_amplification_mtu", || {
            check_udp_amplification(500, 1400, 1200, 3, true)
        }),
        Err(TransportDrillError::MtuExceeded)
    );

    check_quic_zero_rtt_budget();

    assert_eq!(
        ALLOC.assert_zero_allocs("validate_http1_framing_ok", || {
            validate_http1_framing(&[("Content-Length", "64")])
        }),
        Ok(Http1BodyFraming::ContentLength(64))
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("validate_http1_framing_conflict", || {
            validate_http1_framing(&[("Content-Length", "10"), ("Transfer-Encoding", "chunked")])
        }),
        Err(HttpEdgeError::ConflictingFraming)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("validate_http1_framing_invalid_cl", || {
            validate_http1_framing(&[("Content-Length", "10"), ("Content-Length", "12")])
        }),
        Err(HttpEdgeError::InvalidContentLength)
    );

    let nodes = [
        BackendLoad {
            id: 1,
            healthy: true,
            inflight: 40,
        },
        BackendLoad {
            id: 2,
            healthy: true,
            inflight: 5,
        },
        BackendLoad {
            id: 3,
            healthy: false,
            inflight: 0,
        },
    ];
    assert_eq!(
        ALLOC.assert_zero_allocs("select_p2c_backend_ok", || {
            select_p2c_backend(&nodes, 0, 1)
        }),
        Ok(2)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("select_p2c_backend_err", || {
            select_p2c_backend(&nodes, 2, 99)
        }),
        Err(HttpEdgeError::NoHealthyBackend)
    );

    let mut downgrade_rnd = [0x42u8; 32];
    downgrade_rnd[24..32].copy_from_slice(&TLS12_SENTINEL);
    assert_eq!(
        ALLOC
            .assert_zero_allocs("check_tls13_downgrade_sentinel_ok", || {
                check_tls13_downgrade_sentinel(TlsVersion::Tls12, &[0x11u8; 32])
            })
            .map(|w| w.negotiated_version()),
        Ok(TlsVersion::Tls12)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("check_tls13_downgrade_sentinel_err", || {
            check_tls13_downgrade_sentinel(TlsVersion::Tls12, &downgrade_rnd)
        }),
        Err(TlsTunnelDrillError::DowngradeDetected)
    );

    let wg_routes = [
        WgAllowedRoute {
            peer_id: 1,
            network: Ipv4Addr::new(10, 10, 0, 0),
            prefix: PrefixLenV4::new(16).expect("/16"),
        },
        WgAllowedRoute {
            peer_id: 2,
            network: Ipv4Addr::new(10, 10, 8, 0),
            prefix: PrefixLenV4::new(24).expect("/24"),
        },
    ];
    assert_eq!(
        ALLOC.assert_zero_allocs("lookup_wireguard_peer_some", || {
            lookup_wireguard_peer(&wg_routes, Ipv4Addr::new(10, 10, 8, 42))
        }),
        Some(2)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("lookup_wireguard_peer_none", || {
            lookup_wireguard_peer(&wg_routes, Ipv4Addr::new(192, 0, 2, 1))
        }),
        None
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("compute_tunnel_inner_mtu_ok", || {
            compute_tunnel_inner_mtu(1500, TunnelKind::WireGuard)
        }),
        Ok(1440)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("compute_tunnel_inner_mtu_err", || {
            compute_tunnel_inner_mtu(100, TunnelKind::WarpMasque)
        }),
        Err(TlsTunnelDrillError::MtuTooSmall)
    );
}

fn check_security_rpc_cloud_budgets() {
    let fw_rules = [EgressRule {
        dst_network: Ipv4Addr::new(93, 184, 216, 0),
        prefix: PrefixLenV4::new(24).expect("/24"),
        dst_port: 443,
        action: FirewallAction::Allow,
    }];
    let dst = Ipv4Addr::new(93, 184, 216, 34);
    assert_eq!(
        ALLOC.assert_zero_allocs("evaluate_stateful_egress_allow", || {
            evaluate_stateful_egress(
                &fw_rules,
                dst,
                443,
                ConntrackPresence::Untracked,
                TcpHandshakeFlags::BareSyn,
            )
        }),
        FirewallAction::Allow
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("evaluate_stateful_egress_deny", || {
            evaluate_stateful_egress(
                &fw_rules,
                dst,
                443,
                ConntrackPresence::Untracked,
                TcpHandshakeFlags::SynAck,
            )
        }),
        FirewallAction::Deny
    );

    assert!(ALLOC.assert_zero_allocs("allow_gateway_egress_allow", || {
        allow_gateway_egress("api.corp.example", 443, &["evil.example"])
    }));
    assert!(!ALLOC.assert_zero_allocs("allow_gateway_egress_deny", || {
        allow_gateway_egress("sub.evil.example.", 443, &["evil.example"])
    }));

    assert_eq!(
        ALLOC.assert_zero_allocs("score_waf_anomaly_clean", || {
            score_waf_anomaly("/api/v1/items", 256)
        }),
        Ok(0)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("score_waf_anomaly_traversal", || {
            score_waf_anomaly("/files/../etc/passwd", 256)
        }),
        Ok(5)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("score_waf_anomaly_too_large", || {
            score_waf_anomaly("abcdef", 4)
        }),
        Err(ZeroTrustDrillError::PayloadTooLarge)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("score_waf_anomaly_malformed", || {
            score_waf_anomaly("/a%00.png", 256)
        }),
        Err(ZeroTrustDrillError::MalformedEncoding)
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("validate_xmlrpc_no_xxe_ok", || {
            validate_xmlrpc_no_xxe(
                "<methodCall><methodName>ping</methodName></methodCall>",
                256,
            )
        }),
        Ok(())
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("validate_xmlrpc_no_xxe_xxe", || {
            validate_xmlrpc_no_xxe("<!DOCTYPE foo><methodCall/>", 256)
        }),
        Err(RpcMqttError::XxeForbidden)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("validate_xmlrpc_no_xxe_large", || {
            validate_xmlrpc_no_xxe("<methodCall/>", 4)
        }),
        Err(RpcMqttError::PayloadTooLarge)
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("decode_proto_varint_ok", || {
            decode_proto_varint(&[0xAC, 0x02])
        }),
        Ok((300, 2))
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("decode_proto_varint_err", || decode_proto_varint(&[0x80])),
        Err(RpcMqttError::InvalidVarint)
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("mqtt_topic_matches_ok", || {
            mqtt_topic_matches("sensors/+/temp", "sensors/r1/temp")
        }),
        Ok(true)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("mqtt_topic_matches_sys_blocked", || {
            mqtt_topic_matches("#", "$SYS/broker/uptime")
        }),
        Ok(false)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("mqtt_topic_matches_err", || {
            mqtt_topic_matches("sensors/#/temp", "sensors/r1/temp")
        }),
        Err(RpcMqttError::InvalidMqttTopic)
    );
}

fn check_cloud_budgets() {
    assert_eq!(
        ALLOC.assert_zero_allocs("decide_queue_disposition", || {
            decide_queue_disposition(1, 3, 50, 50)
        }),
        QueueDisposition::LeaseNow
    );

    let s3_signer = S3PresignSigner::new([0xA5u8; 32]);
    let s3_req = s3_signer.sign("GET", "docs", "a/b.pdf", "sha256:abc", 100, 1_000);
    assert_eq!(
        ALLOC
            .assert_zero_allocs("check_s3_presigned_scope_ok", || {
                check_s3_presigned_scope(
                    &s3_signer,
                    &s3_req,
                    S3PresignedScopeTarget {
                        method: "GET",
                        bucket: "docs",
                        key: "a/b.pdf",
                        content_sha256: "sha256:abc",
                    },
                    999,
                )
            })
            .map(|w| w.authorized_key()),
        Ok("a/b.pdf")
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("check_s3_presigned_scope_expired", || {
            check_s3_presigned_scope(
                &s3_signer,
                &s3_req,
                S3PresignedScopeTarget {
                    method: "GET",
                    bucket: "docs",
                    key: "a/b.pdf",
                    content_sha256: "sha256:abc",
                },
                1_000,
            )
        }),
        Err(CloudDrillError::PresignedExpired)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("check_s3_presigned_scope_mismatch", || {
            check_s3_presigned_scope(
                &s3_signer,
                &s3_req,
                S3PresignedScopeTarget {
                    method: "GET",
                    bucket: "other",
                    key: "a/b.pdf",
                    content_sha256: "sha256:abc",
                },
                500,
            )
        }),
        Err(CloudDrillError::ScopeMismatch)
    );
}

rl_alloc_counter::allocation_budget_suite! {
    runner ex_20_network_edge_allocation_budgets {
        check_ip_link_and_routing_budgets,
        check_transport_http_tls_budgets,
        check_security_rpc_cloud_budgets,
        check_cloud_budgets,
    }
}
