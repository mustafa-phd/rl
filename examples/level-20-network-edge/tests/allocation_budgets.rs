#![forbid(unsafe_code)]

use level_20_network_edge::ip_link::{
    IcmpMessage, Icmpv6Message, Ipv4Cidr, Ipv4Class, Ipv6Cidr, Ipv6Class, classify_ipv4,
    classify_ipv6, parse_icmpv4, parse_icmpv6,
};
use rl_alloc_counter::CountingAllocator;
use std::net::{Ipv4Addr, Ipv6Addr};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[path = "allocation_budgets_extra/mod.rs"]
mod extra;

#[test]
fn level_20_allocation_budgets_sequential() {
    check_zero_alloc_hot_paths();
    check_pre_auth_reject_paths();
    check_expanded_routing_and_dns_budgets();
    check_expanded_transport_and_tunnel_budgets();
    check_expanded_security_and_cloud_budgets();
    extra::check_additional_zero_alloc_budgets();
}

fn check_zero_alloc_hot_paths() {
    let cgnat = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10).expect("valid CIDR");
    let matched = ALLOC.assert_zero_allocs("Ipv4Cidr::contains", || {
        cgnat.contains(Ipv4Addr::new(100, 127, 255, 1))
    });
    assert!(matched);

    let class4 = ALLOC.assert_zero_allocs("classify_ipv4", || {
        classify_ipv4(Ipv4Addr::new(100, 64, 5, 5))
    });
    assert_eq!(class4, Ipv4Class::CgnatRfc6598);

    let ula = Ipv6Cidr::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 8).expect("valid IPv6");
    let matched6 = ALLOC.assert_zero_allocs("Ipv6Cidr::contains", || {
        ula.contains(Ipv6Addr::new(0xfd12, 0, 0, 0, 0, 0, 0, 1))
    });
    assert!(matched6);

    let class6 = ALLOC.assert_zero_allocs("classify_ipv6", || {
        classify_ipv6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))
    });
    assert_eq!(class6, Ipv6Class::LinkLocal);

    let icmp4 = [3u8, 4, 0, 0, 0, 0, 0x05, 0x78];
    let msg4 = ALLOC.assert_zero_allocs("parse_icmpv4", || parse_icmpv4(&icmp4));
    assert_eq!(
        msg4,
        Ok(IcmpMessage::DestUnreachFragNeeded { next_hop_mtu: 1400 })
    );

    let icmp6 = [2u8, 0, 0, 0, 0, 0, 0x05, 0x00];
    let msg6 = ALLOC.assert_zero_allocs("parse_icmpv6", || parse_icmpv6(&icmp6));
    assert_eq!(msg6, Ok(Icmpv6Message::PacketTooBig { mtu: 1280 }));

    let varint = [0x7Bu8, 0xBD];
    let decoded = ALLOC.assert_zero_allocs("decode_quic_varint", || {
        level_20_network_edge::transport::decode_quic_varint(&varint)
    });
    assert_eq!(decoded, Ok((15_293, 2)));

    let framing = ALLOC.assert_zero_allocs("validate_http1_framing", || {
        level_20_network_edge::http_edge::validate_http1_framing(&[("Content-Length", "128")])
    });
    assert_eq!(
        framing,
        Ok(level_20_network_edge::http_edge::Http1BodyFraming::ContentLength(128))
    );

    let rnd = [0x11u8; 32];
    let tls_ok = ALLOC.assert_zero_allocs("verify_tls13_downgrade_sentinel", || {
        level_20_network_edge::tls_pqc_tunnels::verify_tls13_downgrade_sentinel(
            level_20_network_edge::tls_pqc_tunnels::TlsVersion::Tls12,
            &rnd,
        )
    });
    assert!(tls_ok.is_ok());

    let mtu = ALLOC.assert_zero_allocs("calculate_tunnel_mtu", || {
        level_20_network_edge::tls_pqc_tunnels::calculate_tunnel_mtu(
            1500,
            level_20_network_edge::tls_pqc_tunnels::TunnelEncapsulation::WireGuardIpv4,
        )
    });
    assert_eq!(mtu.unwrap().inner_mtu, 1440);

    let proto_bytes = [0xACu8, 0x02];
    let varint_pb = ALLOC.assert_zero_allocs("decode_proto_varint", || {
        level_20_network_edge::rpc_mqtt::decode_proto_varint(&proto_bytes)
    });
    assert_eq!(varint_pb, Ok((300, 2)));

    let mqtt_ok = ALLOC.assert_zero_allocs("mqtt_topic_matches", || {
        level_20_network_edge::rpc_mqtt::mqtt_topic_matches("sensors/+/temp", "sensors/r1/temp")
    });
    assert_eq!(mqtt_ok, Ok(true));

    let backoff = ALLOC.assert_zero_allocs("compute_backoff_ms", || {
        level_20_network_edge::cloud_primitives::compute_backoff_ms(3, 100, 2_000, 17)
    });
    assert!(backoff >= 800);
}

fn check_pre_auth_reject_paths() {
    use level_20_network_edge::http_edge::{HttpEdgeError, validate_http1_framing};
    use level_20_network_edge::routing_dns_edge::{EdgeCache, RoutingEdgeError};
    use level_20_network_edge::zero_trust_security::{
        AccessDenyReason, DevicePosture, ZeroTrustError, ZeroTrustVerifier,
        evaluate_zero_trust_access,
    };
    use std::collections::BTreeMap;

    // 1) RoutingEdgeError::CachePoisoningHeader reject path
    let mut poison_hdrs = BTreeMap::new();
    poison_hdrs.insert("X-Forwarded-Host".to_string(), "evil.test".to_string());
    let poison_res = ALLOC.assert_zero_allocs("EdgeCache::build_cache_key(poison)", || {
        EdgeCache::build_cache_key("cdn.example", "/app.js", &["Accept-Encoding"], &poison_hdrs)
    });
    assert_eq!(
        poison_res,
        Err(RoutingEdgeError::CachePoisoningHeader {
            header: "x-forwarded-host",
        })
    );

    // 2) HttpEdgeError invalid Content-Length and Transfer-Encoding reject paths
    let bad_cl = ALLOC.assert_zero_allocs("validate_http1_framing(bad_cl)", || {
        validate_http1_framing(&[("Content-Length", "not-a-number")])
    });
    assert_eq!(
        bad_cl,
        Err(HttpEdgeError::InvalidContentLength { header_index: 0 })
    );

    let bad_te = ALLOC.assert_zero_allocs("validate_http1_framing(bad_te)", || {
        validate_http1_framing(&[("Transfer-Encoding", "gzip")])
    });
    assert_eq!(
        bad_te,
        Err(HttpEdgeError::InvalidTransferEncoding { header_index: 0 })
    );

    // 3) ZeroTrustError::AccessDenied reject path
    let mut verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    let healthy = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
        cert_sha256: [0x11u8; 32],
    };
    let assertion = verifier.issue(
        "eng-42",
        "viewer",
        "prod-admin",
        100,
        200,
        [0x01; 16],
        healthy,
    );
    let denied = ALLOC.assert_zero_allocs("evaluate_zero_trust_access(role_denied)", || {
        evaluate_zero_trust_access(
            &mut verifier,
            &assertion,
            healthy,
            "prod-admin",
            &["sre"],
            150,
        )
    });
    assert_eq!(
        denied,
        Err(ZeroTrustError::AccessDenied {
            reason: AccessDenyReason::RoleNotAllowed,
        })
    );
}

fn check_expanded_routing_and_dns_budgets() {
    use level_20_network_edge::routing_dns_edge::{
        AnycastPop, BgpOrigin, BgpRoute, CacheDecision, CacheDirectives, DnssecSigningKey,
        EdgeCache, RoaRecord, compute_ds_digest, decode_dns_qname, decode_dns_qname_into,
        select_anycast_pop, select_best_bgp_path, verify_dnssec_chain,
    };

    // BGP + Anycast
    let prefix = Ipv4Cidr::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap();
    let roas = [RoaRecord {
        prefix,
        max_length: 24,
        origin_asn: 64512,
    }];
    let routes = [BgpRoute {
        prefix,
        local_pref: 150,
        as_path: vec![65003, 64512],
        origin: BgpOrigin::Igp,
        med: 20,
        peer_id: 3,
    }];
    let best = ALLOC.assert_zero_allocs("select_best_bgp_path", || {
        select_best_bgp_path(64500, &routes, &roas)
    });
    assert_eq!(best.unwrap().peer_id, 3);

    let pops = [
        AnycastPop {
            id: "fra-01".into(),
            healthy: true,
            weight: 100,
        },
        AnycastPop {
            id: "lhr-01".into(),
            healthy: true,
            weight: 100,
        },
    ];
    let pop = ALLOC.assert_zero_allocs("select_anycast_pop", || {
        select_anycast_pop(0xDEAD_BEEF, &pops)
    });
    assert!(pop.is_ok());

    // DNSSEC (Ed25519) + DNS QNAME stack decoding + CacheDirectives + EdgeCache hit
    let sk = DnssecSigningKey::from_seed([0x42u8; 32]);
    let vk_bytes = sk.verifying_key_bytes();
    let ds = ALLOC.assert_zero_allocs("compute_ds_digest", || {
        compute_ds_digest("EXAMPLE.COM", &vk_bytes)
    });
    let rdata = [93, 184, 216, 34];
    let sig = ALLOC.assert_zero_allocs("DnssecSigningKey::sign_rrset", || {
        sk.sign_rrset("EXAMPLE.COM", 1, 1000, 2000, &rdata)
    });
    let verified = ALLOC.assert_zero_allocs("verify_dnssec_chain", || {
        verify_dnssec_chain(
            "EXAMPLE.COM",
            &ds,
            &vk_bytes,
            1,
            1000,
            2000,
            1500,
            &rdata,
            &sig,
        )
    });
    assert!(verified.is_ok());

    let loop_pkt = [0xC0u8, 0x00];
    let loop_err =
        ALLOC.assert_zero_allocs("decode_dns_qname(loop)", || decode_dns_qname(&loop_pkt, 0));
    assert!(loop_err.is_err());

    let valid_pkt = [
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ];
    let mut name_buf = [0u8; 255];
    let decoded_len = ALLOC.assert_zero_allocs("decode_dns_qname_into", || {
        decode_dns_qname_into(&valid_pkt, 0, &mut name_buf)
    });
    assert_eq!(decoded_len, Ok(("example.com", valid_pkt.len())));

    let dirs = ALLOC.assert_zero_allocs("CacheDirectives::parse", || {
        CacheDirectives::parse("public, s-maxage=60, stale-while-revalidate=30")
    });
    let priv_dirs = ALLOC.assert_zero_allocs("CacheDirectives::parse(private_quoted)", || {
        CacheDirectives::parse("private=\"Set-Cookie, Authorization\", max-age=3600")
    });
    assert!(priv_dirs.private);
    assert_eq!(priv_dirs.max_age, Some(3600));
    assert_eq!(priv_dirs.effective_edge_ttl(), None);
    let mut cache = EdgeCache::new();
    assert!(cache.store("cdn:/app.js".into(), b"body".to_vec(), dirs, 100));
    let hit = ALLOC.assert_zero_allocs("EdgeCache::lookup(hit)", || {
        cache.lookup("cdn:/app.js", 120)
    });
    assert!(matches!(hit, CacheDecision::HitFresh(_)));
}

fn check_expanded_transport_and_tunnel_budgets() {
    use level_20_network_edge::http_edge::{BackendNode, L7LoadBalancer};
    use level_20_network_edge::tls_pqc_tunnels::{WireGuardCryptokeyRouter, WireGuardPeer};
    use level_20_network_edge::transport::SynCookieEngine;
    use std::net::SocketAddr;

    // SYN cookie verify + L7LoadBalancer + WireGuard
    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let engine = SynCookieEngine::new([0x5Au8; 32]);
    let cookie = engine.issue(client, 443, 777, 10);
    let syn_ok = ALLOC.assert_zero_allocs("SynCookieEngine::verify", || {
        engine.verify(client, 443, 778, cookie.wrapping_add(1), 10)
    });
    assert!(syn_ok.is_ok());

    let lb = L7LoadBalancer::new(
        vec![
            BackendNode::healthy_with_inflight("app-1", 10),
            BackendNode::healthy_with_inflight("app-2", 2),
        ],
        2,
        16,
    );
    assert!(
        ALLOC
            .assert_zero_allocs("L7LoadBalancer::select_p2c", || lb.select_p2c(42))
            .is_ok()
    );
    assert!(
        ALLOC
            .assert_zero_allocs("L7LoadBalancer::select_consistent", || {
                lb.select_consistent("user:1001")
            })
            .is_ok()
    );

    let peer_a = [0xA1u8; 32];
    let wg = WireGuardCryptokeyRouter::new(
        vec![WireGuardPeer {
            public_key: peer_a,
            allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 0, 0), 16).unwrap()],
        }],
        [0x44u8; 32],
    );
    let wg_cookie = wg.issue_stateless_cookie(Ipv4Addr::new(198, 51, 100, 7), 50);
    assert_eq!(
        ALLOC.assert_zero_allocs("WireGuard::route_outbound", || {
            wg.route_outbound(Ipv4Addr::new(10, 20, 1, 1))
        }),
        Some(peer_a)
    );
    assert!(ALLOC.assert_zero_allocs("WireGuard::verify_inbound", || {
        wg.verify_inbound_source(&peer_a, Ipv4Addr::new(10, 20, 1, 1))
    }));
    assert!(
        ALLOC
            .assert_zero_allocs("WireGuard::verify_cookie", || {
                wg.verify_stateless_cookie(Ipv4Addr::new(198, 51, 100, 7), &wg_cookie, 50)
            })
            .is_ok()
    );
}

fn check_expanded_security_and_cloud_budgets() {
    check_firewall_budgets();
    check_waf_zt_and_cloud_budgets();
}

fn check_firewall_budgets() {
    use level_20_network_edge::ip_link::{FiveTuple, TransportProto};
    use level_20_network_edge::zero_trust_security::{
        FirewallAction, FirewallRule, PacketMeta, StatefulFirewall, TrafficDirection,
    };

    let mut fw = StatefulFirewall::new(
        vec![
            FirewallRule {
                direction: TrafficDirection::Egress,
                proto: TransportProto::Tcp,
                dst_cidr: Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap(),
                dst_port: 443,
                action: FirewallAction::Allow,
            },
            FirewallRule {
                direction: TrafficDirection::Egress,
                proto: TransportProto::Udp,
                dst_cidr: Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap(),
                dst_port: 53,
                action: FirewallAction::Allow,
            },
        ],
        60,
    );
    let syn_pkt = PacketMeta {
        direction: TrafficDirection::Egress,
        tuple: FiveTuple {
            src_ip: Ipv4Addr::new(10, 0, 1, 5),
            src_port: 50_000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 443,
            proto: TransportProto::Tcp,
        },
        tcp_syn: true,
        tcp_ack: false,
        tcp_fin_or_rst: false,
    };
    assert_eq!(fw.evaluate(syn_pkt, 10), FirewallAction::Allow);
    let syn_ack_reply = PacketMeta {
        direction: TrafficDirection::Ingress,
        tuple: FiveTuple {
            src_ip: syn_pkt.tuple.dst_ip,
            src_port: syn_pkt.tuple.dst_port,
            dst_ip: syn_pkt.tuple.src_ip,
            dst_port: syn_pkt.tuple.src_port,
            proto: TransportProto::Tcp,
        },
        tcp_syn: true,
        tcp_ack: true,
        tcp_fin_or_rst: false,
    };
    assert_eq!(
        ALLOC.assert_zero_allocs("StatefulFirewall::evaluate(reverse_syn_ack)", || {
            fw.evaluate(syn_ack_reply, 11)
        }),
        FirewallAction::Allow
    );
    let established = PacketMeta {
        tcp_syn: false,
        tcp_ack: true,
        ..syn_pkt
    };
    assert_eq!(
        ALLOC.assert_zero_allocs("StatefulFirewall::evaluate(established)", || {
            fw.evaluate(established, 12)
        }),
        FirewallAction::Allow
    );
    let udp_pkt = PacketMeta {
        direction: TrafficDirection::Egress,
        tuple: FiveTuple {
            src_ip: Ipv4Addr::new(10, 0, 1, 5),
            src_port: 53_000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 53,
            proto: TransportProto::Udp,
        },
        tcp_syn: false,
        tcp_ack: false,
        tcp_fin_or_rst: false,
    };
    assert_eq!(fw.evaluate(udp_pkt, 20), FirewallAction::Allow);
    let udp_reply = PacketMeta {
        direction: TrafficDirection::Ingress,
        tuple: FiveTuple {
            src_ip: udp_pkt.tuple.dst_ip,
            src_port: udp_pkt.tuple.dst_port,
            dst_ip: udp_pkt.tuple.src_ip,
            dst_port: udp_pkt.tuple.src_port,
            proto: TransportProto::Udp,
        },
        tcp_syn: false,
        tcp_ack: false,
        tcp_fin_or_rst: false,
    };
    assert_eq!(
        ALLOC.assert_zero_allocs("StatefulFirewall::evaluate(udp_return)", || {
            fw.evaluate(udp_reply, 25)
        }),
        FirewallAction::Allow
    );
}

fn check_waf_zt_and_cloud_budgets() {
    use level_20_network_edge::cloud_primitives::{
        CloudPrimitivesError, PresignedS3Request, SigV4Signer, WorkflowEngine,
        sign_presigned_s3_request, verify_presigned_s3_request,
    };
    use level_20_network_edge::rpc_mqtt::{RpcMqttError, extract_tag_inner, parse_xmlrpc_bounded};
    use level_20_network_edge::zero_trust_security::{
        DevicePosture, ZeroTrustVerifier, evaluate_zero_trust_access, inspect_waf_request,
    };

    let waf_err = ALLOC.assert_zero_allocs("inspect_waf_request(null_byte_reject)", || {
        inspect_waf_request("/files/a%00.png", 5, 2048)
    });
    assert!(waf_err.is_err());
    let (clean_res, clean_allocs) =
        ALLOC.measure_stats(|| inspect_waf_request("/api/v1/orders?page=2", 5, 2048));
    assert!(clean_res.is_ok());
    assert!(
        clean_allocs.allocs <= 1,
        "clean WAF request allocated {} times",
        clean_allocs.allocs
    );

    let mut verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    let healthy = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
        cert_sha256: [0x11u8; 32],
    };
    // Warm up replay cache storage once, then assert zero allocations on steady-state allow.
    let warmup = verifier.issue("eng-0", "sre", "prod-admin", 100, 200, [0x01; 16], healthy);
    assert!(
        evaluate_zero_trust_access(&mut verifier, &warmup, healthy, "prod-admin", &["sre"], 150)
            .is_ok()
    );
    let assertion = verifier.issue("eng-42", "sre", "prod-admin", 100, 200, [0x02; 16], healthy);
    let token = ALLOC.assert_zero_allocs("evaluate_zero_trust_access(allow)", || {
        evaluate_zero_trust_access(
            &mut verifier,
            &assertion,
            healthy,
            "prod-admin",
            &["sre"],
            150,
        )
    });
    assert_eq!(token.unwrap().principal(), "eng-42");

    let tag = ALLOC.assert_zero_allocs("extract_tag_inner", || {
        extract_tag_inner("<methodName>edge.ping</methodName>", "methodName")
    });
    assert_eq!(tag, Some("edge.ping"));

    let mut wf = WorkflowEngine::new();
    let _ = wf
        .run_step(
            "reserve_stock",
            "release_stock",
            || Ok("res-77".to_string()),
        )
        .unwrap();
    let replay_res = ALLOC.assert_zero_allocs("WorkflowEngine::run_step(replay)", || {
        wf.run_step("reserve_stock", "release_stock", || {
            Ok("should-not-run".to_string())
        })
    });
    assert_eq!(replay_res.unwrap().as_ref(), "res-77");

    // SigV4 verify_presigned_s3_request: zero allocs on both valid and forged signatures
    let signer = SigV4Signer::from_secret_bytes(b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
    let valid_s3 = sign_presigned_s3_request(
        &signer,
        "20261227",
        "eu-central-1",
        "GET",
        "edge-artifacts",
        "releases/v1.bin",
        "UNSIGNED-PAYLOAD",
        &["host"],
        1_000,
        1_600,
    )
    .expect("valid presigned request");
    let verify_s3 = |req: &PresignedS3Request| {
        verify_presigned_s3_request(
            &signer,
            "20261227",
            "eu-central-1",
            req,
            "GET",
            "edge-artifacts",
            "releases/v1.bin",
            "UNSIGNED-PAYLOAD",
            1_200,
        )
        .map(|env| env.authorized_key() == "releases/v1.bin")
    };
    let ok_s3 = ALLOC.assert_zero_allocs("verify_presigned_s3_request(valid)", || {
        verify_s3(&valid_s3)
    });
    assert_eq!(ok_s3, Ok(true));
    let forged_s3 = PresignedS3Request::from_wire_parts(
        "GET",
        "edge-artifacts",
        "releases/v1.bin",
        "UNSIGNED-PAYLOAD",
        "host",
        1_000,
        1_600,
        [0xFFu8; 32],
    );
    let err_s3 = ALLOC.assert_zero_allocs("verify_presigned_s3_request(invalid)", || {
        verify_s3(&forged_s3)
    });
    assert_eq!(err_s3, Err(CloudPrimitivesError::InvalidPresignedSignature));

    // parse_xmlrpc_bounded: zero allocs on pre-auth reject paths, bounded on clean call
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_xmlrpc_bounded(too_large)", || {
            parse_xmlrpc_bounded("<methodCall><methodName>x</methodName></methodCall>", 16)
        }),
        Err(RpcMqttError::XmlTooLarge { max_bytes: 16 })
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_xmlrpc_bounded(xxe_doctype)", || {
            parse_xmlrpc_bounded("<!DOCTYPE foo><methodCall/>", 256)
        }),
        Err(RpcMqttError::XxeOrDtdForbidden)
    );
    assert!(matches!(
        ALLOC.assert_zero_allocs("parse_xmlrpc_bounded(comment)", || {
            parse_xmlrpc_bounded("<!-- comment --><methodCall/>", 256)
        }),
        Err(RpcMqttError::MalformedXmlRpc { .. })
    ));
    let (xml_ok, xml_allocs) = ALLOC.measure_stats(|| {
        parse_xmlrpc_bounded(
            "<methodCall><methodName>edge.ping</methodName></methodCall>",
            256,
        )
    });
    assert_eq!(xml_ok.unwrap().method_name, "edge.ping");
    assert!(xml_allocs.allocs <= 1, "allocs={}", xml_allocs.allocs);
}
