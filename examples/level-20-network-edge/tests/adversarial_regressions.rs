#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, EdgeQueue, S3BucketStore, WorkflowEngine, WorkflowLimits,
};
use level_20_network_edge::http_edge::{
    HttpEdgeError, ReverseProxySanitizer, validate_http1_framing,
};
use level_20_network_edge::ip_link::{FiveTuple, Ipv4Cidr, TransportProto};
use level_20_network_edge::routing_dns_edge::{
    BgpOrigin, BgpRoute, CacheDecision, CacheDirectives, EdgeCache, RoutingEdgeError,
    decode_dns_qname, select_best_bgp_path,
};
use level_20_network_edge::rpc_mqtt::{
    MqttAclRule, MqttQos, MqttQosStage, MqttQosTracker, RpcMqttError, XmlRpcValue,
    authorize_mqtt_topic, mqtt_topic_matches, parse_xmlrpc_bounded,
};
use level_20_network_edge::transport::{QuicConnection, QuicStreamBuffer, TransportError};
use level_20_network_edge::zero_trust_security::{
    BoundedRingAuditSink, DomainCategory, FirewallAction, FirewallRule, OutboundGateway,
    PacketMeta, StatefulFirewall, TrafficDirection, inspect_waf_request,
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

#[test]
fn quic_reassembler_trims_overlaps_bounds_empty_floods_and_keeps_total_pending_atomic() {
    // 1) Overlapping frames deliver all trailing bytes without orphaning pending entries
    let mut buf = QuicStreamBuffer::with_frame_limits(64, 64, 8);
    buf.push_frame(0, b"hello").unwrap();
    buf.push_frame(3, b"lo_world").unwrap();
    assert_eq!(buf.delivered(), b"hello_world");
    assert_eq!(buf.pending_bytes(), 0);
    assert_eq!(buf.pending_frames(), 0);

    // Conflicting overlap is rejected without mutating state
    buf.push_frame(15, b"abc").unwrap();
    assert!(matches!(
        buf.push_frame(16, b"ZZ"),
        Err(TransportError::StreamFrameConflict { .. })
    ));
    assert_eq!(buf.pending_bytes(), 3);

    // 2) 10,000 distinct 0-byte out-of-order frames leave pending bounded at 0
    for off in 100..10_100 {
        buf.push_frame(off, b"").unwrap();
    }
    assert_eq!(buf.pending_frames(), 1);
    assert_eq!(buf.pending_bytes(), 3);

    // 3) 1-byte out-of-order frames beyond max_pending_frames return StreamFrameLimitExceeded
    let mut small = QuicStreamBuffer::with_frame_limits(1024, 1024, 3);
    small.push_frame(10, b"a").unwrap();
    small.push_frame(20, b"b").unwrap();
    small.push_frame(30, b"c").unwrap();
    assert_eq!(
        small.push_frame(40, b"d"),
        Err(TransportError::StreamFrameLimitExceeded {
            stream_id: 0,
            max_frames: 3,
        })
    );

    // 4) QuicConnection::push_stream_frame never diverges total_pending_bytes on error
    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let mut conn = QuicConnection::with_limits([1; 8], client, [0x77; 32], true, 4, 16, 8, 32, 4);
    conn.push_stream_frame(0, 4, b"567890").unwrap(); // 6 pending bytes
    assert_eq!(conn.total_pending_bytes(), 6);
    // Delivering offset 0..4 + pending 4..10 = 10 > max_delivered_bytes (8) must fail atomically
    assert!(conn.push_stream_frame(0, 0, b"1234").is_err());
    assert_eq!(conn.total_pending_bytes(), 6);
}

#[test]
fn bgp_condorcet_med_cycle_is_permutation_invariant_and_rejects_mixed_prefixes() {
    let p1 = Ipv4Cidr::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap();
    let p2 = Ipv4Cidr::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap();

    // Mixed prefixes rejected
    let mixed = [
        BgpRoute {
            prefix: p1,
            local_pref: 100,
            as_path: vec![65001, 64512],
            origin: BgpOrigin::Igp,
            med: 10,
            peer_id: 1,
        },
        BgpRoute {
            prefix: p2,
            local_pref: 100,
            as_path: vec![65002, 64512],
            origin: BgpOrigin::Igp,
            med: 5,
            peer_id: 2,
        },
    ];
    assert_eq!(
        select_best_bgp_path(64500, &mixed, &[]),
        Err(RoutingEdgeError::MixedBgpPrefixes)
    );

    // 3-route Condorcet cycle (A from AS 65001 high MED / low peer_id, B from AS 65001 low MED / high peer_id,
    // C from AS 65002 mid peer_id): every permutation must pick the exact same winner!
    let r_a = BgpRoute {
        prefix: p1,
        local_pref: 100,
        as_path: vec![65001, 64512],
        origin: BgpOrigin::Igp,
        med: 20,
        peer_id: 1,
    };
    let r_b = BgpRoute {
        prefix: p1,
        local_pref: 100,
        as_path: vec![65001, 64512],
        origin: BgpOrigin::Igp,
        med: 5,
        peer_id: 3,
    };
    let r_c = BgpRoute {
        prefix: p1,
        local_pref: 100,
        as_path: vec![65002, 64512],
        origin: BgpOrigin::Igp,
        med: 50,
        peer_id: 2,
    };
    let perms = [
        [r_a.clone(), r_b.clone(), r_c.clone()],
        [r_a.clone(), r_c.clone(), r_b.clone()],
        [r_b.clone(), r_a.clone(), r_c.clone()],
        [r_b.clone(), r_c.clone(), r_a.clone()],
        [r_c.clone(), r_a.clone(), r_b.clone()],
        [r_c.clone(), r_b.clone(), r_a.clone()],
    ];
    for perm in &perms {
        let best = select_best_bgp_path(64500, perm, &[]).unwrap();
        // AS 65001 winner is r_b (MED 5 < 20, peer_id 3); AS 65002 winner is r_c (peer_id 2);
        // Comparing winners without MED: r_c (peer_id 2) beats r_b (peer_id 3)!
        assert_eq!(best.peer_id, 2);
    }
}

#[test]
fn dns_qname_and_cdn_cache_enforce_label_pointer_directive_and_swr_invariants() {
    // Reject embedded '.' in DNS label
    let dot_label = [5, b'a', b'.', b'b', b'c', b'd', 0];
    assert_eq!(
        decode_dns_qname(&dot_label, 0),
        Err(RoutingEdgeError::InvalidDnsLabel)
    );
    // Reject control byte in DNS label
    let ctl_label = [3, b'a', 0x07, b'b', 0];
    assert_eq!(
        decode_dns_qname(&ctl_label, 0),
        Err(RoutingEdgeError::InvalidDnsLabel)
    );
    // Reject forward compression pointer (offset 0 -> target 2)
    let fwd_ptr = [0xC0, 0x02, 3, b'c', b'o', b'm', 0];
    assert_eq!(
        decode_dns_qname(&fwd_ptr, 0),
        Err(RoutingEdgeError::DnsCompressionLoop { offset: 2 })
    );

    // CDN cache-key length-prefixed collision defense
    let hdrs = BTreeMap::new();
    let k1 = EdgeCache::build_cache_key("a|b", "c", &[], &hdrs).unwrap();
    let k2 = EdgeCache::build_cache_key("a", "b|c", &[], &hdrs).unwrap();
    assert_ne!(k1, k2);

    // CacheDirectives: no-cache, must-revalidate, quoted integer
    let nc = CacheDirectives::parse("public, max-age=\"60\", no-cache");
    assert!(nc.no_cache);
    assert_eq!(nc.max_age, Some(60));
    assert_eq!(nc.effective_edge_ttl(), None);

    let mr =
        CacheDirectives::parse("public, max-age=10, stale-while-revalidate=30, must-revalidate");
    assert!(mr.must_revalidate);
    let mut cache = EdgeCache::new();
    assert!(cache.store("mr".into(), b"v1".to_vec(), mr, 100));
    assert_eq!(cache.lookup("mr", 115), CacheDecision::MissFetchOrigin);

    // SWR serves stale body while coalescing concurrent background refreshes (RFC 5861 §3)
    let swr = CacheDirectives::parse("public, max-age=10, stale-while-revalidate=30");
    assert!(cache.store("swr".into(), b"v1".to_vec(), swr, 120));
    let in_flight_before = cache.in_flight_len();
    assert_eq!(
        cache.lookup("swr", 135),
        CacheDecision::HitStaleWhileRevalidate(Arc::from(b"v1".as_slice()))
    );
    assert_eq!(cache.in_flight_len(), in_flight_before + 1);
    assert_eq!(
        cache.lookup("swr", 135),
        CacheDecision::HitStaleWhileRevalidateCoalesced(Arc::from(b"v1".as_slice()))
    );
    assert_eq!(cache.in_flight_len(), in_flight_before + 1);

    // proxy-revalidate disables SWR on shared edge caches (RFC 9111 §5.2.2.8)
    let pr =
        CacheDirectives::parse("public, max-age=10, stale-while-revalidate=30, proxy-revalidate");
    assert!(pr.proxy_revalidate);
    assert!(cache.store("pr".into(), b"v1".to_vec(), pr, 200));
    assert_eq!(cache.lookup("pr", 215), CacheDecision::MissFetchOrigin);
}

#[test]
fn http1_framing_and_reverse_proxy_block_smuggling_crlf_and_unsafe_connection_stripping() {
    assert_eq!(
        validate_http1_framing(&[
            ("Transfer-Encoding", "chunked"),
            ("Transfer-Encoding", "chunked"),
        ]),
        Err(HttpEdgeError::InvalidTransferEncoding { header_index: 1 })
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length ", "10")]),
        Err(HttpEdgeError::InvalidHeaderName { header_index: 0 })
    );
    assert_eq!(
        validate_http1_framing(&[("X-Test", "ok\r\nInjected: 1")]),
        Err(HttpEdgeError::InvalidHeaderValue { header_index: 0 })
    );

    let sanitizer =
        ReverseProxySanitizer::new(vec![Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()]);
    let crlf_in = vec![("X-Foo".into(), "bar\r\nEvil: 1".into())];
    assert_eq!(
        sanitizer.sanitize_request_headers(Ipv4Addr::new(10, 0, 0, 1), &crlf_in),
        Err(HttpEdgeError::InvalidHeaderValue { header_index: 0 })
    );

    let multi_xff = vec![
        ("Host".into(), "api.example".into()),
        ("Authorization".into(), "Bearer sec".into()),
        (
            "Connection".into(),
            "Host, Authorization, keep-alive".into(),
        ),
        ("X-Forwarded-For".into(), "1.1.1.1".into()),
        ("X-Forwarded-For".into(), "2.2.2.2".into()),
        ("Forwarded".into(), "for=1.1.1.1".into()),
    ];
    let out = sanitizer
        .sanitize_request_headers(Ipv4Addr::new(10, 0, 0, 5), &multi_xff)
        .unwrap();
    assert!(out.iter().any(|(k, v)| k == "Host" && v == "api.example"));
    assert!(
        out.iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer sec")
    );
    assert!(
        out.iter()
            .any(|(k, v)| k == "X-Forwarded-For" && v == "1.1.1.1, 2.2.2.2, 10.0.0.5")
    );
    assert!(
        out.iter()
            .any(|(k, v)| k == "Forwarded" && v == "for=1.1.1.1, for=10.0.0.5")
    );
}

#[test]
fn firewall_state_machine_enforces_flags_direction_and_closing_linger() {
    let cidr = Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap();
    let mut fw = StatefulFirewall::new(
        vec![
            FirewallRule {
                direction: TrafficDirection::Egress,
                proto: TransportProto::Tcp,
                dst_cidr: cidr,
                dst_port: 443,
                action: FirewallAction::Allow,
            },
            FirewallRule {
                direction: TrafficDirection::Egress,
                proto: TransportProto::Udp,
                dst_cidr: cidr,
                dst_port: 53,
                action: FirewallAction::Allow,
            },
        ],
        20,
    );
    let tcp_tuple = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 0, 5),
        src_port: 40_000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto: TransportProto::Tcp,
    };
    // SYN+FIN/RST rejected
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: tcp_tuple,
                tcp_syn: true,
                tcp_ack: false,
                tcp_fin_or_rst: true,
            },
            10,
        ),
        FirewallAction::Deny
    );
    // Open TCP flow, establish, and verify FIN/RST enters linger instead of immediate wipe
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: tcp_tuple,
                tcp_syn: true,
                tcp_ack: false,
                tcp_fin_or_rst: false,
            },
            10,
        ),
        FirewallAction::Allow
    );
    let tcp_rev = FiveTuple {
        src_ip: tcp_tuple.dst_ip,
        src_port: tcp_tuple.dst_port,
        dst_ip: tcp_tuple.src_ip,
        dst_port: tcp_tuple.src_port,
        proto: TransportProto::Tcp,
    };
    // Wrong direction on existing reverse tuple is denied
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: tcp_rev,
                tcp_syn: true,
                tcp_ack: true,
                tcp_fin_or_rst: false,
            },
            11,
        ),
        FirewallAction::Deny
    );
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Ingress,
                tuple: tcp_rev,
                tcp_syn: true,
                tcp_ack: true,
                tcp_fin_or_rst: false,
            },
            11,
        ),
        FirewallAction::Allow
    );
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Ingress,
                tuple: tcp_rev,
                tcp_syn: false,
                tcp_ack: true,
                tcp_fin_or_rst: true,
            },
            12,
        ),
        FirewallAction::Allow
    );
    assert_eq!(fw.active_connections(), 1); // still lingering, not immediately wiped

    // Bidirectional UDP flow stays alive across multiple idle_ttl_secs intervals on return packets
    let udp_out = FiveTuple {
        dst_port: 53,
        proto: TransportProto::Udp,
        ..tcp_tuple
    };
    let udp_rev = FiveTuple {
        src_ip: udp_out.dst_ip,
        src_port: udp_out.dst_port,
        dst_ip: udp_out.src_ip,
        dst_port: udp_out.src_port,
        proto: TransportProto::Udp,
    };
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: udp_out,
                tcp_syn: false,
                tcp_ack: false,
                tcp_fin_or_rst: false,
            },
            100,
        ),
        FirewallAction::Allow
    );
    for ts in [115u64, 130, 145, 160] {
        assert_eq!(
            fw.evaluate(
                PacketMeta {
                    direction: TrafficDirection::Ingress,
                    tuple: udp_rev,
                    tcp_syn: false,
                    tcp_ack: false,
                    tcp_fin_or_rst: false,
                },
                ts,
            ),
            FirewallAction::Allow
        );
    }
}

#[test]
fn waf_and_outbound_gateway_enforce_normalization_and_dns_checks() {
    // WAF: 4x percent-encoded traversal and normalized SQLi tricks
    let quad =
        inspect_waf_request("/files/%2525252e%2525252e%2525252fetc/passwd", 5, 2048).unwrap();
    assert!(quad.blocked);
    assert!(quad.matched_rules.contains(&"PATH_TRAVERSAL"));

    for sqli in [
        "/search?q=1'+OR+1=1",
        "/search?q=UNION%09SELECT+password",
        "/search?q=1'/**/OR/**/1=1",
    ] {
        let v = inspect_waf_request(sqli, 5, 2048).unwrap();
        assert!(v.blocked, "expected SQLi blocked for {sqli}: {v:?}");
        assert!(v.matched_rules.contains(&"SQLI_SIGNATURE"));
    }

    // OutboundGateway: malformed DNS rejected, dot-padded blocked suffix matched
    let mut gw = OutboundGateway::new(
        vec![".evil.example.".to_string()],
        vec![443],
        BoundedRingAuditSink::new(8),
    );
    let src = Ipv4Addr::new(10, 0, 0, 1);
    assert!(!gw.evaluate_egress(1, src, "bad..domain", 443, DomainCategory::CorporateAllowed));
    assert!(!gw.evaluate_egress(
        2,
        src,
        "sub.evil.example.",
        443,
        DomainCategory::CorporateAllowed
    ));
}

#[test]
fn xmlrpc_mqtt_queue_workflow_and_s3_enforce_protocol_and_budget_invariants() {
    // XML-RPC allows benign "system ready" and rejects comment hijacking
    let benign = "<methodCall><methodName>status.get</methodName><params>\
        <param><value><string>system ready</string></value></param></params></methodCall>";
    let call = parse_xmlrpc_bounded(benign, 4096).unwrap();
    assert_eq!(
        call.params,
        vec![XmlRpcValue::String("system ready".into())]
    );

    let comment_hijack = "<!--<methodName>safe</methodName>-->\
        <methodCall><methodName>evil</methodName></methodCall>";
    assert!(parse_xmlrpc_bounded(comment_hijack, 4096).is_err());

    // MQTT: NUL rejected, malformed filter rejected even on early mismatch, subset ACL, QoS TTL
    assert_eq!(
        mqtt_topic_matches("a/b", "a/b\0"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    assert_eq!(
        mqtt_topic_matches("x/y/#/z", "a/b"),
        Err(RpcMqttError::InvalidMqttTopic)
    );
    let acl = [MqttAclRule {
        client_id: "c1".into(),
        topic_filter: "factory/#".into(),
        can_publish: false,
        can_subscribe: true,
    }];
    assert_eq!(
        authorize_mqtt_topic(&acl, "c1", "factory/line1/+", false),
        Ok(true)
    );
    assert_eq!(authorize_mqtt_topic(&acl, "c1", "#", false), Ok(false));

    let mut qos = MqttQosTracker::new();
    assert_eq!(
        qos.publish(0, MqttQos::AtLeastOnce1),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 0 })
    );
    assert_eq!(
        qos.publish_with_ttl(10, MqttQos::AtLeastOnce1, 100, 30),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(
        qos.publish_with_ttl(10, MqttQos::AtLeastOnce1, 105, 30),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 10 })
    );
    assert_eq!(
        qos.on_puback(10, 130),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 10 })
    );

    // EdgeQueue affine lease fencing & DLQ idempotency
    let mut q = EdgeQueue::new(4, 1, 10);
    let id = q.enqueue("dup-key", b"x".to_vec(), 0).unwrap().unwrap();
    let lease = q.lease_next(0).unwrap();
    assert_eq!(lease.msg_id(), id);
    // Expired lease fails
    assert_eq!(
        q.ack(lease, 10),
        Err(CloudPrimitivesError::InvalidLease { msg_id: id })
    );
    // After expiry (attempts == max_attempts), lease_next routes to DLQ; re-enqueueing same key is deduplicated
    assert!(q.lease_next(10).is_none());
    assert_eq!(q.dlq().len(), 1);
    assert_eq!(q.enqueue("dup-key", b"x".to_vec(), 11), Ok(None));

    let id2 = q.enqueue("nack-key", b"y".to_vec(), 11).unwrap().unwrap();
    let lease2 = q.lease_next(11).unwrap();
    assert_eq!(lease2.msg_id(), id2);
    assert_eq!(q.nack(lease2, 12), Ok(true));
    assert_eq!(q.enqueue("nack-key", b"y".to_vec(), 13), Ok(None));

    // WorkflowEngine limits
    let mut wf = WorkflowEngine::with_limits(WorkflowLimits::new(2, 2, 8));
    wf.run_step("s1", "c1", || Ok("ok1".into())).unwrap();
    assert!(matches!(
        wf.run_step("s2", "c2", || Ok("too-long-payload".into())),
        Err(CloudPrimitivesError::WorkflowPayloadTooLarge { .. })
    ));
    wf.run_step("s2", "c2", || Ok("ok2".into())).unwrap();
    assert_eq!(
        wf.run_step("s3", "c3", || Ok("ok3".into())),
        Err(CloudPrimitivesError::WorkflowStepLimitExceeded { max_steps: 2 })
    );
    assert_eq!(wf.compensate_all(), vec!["c2", "c1"]);

    // S3BucketStore per-part and total byte caps with RAII MultipartUploadGuard
    let mut s3 = S3BucketStore::with_byte_limits("b", true, 4, 2, 2, 10, 4, 6);
    let mut upload = s3.begin_multipart("obj").unwrap();
    let p1 = std::num::NonZeroU16::new(1).unwrap();
    let p2 = std::num::NonZeroU16::new(2).unwrap();
    assert_eq!(
        upload.upload_part(p1, vec![0u8; 5]),
        Err(CloudPrimitivesError::MultipartPartTooLarge {
            size: 5,
            max_bytes: 4,
        })
    );
    upload.upload_part(p1, vec![1u8; 4]).unwrap();
    assert_eq!(
        upload.upload_part(p2, vec![2u8; 3]),
        Err(CloudPrimitivesError::MultipartTotalTooLarge {
            size: 7,
            max_bytes: 6,
        })
    );
    upload.upload_part(p2, vec![2u8; 2]).unwrap();
    let obj = upload.complete().unwrap();
    assert_eq!(obj.bytes.len(), 6);

    // S3BucketStore per-object & total bucket byte caps with version eviction accounting
    let mut capped = S3BucketStore::with_object_byte_limits("c", true, 4, 2, 2, 8, 8, 16, 8, 12);
    assert_eq!(
        capped.put_object("huge", vec![0u8; 9], None, false),
        Err(CloudPrimitivesError::ObjectTooLarge {
            size: 9,
            max_bytes: 8,
        })
    );
    assert_eq!(capped.stored_total_bytes(), 0);

    capped.put_object("k1", vec![1u8; 6], None, false).unwrap();
    capped.put_object("k1", vec![2u8; 6], None, false).unwrap();
    assert_eq!(capped.stored_total_bytes(), 12);

    // Adding a new key exceeds total cap (12 + 1 > 12)
    assert_eq!(
        capped.put_object("k2", vec![3u8; 1], None, false),
        Err(CloudPrimitivesError::BucketByteLimitExceeded {
            size: 13,
            max_bytes: 12,
        })
    );
    // Overwriting k1 evicts oldest 6-byte version, so a 4-byte v3 succeeds (12 - 6 + 4 = 10)
    capped.put_object("k1", vec![4u8; 4], None, false).unwrap();
    assert_eq!(capped.stored_total_bytes(), 10);
    // Now a 2-byte object on k2 fits exactly (10 + 2 = 12)
    capped.put_object("k2", vec![5u8; 2], None, false).unwrap();
    assert_eq!(capped.stored_total_bytes(), 12);
}
