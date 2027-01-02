#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::S3BucketLimits;
use level_20_network_edge::cloud_primitives::{CloudPrimitivesError, S3BucketStore};
use level_20_network_edge::ip_link::{
    DhcpLeaseTable, DhcpMode, Icmpv6Message, IpLinkError, parse_icmpv6,
};
use level_20_network_edge::routing_dns_edge::EdgeCache;
use level_20_network_edge::rpc_mqtt::{MqttQos, MqttQosStage, MqttQosTracker};
use level_20_network_edge::transport::{QuicStreamBuffer, TransportError};
use level_20_network_edge::zero_trust_security::inspect_waf_request;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn edge_cache_vary_preserves_tenant_case_and_normalizes_accept_encoding() {
    let mut hdrs_upper = BTreeMap::new();
    hdrs_upper.insert("X-Tenant-Id".to_string(), "TenantA".to_string());
    hdrs_upper.insert("Accept-Encoding".to_string(), "GZIP, BR".to_string());

    let mut hdrs_lower = BTreeMap::new();
    hdrs_lower.insert("X-Tenant-Id".to_string(), "tenanta".to_string());
    hdrs_lower.insert("Accept-Encoding".to_string(), "gzip, br".to_string());

    let key_upper = EdgeCache::build_cache_key(
        "cdn.example",
        "/api/data",
        &["X-Tenant-Id", "Accept-Encoding"],
        &hdrs_upper,
    )
    .expect("upper key");
    let key_lower = EdgeCache::build_cache_key(
        "cdn.example",
        "/api/data",
        &["X-Tenant-Id", "Accept-Encoding"],
        &hdrs_lower,
    )
    .expect("lower key");

    assert_ne!(
        key_upper, key_lower,
        "distinct-case X-Tenant-Id values must never collide"
    );

    let mut hdrs_same_tenant = BTreeMap::new();
    hdrs_same_tenant.insert("X-Tenant-Id".to_string(), "TenantA".to_string());
    hdrs_same_tenant.insert("Accept-Encoding".to_string(), "gzip, br".to_string());
    let key_same_tenant = EdgeCache::build_cache_key(
        "cdn.example",
        "/api/data",
        &["X-Tenant-Id", "Accept-Encoding"],
        &hdrs_same_tenant,
    )
    .expect("same tenant key");

    assert_eq!(
        key_upper, key_same_tenant,
        "Accept-Encoding must remain case-insensitive"
    );
}

#[test]
fn waf_blocks_mysql_executable_comments_and_handles_literal_percent25() {
    // MySQL executable comments (both raw query and URL query) must trigger SQLI_SIGNATURE
    for payload in [
        "1+/*!50000UNION*/+/*!50000SELECT*/+1",
        "/search?q=1+/*!50000UNION*/+/*!50000SELECT*/+1",
        "/search?q=1/*!UNION*//*!SELECT*/1",
    ] {
        let verdict = inspect_waf_request(payload, 5, 2048).expect("valid payload");
        assert!(
            verdict.blocked,
            "expected SQLi blocked for {payload}: {verdict:?}"
        );
        assert!(verdict.matched_rules.contains(&"SQLI_SIGNATURE"));
    }

    // Legitimate RFC 3986 %25 (encoded literal '%') must be accepted with score 0
    for benign in ["/search?q=50%25+off", "/discount?rate=100%25"] {
        let verdict = inspect_waf_request(benign, 5, 2048).expect("valid %25");
        assert_eq!(
            verdict.anomaly_score, 0,
            "false positive for {benign}: {verdict:?}"
        );
        assert!(!verdict.blocked);
        assert!(verdict.matched_rules.is_empty());
    }

    // Actual double-encoding must still be caught with PATH_TRAVERSAL + DOUBLE_ENCODING
    let double_enc =
        inspect_waf_request("%252e%252e%252fetc%252fpasswd", 5, 2048).expect("double enc");
    assert!(double_enc.blocked);
    assert!(double_enc.matched_rules.contains(&"PATH_TRAVERSAL"));
    assert!(double_enc.matched_rules.contains(&"DOUBLE_ENCODING"));

    // Double-encoded NUL byte must still be rejected as MalformedEncoding
    assert!(inspect_waf_request("/files/a%2500.png", 5, 2048).is_err());
}

#[test]
fn icmpv6_routes_nonzero_codes_to_other() {
    for msg_type in [2u8, 128, 129, 133, 134, 135, 136] {
        let pkt = [msg_type, 1, 0, 0, 0, 0, 0x05, 0x00];
        assert_eq!(
            parse_icmpv6(&pkt),
            Ok(Icmpv6Message::Other { msg_type, code: 1 }),
            "non-zero code on ICMPv6 type {msg_type} must map to Other"
        );
    }

    assert_eq!(
        parse_icmpv6(&[2, 0, 0, 0, 0, 0, 0x05, 0x00]),
        Ok(Icmpv6Message::PacketTooBig { mtu: 1280 })
    );
    assert_eq!(
        parse_icmpv6(&[135, 0, 0, 0, 0, 0, 0, 0]),
        Ok(Icmpv6Message::NeighborSolicitation)
    );
}

#[test]
fn dhcp_lease_table_enforces_ip_family_on_allocation_and_renewal() {
    let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
    let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10));

    // IPv4-only pool rejects IPv6 mode
    let mut v4_table = DhcpLeaseTable::new(vec![v4]);
    assert_eq!(
        v4_table.allocate("client-6", DhcpMode::Ipv6SarrStateful, 100, 60),
        Err(IpLinkError::DhcpAddressFamilyMismatch {
            ip: v4,
            mode: DhcpMode::Ipv6SarrStateful,
        })
    );

    // Renewal with mismatched family is rejected without corrupting the lease
    let lease4 = v4_table
        .allocate("client-4", DhcpMode::Ipv4Dora, 100, 60)
        .expect("v4 lease");
    assert_eq!(lease4.ip(), v4);
    assert_eq!(
        v4_table.allocate("client-4", DhcpMode::Ipv6SlaacStateless, 110, 60),
        Err(IpLinkError::DhcpAddressFamilyMismatch {
            ip: v4,
            mode: DhcpMode::Ipv6SlaacStateless,
        })
    );
    assert_eq!(
        v4_table.active_lease("client-4", 110).unwrap().mode(),
        DhcpMode::Ipv4Dora
    );

    // Mixed pool selects matching family for each client
    let mut mixed = DhcpLeaseTable::new(vec![v4, v6]);
    let got_v6 = mixed
        .allocate("c6", DhcpMode::Ipv6SarrStateful, 100, 60)
        .expect("v6 from mixed pool");
    assert_eq!(got_v6.ip(), v6);
    let got_v4 = mixed
        .allocate("c4", DhcpMode::Ipv4Dora, 100, 60)
        .expect("v4 from mixed pool");
    assert_eq!(got_v4.ip(), v4);
}

#[test]
fn mqtt_qos_publish_reuses_expired_ttl_packet_id() {
    let mut tracker = MqttQosTracker::with_capacity(2);
    assert_eq!(
        tracker.publish_with_ttl(7, MqttQos::AtLeastOnce1, 100, 10),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    // Unauthenticated unknown packet_id must NOT advance the clock.
    assert!(tracker.on_puback(99, 120).is_err());
    // Advance clock legitimately past TTL (110) via prune_expired (QoS 0 must not mutate clock).
    assert_eq!(tracker.prune_expired(120), 1);

    // Now publish(7, ...) must succeed because packet 7's TTL expired at 110
    assert_eq!(
        tracker.publish(7, MqttQos::AtLeastOnce1),
        Ok(MqttQosStage::AwaitingPubAck)
    );
}

#[test]
fn quic_stream_buffer_rejects_oversized_overlapping_frames_atomically() {
    let mut buf = QuicStreamBuffer::with_frame_limits(16, 16, 4);
    buf.push_frame(4, b"1234").expect("seed frame 1");
    buf.push_frame(10, b"abcd").expect("seed frame 2");
    assert_eq!(
        buf.push_frame(4, b"123456abcd0123456789"),
        Err(TransportError::StreamBufferLimitExceeded {
            stream_id: 0,
            max_bytes: 16,
        })
    );
    // Existing pending state remains intact
    assert_eq!(buf.pending_bytes(), 8);
}

#[test]
fn s3_complete_multipart_cleans_up_slot_on_bucket_capacity_error() {
    let mut store = S3BucketStore::with_limits(
        "artifacts",
        true,
        S3BucketLimits::default()
            .with_max_objects(1)
            .with_max_versions_per_key(2)
            .with_max_multipart_uploads(4)
            .with_max_parts_per_upload(4),
    );
    store
        .put_object("existing.bin", b"full".to_vec(), None, false)
        .expect("fill bucket to max_objects=1");

    let mut guard = store.begin_multipart("new.bin").expect("begin multipart");
    guard
        .upload_part(std::num::NonZeroU16::new(1).unwrap(), b"hello ".to_vec())
        .expect("part 1");
    guard
        .upload_part(std::num::NonZeroU16::new(2).unwrap(), b"world".to_vec())
        .expect("part 2");

    // Completing into a full bucket fails with BucketCapacityExceeded and deterministically frees the slot.
    assert_eq!(
        guard.complete(),
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 1 })
    );
    assert_eq!(store.multipart_count(), 0);
}
