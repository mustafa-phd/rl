#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, EdgeQueue, MAX_SIGNED_HEADERS, MAX_SIGNED_HEADERS_BYTES,
    PresignedS3Request, S3BucketStore, SigV4Signer, canonicalize_signed_headers_into,
    sign_presigned_s3_request, verify_presigned_s3_request,
};
use level_20_network_edge::http_edge::{Http2ResetGuard, HttpEdgeError};
use level_20_network_edge::ip_link::{
    DhcpLeaseTable, DhcpMode, FiveTuple, IpLinkError, Ipv4Cidr, MacAddr, NatMode, NatTable,
    NeighborCache, NeighborState, TransportProto,
};
use level_20_network_edge::rpc_mqtt::{MqttQos, MqttQosStage, MqttQosTracker, RpcMqttError};
use level_20_network_edge::transport::{QuicConnection, TransportError};
use level_20_network_edge::zero_trust_security::{
    FirewallAction, FirewallRule, PacketMeta, StatefulFirewall, TrafficDirection,
};

#[test]
fn neighbor_cache_upsert_dynamic_rejects_overflow_and_zero_ttl_without_poisoning() {
    let mut cache = NeighborCache::new();
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mac1 = MacAddr::new_unicast([0x02, 0x11, 0x22, 0x33, 0x44, 0x01]).unwrap();
    let mac2 = MacAddr::new_unicast([0x02, 0x11, 0x22, 0x33, 0x44, 0x02]).unwrap();

    cache.upsert_dynamic(ip1, mac1, 1_000, 60).unwrap();

    for (ts, ttl) in [(u64::MAX, 30), (u64::MAX - 5, 10), (1_010, 0)] {
        assert_eq!(
            cache.upsert_dynamic(ip2, mac2, ts, ttl),
            Err(IpLinkError::ClockOverflow)
        );
    }

    // Watermark must remain unpoisoned and ip1 must stay live while ip2 was never inserted.
    assert_eq!(
        cache.lookup(ip1, 1_020),
        Some((mac1, NeighborState::Reachable))
    );
    assert_eq!(cache.lookup(ip2, 1_020), None);

    // Follow-up valid upsert and lookup continue working normally.
    cache.upsert_dynamic(ip2, mac2, 1_020, 30).unwrap();
    assert_eq!(
        cache.lookup(ip2, 1_025),
        Some((mac2, NeighborState::Reachable))
    );
}

#[test]
fn dhcp_lease_table_allocate_rejects_overflow_and_prevents_duplicate_leases() {
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
    let mut table = DhcpLeaseTable::new(vec![ip]);

    let lease1 = table
        .allocate("client-1", DhcpMode::Ipv4Dora, 1_000, 60)
        .unwrap();
    assert_eq!(lease1.ip(), ip);
    assert_eq!(lease1.expires_at(), 1_060);

    // Overflowing and zero-duration timestamps must fail closed without evicting client-1.
    for (ts, ttl) in [(u64::MAX, 60), (u64::MAX - 10, 20), (1_010, 0)] {
        assert_eq!(
            table.allocate("client-2", DhcpMode::Ipv4Dora, ts, ttl),
            Err(IpLinkError::ClockOverflow)
        );
    }

    // client-1's lease remains active and client-2 cannot obtain a duplicate lease.
    assert_eq!(
        table.active_lease("client-1", 1_020).map(|l| l.ip()),
        Some(ip)
    );
    assert_eq!(
        table.allocate("client-2", DhcpMode::Ipv4Dora, 1_020, 60),
        Err(IpLinkError::DhcpPoolExhausted)
    );

    // Once client-1 legitimately expires at t=1_060, client-2 can lease the IP.
    let lease2 = table
        .allocate("client-2", DhcpMode::Ipv4Dora, 1_060, 60)
        .unwrap();
    assert_eq!(lease2.ip(), ip);
    assert_eq!(lease2.expires_at(), 1_120);
}

#[test]
fn edge_queue_lease_next_and_try_lease_next_reject_overflow_without_poisoning() {
    let mut queue = EdgeQueue::new(4, 2, 10);
    let id1 = queue.enqueue("job-1", b"payload-1".to_vec(), 100).unwrap();
    assert_eq!(id1, Some(1));

    assert_eq!(
        queue.try_lease_next(u64::MAX),
        Err(CloudPrimitivesError::ClockOverflow)
    );
    assert_eq!(
        queue.try_lease_next(u64::MAX - 9),
        Err(CloudPrimitivesError::ClockOverflow)
    );
    assert_eq!(queue.lease_next(u64::MAX), None);
    assert_eq!(queue.lease_next(u64::MAX - 5), None);

    // Message was never popped and watermark was never poisoned; follow-up lease and ack succeed.
    let lease = queue
        .try_lease_next(100)
        .unwrap()
        .expect("job-1 must still be available");
    assert_eq!(lease.msg_id(), 1);
    assert_eq!(queue.leased_message(&lease).unwrap().attempts, 1);
    assert_eq!(queue.ack(lease, 105), Ok(()));

    // Also verify nack after an overflow attempt on an active lease.
    let id2 = queue.enqueue("job-2", b"payload-2".to_vec(), 110).unwrap();
    assert_eq!(id2, Some(2));
    let lease2 = queue.lease_next(110).expect("job-2 must be leased");
    assert_eq!(
        queue.try_lease_next(u64::MAX),
        Err(CloudPrimitivesError::ClockOverflow)
    );
    assert_eq!(queue.nack(lease2, 112), Ok(false));
    let retry_lease = queue.lease_next(112).expect("job-2 must be re-leasable");
    assert_eq!(queue.ack(retry_lease, 115), Ok(()));
}

#[test]
fn mqtt_qos_tracker_publish_with_ttl_rejects_overflow_and_zero_ttl_without_poisoning() {
    let mut tracker = MqttQosTracker::new();
    assert_eq!(
        tracker.publish_with_ttl(1, MqttQos::AtLeastOnce1, 1_000, 60),
        Ok(MqttQosStage::AwaitingPubAck)
    );

    for (qos, ts, ttl) in [
        (MqttQos::AtLeastOnce1, u64::MAX, 10),
        (MqttQos::AtLeastOnce1, u64::MAX - 5, 10),
        (MqttQos::AtLeastOnce1, 1_010, 0),
        (MqttQos::AtMostOnce0, u64::MAX, 10),
    ] {
        assert_eq!(
            tracker.publish_with_ttl(2, qos, ts, ttl),
            Err(RpcMqttError::ClockOverflow)
        );
    }
    assert_eq!(tracker.inflight_count(), 1);

    // Live packet 1 must still complete PUBACK cleanly because the watermark was not poisoned.
    assert_eq!(tracker.on_puback(1, 1_020), Ok(MqttQosStage::Delivered));

    // Fresh publish + immediate PUBACK continues working normally.
    assert_eq!(
        tracker.publish_with_ttl(3, MqttQos::AtLeastOnce1, 1_020, 30),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(tracker.on_puback(3, 1_025), Ok(MqttQosStage::Delivered));
}

#[test]
fn quic_path_migration_rejects_spoofed_u64_max_without_poisoning_clock() {
    let cid = [1, 2, 3, 4, 5, 6, 7, 8];
    let peer_a: SocketAddr = "198.51.100.10:50000".parse().unwrap();
    let peer_b: SocketAddr = "203.0.113.44:61000".parse().unwrap();
    let mut quic = QuicConnection::new(cid, peer_a, [0x42u8; 32], false);
    let mut pending = quic.initiate_path_challenge(peer_b, [0x54; 8], 1_000);
    // Spoofed response_token and offered_cid with u64::MAX must NOT expire challenge or poison clock.
    for (c, tok) in [(cid, [0xFF; 8]), ([9u8; 8], [0x54; 8])] {
        let err = quic
            .complete_path_migration(pending, c, tok, u64::MAX)
            .unwrap_err();
        assert_eq!(err.error, TransportError::InvalidPathResponse);
        pending = err
            .pending
            .expect("spoofed attempt must preserve live handle");
    }
    let validated = quic
        .complete_path_migration(pending, cid, [0x54; 8], 1_010)
        .expect("active challenge must remain valid after spoofed u64::MAX attempts");
    assert_eq!(
        (validated.validated_peer_addr(), quic.peer_addr()),
        (peer_b, peer_b)
    );
}

#[test]
fn mqtt_qos_handlers_reject_invalid_u64_max_without_poisoning_clock() {
    use RpcMqttError::InvalidQosTransition as Inv;
    let mut t = MqttQosTracker::new();
    assert_eq!(
        t.publish_with_ttl(1, MqttQos::AtLeastOnce1, 1_000, 60),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(
        t.publish_with_ttl(2, MqttQos::ExactlyOnce2, 1_000, 60),
        Ok(MqttQosStage::AwaitingPubRec)
    );
    // Spoofed packet_id=0, unknown ID, and wrong stage with u64::MAX must NOT poison clock.
    for pid in [0, 99, 2] {
        assert_eq!(t.on_puback(pid, u64::MAX), Err(Inv { packet_id: pid }));
    }
    for pid in [0, 1] {
        assert_eq!(t.on_pubrec(pid, u64::MAX), Err(Inv { packet_id: pid }));
    }
    for pid in [0, 2] {
        assert_eq!(t.on_pubcomp(pid, u64::MAX), Err(Inv { packet_id: pid }));
    }
    // Live inflight packets still complete cleanly and future publishes do not overflow.
    assert_eq!(t.inflight_count(), 2);
    assert_eq!(t.on_puback(1, 1_010), Ok(MqttQosStage::Delivered));
    assert_eq!(t.on_pubrec(2, 1_015), Ok(MqttQosStage::AwaitingPubComp));
    assert_eq!(t.on_pubcomp(2, 1_020), Ok(MqttQosStage::Delivered));
    assert_eq!(
        t.publish_with_ttl(3, MqttQos::AtLeastOnce1, 1_025, 30),
        Ok(MqttQosStage::AwaitingPubAck)
    );
}

#[test]
fn edge_queue_leased_message_rejects_stale_and_expired_leases() {
    let mut queue = EdgeQueue::new(4, 3, 10);
    queue
        .enqueue("job-stale", b"secret-v1".to_vec(), 100)
        .unwrap();

    let lease1 = queue.lease_next(100).expect("first lease");
    assert_eq!(queue.leased_message(&lease1).unwrap().attempts, 1);

    // Re-lease after visibility timeout expires invalidates lease1.
    let lease2 = queue.lease_next(115).expect("second lease after expiry");
    assert!(
        queue.leased_message(&lease1).is_none(),
        "stale lease1 must not read re-leased message"
    );
    assert_eq!(queue.leased_message(&lease2).unwrap().attempts, 2);

    // Advancing clock past lease2's visibility timeout without re-leasing also invalidates lease2.
    queue.enqueue("job-other", b"other".to_vec(), 130).unwrap();
    let other_lease = queue.lease_next(130).expect("other lease advances clock");
    assert!(
        queue.leased_message(&lease2).is_none(),
        "expired lease2 must return None once clock advances past visible_at"
    );
    assert!(queue.leased_message(&other_lease).is_some());
}

#[test]
fn nat_table_translate_outbound_reports_clock_overflow() {
    let mut nat = NatTable::new(
        Ipv4Addr::new(198, 51, 100, 1),
        NatMode::Pat,
        40_000,
        40_005,
        60,
    )
    .unwrap();
    let tuple = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 0, 5),
        src_port: 50_000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto: TransportProto::Udp,
    };
    for ts in [u64::MAX, u64::MAX - 10] {
        assert_eq!(
            nat.translate_outbound(tuple, ts),
            Err(IpLinkError::ClockOverflow)
        );
    }
    // Normal translation still works cleanly after overflow rejection.
    assert_eq!(
        nat.translate_outbound(tuple, 1_000).unwrap().src_port,
        40_000
    );
}

#[test]
fn dhcp_lease_table_synchronizes_generation_and_preserves_pool() {
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let mut table = DhcpLeaseTable::new(vec![ip1]);
    let lease = table
        .allocate("client-1", DhcpMode::Ipv4Dora, 1_000, 60)
        .unwrap();
    assert_eq!(table.active_lease("client-1", 1_010), Some(&lease));
    assert!(table.release(lease));
    let lease2 = table
        .allocate("client-2", DhcpMode::Ipv4Dora, 1_020, 60)
        .unwrap();
    assert_eq!(
        (lease2.ip(), table.active_lease("client-2", 1_025)),
        (ip1, Some(&lease2))
    );
}

#[test]
fn stateful_firewall_evaluate_denials_never_poison_clock_or_wipe_live_flows() {
    use FirewallAction::{Allow, Deny};
    use TrafficDirection::{Egress, Ingress};
    let allowed_cidr = Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap();
    let idle_ttl = 60u64;
    let mut fw = StatefulFirewall::with_capacity(
        vec![FirewallRule {
            direction: Egress,
            proto: TransportProto::Udp,
            dst_cidr: allowed_cidr,
            dst_port: 53,
            action: Allow,
        }],
        idle_ttl,
        1,
        ttl_store::OverflowPolicy::RejectOnFull,
    );
    let tuple = |src_ip, src_port, dst_ip, dst_port, proto| FiveTuple {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        proto,
    };
    let legit_tuple = tuple(
        Ipv4Addr::new(10, 0, 0, 5),
        40_000,
        Ipv4Addr::new(93, 184, 216, 34),
        53,
        TransportProto::Udp,
    );
    let legit_reply = tuple(
        legit_tuple.dst_ip,
        legit_tuple.dst_port,
        legit_tuple.src_ip,
        legit_tuple.src_port,
        TransportProto::Udp,
    );
    let denied_tuple = tuple(
        Ipv4Addr::new(198, 51, 100, 99),
        12_345,
        Ipv4Addr::new(10, 0, 0, 5),
        22,
        TransportProto::Tcp,
    );
    let pkt = |direction, tuple, tcp_syn, tcp_ack, tcp_fin_or_rst| PacketMeta {
        direction,
        tuple,
        tcp_syn,
        tcp_ack,
        tcp_fin_or_rst,
    };
    assert_eq!(
        fw.evaluate(pkt(Egress, legit_tuple, false, false, false), 1_000),
        Allow
    );
    assert_eq!(fw.active_connections(), 1);
    let poison_ts = u64::MAX - idle_ttl;
    let second_allowed = FiveTuple {
        src_port: 40_001,
        ..legit_tuple
    };
    for (meta, ts) in [
        (pkt(Ingress, denied_tuple, true, false, false), poison_ts),
        (pkt(Egress, denied_tuple, true, false, true), poison_ts),
        (pkt(Egress, denied_tuple, false, true, false), poison_ts),
        (pkt(Egress, second_allowed, false, false, false), 1_010),
    ] {
        assert_eq!(fw.evaluate(meta, ts), Deny);
    }
    assert_eq!(fw.active_connections(), 1);
    assert_eq!(
        fw.evaluate(pkt(Ingress, legit_reply, false, false, false), 1_020),
        Allow
    );
}

#[test]
fn neighbor_cache_shared_lookup_never_poisons_clock() {
    let mut cache = NeighborCache::new();
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mac1 = MacAddr::new_unicast([0x02, 0x11, 0x22, 0x33, 0x44, 0x01]).unwrap();
    let mac2 = MacAddr::new_unicast([0x02, 0x11, 0x22, 0x33, 0x44, 0x02]).unwrap();

    cache.upsert_dynamic(ip1, mac1, 1_000, 60).unwrap();

    // Shared &self lookup at u64::MAX must compile, return None, and leave clock unpoisoned.
    let shared: &NeighborCache = &cache;
    assert_eq!(shared.lookup(ip1, u64::MAX), None);
    assert_eq!(shared.lookup(ip2, u64::MAX), None);
    assert_eq!(
        shared.lookup(ip1, 1_020),
        Some((mac1, NeighborState::Reachable))
    );

    // Subsequent upsert_dynamic continues succeeding without ClockOverflow.
    cache.upsert_dynamic(ip2, mac2, 1_025, 30).unwrap();
    assert_eq!(
        cache.lookup(ip2, 1_030),
        Some((mac2, NeighborState::Reachable))
    );
}

#[test]
fn http2_reset_guard_rejects_clock_overflow_without_pinning_window() {
    let guard = Http2ResetGuard::new(4, 2, 10);

    let s1 = guard.open_stream().unwrap();
    assert_eq!(s1.reset(u64::MAX), Err(HttpEdgeError::ClockOverflow));
    assert_eq!(guard.active_streams(), 0);

    let s2 = guard.open_stream().unwrap();
    assert_eq!(s2.reset(u64::MAX - 5), Err(HttpEdgeError::ClockOverflow));
    assert_eq!(guard.active_streams(), 0);

    // Window and clock remain unpoisoned for normal timestamps.
    guard.open_stream().unwrap().reset(1_000).unwrap();
    guard.open_stream().unwrap().reset(1_005).unwrap();
    assert_eq!(
        guard.open_stream().unwrap().reset(1_006),
        Err(HttpEdgeError::Http2RapidResetAbuse { resets: 3 })
    );
    // Advancing to the next window resets the counter cleanly.
    guard.open_stream().unwrap().reset(1_010).unwrap();
    assert_eq!(guard.active_streams(), 0);
}

#[test]
fn mqtt_qos_tracker_capacity_rejection_never_poisons_clock() {
    let mut tracker = MqttQosTracker::with_capacity(1);
    assert_eq!(
        tracker.publish(1, MqttQos::AtLeastOnce1),
        Ok(MqttQosStage::AwaitingPubAck)
    );

    // Capacity rejection near u64::MAX must leave self.clock unchanged.
    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::AtLeastOnce1, u64::MAX - 30, 30),
        Err(RpcMqttError::InflightLimitExceeded { max_inflight: 1 })
    );

    // Complete packet 1 and verify future timed publish succeeds without ClockOverflow.
    assert_eq!(tracker.on_puback(1, 1_000), Ok(MqttQosStage::Delivered));
    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::AtLeastOnce1, 1_010, 30),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(tracker.on_puback(2, 1_020), Ok(MqttQosStage::Delivered));
}

#[test]
fn mqtt_qos_handlers_reject_u64_max_on_live_permanent_packets_without_poisoning_clock() {
    use MqttQosStage::{AwaitingPubAck, AwaitingPubComp, AwaitingPubRec, Delivered};
    use RpcMqttError::{ClockOverflow, InvalidQosTransition};
    let mut t = MqttQosTracker::new();
    assert_eq!(t.publish(1, MqttQos::AtLeastOnce1), Ok(AwaitingPubAck));
    assert_eq!(t.publish(2, MqttQos::ExactlyOnce2), Ok(AwaitingPubRec));
    assert_eq!(
        t.publish_with_ttl(3, MqttQos::AtLeastOnce1, 1_000, 60),
        Ok(AwaitingPubAck)
    );
    // Invalid/expired transitions at u64::MAX must still return InvalidQosTransition.
    for (act, pid) in [
        (t.on_puback(0, u64::MAX), 0),
        (t.on_puback(3, u64::MAX), 3),
        (t.on_pubcomp(2, u64::MAX), 2),
    ] {
        assert_eq!(act, Err(InvalidQosTransition { packet_id: pid }));
    }
    // Live permanent packets at u64::MAX must fail closed with ClockOverflow without committing clock.
    assert_eq!(t.on_puback(1, u64::MAX), Err(ClockOverflow));
    assert_eq!(t.on_pubrec(2, u64::MAX), Err(ClockOverflow));
    assert_eq!((t.watermark(), t.inflight_count()), (Some(1_000), 3));
    // Advance packet 2 to AwaitingPubComp, then verify on_pubcomp also rejects u64::MAX.
    assert_eq!(t.on_pubrec(2, 1_010), Ok(AwaitingPubComp));
    assert_eq!(t.on_pubcomp(2, u64::MAX), Err(ClockOverflow));
    assert_eq!((t.watermark(), t.inflight_count()), (Some(1_010), 3));
    // All live packets complete cleanly at valid timestamps and subsequent publish_with_ttl succeeds.
    assert_eq!(t.on_puback(1, 1_015), Ok(Delivered));
    assert_eq!(t.on_pubcomp(2, 1_020), Ok(Delivered));
    assert_eq!(t.on_puback(3, 1_025), Ok(Delivered));
    assert_eq!(t.inflight_count(), 0);
    assert_eq!(
        t.publish_with_ttl(4, MqttQos::AtLeastOnce1, 1_030, 30),
        Ok(AwaitingPubAck)
    );
}

#[test]
fn edge_queue_enqueue_commits_monotonic_clock_and_blocks_rollback_and_stale_leases() {
    use CloudPrimitivesError as E;
    let mut q = EdgeQueue::new(3, 2, 10).with_max_payload_bytes(8);
    assert_eq!(q.enqueue("j1", b"a".to_vec(), 100), Ok(Some(1)));
    let lease1 = q.lease_next(100).expect("lease j1");
    // Failed/duplicate enqueues at future timestamps must NOT advance clock or expire lease1.
    assert_eq!(q.enqueue("j1", b"dup".to_vec(), 500), Ok(None));
    assert!(q.enqueue("big", vec![0u8; 9], 500).is_err());
    assert!(q.leased_message(&lease1).is_some());
    // Successful enqueue at t=200 commits watermark=200, invalidating lease1 (visible_at=110).
    assert_eq!(q.enqueue("j2", b"b".to_vec(), 200), Ok(Some(2)));
    assert!(q.leased_message(&lease1).is_none());
    assert_eq!(q.ack(lease1, 105), Err(E::InvalidLease { msg_id: 1 }));
    // Backdated enqueue at t=50 is clamped to watermark=200 (no ready_heap priority inversion).
    assert_eq!(q.enqueue("j3", b"c".to_vec(), 50), Ok(Some(3)));
    let l_after = q.lease_next(200).expect("lease after watermark");
    assert_eq!(l_after.msg_id(), 1);
    let l_j2 = q.lease_next(200).expect("lease j2");
    assert_eq!(l_j2.msg_id(), 2);
    assert_eq!(
        q.enqueue("j4", b"d".to_vec(), 250),
        Err(E::QueueFull { capacity: 3 })
    );
    assert_eq!(
        (q.nack(l_j2, 205), q.ack(l_after, 205)),
        (Ok(false), Ok(()))
    );
    assert_eq!(q.enqueue("j4", b"d".to_vec(), 300), Ok(Some(4)));
    let l_j3 = q.lease_next(200).expect("lease j3");
    assert_eq!(q.nack(l_j3, 205), Ok(false));
}

#[test]
fn sigv4_unified_canonicalizer_caps_and_pre_hmac_signed_headers_validation() {
    use CloudPrimitivesError as E;
    let names: Vec<String> = (0..=MAX_SIGNED_HEADERS)
        .map(|i| {
            if i == 0 {
                "host".into()
            } else {
                format!("x-hdr-{i:02}")
            }
        })
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let signer = SigV4Signer::new([0x5Au8; 32]);
    let (d, r, m, b, k, p) = (
        "20261227",
        "eu-central-1",
        "GET",
        "b",
        "k",
        "UNSIGNED-PAYLOAD",
    );
    let req64 = sign_presigned_s3_request(
        &signer,
        d,
        r,
        m,
        b,
        k,
        p,
        &refs[..MAX_SIGNED_HEADERS],
        100,
        200,
    )
    .unwrap();
    let mut buf = [0u8; MAX_SIGNED_HEADERS_BYTES + 64];
    {
        let c = canonicalize_signed_headers_into(&refs[..MAX_SIGNED_HEADERS], &mut buf).unwrap();
        assert_eq!(
            (c.split(';').count(), req64.signed_headers()),
            (MAX_SIGNED_HEADERS, c)
        );
    }
    assert_eq!(
        canonicalize_signed_headers_into(&refs, &mut buf),
        Err(E::InvalidSigV4Input)
    );
    let (exact, over) = (
        "a".repeat(MAX_SIGNED_HEADERS_BYTES),
        "a".repeat(MAX_SIGNED_HEADERS_BYTES + 1),
    );
    assert_eq!(
        canonicalize_signed_headers_into(&[exact.as_str()], &mut buf),
        Ok(exact.as_str())
    );
    assert_eq!(
        canonicalize_signed_headers_into(&[over.as_str()], &mut buf),
        Err(E::InvalidSigV4Input)
    );
    for bad in ["", over.as_str()] {
        let w = PresignedS3Request::from_wire_parts(m, b, k, p, bad, 100, 200, [0u8; 32]);
        assert_eq!(
            verify_presigned_s3_request(&signer, d, r, &w, m, b, k, p, 150),
            Err(E::InvalidSigV4Input)
        );
    }
    let mut s3 = S3BucketStore::new("edge", true).with_starting_upload_id(u64::MAX);
    assert_eq!(
        (s3.begin_multipart("k").unwrap_err(), s3.multipart_count()),
        (E::ClockOverflow, 0)
    );
}
