#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use level_20_network_edge::cloud_primitives::{CloudPrimitivesError, EdgeQueue};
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

    assert_eq!(
        cache.upsert_dynamic(ip2, mac2, u64::MAX, 30),
        Err(IpLinkError::ClockOverflow)
    );
    assert_eq!(
        cache.upsert_dynamic(ip2, mac2, u64::MAX - 5, 10),
        Err(IpLinkError::ClockOverflow)
    );
    assert_eq!(
        cache.upsert_dynamic(ip2, mac2, 1_010, 0),
        Err(IpLinkError::ClockOverflow)
    );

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
    assert_eq!(
        table.allocate("client-2", DhcpMode::Ipv4Dora, u64::MAX, 60),
        Err(IpLinkError::ClockOverflow)
    );
    assert_eq!(
        table.allocate("client-2", DhcpMode::Ipv4Dora, u64::MAX - 10, 20),
        Err(IpLinkError::ClockOverflow)
    );
    assert_eq!(
        table.allocate("client-2", DhcpMode::Ipv4Dora, 1_010, 0),
        Err(IpLinkError::ClockOverflow)
    );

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

    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::AtLeastOnce1, u64::MAX, 10),
        Err(RpcMqttError::ClockOverflow)
    );
    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::AtLeastOnce1, u64::MAX - 5, 10),
        Err(RpcMqttError::ClockOverflow)
    );
    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::AtLeastOnce1, 1_010, 0),
        Err(RpcMqttError::ClockOverflow)
    );
    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::AtMostOnce0, u64::MAX, 10),
        Err(RpcMqttError::ClockOverflow)
    );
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

    let challenge = quic.initiate_path_challenge(peer_b, [0x54; 8], 1_000);

    // Spoofed response_token with u64::MAX must NOT expire challenge or poison clock.
    let bad_tok = quic
        .complete_path_migration(challenge, cid, [0xFF; 8], u64::MAX)
        .unwrap_err();
    assert_eq!(bad_tok.error, TransportError::InvalidPathResponse);
    let recovered = bad_tok
        .pending
        .expect("spoofed response_token must preserve live handle");

    // Spoofed offered_cid with u64::MAX must NOT expire challenge or poison clock.
    let bad_cid = quic
        .complete_path_migration(recovered, [9u8; 8], [0x54; 8], u64::MAX)
        .unwrap_err();
    assert_eq!(bad_cid.error, TransportError::InvalidPathResponse);
    let recovered = bad_cid
        .pending
        .expect("spoofed offered_cid must preserve live handle");

    // Legitimate response at t=1_010 still succeeds because path_challenge_clock was untouched.
    let validated = quic
        .complete_path_migration(recovered, cid, [0x54; 8], 1_010)
        .expect("active challenge must remain valid after spoofed u64::MAX attempts");
    assert_eq!(validated.validated_peer_addr(), peer_b);
    assert_eq!(quic.peer_addr(), peer_b);
}

#[test]
fn mqtt_qos_handlers_reject_invalid_u64_max_without_poisoning_clock() {
    let mut tracker = MqttQosTracker::new();
    assert_eq!(
        tracker.publish_with_ttl(1, MqttQos::AtLeastOnce1, 1_000, 60),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::ExactlyOnce2, 1_000, 60),
        Ok(MqttQosStage::AwaitingPubRec)
    );

    // Spoofed packet_id=0, unknown ID, and wrong stage with u64::MAX must NOT poison clock.
    assert_eq!(
        tracker.on_puback(0, u64::MAX),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 0 })
    );
    assert_eq!(
        tracker.on_puback(99, u64::MAX),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 99 })
    );
    assert_eq!(
        tracker.on_puback(2, u64::MAX),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 2 })
    );
    assert_eq!(
        tracker.on_pubrec(0, u64::MAX),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 0 })
    );
    assert_eq!(
        tracker.on_pubrec(1, u64::MAX),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 1 })
    );
    assert_eq!(
        tracker.on_pubcomp(0, u64::MAX),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 0 })
    );
    assert_eq!(
        tracker.on_pubcomp(2, u64::MAX),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 2 })
    );

    // Live inflight packets still complete cleanly and future publishes do not overflow.
    assert_eq!(tracker.inflight_count(), 2);
    assert_eq!(tracker.on_puback(1, 1_010), Ok(MqttQosStage::Delivered));
    assert_eq!(
        tracker.on_pubrec(2, 1_015),
        Ok(MqttQosStage::AwaitingPubComp)
    );
    assert_eq!(tracker.on_pubcomp(2, 1_020), Ok(MqttQosStage::Delivered));
    assert_eq!(
        tracker.publish_with_ttl(3, MqttQos::AtLeastOnce1, 1_025, 30),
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
    assert_eq!(
        nat.translate_outbound(tuple, u64::MAX),
        Err(IpLinkError::ClockOverflow)
    );
    assert_eq!(
        nat.translate_outbound(tuple, u64::MAX - 10),
        Err(IpLinkError::ClockOverflow)
    );
    // Normal translation still works cleanly after overflow rejection.
    let mapped = nat.translate_outbound(tuple, 1_000).unwrap();
    assert_eq!(mapped.src_port, 40_000);
}

#[test]
fn dhcp_lease_table_synchronizes_generation_and_preserves_pool() {
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let mut table = DhcpLeaseTable::new(vec![ip1]);

    let lease = table
        .allocate("client-1", DhcpMode::Ipv4Dora, 1_000, 60)
        .unwrap();
    assert_eq!(table.active_lease("client-1", 1_010), Some(&lease));

    // Releasing consumes the handle and returns the IP to the pool.
    assert!(table.release(lease));
    let lease2 = table
        .allocate("client-2", DhcpMode::Ipv4Dora, 1_020, 60)
        .unwrap();
    assert_eq!(lease2.ip(), ip1);
    assert_eq!(table.active_lease("client-2", 1_025), Some(&lease2));
}

#[test]
fn stateful_firewall_evaluate_denials_never_poison_clock_or_wipe_live_flows() {
    let allowed_cidr = Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap();
    let idle_ttl = 60u64;
    let mut fw = StatefulFirewall::with_capacity(
        vec![FirewallRule {
            direction: TrafficDirection::Egress,
            proto: TransportProto::Udp,
            dst_cidr: allowed_cidr,
            dst_port: 53,
            action: FirewallAction::Allow,
        }],
        idle_ttl,
        1,
        ttl_store::OverflowPolicy::RejectOnFull,
    );

    let legit_tuple = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 0, 5),
        src_port: 40_000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 53,
        proto: TransportProto::Udp,
    };
    let legit_reply = FiveTuple {
        src_ip: legit_tuple.dst_ip,
        src_port: legit_tuple.dst_port,
        dst_ip: legit_tuple.src_ip,
        dst_port: legit_tuple.src_port,
        proto: TransportProto::Udp,
    };
    let denied_tuple = FiveTuple {
        src_ip: Ipv4Addr::new(198, 51, 100, 99),
        src_port: 12_345,
        dst_ip: Ipv4Addr::new(10, 0, 0, 5),
        dst_port: 22,
        proto: TransportProto::Tcp,
    };

    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: legit_tuple,
                tcp_syn: false,
                tcp_ack: false,
                tcp_fin_or_rst: false,
            },
            1_000,
        ),
        FirewallAction::Allow
    );
    assert_eq!(fw.active_connections(), 1);

    let poison_ts = u64::MAX - idle_ttl;
    // 1) Denied ingress packet at u64::MAX - idle_ttl must not advance clock or wipe live flow.
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Ingress,
                tuple: denied_tuple,
                tcp_syn: true,
                tcp_ack: false,
                tcp_fin_or_rst: false,
            },
            poison_ts,
        ),
        FirewallAction::Deny
    );
    // 2) Invalid TCP flags (SYN+FIN) at poison_ts must not advance clock.
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: denied_tuple,
                tcp_syn: true,
                tcp_ack: false,
                tcp_fin_or_rst: true,
            },
            poison_ts,
        ),
        FirewallAction::Deny
    );
    // 3) Non-BareSyn TCP packet at poison_ts must not advance clock.
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: denied_tuple,
                tcp_syn: false,
                tcp_ack: true,
                tcp_fin_or_rst: false,
            },
            poison_ts,
        ),
        FirewallAction::Deny
    );
    // 4) Capacity-rejected new allowed flow at t=1_010 must not advance clock or evict live flow.
    let second_allowed = FiveTuple {
        src_port: 40_001,
        ..legit_tuple
    };
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Egress,
                tuple: second_allowed,
                tcp_syn: false,
                tcp_ack: false,
                tcp_fin_or_rst: false,
            },
            1_010,
        ),
        FirewallAction::Deny
    );

    // Live flow and clock remain intact: reply at t=1_020 is still allowed.
    assert_eq!(fw.active_connections(), 1);
    assert_eq!(
        fw.evaluate(
            PacketMeta {
                direction: TrafficDirection::Ingress,
                tuple: legit_reply,
                tcp_syn: false,
                tcp_ack: false,
                tcp_fin_or_rst: false,
            },
            1_020,
        ),
        FirewallAction::Allow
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
    assert_eq!(
        t.on_puback(0, u64::MAX),
        Err(InvalidQosTransition { packet_id: 0 })
    );
    assert_eq!(
        t.on_puback(3, u64::MAX),
        Err(InvalidQosTransition { packet_id: 3 })
    );
    assert_eq!(
        t.on_pubcomp(2, u64::MAX),
        Err(InvalidQosTransition { packet_id: 2 })
    );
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
