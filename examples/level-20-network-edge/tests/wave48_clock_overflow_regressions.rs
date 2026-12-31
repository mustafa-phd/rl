#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};

use level_20_network_edge::cloud_primitives::{CloudPrimitivesError, EdgeQueue};
use level_20_network_edge::ip_link::{
    DhcpLeaseTable, DhcpMode, IpLinkError, MacAddr, NeighborCache, NeighborState,
};
use level_20_network_edge::rpc_mqtt::{MqttQos, MqttQosStage, MqttQosTracker, RpcMqttError};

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
