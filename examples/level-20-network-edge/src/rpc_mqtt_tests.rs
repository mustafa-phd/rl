use super::*;

#[test]
fn mqtt_qos_tracker_never_resurrects_expired_packets_and_preserves_valid_transitions_on_rollback() {
    let mut tracker = MqttQosTracker::with_capacity(4);
    assert_eq!(
        tracker.publish_with_ttl(1, MqttQos::AtLeastOnce1, 100, 10),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    // Invalid unknown packet_id must NOT advance watermark or expire packet 1.
    assert_eq!(
        tracker.on_puback(99, 115),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 99 })
    );
    // QoS 0 with non-zero packet_id must be rejected without advancing watermark.
    assert_eq!(
        tracker.publish(7, MqttQos::AtMostOnce0),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 7 })
    );
    assert_eq!(
        tracker.publish_with_ttl(7, MqttQos::AtMostOnce0, 120, 10),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 7 })
    );
    // QoS 0 fire-and-forget at u64::MAX - 1 must NOT advance watermark or expire live packets.
    assert_eq!(
        tracker.publish_with_ttl(0, MqttQos::AtMostOnce0, u64::MAX - 1, 1),
        Ok(MqttQosStage::Delivered)
    );
    assert_eq!(tracker.watermark(), Some(100));
    assert_eq!(tracker.inflight_count(), 1);
    // Advance watermark legitimately to 115 via prune_expired.
    assert_eq!(tracker.prune_expired(115), 1);
    // Roll clock back to 105: packet 1 expired at 110 <= watermark 115 and must NOT resurrect.
    assert_eq!(
        tracker.on_puback(1, 105),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 1 })
    );
    assert_eq!(tracker.inflight_count(), 0);

    // Publish QoS 2 packet under rolled-back clock 105 with ttl=10 -> deadline is 115 + 10 = 125.
    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::ExactlyOnce2, 105, 10),
        Ok(MqttQosStage::AwaitingPubRec)
    );
    assert_eq!(tracker.inflight_count(), 1);
    // Valid QoS 2 transitions succeed under rolled-back clock.
    assert_eq!(tracker.on_pubrec(2, 105), Ok(MqttQosStage::AwaitingPubComp));
    assert_eq!(tracker.on_pubcomp(2, 105), Ok(MqttQosStage::Delivered));
    assert_eq!(tracker.inflight_count(), 0);

    // Publish under rollback, verify deadline is watermark-based (125), not raw (115).
    assert_eq!(
        tracker.publish_with_ttl(3, MqttQos::AtLeastOnce1, 105, 10),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(tracker.prune_expired(120), 0);
    assert_eq!(tracker.inflight_count(), 1);
    assert_eq!(tracker.prune_expired(125), 1);
    assert_eq!(tracker.inflight_count(), 0);
}
