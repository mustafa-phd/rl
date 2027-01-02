#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::rpc_mqtt::{MqttQos, MqttQosStage, MqttQosTracker, RpcMqttError};

#[test]
fn mqtt_qos_tracker_rejected_branches_preserve_watermark_and_live_packets() {
    let mut tracker = MqttQosTracker::with_capacity(2);
    assert_eq!(
        tracker.publish_with_ttl(1, MqttQos::AtLeastOnce1, 100, 50),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::ExactlyOnce2, 100, 50),
        Ok(MqttQosStage::AwaitingPubRec)
    );
    assert_eq!(tracker.watermark(), Some(100));

    // InflightLimitExceeded with a future timestamp (before expiry) preserves watermark & live packets.
    assert_eq!(
        tracker.publish_with_ttl(3, MqttQos::AtLeastOnce1, 140, 50),
        Err(RpcMqttError::InflightLimitExceeded { max_inflight: 2 })
    );
    assert_eq!(tracker.watermark(), Some(100));
    assert_eq!(tracker.inflight_count(), 2);

    // Invalid packet_id == 0, duplicate live packet, and ClockOverflow with large timestamps preserve watermark.
    assert_eq!(
        tracker.publish_with_ttl(0, MqttQos::AtLeastOnce1, 9_999, 50),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 0 })
    );
    assert_eq!(
        tracker.publish_with_ttl(1, MqttQos::AtLeastOnce1, 120, 50),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 1 })
    );
    assert_eq!(
        tracker.publish_with_ttl(3, MqttQos::AtLeastOnce1, u64::MAX, 50),
        Err(RpcMqttError::ClockOverflow)
    );
    assert_eq!(tracker.watermark(), Some(100));

    // Wrong-stage and unknown-packet transitions at large future timestamps preserve watermark & live packets.
    assert_eq!(
        tracker.on_puback(2, 9_999),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 2 })
    );
    assert_eq!(
        tracker.on_pubrec(1, 9_999),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 1 })
    );
    assert_eq!(
        tracker.on_pubcomp(2, 9_999),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 2 })
    );
    assert_eq!(
        tracker.on_puback(99, 9_999),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 99 })
    );
    assert_eq!(tracker.watermark(), Some(100));
    assert_eq!(tracker.inflight_count(), 2);

    // Both live packets still complete cleanly at t=120.
    assert_eq!(tracker.on_puback(1, 120), Ok(MqttQosStage::Delivered));
    assert_eq!(tracker.on_pubrec(2, 120), Ok(MqttQosStage::AwaitingPubComp));
    assert_eq!(tracker.on_pubcomp(2, 120), Ok(MqttQosStage::Delivered));
    assert_eq!(tracker.watermark(), Some(120));
    assert_eq!(tracker.inflight_count(), 0);
}
