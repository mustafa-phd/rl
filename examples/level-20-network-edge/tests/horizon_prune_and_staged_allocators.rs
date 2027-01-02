#![cfg(test)]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use level_20_network_edge::ip_link::{
    DhcpLeaseTable, DhcpMode, FiveTuple, IpLinkError, Ipv4Cidr, MacAddr, NatMode, NatTable,
    NeighborCache, NeighborState, TransportProto,
};
use level_20_network_edge::rpc_mqtt::{MqttQos, MqttQosStage, MqttQosTracker};
use level_20_network_edge::transport::{QuicConnection, TransportError};
use level_20_network_edge::zero_trust_security::{
    FirewallAction, FirewallRule, PacketMeta, StatefulFirewall, TrafficDirection,
};

#[test]
fn stateful_firewall_prune_expired_rejects_horizon_overflow() {
    let rule = FirewallRule {
        direction: TrafficDirection::Egress,
        proto: TransportProto::Udp,
        dst_cidr: Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap(),
        dst_port: 443,
        action: FirewallAction::Allow,
    };
    let mut fw = StatefulFirewall::new(vec![rule], 60);
    let pkt = PacketMeta {
        direction: TrafficDirection::Egress,
        tuple: FiveTuple {
            src_ip: Ipv4Addr::new(10, 0, 0, 5),
            src_port: 40_000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 443,
            proto: TransportProto::Udp,
        },
        tcp_syn: false,
        tcp_ack: false,
        tcp_fin_or_rst: false,
    };

    assert_eq!(fw.evaluate(pkt, 1_000), FirewallAction::Allow);
    assert_eq!(fw.prune_expired(u64::MAX), 0);
    assert_eq!(fw.prune_expired(u64::MAX - 59), 0);
    assert_eq!(fw.active_connections(), 1);
    assert_eq!(fw.evaluate(pkt, 1_020), FirewallAction::Allow);
}

#[test]
fn neighbor_cache_prune_expired_rejects_u64_max_without_poisoning_clock() {
    let mut cache = NeighborCache::new();
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mac1 = MacAddr::new_unicast([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]).unwrap();
    let mac2 = MacAddr::new_unicast([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02]).unwrap();

    cache.upsert_dynamic(ip1, mac1, 1_000, 60).unwrap();
    assert_eq!(cache.prune_expired(u64::MAX), 0);
    assert_eq!(
        cache.lookup(ip1, 1_020),
        Some((mac1, NeighborState::Reachable))
    );
    cache.upsert_dynamic(ip2, mac2, 1_020, 30).unwrap();
    assert_eq!(
        cache.lookup(ip2, 1_030),
        Some((mac2, NeighborState::Reachable))
    );
}

#[test]
fn dhcp_lease_table_allocate_preserves_clock_and_leases_on_rejected_calls() {
    let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
    let v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 10));
    let mut table = DhcpLeaseTable::new(vec![v4, v6]);

    let lease1 = table
        .allocate("client-1", DhcpMode::Ipv4Dora, 1_000, 60)
        .unwrap();
    assert_eq!(lease1.ip(), v4);

    // Mismatched address family on an existing live lease must NOT advance clock or evict leases.
    assert_eq!(
        table.allocate("client-1", DhcpMode::Ipv6SarrStateful, 1_050, 60),
        Err(IpLinkError::DhcpAddressFamilyMismatch {
            ip: v4,
            mode: DhcpMode::Ipv6SarrStateful,
        })
    );
    assert_eq!(
        table.active_lease("client-1", 1_010).map(|l| l.ip()),
        Some(v4)
    );

    // Mismatched address family when only the opposite family is free (even at a future timestamp
    // past client-1's expiry) must NOT advance clock or evict client-1's lease.
    let mut v4_only = DhcpLeaseTable::new(vec![v4]);
    let lease_v4 = v4_only
        .allocate("client-a", DhcpMode::Ipv4Dora, 1_000, 60)
        .unwrap();
    assert_eq!(lease_v4.ip(), v4);

    // Exhausted pool at a live timestamp must NOT advance clock.
    assert_eq!(
        v4_only.allocate("client-b", DhcpMode::Ipv4Dora, 1_050, 60),
        Err(IpLinkError::DhcpPoolExhausted)
    );
    // Requesting IPv6 at t=2_000 (past client-a's expiry) sees expired v4 -> mismatch, no commit!
    assert_eq!(
        v4_only.allocate("client-b", DhcpMode::Ipv6SarrStateful, 2_000, 60),
        Err(IpLinkError::DhcpAddressFamilyMismatch {
            ip: v4,
            mode: DhcpMode::Ipv6SarrStateful,
        })
    );
    // Because clock stayed at 1_000, client-a is still live at t=1_010!
    assert_eq!(
        v4_only.active_lease("client-a", 1_010).map(|l| l.ip()),
        Some(v4)
    );

    // Legitimate allocation at t=1_060 reuses the expired IPv4 lease.
    let lease_reused = v4_only
        .allocate("client-b", DhcpMode::Ipv4Dora, 1_060, 60)
        .unwrap();
    assert_eq!(lease_reused.ip(), v4);
    assert_eq!(lease_reused.expires_at(), 1_120);
}

#[test]
fn nat_table_translate_outbound_preserves_clock_and_bindings_on_port_exhaustion() {
    let mut nat = NatTable::new(
        Ipv4Addr::new(198, 51, 100, 1),
        NatMode::Pat,
        10_000,
        10_000,
        60,
    )
    .unwrap();
    let tcp1 = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 0, 2),
        src_port: 40_000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto: TransportProto::Tcp,
    };
    let tcp2 = FiveTuple {
        src_port: 40_001,
        ..tcp1
    };
    let udp1 = FiveTuple {
        proto: TransportProto::Udp,
        ..tcp1
    };

    // Allocate UDP at t=1_000 (expires 1_060) and TCP at t=1_020 (expires 1_080).
    let out_udp = nat.translate_outbound(udp1, 1_000).unwrap();
    let out_tcp1 = nat.translate_outbound(tcp1, 1_020).unwrap();

    // At t=1_070, UDP is expired but TCP is still live and TCP ports are exhausted.
    // Requesting tcp2 must fail with PortExhausted WITHOUT advancing clock to 1_070 or evicting UDP.
    assert_eq!(
        nat.translate_outbound(tcp2, 1_070),
        Err(IpLinkError::PortExhausted)
    );

    // Inbound translation for both UDP (at t=1_050) and TCP (at t=1_050) must remain live.
    let in_udp = FiveTuple {
        src_ip: udp1.dst_ip,
        src_port: udp1.dst_port,
        dst_ip: out_udp.src_ip,
        dst_port: out_udp.src_port,
        proto: TransportProto::Udp,
    };
    let in_tcp = FiveTuple {
        src_ip: tcp1.dst_ip,
        src_port: tcp1.dst_port,
        dst_ip: out_tcp1.src_ip,
        dst_port: out_tcp1.src_port,
        proto: TransportProto::Tcp,
    };
    assert!(nat.translate_inbound(in_udp, 1_050).is_some());
    assert!(nat.translate_inbound(in_tcp, 1_050).is_some());

    // Once TCP binding legitimately expires at t=1_080, tcp2 reuses port 10_000.
    let out_tcp2 = nat.translate_outbound(tcp2, 1_080).unwrap();
    assert_eq!(out_tcp2.src_port, 10_000);
}

#[test]
fn quic_prune_expired_zero_rtt_rejects_u64_max_without_poisoning_watermark() {
    let cid = [1, 2, 3, 4, 5, 6, 7, 8];
    let peer: SocketAddr = "198.51.100.10:50000".parse().unwrap();
    let mut quic = QuicConnection::new(cid, peer, [0x42u8; 32], false);
    let nonce_a = [0xA1u8; 16];
    let nonce_b = [0xB2u8; 16];

    assert_eq!(quic.admit_zero_rtt_at(true, nonce_a, 1_000, 60), Ok(()));
    assert_eq!(quic.prune_expired_zero_rtt(u64::MAX), 0);

    // Live 0-RTT nonce must still block replay, and new timed nonces must still be admitted.
    assert_eq!(
        quic.admit_zero_rtt_at(true, nonce_a, 1_020, 60),
        Err(TransportError::ZeroRttRejected)
    );
    assert_eq!(quic.admit_zero_rtt_at(true, nonce_b, 1_020, 60), Ok(()));

    // Legitimate pruning at t=1_060 removes only nonce_a.
    assert_eq!(quic.prune_expired_zero_rtt(1_060), 1);
    assert_eq!(
        quic.admit_zero_rtt_at(true, nonce_b, 1_065, 60),
        Err(TransportError::ZeroRttRejected)
    );
}

#[test]
fn mqtt_qos_tracker_prune_expired_rejects_u64_max_without_poisoning_clock() {
    let mut tracker = MqttQosTracker::new();
    assert_eq!(
        tracker.publish_with_ttl(1, MqttQos::AtLeastOnce1, 1_000, 60),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(tracker.watermark(), Some(1_000));

    assert_eq!(tracker.prune_expired(u64::MAX), 0);
    assert_eq!(tracker.watermark(), Some(1_000));
    assert_eq!(tracker.inflight_count(), 1);

    // Live packet completes cleanly and subsequent timed publish succeeds.
    assert_eq!(tracker.on_puback(1, 1_020), Ok(MqttQosStage::Delivered));
    assert_eq!(
        tracker.publish_with_ttl(2, MqttQos::AtLeastOnce1, 1_025, 30),
        Ok(MqttQosStage::AwaitingPubAck)
    );
    assert_eq!(tracker.prune_expired(1_055), 1);
    assert_eq!(tracker.inflight_count(), 0);
}
