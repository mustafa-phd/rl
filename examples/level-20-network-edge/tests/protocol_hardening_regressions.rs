#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::S3BucketLimits;
use level_20_network_edge::cloud_primitives::{CloudPrimitivesError, S3BucketStore};
use level_20_network_edge::http_edge::{
    Http1BodyFraming, HttpEdgeError, ReverseProxySanitizer, validate_http1_framing,
};
use level_20_network_edge::ip_link::{FiveTuple, Ipv4Cidr, TransportProto};
use level_20_network_edge::routing_dns_edge::{
    ChildVerifyingKey, DnssecChainVerifyInput, DnssecValidityWindow, ParentDsDigest,
};
use level_20_network_edge::routing_dns_edge::{
    DnssecSigningKey, Ed25519SigningKey, EdgeCache, RoaRecord, RoutingEdgeError, RpkiState,
    compute_ds_digest, validate_rpki_roa, verify_dnssec_chain,
};
use level_20_network_edge::transport::QuicConnectionLimits;
use level_20_network_edge::transport::{QuicStreamBuffer, TransportError};
use level_20_network_edge::zero_trust_security::{
    FirewallAction, FirewallRule, PacketMeta, StatefulFirewall, TrafficDirection,
};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

fn https_firewall(idle_ttl: u64) -> (StatefulFirewall, FiveTuple, FiveTuple) {
    let cidr = Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap();
    let fw = StatefulFirewall::new(
        vec![FirewallRule {
            direction: TrafficDirection::Egress,
            proto: TransportProto::Tcp,
            dst_cidr: cidr,
            dst_port: 443,
            action: FirewallAction::Allow,
        }],
        idle_ttl,
    );
    let fwd = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 1, 5),
        src_port: 50_000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto: TransportProto::Tcp,
    };
    let rev = FiveTuple {
        src_ip: fwd.dst_ip,
        src_port: fwd.dst_port,
        dst_ip: fwd.src_ip,
        dst_port: fwd.src_port,
        proto: TransportProto::Tcp,
    };
    (fw, fwd, rev)
}

#[test]
fn firewall_blocks_all_four_tcp_handshake_bypasses_and_enforces_closing_and_closed() {
    let (mut fw, fwd, rev) = https_firewall(20);
    let mk = |dir, tuple, syn, ack, fin| PacketMeta {
        direction: dir,
        tuple,
        tcp_syn: syn,
        tcp_ack: ack,
        tcp_fin_or_rst: fin,
    };

    // Initiator SYN -> SynSent
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, true, false, false), 10),
        FirewallAction::Allow
    );
    // Bypass 1: Unilateral initiator ACK in SynSent must be denied
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, false, true, false), 11),
        FirewallAction::Deny
    );
    // Bypass 2: Pre-handshake bare data packet (all flags false) in SynSent must be denied
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, false, false, false), 11),
        FirewallAction::Deny
    );
    // Bypass 3: Responder bare ACK without SYN in SynSent must be denied
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Ingress, rev, false, true, false), 11),
        FirewallAction::Deny
    );
    // Initiator SYN retransmission stays allowed in SynSent
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, true, false, false), 12),
        FirewallAction::Allow
    );

    // Responder SYN+ACK -> SynReceived
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Ingress, rev, true, true, false), 13),
        FirewallAction::Allow
    );
    // Responder SYN+ACK retransmission allowed in SynReceived
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Ingress, rev, true, true, false), 14),
        FirewallAction::Allow
    );
    // Bare data packet & bare SYN denied in SynReceived
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, false, false, false), 14),
        FirewallAction::Deny
    );
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, true, false, false), 14),
        FirewallAction::Deny
    );

    // Initiator ACK -> Established
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, false, true, false), 15),
        FirewallAction::Allow
    );
    // Bidirectional ACK traffic allowed in Established
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Ingress, rev, false, true, false), 16),
        FirewallAction::Allow
    );
    // Bypass 4: Forward bare SYN replay and SYN+ACK in Established must be denied
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, true, false, false), 17),
        FirewallAction::Deny
    );
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, true, true, false), 17),
        FirewallAction::Deny
    );
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Ingress, rev, true, false, false), 17),
        FirewallAction::Deny
    );

    // First FIN enters Closing (linger_ttl = 5 -> expires at 20 + 5 = 25)
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, false, true, true), 20),
        FirewallAction::Allow
    );
    // ACK in Closing is allowed at ts=23, does NOT extend expiry beyond 25
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Ingress, rev, false, true, false), 23),
        FirewallAction::Allow
    );
    // SYN in Closing is denied
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, true, false, false), 24),
        FirewallAction::Deny
    );
    // Peer FIN transitions Closing -> Closed (still allowed as final closing packet)
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Ingress, rev, false, true, true), 24),
        FirewallAction::Allow
    );
    // Once Closed, all subsequent packets are denied immediately
    assert_eq!(
        fw.evaluate(mk(TrafficDirection::Egress, fwd, false, true, false), 24),
        FirewallAction::Deny
    );
    // Closing expiry was never extended by ts=23/24 packets, so entry expires at ts=25
    assert_eq!(fw.prune_expired(25), 1);
}

#[test]
fn http1_framing_enforces_rfc9110_ows_and_rejects_control_and_unicode_whitespace() {
    assert_eq!(
        validate_http1_framing(&[("Content-Length", " \t 42\t ")]),
        Ok(Http1BodyFraming::ContentLength(42))
    );
    assert_eq!(
        validate_http1_framing(&[("Transfer-Encoding", "\t chunked ")]),
        Ok(Http1BodyFraming::Chunked)
    );
    for bad in ["\x0b10", "\x0c10", "\x0110", "\x7f10", "\u{00a0}10"] {
        assert_eq!(
            validate_http1_framing(&[("Content-Length", bad)]),
            Err(HttpEdgeError::InvalidHeaderValue { header_index: 0 })
        );
    }
    for bad in ["\x0cchunked", "\u{00a0}chunked", "\x0bchunked"] {
        assert_eq!(
            validate_http1_framing(&[("Transfer-Encoding", bad)]),
            Err(HttpEdgeError::InvalidHeaderValue { header_index: 0 })
        );
    }

    let sanitizer =
        ReverseProxySanitizer::new(vec![Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()]);
    let incoming = vec![
        (
            "X-Forwarded-For".to_string(),
            " \t198.51.100.1\t ".to_string(),
        ),
        ("X-Forwarded-For".to_string(), "198.51.100.2".to_string()),
        ("Forwarded".to_string(), " for=198.51.100.1 ".to_string()),
    ];
    let cleaned = sanitizer
        .sanitize_request_headers(Ipv4Addr::new(10, 0, 0, 9), &incoming)
        .unwrap();
    assert!(
        cleaned.iter().any(|(k, v)| {
            k == "X-Forwarded-For" && v == "198.51.100.1, 198.51.100.2, 10.0.0.9"
        })
    );
    assert!(
        cleaned
            .iter()
            .any(|(k, v)| k == "Forwarded" && v == "for=198.51.100.1, for=10.0.0.9")
    );
}

#[test]
fn quic_stream_buffer_rejects_conflicting_overlap_against_delivered_bytes() {
    let mut buf = QuicStreamBuffer::default();
    buf.push_frame(0, b"hello world").unwrap();
    assert_eq!(buf.delivered(), b"hello world");

    // Identical retransmission fully inside delivered is accepted
    assert_eq!(buf.push_frame(0, b"hello"), Ok(()));
    // Conflicting retransmission fully inside delivered must fail closed
    assert_eq!(
        buf.push_frame(0, b"hXllo"),
        Err(TransportError::StreamFrameConflict {
            stream_id: 0,
            offset: 0,
        })
    );
    // Conflicting partial overlap spanning delivered..new must also fail closed
    assert_eq!(
        buf.push_frame(6, b"Wxrld!"),
        Err(TransportError::StreamFrameConflict {
            stream_id: 0,
            offset: 6,
        })
    );
    assert_eq!(buf.delivered(), b"hello world");
    // Matching partial overlap extends delivered cleanly
    assert_eq!(buf.push_frame(6, b"world!"), Ok(()));
    assert_eq!(buf.delivered(), b"hello world!");
}

#[test]
fn rpki_rejects_as0_origin_and_as0_roa_and_cache_handles_vary_star_and_multicase() {
    let prefix = Ipv4Cidr::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap();
    let as0_roa = [RoaRecord {
        prefix,
        max_length: 24,
        origin_asn: 0,
    }];
    assert_eq!(validate_rpki_roa(prefix, 0, &as0_roa), RpkiState::Invalid);
    assert_eq!(validate_rpki_roa(prefix, 0, &[]), RpkiState::Invalid);
    assert_eq!(
        validate_rpki_roa(prefix, 64_512, &as0_roa),
        RpkiState::Invalid
    );

    let mut hdrs_a = BTreeMap::new();
    hdrs_a.insert("Accept-Encoding".to_string(), "gzip".to_string());
    assert_eq!(
        EdgeCache::build_cache_key("cdn.example", "/a", &["*"], &hdrs_a),
        Err(RoutingEdgeError::UncacheableVaryWildcard)
    );
    assert_eq!(
        EdgeCache::build_cache_key(
            "cdn.example",
            "/a",
            &["Accept-Encoding", " \t*\t "],
            &hdrs_a
        ),
        Err(RoutingEdgeError::UncacheableVaryWildcard)
    );

    let mut hdrs_b = hdrs_a.clone();
    hdrs_b.insert("accept-encoding".to_string(), "br".to_string());
    let key_a =
        EdgeCache::build_cache_key("cdn.example", "/a", &["Accept-Encoding"], &hdrs_a).unwrap();
    let key_b =
        EdgeCache::build_cache_key("cdn.example", "/a", &["Accept-Encoding"], &hdrs_b).unwrap();
    assert_ne!(key_a, key_b);

    // Duplicate Vary names differing only in ASCII case deduplicate cleanly
    let key_dedup = EdgeCache::build_cache_key(
        "cdn.example",
        "/a",
        &["Accept-Encoding", "accept-encoding"],
        &hdrs_a,
    )
    .unwrap();
    assert_eq!(key_a, key_dedup);
}

#[test]
fn dnssec_bounds_and_s3_complete_multipart_atomicity() {
    let sk = DnssecSigningKey::from_seed([0x21u8; 32]);
    let vk = sk.verifying_key_bytes();
    let ds = compute_ds_digest("example.com", &vk);
    let rdata_10k = vec![0x99u8; 10_240];
    let sig_10k = sk.sign_rrset("example.com", 16, 100, 200, &rdata_10k);
    assert_eq!(
        verify_dnssec_chain(DnssecChainVerifyInput {
            zone_name: "example.com",
            parent_ds_digest: ParentDsDigest::new(ds),
            child_verifying_key: ChildVerifyingKey::new(vk),
            rrtype: 16,
            validity: DnssecValidityWindow {
                inception: 100,
                expiration: 200
            },
            now_secs: 150,
            canonical_rdata: &rdata_10k,
            rrsig_ed25519: &sig_10k
        }),
        Ok(())
    );
    assert_eq!(
        verify_dnssec_chain(DnssecChainVerifyInput {
            zone_name: "example.com",
            parent_ds_digest: ParentDsDigest::new(ds),
            child_verifying_key: ChildVerifyingKey::new(vk),
            rrtype: 16,
            validity: DnssecValidityWindow {
                inception: 100,
                expiration: 200
            },
            now_secs: 150,
            canonical_rdata: &vec![0u8; 65_536],
            rrsig_ed25519: &sig_10k
        }),
        Err(RoutingEdgeError::DnssecRdataTooLong)
    );
    let ed_sk = Ed25519SigningKey::from_bytes([0x22u8; 32]);
    let ed_vk = ed_sk.verifying_key();
    assert!(!ed_vk.verify_parts(&[&[1u8; 2_500], &[2u8; 2_000]], &[0u8; 64]));

    // S3 MultipartUploadGuard rejects empty completion and cleans up on error/drop
    let mut s3 = S3BucketStore::with_limits(
        "artifacts",
        true,
        S3BucketLimits::default()
            .with_max_objects(1)
            .with_max_versions_per_key(2)
            .with_max_multipart_uploads(4)
            .with_max_parts_per_upload(16),
    );
    let guard = s3.begin_multipart("releases/v2.bin").unwrap();
    let uid = guard.upload_id();
    assert_eq!(
        guard.complete(),
        Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id: uid })
    );
    assert_eq!(s3.multipart_count(), 0);

    // Fill bucket to max_keys = 1 with a different key so complete() fails with BucketCapacityExceeded
    s3.put_object("releases/v1.bin", b"v1".to_vec(), None, false)
        .unwrap();
    let mut guard2 = s3.begin_multipart("releases/v2.bin").unwrap();
    let p1 = std::num::NonZeroU16::new(1).unwrap();
    guard2.upload_part(p1, b"part-one".to_vec()).unwrap();
    assert_eq!(
        guard2.complete(),
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 1 })
    );
    // RAII guard deterministically frees the multipart slot after failed complete().
    assert_eq!(s3.multipart_count(), 0);
}

#[test]
fn s3_rejected_put_object_preserves_next_version_and_caps_multipart() {
    let mut s3 = S3BucketStore::with_limits(
        "artifacts",
        true,
        S3BucketLimits::default()
            .with_max_objects(1)
            .with_max_versions_per_key(4)
            .with_max_multipart_uploads(1)
            .with_max_parts_per_upload(16),
    );
    let v1 = s3
        .put_object("releases/v1.bin", b"v1".to_vec(), None, false)
        .unwrap();
    assert_eq!(v1.version_id, 1);

    // Rejected put_object for a new key on a full bucket must not burn version IDs.
    assert_eq!(
        s3.put_object("releases/v2.bin", b"v2".to_vec(), None, false),
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 1 })
    );
    // Updating an existing key still succeeds with the very next version ID (2, not 3).
    let v2 = s3
        .put_object("releases/v1.bin", b"v1-updated".to_vec(), None, false)
        .unwrap();
    assert_eq!(v2.version_id, 2);

    // Dropping a MultipartUploadGuard frees its slot immediately, and part limits are enforced.
    {
        let mut u1 = s3.begin_multipart("releases/v1.bin").unwrap();
        let p1 = std::num::NonZeroU16::new(1).unwrap();
        u1.upload_part(p1, b"part".to_vec()).unwrap();
    }
    assert_eq!(s3.multipart_count(), 0);
    // Starting another upload succeeds cleanly after the previous guard dropped.
    let u2 = s3.begin_multipart("releases/v3.bin").unwrap();
    u2.abort();
    assert_eq!(s3.multipart_count(), 0);
}

#[test]
fn workflow_engine_enforces_unified_payload_budget_before_action() {
    use level_20_network_edge::cloud_primitives::{WorkflowEngine, WorkflowLimits};

    let mut wf = WorkflowEngine::with_limits(WorkflowLimits::new(8, 8, 16));
    let mut action_ran = false;

    // Oversized step_key + compensation_action fails before invoking action.
    let err = wf.run_step("very-long-step-key", "comp", || {
        action_ran = true;
        Ok("ok".to_string())
    });
    assert_eq!(
        err,
        Err(CloudPrimitivesError::WorkflowPayloadTooLarge {
            size: "very-long-step-key".len() + "comp".len(),
            max_bytes: 16,
        })
    );
    assert!(
        !action_ran,
        "action closure must not run when metadata alone exceeds max_payload_bytes"
    );

    // Combined step_key + compensation_action + raw_output exceeding max_payload_bytes is rejected.
    let err = wf.run_step("step-1", "undo-1", || Ok("12345".to_string()));
    assert_eq!(
        err,
        Err(CloudPrimitivesError::WorkflowPayloadTooLarge {
            size: "step-1".len() + "undo-1".len() + 5,
            max_bytes: 16,
        })
    );

    // Fits within combined 16-byte budget: 6 + 6 + 4 = 16.
    let out = wf
        .run_step("step-1", "undo-1", || Ok("1234".to_string()))
        .unwrap();
    assert_eq!(out.as_ref(), "1234");
}

#[test]
fn quic_zero_rtt_expiry_recovers_via_watermark_and_explicit_prune() {
    use level_20_network_edge::transport::{QuicConnection, TransportError};
    use std::net::SocketAddr;

    let peer: SocketAddr = "203.0.113.10:4433".parse().unwrap();
    let mut quic = QuicConnection::with_limits(
        [1u8; 8],
        peer,
        [0x42u8; 32],
        true,
        QuicConnectionLimits::default()
            .with_max_streams(8)
            .with_max_stream_pending_bytes(4096)
            .with_max_stream_delivered_bytes(4096)
            .with_max_total_pending_bytes(8192)
            .with_max_zero_rtt_nonces(2),
    );

    // Fill capacity (2) with TTL=10 at t=100.
    quic.admit_zero_rtt_at(true, [0x01; 16], 100, 10).unwrap();
    quic.admit_zero_rtt_at(true, [0x02; 16], 100, 10).unwrap();
    assert_eq!(
        quic.admit_zero_rtt(true, [0x03; 16]),
        Err(TransportError::ZeroRttRejected)
    );

    // Advance watermark past expiry via explicit prune_expired_zero_rtt; untimed admit_zero_rtt recovers.
    assert_eq!(quic.prune_expired_zero_rtt(120), 2);
    assert_eq!(quic.zero_rtt_nonce_count(), 0);
    quic.admit_zero_rtt(true, [0x03; 16]).unwrap();

    // Also verify advancing clock via admit_zero_rtt_at updates the watermark for subsequent admit_zero_rtt.
    let mut quic2 = QuicConnection::with_limits(
        [2u8; 8],
        peer,
        [0x42u8; 32],
        true,
        QuicConnectionLimits::default()
            .with_max_streams(8)
            .with_max_stream_pending_bytes(4096)
            .with_max_stream_delivered_bytes(4096)
            .with_max_total_pending_bytes(8192)
            .with_max_zero_rtt_nonces(2),
    );
    quic2.admit_zero_rtt_at(true, [0x11; 16], 100, 10).unwrap();
    quic2.admit_zero_rtt_at(true, [0x12; 16], 100, 10).unwrap();
    // At t=120 both earlier entries expired, so admit_zero_rtt_at succeeds and advances watermark to 120.
    quic2.admit_zero_rtt_at(true, [0x13; 16], 120, 10).unwrap();
    // Untimed admit_zero_rtt now sees watermark=120 and has 1 free slot (cap 2).
    quic2.admit_zero_rtt(true, [0x14; 16]).unwrap();
    assert_eq!(quic2.zero_rtt_nonce_count(), 2);
}

#[test]
fn http2_reset_guard_anchors_first_window_on_first_reset() {
    use level_20_network_edge::http_edge::{Http2ResetGuard, HttpEdgeError};

    let window_secs = 10;
    let max_resets = 3;
    let guard = Http2ResetGuard::new(64, max_resets, window_secs);

    // Send max_resets resets at t = window_secs - 1 (9s).
    for _ in 0..max_resets {
        let stream = guard.open_stream().unwrap();
        stream.reset(window_secs - 1).unwrap();
    }
    assert_eq!(guard.active_streams(), 0);
    // One more reset 1 second later at t = window_secs (10s) is still within the anchored window
    // [9, 19) and MUST trigger Http2RapidResetAbuse (no 2x burst doubling).
    let abuse_stream = guard.open_stream().unwrap();
    assert_eq!(
        abuse_stream.reset(window_secs),
        Err(HttpEdgeError::Http2RapidResetAbuse {
            resets: max_resets + 1,
        })
    );
    assert_eq!(guard.active_streams(), 0);
    // Once window_secs have elapsed since the first reset (9 + 10 = 19), a fresh window opens.
    let fresh_stream = guard.open_stream().unwrap();
    assert!(fresh_stream.reset(window_secs * 2 - 1).is_ok());
    assert_eq!(guard.active_streams(), 0);
}
