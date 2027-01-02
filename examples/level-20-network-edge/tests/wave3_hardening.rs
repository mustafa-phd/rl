#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, EdgeQueue, PresignedS3Request, S3BucketStore, SigV4Signer,
    sign_presigned_s3_request, verify_presigned_s3_request,
};
use level_20_network_edge::cloud_primitives::{
    PresignedS3SignInput, PresignedS3Target, PresignedS3VerifyInput, PresignedS3WireParts,
    S3BucketLimits, SigV4Scope, SigV4ValidityWindow,
};
use level_20_network_edge::ip_link::{FiveTuple, Ipv4Cidr, TransportProto};
use level_20_network_edge::rpc_mqtt::{MqttQos, MqttQosTracker, RpcMqttError};
use level_20_network_edge::zero_trust_security::AccessAssertionInput;
use level_20_network_edge::zero_trust_security::{
    AuditSink, BoundedRingAuditSink, DevicePosture, DomainCategory, FirewallAction, FirewallRule,
    GatewayAuditRecord, OutboundGateway, PacketMeta, StatefulFirewall, TrafficDirection,
    ZeroTrustVerifier,
};
use std::net::Ipv4Addr;

#[test]
fn framing_sigv4_crlf_mac_first_and_redacted_debug_are_enforced() {
    // 1) 64-bit length-prefixed framing prevents 65536-byte boundary collisions
    let verifier = ZeroTrustVerifier::new([0x33u8; 32]);
    let posture = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
        cert_sha256: [0x11u8; 32],
    };
    let big_principal = "a".repeat(65_536);
    let a1 = verifier.issue(AccessAssertionInput {
        principal: &big_principal,
        role: "r",
        audience: "aud",
        nbf: 100,
        expires_at: 500,
        jti: [1; 16],
        posture,
    });
    let a2 = verifier.issue(AccessAssertionInput {
        principal: "",
        role: &format!("{big_principal}r"),
        audience: "aud",
        nbf: 100,
        expires_at: 500,
        jti: [1; 16],
        posture,
    });
    assert_ne!(a1.signature_bytes(), a2.signature_bytes());
    let dbg_a1 = format!("{a1:?}");
    assert!(
        dbg_a1.contains("REDACTED") || !dbg_a1.contains(&format!("{:?}", a1.signature_bytes()))
    );

    // 2) SigV4 rejects embedded CR/LF in any field
    let signer = SigV4Signer::new([0x77u8; 32]);
    assert_eq!(
        sign_presigned_s3_request(
            &signer,
            PresignedS3SignInput {
                scope: SigV4Scope {
                    date_scope: "20261227",
                    region: "eu-central-1"
                },
                target: PresignedS3Target {
                    method: "GET",
                    bucket: "b",
                    key: "a\nb",
                    content_sha256: "UNSIGNED-PAYLOAD"
                },
                signed_headers: &["host"],
                validity: SigV4ValidityWindow {
                    issued_at: 0,
                    expires_at: 100
                }
            }
        ),
        Err(CloudPrimitivesError::InvalidSigV4Input)
    );
    assert_eq!(
        sign_presigned_s3_request(
            &signer,
            PresignedS3SignInput {
                scope: SigV4Scope {
                    date_scope: "20261227",
                    region: "eu-central-1"
                },
                target: PresignedS3Target {
                    method: "GET\r",
                    bucket: "b",
                    key: "k",
                    content_sha256: "UNSIGNED-PAYLOAD"
                },
                signed_headers: &["host"],
                validity: SigV4ValidityWindow {
                    issued_at: 0,
                    expires_at: 100
                }
            }
        ),
        Err(CloudPrimitivesError::InvalidSigV4Input)
    );

    // 3) MAC-first verification: tampered expired request MUST fail with InvalidPresignedSignature
    let valid = sign_presigned_s3_request(
        &signer,
        PresignedS3SignInput {
            scope: SigV4Scope {
                date_scope: "20261227",
                region: "eu-central-1",
            },
            target: PresignedS3Target {
                method: "GET",
                bucket: "edge-artifacts",
                key: "releases/v1.bin",
                content_sha256: "UNSIGNED-PAYLOAD",
            },
            signed_headers: &["host"],
            validity: SigV4ValidityWindow {
                issued_at: 0,
                expires_at: 100,
            },
        },
    )
    .unwrap();
    let mut bad_sig = *valid.signature_bytes();
    bad_sig[0] ^= 0x01;
    let tampered_expired = PresignedS3Request::from_wire_parts(PresignedS3WireParts {
        target: PresignedS3Target {
            method: valid.method(),
            bucket: valid.bucket(),
            key: valid.key(),
            content_sha256: valid.content_sha256(),
        },
        signed_headers: valid.signed_headers(),
        validity: SigV4ValidityWindow {
            issued_at: valid.issued_at(),
            expires_at: valid.expires_at(),
        },
        signature: bad_sig,
    });
    assert_eq!(
        verify_presigned_s3_request(
            &signer,
            &tampered_expired,
            PresignedS3VerifyInput {
                scope: SigV4Scope {
                    date_scope: "20261227",
                    region: "eu-central-1"
                },
                target: PresignedS3Target {
                    method: "GET",
                    bucket: "edge-artifacts",
                    key: "releases/v1.bin",
                    content_sha256: "UNSIGNED-PAYLOAD"
                },
                now: 999
            }
        ),
        Err(CloudPrimitivesError::InvalidPresignedSignature)
    );
    let dbg_pre = format!("{valid:?}");
    assert!(
        dbg_pre.contains("REDACTED")
            || !dbg_pre.contains(&format!("{:?}", valid.signature_bytes()))
    );
}

#[test]
fn firewall_mqtt_queue_s3_and_audit_sink_enforce_bounds_under_flood() {
    // 1) StatefulFirewall conntrack cap
    let cidr = Ipv4Cidr::new(Ipv4Addr::new(93, 184, 216, 0), 24).unwrap();
    let mut fw = StatefulFirewall::with_capacity(
        vec![FirewallRule {
            direction: TrafficDirection::Egress,
            proto: TransportProto::Tcp,
            dst_cidr: cidr,
            dst_port: 443,
            action: FirewallAction::Allow,
        }],
        60,
        2,
        ttl_store::OverflowPolicy::RejectOnFull,
    );
    for port in 50_000..50_005 {
        let meta = PacketMeta {
            direction: TrafficDirection::Egress,
            tuple: FiveTuple {
                src_ip: Ipv4Addr::new(10, 0, 1, 5),
                src_port: port,
                dst_ip: Ipv4Addr::new(93, 184, 216, 34),
                dst_port: 443,
                proto: TransportProto::Tcp,
            },
            tcp_syn: true,
            tcp_ack: false,
            tcp_fin_or_rst: false,
        };
        let _ = fw.evaluate(meta, 10);
    }
    assert!(fw.active_connections() <= 2);

    // 2) MqttQosTracker inflight cap
    let mut qos = MqttQosTracker::with_capacity(2);
    qos.publish(1, MqttQos::AtLeastOnce1).unwrap();
    qos.publish(2, MqttQos::ExactlyOnce2).unwrap();
    assert_eq!(
        qos.publish(3, MqttQos::AtLeastOnce1),
        Err(RpcMqttError::InflightLimitExceeded { max_inflight: 2 })
    );

    // 3) EdgeQueue bounds dlq and acked_keys
    let mut q = EdgeQueue::with_limits(4, 1, 10, 2, 2);
    for i in 0..4 {
        let _id = q
            .enqueue(&format!("k-{i}"), b"p".to_vec(), 0)
            .unwrap()
            .unwrap();
        let lease = q.lease_next(0).unwrap();
        assert_eq!(q.nack(lease, 1), Ok(true));
    }
    assert_eq!(q.dlq().len(), 2);

    // 4) S3BucketStore bounds objects and multipart uploads (and RAII Drop frees slots)
    let mut s3 = S3BucketStore::with_limits(
        "b",
        true,
        S3BucketLimits::default()
            .with_max_objects(2)
            .with_max_versions_per_key(2)
            .with_max_multipart_uploads(2)
            .with_max_parts_per_upload(2),
    );
    s3.put_object("a", b"1".to_vec(), None, false).unwrap();
    s3.put_object("b", b"2".to_vec(), None, false).unwrap();
    assert_eq!(
        s3.put_object("c", b"3".to_vec(), None, false),
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 2 })
    );
    {
        let mut guard = s3.begin_multipart("m1").unwrap();
        let p1 = std::num::NonZeroU16::new(1).unwrap();
        let p2 = std::num::NonZeroU16::new(2).unwrap();
        let p3 = std::num::NonZeroU16::new(3).unwrap();
        guard.upload_part(p1, b"1".to_vec()).unwrap();
        guard.upload_part(p2, b"2".to_vec()).unwrap();
        assert_eq!(
            guard.upload_part(p3, b"3".to_vec()),
            Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 2 })
        );
    }
    assert_eq!(s3.multipart_count(), 0);

    // 5) OutboundGateway streams to AuditSink and BoundedRingAuditSink caps memory
    struct CountingSink(usize);
    impl AuditSink for CountingSink {
        fn record(&mut self, _entry: GatewayAuditRecord) {
            self.0 += 1;
        }
    }
    let mut gw_count = OutboundGateway::new(vec![], vec![443], CountingSink(0));
    let mut gw_ring = OutboundGateway::new(vec![], vec![443], BoundedRingAuditSink::new(2));
    for ts in 0..5 {
        let _ = gw_count.evaluate_egress(
            ts,
            Ipv4Addr::new(10, 0, 0, 1),
            "api.example",
            443,
            DomainCategory::CorporateAllowed,
        );
        let _ = gw_ring.evaluate_egress(
            ts,
            Ipv4Addr::new(10, 0, 0, 1),
            "api.example",
            443,
            DomainCategory::CorporateAllowed,
        );
    }
    assert_eq!(gw_count.audit_sink().0, 5);
    assert_eq!(gw_ring.audit_sink().len(), 2);
}
