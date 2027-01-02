#![cfg(test)]
#![forbid(unsafe_code)]

//! Zero-allocation error-path tests for Level 20 bounded cloud primitives.

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, EdgeQueue, S3BucketStore, SigV4Signer, WorkflowEngine, WorkflowLimits,
    sign_presigned_s3_request, verify_presigned_s3_request,
};
use level_20_network_edge::cloud_primitives::{
    PresignedS3SignInput, PresignedS3Target, PresignedS3VerifyInput, S3BucketLimits, SigV4Scope,
    SigV4ValidityWindow,
};
use level_20_network_edge::ip_link::{
    DhcpLeaseTable, DhcpMode, FiveTuple, IpLinkError, MacAddr, NatMode, NatTable, NeighborCache,
    TransportProto,
};
use level_20_network_edge::routing_dns_edge::{CacheDecision, EdgeCache};
use level_20_network_edge::rpc_mqtt::{
    MqttQos, MqttQosTracker, RpcMqttError, extract_tag_inner, parse_xmlrpc_bounded,
};
use level_20_network_edge::zero_trust_security::{AuditSink, GatewayAuditRecord};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

struct NoopAuditSink;
impl AuditSink for NoopAuditSink {
    fn record(&mut self, _entry: GatewayAuditRecord) {}
}

fn assert_cloud_primitive_capacity_and_metadata_error_paths_are_zero_alloc() {
    let mut s3 = S3BucketStore::with_limits(
        "edge-bucket",
        true,
        S3BucketLimits::default()
            .with_max_objects(1)
            .with_max_versions_per_key(2)
            .with_max_multipart_uploads(1)
            .with_max_parts_per_upload(8),
    );
    s3.put_object("existing.bin", b"v1".to_vec(), None, false)
        .unwrap();

    let empty_payload = Vec::new();
    let put_err = ALLOC.assert_zero_allocs("S3BucketStore::put_object(full_bucket)", || {
        s3.put_object("overflow.bin", empty_payload, None, false)
            .map(|_| ())
    });
    assert_eq!(
        put_err,
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 1 })
    );

    let mut upload = s3.begin_multipart("pending.bin").unwrap();
    upload
        .upload_part(NonZeroU16::new(1).unwrap(), b"part1".to_vec())
        .unwrap();
    let complete_err = ALLOC
        .assert_zero_allocs("MultipartUploadGuard::complete(full_bucket)", || {
            upload.complete().map(|_| ())
        });
    assert_eq!(
        complete_err,
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 1 })
    );
    assert_eq!(s3.multipart_count(), 0);

    let mut bounded_wf = WorkflowEngine::with_limits(WorkflowLimits::new(4, 4, 8));
    let wf_err = ALLOC.assert_zero_allocs("WorkflowEngine::run_step(oversized_metadata)", || {
        bounded_wf.run_step("oversized-key", "undo", || Ok(String::new()))
    });
    assert_eq!(
        wf_err,
        Err(CloudPrimitivesError::WorkflowPayloadTooLarge {
            size: "oversized-key".len() + "undo".len(),
            max_bytes: 8,
        })
    );

    let mut step_capped_wf = WorkflowEngine::with_limits(WorkflowLimits::new(1, 4, 64));
    step_capped_wf
        .run_step("step-1", "undo-1", || Ok("ok".to_string()))
        .unwrap();
    let step_limit_err = ALLOC
        .assert_zero_allocs("WorkflowEngine::run_step(step_limit_exceeded)", || {
            step_capped_wf.run_step("step-2", "undo-2", || Ok(String::new()))
        });
    assert_eq!(
        step_limit_err,
        Err(CloudPrimitivesError::WorkflowStepLimitExceeded { max_steps: 1 })
    );

    let mut digest_s3 = S3BucketStore::with_limits(
        "digest-bucket",
        true,
        S3BucketLimits::default()
            .with_max_objects(4)
            .with_max_versions_per_key(2)
            .with_max_multipart_uploads(1)
            .with_max_parts_per_upload(8),
    );
    let payload = b"edge-object-payload".to_vec();
    let wrong_digest = "0".repeat(64);
    let digest_err = ALLOC.assert_zero_allocs("S3BucketStore::put_object(digest_mismatch)", || {
        digest_s3
            .put_object("artifact.bin", payload, Some(wrong_digest.as_str()), false)
            .map(|_| ())
    });
    assert_eq!(digest_err, Err(CloudPrimitivesError::ContentDigestMismatch));

    extra::assert_s3_capped_and_gateway_waf_zero_alloc();
    assert_stateful_table_and_sigv4_reject_paths_are_zero_alloc();
}

fn assert_stateful_table_and_sigv4_reject_paths_are_zero_alloc() {
    // 1) DhcpLeaseTable reject paths (ClockOverflow, DhcpPoolExhausted, DhcpAddressFamilyMismatch)
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let mut dhcp = DhcpLeaseTable::new(vec![ip1]);
    let _lease1 = dhcp
        .allocate("client-1", DhcpMode::Ipv4Dora, 1_000, 60)
        .unwrap();
    assert_eq!(
        ALLOC.assert_zero_allocs("DhcpLeaseTable::allocate(clock_overflow)", || {
            dhcp.allocate("client-2", DhcpMode::Ipv4Dora, u64::MAX, 60)
        }),
        Err(IpLinkError::ClockOverflow)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("DhcpLeaseTable::allocate(pool_exhausted)", || {
            dhcp.allocate("client-2", DhcpMode::Ipv4Dora, 1_010, 60)
        }),
        Err(IpLinkError::DhcpPoolExhausted)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("DhcpLeaseTable::allocate(family_mismatch)", || {
            dhcp.allocate("client-1", DhcpMode::Ipv6SarrStateful, 1_010, 60)
        }),
        Err(IpLinkError::DhcpAddressFamilyMismatch {
            ip: ip1,
            mode: DhcpMode::Ipv6SarrStateful,
        })
    );

    // 2) NeighborCache reject paths (ClockOverflow, SpoofedNeighbor, TableCapacityExceeded)
    let mut neighbors = NeighborCache::with_capacity(1, ttl_store::OverflowPolicy::RejectOnFull);
    let mac1 = MacAddr::new_unicast([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]).unwrap();
    let mac2 = MacAddr::new_unicast([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]).unwrap();
    let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    neighbors.pin_static(ip1, mac1).unwrap();
    assert_eq!(
        ALLOC.assert_zero_allocs("NeighborCache::upsert_dynamic(clock_overflow)", || {
            neighbors.upsert_dynamic(ip2, mac2, u64::MAX, 30)
        }),
        Err(IpLinkError::ClockOverflow)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("NeighborCache::upsert_dynamic(spoofed)", || {
            neighbors.upsert_dynamic(ip1, mac2, 1_000, 30)
        }),
        Err(IpLinkError::SpoofedNeighbor { ip: ip1 })
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("NeighborCache::upsert_dynamic(full)", || {
            neighbors.upsert_dynamic(ip2, mac2, 1_000, 30)
        }),
        Err(IpLinkError::TableCapacityExceeded { max_entries: 1 })
    );

    // 3) MqttQosTracker reject paths (ClockOverflow, InvalidQosTransition on puback/pubrec/pubcomp)
    let mut mqtt = MqttQosTracker::new();
    mqtt.publish_with_ttl(1, MqttQos::AtLeastOnce1, 1_000, 60)
        .unwrap();
    assert_eq!(
        ALLOC.assert_zero_allocs("MqttQosTracker::publish_with_ttl(clock_overflow)", || {
            mqtt.publish_with_ttl(2, MqttQos::AtLeastOnce1, u64::MAX, 60)
        }),
        Err(RpcMqttError::ClockOverflow)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("MqttQosTracker::on_puback(invalid_id)", || {
            mqtt.on_puback(99, u64::MAX)
        }),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 99 })
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("MqttQosTracker::on_pubrec(wrong_stage)", || {
            mqtt.on_pubrec(1, u64::MAX)
        }),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 1 })
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("MqttQosTracker::on_pubcomp(wrong_stage)", || {
            mqtt.on_pubcomp(1, u64::MAX)
        }),
        Err(RpcMqttError::InvalidQosTransition { packet_id: 1 })
    );

    // 4) >16-header canonicalize_signed_headers reject path (zero heap allocation before String)
    let signer = SigV4Signer::from_secret_bytes(b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
    let bad_headers = [
        "h01",
        "h02",
        "h03",
        "h04",
        "h05",
        "h06",
        "h07",
        "h08",
        "h09",
        "h10",
        "h11",
        "h12",
        "h13",
        "h14",
        "h15",
        "h16",
        "h17;injected",
    ];
    let sigv4_err = ALLOC.assert_zero_allocs("sign_presigned_s3_request(>16_bad_headers)", || {
        sign_presigned_s3_request(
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
                signed_headers: &bad_headers,
                validity: SigV4ValidityWindow {
                    issued_at: 1_000,
                    expires_at: 1_600,
                },
            },
        )
    });
    assert_eq!(sigv4_err, Err(CloudPrimitivesError::InvalidSigV4Input));

    assert_sigv4_metadata_and_crlf_reject_paths_are_zero_alloc(&signer);
    assert_edge_bounds_reject_paths_are_zero_alloc();
    assert_protocol_reject_paths_are_zero_alloc(&signer);
}

fn assert_edge_bounds_reject_paths_are_zero_alloc() {
    // 1) NatTable::translate_outbound(PortExhausted)
    let mut nat = NatTable::new(
        Ipv4Addr::new(198, 51, 100, 1),
        NatMode::Pat,
        40_000,
        40_000,
        60,
    )
    .unwrap();
    let flow1 = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 0, 1),
        src_port: 10_000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto: TransportProto::Tcp,
    };
    let flow2 = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 0, 2),
        src_port: 10_001,
        ..flow1
    };
    nat.translate_outbound(flow1, 1_000).unwrap();
    assert_eq!(
        ALLOC.assert_zero_allocs("NatTable::translate_outbound(port_exhausted)", || {
            nat.translate_outbound(flow2, 1_010)
        }),
        Err(IpLinkError::PortExhausted)
    );

    // 2) DhcpLeaseTable::allocate(DhcpAddressFamilyMismatch) on expired cross-family pool
    //    must report the actually expired lease IP (v6_early), NOT the still-live lease IP (v6_late).
    let v6_late = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    let v6_early = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    let mut mixed_dhcp = DhcpLeaseTable::new(vec![v6_late, v6_early]);
    let _live_v6 = mixed_dhcp
        .allocate("client-late", DhcpMode::Ipv6SarrStateful, 1_000, 300)
        .unwrap();
    let _expiring_v6 = mixed_dhcp
        .allocate("client-early", DhcpMode::Ipv6SarrStateful, 1_000, 20)
        .unwrap();
    assert_eq!(
        ALLOC.assert_zero_allocs(
            "DhcpLeaseTable::allocate(expired_cross_family_mismatch)",
            || mixed_dhcp.allocate("client-v4", DhcpMode::Ipv4Dora, 1_050, 60)
        ),
        Err(IpLinkError::DhcpAddressFamilyMismatch {
            ip: v6_early,
            mode: DhcpMode::Ipv4Dora,
        })
    );

    // 3) EdgeCache::lookup when in_flight capacity is full or zero
    let mut zero_cache = EdgeCache::with_limits(4, 0, 30);
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeCache::lookup(in_flight_cap_zero)", || {
            zero_cache.lookup("zero-cap-key", 1_000)
        }),
        CacheDecision::MissFetchOrigin
    );
    let mut full_cache = EdgeCache::with_limits(4, 1, 30);
    assert_eq!(
        full_cache.lookup("occupied-key", 1_000),
        CacheDecision::MissFetchOrigin
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeCache::lookup(in_flight_cap_full)", || {
            full_cache.lookup("overflow-key", 1_005)
        }),
        CacheDecision::MissFetchOrigin
    );
    assert_eq!(full_cache.in_flight_len(), 1);
}

fn assert_protocol_reject_paths_are_zero_alloc(signer: &SigV4Signer) {
    // 4) EdgeQueue::enqueue ClockOverflow and payload/key byte caps
    let mut queue = EdgeQueue::new(4, 2, 30)
        .with_max_payload_bytes(8)
        .with_max_idempotency_key_bytes(8);
    let empty_payload = Vec::new();
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::enqueue(clock_overflow)", || {
            queue.enqueue("k1", empty_payload, u64::MAX - 10)
        }),
        Err(CloudPrimitivesError::ClockOverflow)
    );
    assert_eq!(queue.len(), 0);
    let big_payload = vec![0xABu8; 9];
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::enqueue(payload_too_large)", || {
            queue.enqueue("k1", big_payload, 1_000)
        }),
        Err(CloudPrimitivesError::QueuePayloadTooLarge {
            size: 9,
            max_bytes: 8,
        })
    );
    let empty_payload2 = Vec::new();
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::enqueue(key_too_large)", || {
            queue.enqueue("oversized-key", empty_payload2, 1_000)
        }),
        Err(CloudPrimitivesError::QueueIdempotencyKeyTooLarge {
            size: 13,
            max_bytes: 8,
        })
    );
    assert_eq!(queue.len(), 0);

    // 5) SigV4 RFC 9110 non-tchar header rejection & missing host verification
    let scope = SigV4Scope {
        date_scope: "20261227",
        region: "eu-central-1",
    };
    let target = PresignedS3Target {
        method: "GET",
        bucket: "edge-artifacts",
        key: "releases/v1.bin",
        content_sha256: "UNSIGNED-PAYLOAD",
    };
    let validity = SigV4ValidityWindow {
        issued_at: 1_000,
        expires_at: 1_600,
    };
    for (label, bad_hdr) in [
        ("sigv4_non_tchar_space", "x-bad header"),
        ("sigv4_non_tchar_colon", "x-bad:hdr"),
        ("sigv4_non_tchar_slash", "x-bad/hdr"),
    ] {
        let err = ALLOC.assert_zero_allocs(label, || {
            sign_presigned_s3_request(
                signer,
                PresignedS3SignInput {
                    scope,
                    target,
                    signed_headers: &[bad_hdr],
                    validity,
                },
            )
        });
        assert_eq!(err, Err(CloudPrimitivesError::InvalidSigV4Input));
    }
    let no_host_req = sign_presigned_s3_request(
        signer,
        PresignedS3SignInput {
            scope,
            target,
            signed_headers: &["x-amz-date"],
            validity,
        },
    )
    .unwrap();
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_presigned_s3_request(missing_host)", || {
            verify_presigned_s3_request(
                signer,
                &no_host_req,
                PresignedS3VerifyInput {
                    scope,
                    target,
                    now: 1_200,
                },
            )
        }),
        Err(CloudPrimitivesError::InvalidSigV4Input)
    );

    // 6) XML-RPC processing instruction and malformed entity rejection
    assert_eq!(
        ALLOC.assert_zero_allocs("extract_tag_inner(pi_before)", || {
            extract_tag_inner("<?pi?><methodName>x</methodName>", "methodName")
        }),
        None
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_xmlrpc_bounded(pi_rejected)", || {
            parse_xmlrpc_bounded("<?xml version=\"1.0\"?><methodCall/>", 256)
        }),
        Err(RpcMqttError::MalformedXmlRpc {
            detail: "XML processing instructions are forbidden",
        })
    );
}

fn assert_sigv4_metadata_and_crlf_reject_paths_are_zero_alloc(signer: &SigV4Signer) {
    let valid_headers = ["host", "x-amz-date"];
    let base_scope = SigV4Scope {
        date_scope: "20261227",
        region: "eu-central-1",
    };
    let base_target = PresignedS3Target {
        method: "GET",
        bucket: "edge-artifacts",
        key: "releases/v1.bin",
        content_sha256: "UNSIGNED-PAYLOAD",
    };
    let validity = SigV4ValidityWindow {
        issued_at: 1_000,
        expires_at: 1_600,
    };
    let bad_metadata_cases = [
        (
            "sigv4_bad_date_scope",
            SigV4Scope {
                date_scope: "20261227\r\n",
                ..base_scope
            },
            base_target,
        ),
        (
            "sigv4_bad_region",
            SigV4Scope {
                region: "eu-central-1\n",
                ..base_scope
            },
            base_target,
        ),
        (
            "sigv4_bad_method",
            base_scope,
            PresignedS3Target {
                method: "GET\r",
                ..base_target
            },
        ),
        (
            "sigv4_bad_bucket",
            base_scope,
            PresignedS3Target {
                bucket: "edge\0artifacts",
                ..base_target
            },
        ),
        (
            "sigv4_bad_key",
            base_scope,
            PresignedS3Target {
                key: "releases/\nv1.bin",
                ..base_target
            },
        ),
        (
            "sigv4_bad_content_sha256",
            base_scope,
            PresignedS3Target {
                content_sha256: "UNSIGNED-PAYLOAD\r\n",
                ..base_target
            },
        ),
    ];
    for (label, scope, target) in bad_metadata_cases {
        let err = ALLOC.assert_zero_allocs(label, || {
            sign_presigned_s3_request(
                signer,
                PresignedS3SignInput {
                    scope,
                    target,
                    signed_headers: &valid_headers,
                    validity,
                },
            )
        });
        assert_eq!(err, Err(CloudPrimitivesError::InvalidSigV4Input));
    }

    for (label, header) in [
        ("sigv4_pre_trim_leading_crlf", "\r\nhost"),
        ("sigv4_pre_trim_trailing_lf", "host\n"),
    ] {
        let err = ALLOC.assert_zero_allocs(label, || {
            sign_presigned_s3_request(
                signer,
                PresignedS3SignInput {
                    scope: base_scope,
                    target: base_target,
                    signed_headers: &[header],
                    validity,
                },
            )
        });
        assert_eq!(err, Err(CloudPrimitivesError::InvalidSigV4Input));
    }
}

rl_alloc_counter::allocation_budget_suite! {
    modules {
        #[path = "error_path_alloc_budgets_extra/mod.rs"]
        mod extra;
    }
    runner cloud_primitive_capacity_and_metadata_error_paths_are_zero_alloc {
        assert_cloud_primitive_capacity_and_metadata_error_paths_are_zero_alloc,
        extra::assert_expanded_level20_error_paths_are_zero_alloc,
    }
}
