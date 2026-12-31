#![forbid(unsafe_code)]

//! Zero-allocation error-path tests for Level 20 bounded cloud primitives.

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, S3BucketStore, SigV4Signer, WorkflowEngine, WorkflowLimits,
    sign_presigned_s3_request,
};
use level_20_network_edge::ip_link::{
    DhcpLeaseTable, DhcpMode, IpLinkError, MacAddr, NeighborCache,
};
use level_20_network_edge::rpc_mqtt::{MqttQos, MqttQosTracker, RpcMqttError};
use level_20_network_edge::zero_trust_security::{
    AuditSink, DomainCategory, GatewayAuditRecord, OutboundGateway, ZeroTrustError,
    canonicalize_waf_input,
};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU16;

struct NoopAuditSink;
impl AuditSink for NoopAuditSink {
    fn record(&mut self, _entry: GatewayAuditRecord) {}
}

fn assert_cloud_primitive_capacity_and_metadata_error_paths_are_zero_alloc() {
    let mut s3 = S3BucketStore::with_limits("edge-bucket", true, 1, 2, 1, 8);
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

    let mut digest_s3 = S3BucketStore::with_limits("digest-bucket", true, 4, 2, 1, 8);
    let payload = b"edge-object-payload".to_vec();
    let wrong_digest = "0".repeat(64);
    let digest_err = ALLOC.assert_zero_allocs("S3BucketStore::put_object(digest_mismatch)", || {
        digest_s3
            .put_object("artifact.bin", payload, Some(wrong_digest.as_str()), false)
            .map(|_| ())
    });
    assert_eq!(digest_err, Err(CloudPrimitivesError::ContentDigestMismatch));

    let mut capped_s3 =
        S3BucketStore::with_object_byte_limits("capped-bucket", true, 4, 2, 2, 8, 8, 16, 8, 10);
    let oversized_obj = vec![0xAAu8; 9];
    let too_large_err =
        ALLOC.assert_zero_allocs("S3BucketStore::put_object(object_too_large)", || {
            capped_s3
                .put_object("too-big.bin", oversized_obj, None, false)
                .map(|_| ())
        });
    assert_eq!(
        too_large_err,
        Err(CloudPrimitivesError::ObjectTooLarge {
            size: 9,
            max_bytes: 8,
        })
    );
    capped_s3
        .put_object("seed.bin", vec![0x11u8; 6], None, false)
        .unwrap();
    let over_total_obj = vec![0x22u8; 5];
    let total_err =
        ALLOC.assert_zero_allocs("S3BucketStore::put_object(bucket_byte_limit)", || {
            capped_s3
                .put_object("second.bin", over_total_obj, None, false)
                .map(|_| ())
        });
    assert_eq!(
        total_err,
        Err(CloudPrimitivesError::BucketByteLimitExceeded {
            size: 11,
            max_bytes: 10,
        })
    );

    let mut mp_over = capped_s3.begin_multipart("mp-over.bin").unwrap();
    mp_over
        .upload_part(NonZeroU16::new(1).unwrap(), vec![0x33u8; 5])
        .unwrap();
    let mp_total_err = ALLOC
        .assert_zero_allocs("MultipartUploadGuard::complete(bucket_byte_limit)", || {
            mp_over.complete().map(|_| ())
        });
    assert_eq!(
        mp_total_err,
        Err(CloudPrimitivesError::BucketByteLimitExceeded {
            size: 11,
            max_bytes: 10,
        })
    );
    assert_eq!(capped_s3.multipart_count(), 0);

    let mut gw = OutboundGateway::new(vec!["evil.example".to_string()], vec![443], NoopAuditSink);
    let oversized_dns = "a".repeat(65_536);
    let gw_reject =
        ALLOC.assert_zero_allocs("OutboundGateway::evaluate_egress(64k_invalid_dns)", || {
            gw.evaluate_egress(
                10,
                Ipv4Addr::new(10, 0, 0, 1),
                &oversized_dns,
                443,
                DomainCategory::CorporateAllowed,
            )
        });
    assert!(!gw_reject);

    for (label, payload) in [
        ("waf_double_nul", "/path/%2500"),
        ("waf_invalid_utf8", "/path/%ff"),
        ("waf_five_round_residual", "/path/%252525252e"),
    ] {
        let waf_err = ALLOC.assert_zero_allocs(label, || canonicalize_waf_input(payload, 4_096));
        assert_eq!(waf_err, Err(ZeroTrustError::MalformedEncoding));
    }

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

    // 4) >16-header canonicalize_signed_headers reject path (zero heap allocation before Vec)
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
            "20261227",
            "eu-central-1",
            "GET",
            "edge-artifacts",
            "releases/v1.bin",
            "UNSIGNED-PAYLOAD",
            &bad_headers,
            1_000,
            1_600,
        )
    });
    assert_eq!(sigv4_err, Err(CloudPrimitivesError::InvalidSigV4Input));

    assert_sigv4_metadata_and_crlf_reject_paths_are_zero_alloc(&signer);
}

fn assert_sigv4_metadata_and_crlf_reject_paths_are_zero_alloc(signer: &SigV4Signer) {
    let valid_headers = ["host", "x-amz-date"];
    let bad_metadata_cases = [
        (
            "sigv4_bad_date_scope",
            "20261227\r\n",
            "eu-central-1",
            "GET",
            "edge-artifacts",
            "releases/v1.bin",
            "UNSIGNED-PAYLOAD",
        ),
        (
            "sigv4_bad_region",
            "20261227",
            "eu-central-1\n",
            "GET",
            "edge-artifacts",
            "releases/v1.bin",
            "UNSIGNED-PAYLOAD",
        ),
        (
            "sigv4_bad_method",
            "20261227",
            "eu-central-1",
            "GET\r",
            "edge-artifacts",
            "releases/v1.bin",
            "UNSIGNED-PAYLOAD",
        ),
        (
            "sigv4_bad_bucket",
            "20261227",
            "eu-central-1",
            "GET",
            "edge\0artifacts",
            "releases/v1.bin",
            "UNSIGNED-PAYLOAD",
        ),
        (
            "sigv4_bad_key",
            "20261227",
            "eu-central-1",
            "GET",
            "edge-artifacts",
            "releases/\nv1.bin",
            "UNSIGNED-PAYLOAD",
        ),
        (
            "sigv4_bad_content_sha256",
            "20261227",
            "eu-central-1",
            "GET",
            "edge-artifacts",
            "releases/v1.bin",
            "UNSIGNED-PAYLOAD\r\n",
        ),
    ];
    for (label, date_scope, region, method, bucket, key, content_sha256) in bad_metadata_cases {
        let err = ALLOC.assert_zero_allocs(label, || {
            sign_presigned_s3_request(
                signer,
                date_scope,
                region,
                method,
                bucket,
                key,
                content_sha256,
                &valid_headers,
                1_000,
                1_600,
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
                "20261227",
                "eu-central-1",
                "GET",
                "edge-artifacts",
                "releases/v1.bin",
                "UNSIGNED-PAYLOAD",
                &[header],
                1_000,
                1_600,
            )
        });
        assert_eq!(err, Err(CloudPrimitivesError::InvalidSigV4Input));
    }
}

rl_alloc_counter::allocation_budget_suite! {
    runner cloud_primitive_capacity_and_metadata_error_paths_are_zero_alloc {
        assert_cloud_primitive_capacity_and_metadata_error_paths_are_zero_alloc,
    }
}
