use level_20_network_edge::cloud_primitives::{PresignedS3SignInput, PresignedS3Target, PresignedS3VerifyInput, PresignedS3WireParts, S3BucketLimits, SigV4Scope, SigV4ValidityWindow};
use level_20_network_edge::transport::{QuicConnectionLimits};
use super::{ALLOC, NoopAuditSink};
use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, EdgeQueue, MAX_SIGNED_HEADERS, MAX_SIGNED_HEADERS_BYTES,
    PresignedS3Request, S3BucketStore, SigV4Signer, canonicalize_signed_headers_into,
    sign_presigned_s3_request, verify_presigned_s3_request,
};
use level_20_network_edge::http_edge::{
    BackendNode, HttpEdgeError, L7LoadBalancer, MAX_BACKENDS, MAX_RING_ENTRIES, MAX_VIRTUAL_NODES,
    ReverseProxySanitizer,
};
use level_20_network_edge::ip_link::Ipv4Cidr;
use level_20_network_edge::tls_pqc_tunnels::{
    MAX_SPLIT_CIDRS, TlsTunnelError, WarpEncapsulationPolicy,
};
use level_20_network_edge::transport::{QuicConnection, TransportError};
use level_20_network_edge::zero_trust_security::{
    DomainCategory, OutboundGateway, ZeroTrustError, canonicalize_waf_input,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU16;

pub(super) fn assert_expanded_level20_error_paths_are_zero_alloc() {
    assert_s3_overflow_and_begin_multipart_zero_alloc();
    assert_sigv4_signed_header_caps_zero_alloc();
    assert_edge_queue_lease_ack_nack_zero_alloc();
    assert_quic_stream_and_zero_rtt_zero_alloc();
    assert_edge_proxy_lb_warp_gateway_zero_alloc();
}

fn assert_s3_overflow_and_begin_multipart_zero_alloc() {
    let mut overflow_bucket = S3BucketStore::with_limits("overflow-bucket", true, S3BucketLimits::default().with_max_objects(4).with_max_versions_per_key(2).with_max_multipart_uploads(2).with_max_parts_per_upload(8))
        .with_starting_version(u64::MAX);
    let payload = vec![0xABu8; 4_096];
    let put_err = ALLOC.assert_zero_allocs("S3BucketStore::put_object(clock_overflow)", || {
        overflow_bucket
            .put_object("overflow-key.bin", payload, None, false)
            .map(|_| ())
    });
    assert_eq!(put_err, Err(CloudPrimitivesError::ClockOverflow));
    assert_eq!(overflow_bucket.object_count(), 0);
    assert_eq!(overflow_bucket.stored_total_bytes(), 0);

    let mut multipart_guard = overflow_bucket.begin_multipart("mp-overflow.bin").unwrap();
    multipart_guard
        .upload_part(NonZeroU16::new(1).unwrap(), vec![0xCDu8; 2_048])
        .unwrap();
    let complete_err = ALLOC
        .assert_zero_allocs("MultipartUploadGuard::complete(clock_overflow)", || {
            multipart_guard.complete().map(|_| ())
        });
    assert_eq!(complete_err, Err(CloudPrimitivesError::ClockOverflow));
    assert_eq!(overflow_bucket.multipart_count(), 0);
    assert_eq!(overflow_bucket.object_count(), 0);

    let mut single_slot_bucket = S3BucketStore::with_limits("mp-cap-bucket", true, S3BucketLimits::default().with_max_objects(4).with_max_versions_per_key(2).with_max_multipart_uploads(1).with_max_parts_per_upload(8));
    let leaked_guard = single_slot_bucket.begin_multipart("slot-1.bin").unwrap();
    std::mem::forget(leaked_guard);
    assert_eq!(single_slot_bucket.multipart_count(), 1);

    let begin_err = ALLOC
        .assert_zero_allocs("S3BucketStore::begin_multipart(capacity_exceeded)", || {
            single_slot_bucket.begin_multipart("slot-2.bin").map(|_| ())
        });
    assert_eq!(
        begin_err,
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 1 })
    );

    let mut upload_id_overflow_bucket =
        S3BucketStore::with_limits("mp-id-overflow", true, S3BucketLimits::default().with_max_objects(4).with_max_versions_per_key(2).with_max_multipart_uploads(2).with_max_parts_per_upload(8))
            .with_starting_upload_id(u64::MAX);
    let begin_overflow_err = ALLOC
        .assert_zero_allocs("S3BucketStore::begin_multipart(clock_overflow)", || {
            upload_id_overflow_bucket.begin_multipart("slot-overflow.bin").map(|_| ())
        });
    assert_eq!(begin_overflow_err, Err(CloudPrimitivesError::ClockOverflow));
    assert_eq!(upload_id_overflow_bucket.multipart_count(), 0);
}

fn assert_sigv4_signed_header_caps_zero_alloc() {
    let signer = SigV4Signer::from_secret_bytes(b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");

    let header_names: Vec<String> = (0..=MAX_SIGNED_HEADERS)
        .map(|idx| {
            if idx == 0 {
                "host".to_string()
            } else {
                format!("x-edge-header-{idx:02}")
            }
        })
        .collect();
    let too_many_headers: Vec<&str> = header_names.iter().map(String::as_str).collect();
    let count_err = ALLOC.assert_zero_allocs("sign_presigned_s3_request(too_many_headers)", || {
        sign_presigned_s3_request(&signer, PresignedS3SignInput { scope: SigV4Scope { date_scope: "20261227", region: "eu-central-1" }, target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, signed_headers: &too_many_headers, validity: SigV4ValidityWindow { issued_at: 1_000, expires_at: 1_600 } })
    });
    assert_eq!(count_err, Err(CloudPrimitivesError::InvalidSigV4Input));

    let valid_64_headers = &too_many_headers[..MAX_SIGNED_HEADERS];
    let signed_64 = sign_presigned_s3_request(&signer, PresignedS3SignInput { scope: SigV4Scope { date_scope: "20261227", region: "eu-central-1" }, target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, signed_headers: valid_64_headers, validity: SigV4ValidityWindow { issued_at: 1_000, expires_at: 1_600 } })
    .expect("valid 64 signed headers within byte cap must succeed");
    assert!(
        verify_presigned_s3_request(&signer, &signed_64, PresignedS3VerifyInput { scope: SigV4Scope { date_scope: "20261227", region: "eu-central-1" }, target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, now: 1_200 })
        .is_ok()
    );

    let half_oversized = "h".repeat(MAX_SIGNED_HEADERS_BYTES / 2);
    let over_bytes_headers = ["host", half_oversized.as_str(), half_oversized.as_str()];
    let bytes_err =
        ALLOC.assert_zero_allocs("sign_presigned_s3_request(headers_bytes_cap)", || {
            sign_presigned_s3_request(&signer, PresignedS3SignInput { scope: SigV4Scope { date_scope: "20261227", region: "eu-central-1" }, target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, signed_headers: &over_bytes_headers, validity: SigV4ValidityWindow { issued_at: 1_000, expires_at: 1_600 } })
        });
    assert_eq!(bytes_err, Err(CloudPrimitivesError::InvalidSigV4Input));

    let mut stack_buf = [0u8; MAX_SIGNED_HEADERS_BYTES + 16];
    let into_count_err = ALLOC
        .assert_zero_allocs("canonicalize_signed_headers_into(too_many_headers)", || {
            canonicalize_signed_headers_into(&too_many_headers, &mut stack_buf).map(|_| ())
        });
    assert_eq!(into_count_err, Err(CloudPrimitivesError::InvalidSigV4Input));

    let into_bytes_err = ALLOC
        .assert_zero_allocs("canonicalize_signed_headers_into(headers_bytes_cap)", || {
            canonicalize_signed_headers_into(&over_bytes_headers, &mut stack_buf).map(|_| ())
        });
    assert_eq!(into_bytes_err, Err(CloudPrimitivesError::InvalidSigV4Input));

    let empty_wire = PresignedS3Request::from_wire_parts(PresignedS3WireParts { target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, signed_headers: "", validity: SigV4ValidityWindow { issued_at: 1_000, expires_at: 1_600 }, signature: [0u8; 32] });
    let empty_verify_err = ALLOC
        .assert_zero_allocs("verify_presigned_s3_request(empty_signed_headers)", || {
            verify_presigned_s3_request(&signer, &empty_wire, PresignedS3VerifyInput { scope: SigV4Scope { date_scope: "20261227", region: "eu-central-1" }, target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, now: 1_200 })
            .map(|_| ())
        });
    assert_eq!(empty_verify_err, Err(CloudPrimitivesError::InvalidSigV4Input));

    let oversized_headers = "h".repeat(MAX_SIGNED_HEADERS_BYTES + 1);
    let oversized_wire = PresignedS3Request::from_wire_parts(PresignedS3WireParts { target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, signed_headers: &oversized_headers, validity: SigV4ValidityWindow { issued_at: 1_000, expires_at: 1_600 }, signature: [0u8; 32] });
    let oversized_verify_err = ALLOC
        .assert_zero_allocs("verify_presigned_s3_request(oversized_signed_headers)", || {
            verify_presigned_s3_request(&signer, &oversized_wire, PresignedS3VerifyInput { scope: SigV4Scope { date_scope: "20261227", region: "eu-central-1" }, target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, now: 1_200 })
            .map(|_| ())
        });
    assert_eq!(oversized_verify_err, Err(CloudPrimitivesError::InvalidSigV4Input));
}

fn assert_edge_queue_lease_ack_nack_zero_alloc() {
    let mut queue = EdgeQueue::new(4, 2, 10);
    let first_id = queue
        .enqueue("order-1", b"payload-1".to_vec(), 100)
        .unwrap()
        .unwrap();
    let second_id = queue
        .enqueue("order-2", b"payload-2".to_vec(), 100)
        .unwrap()
        .unwrap();

    let lease_overflow_err = ALLOC
        .assert_zero_allocs("EdgeQueue::try_lease_next(clock_overflow)", || {
            queue.try_lease_next(u64::MAX)
        });
    assert_eq!(lease_overflow_err, Err(CloudPrimitivesError::ClockOverflow));

    let first_lease = queue.try_lease_next(100).unwrap().unwrap();
    assert_eq!(first_lease.msg_id(), first_id);
    let ack_err = ALLOC.assert_zero_allocs("EdgeQueue::ack(invalid_expired_lease)", || {
        queue.ack(first_lease, 120)
    });
    assert_eq!(
        ack_err,
        Err(CloudPrimitivesError::InvalidLease { msg_id: first_id })
    );

    let second_lease = queue.try_lease_next(120).unwrap().unwrap();
    let leased_second_id = second_lease.msg_id();
    assert!(leased_second_id == first_id || leased_second_id == second_id);
    let nack_err = ALLOC.assert_zero_allocs("EdgeQueue::nack(invalid_expired_lease)", || {
        queue.nack(second_lease, 140)
    });
    assert_eq!(
        nack_err,
        Err(CloudPrimitivesError::InvalidLease {
            msg_id: leased_second_id,
        })
    );
}

fn assert_quic_stream_and_zero_rtt_zero_alloc() {
    let peer: SocketAddr = "203.0.113.10:443".parse().unwrap();
    let mut quic = QuicConnection::with_limits([1; 8], peer, [0x77; 32], true, QuicConnectionLimits::default().with_max_streams(1).with_max_stream_pending_bytes(8).with_max_stream_delivered_bytes(64).with_max_total_pending_bytes(8).with_max_zero_rtt_nonces(1));
    quic.push_stream_frame(0, 0, b"hi").unwrap();

    let stream_limit_err = ALLOC.assert_zero_allocs(
        "QuicConnection::push_stream_frame(stream_limit_exceeded)",
        || quic.push_stream_frame(4, 0, b"hi"),
    );
    assert_eq!(
        stream_limit_err,
        Err(TransportError::StreamLimitExceeded { max_streams: 1 })
    );

    let pending_cap_err = ALLOC.assert_zero_allocs(
        "QuicConnection::push_stream_frame(pending_byte_cap)",
        || quic.push_stream_frame(0, 10, &[0xAAu8; 9]),
    );
    assert_eq!(
        pending_cap_err,
        Err(TransportError::StreamBufferLimitExceeded {
            stream_id: 0,
            max_bytes: 8,
        })
    );

    let non_idempotent_err = ALLOC
        .assert_zero_allocs("QuicConnection::admit_zero_rtt(non_idempotent)", || {
            quic.admit_zero_rtt(false, [0x11; 16])
        });
    assert_eq!(non_idempotent_err, Err(TransportError::ZeroRttRejected));

    quic.admit_zero_rtt(true, [0x11; 16]).unwrap();
    let replay_err = ALLOC.assert_zero_allocs("QuicConnection::admit_zero_rtt(replay)", || {
        quic.admit_zero_rtt(true, [0x11; 16])
    });
    assert_eq!(replay_err, Err(TransportError::ZeroRttRejected));

    let non_idempotent_at_err = ALLOC
        .assert_zero_allocs("QuicConnection::admit_zero_rtt_at(non_idempotent)", || {
            quic.admit_zero_rtt_at(false, [0x22; 16], 1_000, 60)
        });
    assert_eq!(non_idempotent_at_err, Err(TransportError::ZeroRttRejected));

    let full_at_err = ALLOC.assert_zero_allocs(
        "QuicConnection::admit_zero_rtt_at(replay_store_full)",
        || quic.admit_zero_rtt_at(true, [0x22; 16], 1_000, 60),
    );
    assert_eq!(full_at_err, Err(TransportError::ZeroRttRejected));
}

fn assert_edge_proxy_lb_warp_gateway_zero_alloc() {
    let sanitizer =
        ReverseProxySanitizer::new(vec![Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()]);
    let bad_name_headers = vec![("Bad Header".to_string(), "ok".to_string())];
    let bad_name_err = ALLOC.assert_zero_allocs(
        "ReverseProxySanitizer::sanitize_request_headers(invalid_name)",
        || sanitizer.sanitize_request_headers(Ipv4Addr::new(10, 0, 0, 1), &bad_name_headers),
    );
    assert_eq!(
        bad_name_err,
        Err(HttpEdgeError::InvalidHeaderName { header_index: 0 })
    );

    let bad_value_headers = vec![("X-Trace".to_string(), "ok\r\nInjected: 1".to_string())];
    let bad_value_err = ALLOC.assert_zero_allocs(
        "ReverseProxySanitizer::sanitize_request_headers(invalid_value)",
        || sanitizer.sanitize_request_headers(Ipv4Addr::new(10, 0, 0, 1), &bad_value_headers),
    );
    assert_eq!(
        bad_value_err,
        Err(HttpEdgeError::InvalidHeaderValue { header_index: 0 })
    );

    let too_many_backends: Vec<BackendNode> = (0..=MAX_BACKENDS)
        .map(|idx| BackendNode::healthy(format!("backend-{idx}")))
        .collect();
    let too_many_backends_err = ALLOC
        .assert_zero_allocs("L7LoadBalancer::try_new(too_many_backends)", || {
            L7LoadBalancer::try_new(too_many_backends, 3, 1).map(|_| ())
        });
    assert_eq!(
        too_many_backends_err,
        Err(HttpEdgeError::TooManyBackends {
            requested: MAX_BACKENDS + 1,
            max: MAX_BACKENDS,
        })
    );

    let one_backend = vec![BackendNode::healthy("backend-0")];
    let vnodes_err = ALLOC
        .assert_zero_allocs("L7LoadBalancer::try_new(virtual_nodes_limit)", || {
            L7LoadBalancer::try_new(one_backend, 3, MAX_VIRTUAL_NODES + 1).map(|_| ())
        });
    assert_eq!(
        vnodes_err,
        Err(HttpEdgeError::VirtualNodesLimitExceeded {
            requested: MAX_VIRTUAL_NODES + 1,
            max: MAX_VIRTUAL_NODES,
        })
    );

    let ring_overflow_backends: Vec<BackendNode> = (0..65)
        .map(|idx| BackendNode::healthy(format!("ring-backend-{idx}")))
        .collect();
    let ring_err = ALLOC.assert_zero_allocs("L7LoadBalancer::try_new(ring_entries_limit)", || {
        L7LoadBalancer::try_new(ring_overflow_backends, 3, MAX_VIRTUAL_NODES).map(|_| ())
    });
    assert_eq!(
        ring_err,
        Err(HttpEdgeError::RingEntriesLimitExceeded {
            requested: 65 * MAX_VIRTUAL_NODES as usize,
            max: MAX_RING_ENTRIES,
        })
    );

    let dup_small_backends = vec![
        BackendNode::healthy("app-1"),
        BackendNode::healthy("app-2"),
        BackendNode::healthy("app-1"),
    ];
    let dup_small_err = ALLOC
        .assert_zero_allocs("L7LoadBalancer::try_new(duplicate_backend_id_small)", || {
            L7LoadBalancer::try_new(dup_small_backends, 3, 4).map(|_| ())
        });
    assert_eq!(
        dup_small_err,
        Err(HttpEdgeError::DuplicateBackendId { backend_index: 2 })
    );

    let mut dup_large_backends: Vec<BackendNode> = (0..65)
        .map(|idx| BackendNode::healthy(format!("pool-{idx}")))
        .collect();
    dup_large_backends.push(BackendNode::healthy("pool-10"));
    assert_eq!(
        L7LoadBalancer::try_new(dup_large_backends, 3, 4).map(|_| ()),
        Err(HttpEdgeError::DuplicateBackendId { backend_index: 65 })
    );

    let too_many_cidrs =
        vec![Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(); MAX_SPLIT_CIDRS + 1];
    let warp_err = ALLOC.assert_zero_allocs(
        "WarpEncapsulationPolicy::try_new(too_many_split_cidrs)",
        || {
            WarpEncapsulationPolicy::try_new(
                Ipv4Addr::new(198, 51, 100, 1),
                true,
                too_many_cidrs,
                Vec::new(),
            )
            .map(|_| ())
        },
    );
    assert_eq!(
        warp_err,
        Err(TlsTunnelError::TooManySplitCidrs {
            actual: MAX_SPLIT_CIDRS + 1,
            max: MAX_SPLIT_CIDRS,
        })
    );

    let too_many_suffixes = vec!["evil.example".to_string(); 16_385];
    let suffix_err = ALLOC.assert_zero_allocs(
        "OutboundGateway::try_new(too_many_blocked_suffixes)",
        || OutboundGateway::try_new(too_many_suffixes, Vec::new(), NoopAuditSink).map(|_| ()),
    );
    assert!(
        suffix_err
            .unwrap_err()
            .to_string()
            .contains("blocked domain suffix count (16385) exceeds maximum (16384)")
    );

    let too_many_ports = vec![443u16; 8_193];
    let port_err = ALLOC
        .assert_zero_allocs("OutboundGateway::try_new(too_many_allowed_ports)", || {
            OutboundGateway::try_new(Vec::new(), too_many_ports, NoopAuditSink).map(|_| ())
        });
    assert!(
        port_err
            .unwrap_err()
            .to_string()
            .contains("allowed egress port count (8193) exceeds maximum (8192)")
    );
}

pub(super) fn assert_s3_capped_and_gateway_waf_zero_alloc() {
    let mut capped_s3 = S3BucketStore::with_limits(
        "capped-bucket",
        true,
        S3BucketLimits::default()
            .with_max_objects(4)
            .with_max_versions_per_key(2)
            .with_max_multipart_uploads(2)
            .with_max_parts_per_upload(8)
            .with_max_part_bytes(8)
            .with_max_multipart_total_bytes(16)
            .with_max_object_bytes(8)
            .with_max_total_bytes(10),
    );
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
}
