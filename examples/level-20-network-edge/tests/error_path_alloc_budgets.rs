#![forbid(unsafe_code)]

//! Zero-allocation error-path tests for Level 20 bounded cloud primitives.

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, S3BucketStore, WorkflowEngine, WorkflowLimits,
};
use level_20_network_edge::zero_trust_security::{
    AuditSink, DomainCategory, GatewayAuditRecord, OutboundGateway, ZeroTrustError,
    canonicalize_waf_input,
};
use std::net::Ipv4Addr;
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
}

rl_alloc_counter::allocation_budget_suite! {
    runner cloud_primitive_capacity_and_metadata_error_paths_are_zero_alloc {
        assert_cloud_primitive_capacity_and_metadata_error_paths_are_zero_alloc,
    }
}
