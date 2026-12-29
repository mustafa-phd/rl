#![forbid(unsafe_code)]

//! Zero-allocation error-path tests for Level 20 bounded cloud primitives.

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, S3BucketStore, WorkflowEngine, WorkflowLimits,
};
use level_20_network_edge::zero_trust_security::{
    AuditSink, DomainCategory, GatewayAuditRecord, OutboundGateway, ZeroTrustError,
    canonicalize_waf_input,
};
use rl_alloc_counter::CountingAllocator;
use std::net::Ipv4Addr;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

struct NoopAuditSink;
impl AuditSink for NoopAuditSink {
    fn record(&mut self, _entry: GatewayAuditRecord) {}
}

#[test]
fn cloud_primitive_capacity_and_metadata_error_paths_are_zero_alloc() {
    let mut s3 = S3BucketStore::with_limits("edge-bucket", true, 1, 2, 1, 8);
    s3.put_object("existing.bin", b"v1".to_vec(), None, false)
        .unwrap();
    let uid = s3.begin_multipart("pending.bin").unwrap();
    s3.upload_part(uid, 1, b"part1".to_vec()).unwrap();

    let empty_payload = Vec::new();
    let put_err = ALLOC.assert_zero_allocs("S3BucketStore::put_object(full_bucket)", || {
        s3.put_object("overflow.bin", empty_payload, None, false)
            .map(|_| ())
    });
    assert_eq!(
        put_err,
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 1 })
    );

    let begin_err = ALLOC.assert_zero_allocs("S3BucketStore::begin_multipart(full_table)", || {
        s3.begin_multipart("overflow-mp.bin")
    });
    assert_eq!(
        begin_err,
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 1 })
    );

    let complete_err = ALLOC
        .assert_zero_allocs("S3BucketStore::complete_multipart(full_bucket)", || {
            s3.complete_multipart(uid).map(|_| ())
        });
    assert_eq!(
        complete_err,
        Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries: 1 })
    );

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
