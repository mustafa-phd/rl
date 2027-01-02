use level_20_network_edge::cloud_primitives::{PresignedS3SignInput, PresignedS3Target, SigV4Scope, SigV4ValidityWindow};
use super::ALLOC;
use level_20_network_edge::cloud_primitives::{
    SigV4Signer, canonicalize_signed_headers_into, sign_presigned_s3_request,
    sign_presigned_s3_signature_into,
};
use level_20_network_edge::ip_link::Ipv4Cidr;
use level_20_network_edge::routing_dns_edge::{
    BgpOrigin, BgpRoute, RoaRecord, RoaTable, select_best_bgp_path_with_table,
};
use level_20_network_edge::zero_trust_security::inspect_waf_request;
use std::net::Ipv4Addr;

pub(crate) fn check_wave42_zero_alloc_budgets() {
    let clean_4k = format!("/api/v1/orders?q={}", "a".repeat(4_000));
    let clean_res = ALLOC.assert_zero_allocs("inspect_waf_request(clean_4k)", || {
        inspect_waf_request(&clean_4k, 5, 4_096)
    });
    assert!(!clean_res.unwrap().blocked);

    let malicious_4k = format!(
        "/files/%252e%252e/{}?q=1'+OR+1=1&x=<script>alert(1)</script>",
        "p".repeat(3_900)
    );
    let malicious_res = ALLOC.assert_zero_allocs("inspect_waf_request(malicious_4k)", || {
        inspect_waf_request(&malicious_4k, 5, 4_096)
    });
    let malicious_verdict = malicious_res.unwrap();
    assert!(malicious_verdict.blocked);
    assert!(malicious_verdict.matched_rules.contains(&"PATH_TRAVERSAL"));
    assert!(malicious_verdict.matched_rules.contains(&"SQLI_SIGNATURE"));
    assert!(malicious_verdict.matched_rules.contains(&"XSS_SIGNATURE"));

    let prefix = Ipv4Cidr::new(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap();
    let roa_table = RoaTable::from_records(&[
        RoaRecord {
            prefix: Ipv4Cidr::new(Ipv4Addr::new(198, 51, 0, 0), 16).unwrap(),
            max_length: 24,
            origin_asn: 64_512,
        },
        RoaRecord {
            prefix: Ipv4Cidr::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap(),
            max_length: 24,
            origin_asn: 64_599,
        },
    ]);
    let bgp_candidates = [
        BgpRoute {
            prefix,
            local_pref: 200,
            as_path: vec![64_501, 64_599],
            origin: BgpOrigin::Igp,
            med: 10,
            peer_id: 1,
        },
        BgpRoute {
            prefix,
            local_pref: 150,
            as_path: vec![64_502, 64_512],
            origin: BgpOrigin::Igp,
            med: 20,
            peer_id: 2,
        },
    ];
    let best_bgp = ALLOC.assert_zero_allocs("select_best_bgp_path_with_table", || {
        select_best_bgp_path_with_table(64_500, &bgp_candidates, &roa_table)
    });
    assert_eq!(best_bgp.unwrap().peer_id, 2);

    let signer = SigV4Signer::from_secret_bytes(b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
    let mut canon_buf = [0u8; 256];
    let canon_hdrs = ALLOC.assert_zero_allocs("canonicalize_signed_headers_into", || {
        canonicalize_signed_headers_into(
            &["X-Amz-Date", "Host", "host", "Content-Type"],
            &mut canon_buf,
        )
    });
    assert_eq!(canon_hdrs, Ok("content-type;host;x-amz-date"));

    let mut sign_hdr_buf = [0u8; 128];
    let zero_alloc_sig = ALLOC.assert_zero_allocs("sign_presigned_s3_signature_into", || {
        sign_presigned_s3_signature_into(&signer, PresignedS3SignInput { scope: SigV4Scope { date_scope: "20261227", region: "eu-central-1" }, target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, signed_headers: &["Host", "host"], validity: SigV4ValidityWindow { issued_at: 1_000, expires_at: 1_600 } }, &mut sign_hdr_buf)
    });
    let (sig_digest, sig_hdrs) = zero_alloc_sig.expect("zero-alloc signature");
    assert_eq!(sig_hdrs, "host");
    let valid_s3 = sign_presigned_s3_request(&signer, PresignedS3SignInput { scope: SigV4Scope { date_scope: "20261227", region: "eu-central-1" }, target: PresignedS3Target { method: "GET", bucket: "edge-artifacts", key: "releases/v1.bin", content_sha256: "UNSIGNED-PAYLOAD" }, signed_headers: &["host"], validity: SigV4ValidityWindow { issued_at: 1_000, expires_at: 1_600 } })
    .expect("valid presigned request");
    assert_eq!(sig_digest.as_bytes(), valid_s3.signature_bytes());
}
