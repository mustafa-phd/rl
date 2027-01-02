#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::{
    PresignedS3SignInput, PresignedS3Target, PresignedS3VerifyInput, SigV4Scope,
    SigV4ValidityWindow,
};
use level_20_network_edge::cloud_primitives::{
    SigV4Signer, sign_presigned_s3_request, verify_presigned_s3_request,
};
use level_20_network_edge::http_edge::{Http2ResetGuard, HttpEdgeError};
use level_20_network_edge::ip_link::Ipv4Cidr;
use level_20_network_edge::routing_dns_edge::{EdgeCache, RoutingEdgeError};
use level_20_network_edge::tls_pqc_tunnels::{WireGuardCryptokeyRouter, WireGuardPeer};
use level_20_network_edge::zero_trust_security::AccessAssertionInput;
use level_20_network_edge::zero_trust_security::{
    DevicePosture, ZeroTrustVerifier, evaluate_zero_trust_access,
};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[test]
fn http2_reset_guard_raii_concurrent_early_return_panic_and_rollback() {
    let guard = Http2ResetGuard::new(2, 2, 10);

    // Two concurrent permits coexist via &self; a third exceeds MAX_CONCURRENT_STREAMS.
    let s1 = guard.open_stream().unwrap();
    let s2 = guard.open_stream().unwrap();
    assert_eq!(guard.active_streams(), 2);
    assert_eq!(
        guard.open_stream().unwrap_err(),
        HttpEdgeError::MaxConcurrentStreamsExceeded { limit: 2 }
    );

    // Early `?` return drops one permit cleanly.
    let early_err = (|| -> Result<(), &'static str> {
        let _held = s1;
        Err("simulated handler failure")?;
        Ok(())
    })();
    assert!(early_err.is_err());
    assert_eq!(guard.active_streams(), 1);

    // Panic unwind drops the second permit cleanly, leaving active_streams() == 0.
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _held = s2;
        panic!("simulated handler panic");
    }));
    assert!(unwound.is_err());
    assert_eq!(guard.active_streams(), 0);

    // Resetting a stream releases its slot exactly once (no double decrement with Drop).
    let a = guard.open_stream().unwrap();
    let b = guard.open_stream().unwrap();
    assert_eq!(guard.active_streams(), 2);
    assert!(a.reset(100).is_ok());
    assert_eq!(guard.active_streams(), 1);
    drop(b);
    assert_eq!(guard.active_streams(), 0);

    // Clock rollbacks (decreasing now_sec) are clamped by MonotonicWatermark and still trigger abuse.
    let r2 = guard.open_stream().unwrap();
    assert!(r2.reset(50).is_ok());
    let r3 = guard.open_stream().unwrap();
    assert_eq!(
        r3.reset(1),
        Err(HttpEdgeError::Http2RapidResetAbuse { resets: 3 })
    );
    assert_eq!(guard.active_streams(), 0);
}

#[test]
fn edge_cache_build_cache_key_into_matches_build_cache_key_across_vectors() {
    let mut hdrs = BTreeMap::new();
    hdrs.insert("Accept-Encoding".to_string(), "  GZIP, br\t".to_string());
    hdrs.insert("accept-encoding".to_string(), "identity".to_string());
    hdrs.insert("X-Tenant-Id".to_string(), "Tenant-A".to_string());
    hdrs.insert("Accept-Language".to_string(), "EN-US".to_string());

    let vary_sets: [&[&str]; 4] = [
        &[],
        &["Accept-Encoding"],
        &[
            "X-Tenant-Id",
            "Accept-Encoding",
            "accept-encoding",
            " ",
            "X-Missing",
            "Accept-Language",
        ],
        &["Accept-Language", "X-Tenant-Id", "x-tenant-id"],
    ];

    let mut scratch = String::with_capacity(256);
    scratch.push_str("stale-data-must-be-cleared");
    for vary in vary_sets {
        let expected =
            EdgeCache::build_cache_key("CDN.Example", "/v1/items?a=1", vary, &hdrs).unwrap();
        let built = EdgeCache::build_cache_key_into(
            "CDN.Example",
            "/v1/items?a=1",
            vary,
            &hdrs,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(built, expected);
    }

    // Error paths still reject Vary: * and poison headers.
    assert_eq!(
        EdgeCache::build_cache_key_into("cdn.example", "/a", &["*"], &hdrs, &mut scratch),
        Err(RoutingEdgeError::UncacheableVaryWildcard)
    );
    let mut poison = hdrs.clone();
    poison.insert("X-Original-URL".to_string(), "/admin".to_string());
    assert_eq!(
        EdgeCache::build_cache_key_into(
            "cdn.example",
            "/a",
            &["Accept-Encoding"],
            &poison,
            &mut scratch
        ),
        Err(RoutingEdgeError::CachePoisoningHeader {
            header: "x-original-url",
        })
    );
}

#[test]
fn wireguard_cryptokey_router_overlapping_prefixes_tie_breaking_and_reverse_path() {
    let peer_default = [0x01u8; 32];
    let peer_16 = [0x16u8; 32];
    let peer_24_first = [0x24u8; 32];
    let peer_24_dup = [0x99u8; 32];
    let peer_32 = [0x32u8; 32];

    let router = WireGuardCryptokeyRouter::new(
        vec![
            WireGuardPeer {
                public_key: peer_default,
                allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 0).unwrap()],
            },
            WireGuardPeer {
                public_key: peer_16,
                allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 0, 0), 16).unwrap()],
            },
            WireGuardPeer {
                public_key: peer_24_first,
                allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 5, 0), 24).unwrap()],
            },
            WireGuardPeer {
                public_key: peer_24_dup,
                allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 5, 0), 24).unwrap()],
            },
            WireGuardPeer {
                public_key: peer_32,
                allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 5, 42), 32).unwrap()],
            },
        ],
        [0x55u8; 32],
    );

    assert_eq!(
        router.route_outbound(Ipv4Addr::new(10, 20, 5, 42)),
        Some(peer_32)
    );
    assert_eq!(
        router.route_outbound(Ipv4Addr::new(10, 20, 5, 9)),
        Some(peer_24_first)
    );
    assert_eq!(
        router.route_outbound(Ipv4Addr::new(10, 20, 99, 1)),
        Some(peer_16)
    );
    assert_eq!(
        router.route_outbound(Ipv4Addr::new(198, 51, 100, 7)),
        Some(peer_default)
    );

    assert!(router.verify_inbound_source(&peer_32, Ipv4Addr::new(10, 20, 5, 42)));
    assert!(!router.verify_inbound_source(&peer_24_first, Ipv4Addr::new(10, 20, 5, 42)));
    assert!(router.verify_inbound_source(&peer_24_first, Ipv4Addr::new(10, 20, 5, 9)));
    assert!(!router.verify_inbound_source(&peer_24_dup, Ipv4Addr::new(10, 20, 5, 9)));
}

#[test]
fn affine_verified_capabilities_execute_once_by_value() {
    let mut verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    let posture = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
        cert_sha256: [0x11u8; 32],
    };
    let req = verifier.issue(AccessAssertionInput {
        principal: "eng-42",
        role: "sre",
        audience: "prod-admin",
        nbf: 100,
        expires_at: 200,
        jti: [0x77u8; 16],
        posture,
    });
    let token =
        evaluate_zero_trust_access(&mut verifier, &req, posture, "prod-admin", &["sre"], 150)
            .unwrap();
    let audit = token.execute_once(|principal, role, audience, cert| {
        assert_eq!(cert, &[0x11u8; 32]);
        format!("{principal}:{role}@{audience}")
    });
    assert_eq!(audit, "eng-42:sre@prod-admin");

    let signer = SigV4Signer::new([0xA5u8; 32]);
    let presigned = sign_presigned_s3_request(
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
                issued_at: 100,
                expires_at: 1_000,
            },
        },
    )
    .unwrap();
    let envelope = verify_presigned_s3_request(
        &signer,
        &presigned,
        PresignedS3VerifyInput {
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
            now: 500,
        },
    )
    .unwrap();
    let op = envelope.execute_once(|method, bucket, key, sha| {
        assert_eq!(sha, "UNSIGNED-PAYLOAD");
        format!("{method} s3://{bucket}/{key}")
    });
    assert_eq!(op, "GET s3://edge-artifacts/releases/v1.bin");
}
