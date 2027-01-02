#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::zero_trust_security::AccessAssertionInput;
use std::collections::BTreeMap;
use std::net::SocketAddr;

use level_20_network_edge::routing_dns_edge::{CacheDirectives, EdgeCache};
use level_20_network_edge::transport::{QuicConnection, TransportError};
use level_20_network_edge::zero_trust_security::{
    DevicePosture, ZeroTrustError, ZeroTrustVerifier, evaluate_zero_trust_access,
};

#[test]
fn quic_retry_token_replay_is_rejected_after_pruning_and_clock_rollback() {
    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let mut quic = QuicConnection::new([0x11; 8], client, [0x77; 32], false);

    // Issue and redeem token T1 at t = 600 (expires from replay window at 720).
    let t1 = quic.issue_retry_token(client, 600);
    quic.validate_retry_token(client, &t1, 600)
        .expect("initial retry token redemption succeeds");

    // Immediate replay within the same window is rejected.
    assert_eq!(
        quic.validate_retry_token(client, &t1, 610),
        Err(TransportError::InvalidRetryToken)
    );

    // Advance time to t = 800 and redeem a fresh token T2, pruning T1 (720 <= 800).
    let t2 = quic.issue_retry_token(client, 800);
    quic.validate_retry_token(client, &t2, 800)
        .expect("fresh retry token at t=800 succeeds");

    // Step the wall clock backward to t = 600 and replay pruned token T1:
    // monotonic watermark (800) prevents T1 from re-validating.
    assert_eq!(
        quic.validate_retry_token(client, &t1, 600),
        Err(TransportError::InvalidRetryToken)
    );
    // Also reject replaying T2 under clock rollback.
    assert_eq!(
        quic.validate_retry_token(client, &t2, 600),
        Err(TransportError::InvalidRetryToken)
    );
}

#[test]
fn zero_trust_jti_replay_is_rejected_after_pruning_and_clock_rollback() {
    let mut verifier = ZeroTrustVerifier::with_replay_capacity([0x5Au8; 32], 4);
    let posture = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
        cert_sha256: [0x11u8; 32],
    };

    let assertion_a = verifier.issue(AccessAssertionInput {
        principal: "eng-a",
        role: "sre",
        audience: "prod-admin",
        nbf: 100,
        expires_at: 200,
        jti: [0xAA; 16],
        posture,
    });
    let assertion_b = verifier.issue(AccessAssertionInput {
        principal: "eng-b",
        role: "sre",
        audience: "prod-admin",
        nbf: 200,
        expires_at: 300,
        jti: [0xBB; 16],
        posture,
    });

    // Redeem A at t = 150.
    let tok_a = evaluate_zero_trust_access(
        &mut verifier,
        &assertion_a,
        posture,
        "prod-admin",
        &["sre"],
        150,
    )
    .expect("assertion A accepted at t=150");
    assert_eq!(tok_a.principal(), "eng-a");
    assert_eq!(verifier.seen_jti_count(), 1);

    // Advance clock to t = 250 with assertion B, pruning A's JTI (200 <= 250).
    let tok_b = evaluate_zero_trust_access(
        &mut verifier,
        &assertion_b,
        posture,
        "prod-admin",
        &["sre"],
        250,
    )
    .expect("assertion B accepted at t=250");
    assert_eq!(tok_b.principal(), "eng-b");
    assert_eq!(verifier.seen_jti_count(), 1);

    // Step wall clock backward to t = 150 and attempt to replay pruned assertion A:
    // monotonic watermark (250 >= 200) must reject it as AssertionExpired.
    assert_eq!(
        evaluate_zero_trust_access(
            &mut verifier,
            &assertion_a,
            posture,
            "prod-admin",
            &["sre"],
            150,
        ),
        Err(ZeroTrustError::AssertionExpired {
            expires_at: 200,
            now: 250,
        })
    );

    // Replaying still-live assertion B under clock rollback (t = 220 < 250) is also rejected.
    assert_eq!(
        evaluate_zero_trust_access(
            &mut verifier,
            &assertion_b,
            posture,
            "prod-admin",
            &["sre"],
            220,
        ),
        Err(ZeroTrustError::AssertionReplayed)
    );
}

#[test]
fn cache_directives_preserve_valid_bounds_on_malformed_and_duplicate_tokens() {
    // Malformed duplicate s-maxage must not clear valid s-maxage=60 or fall back to max-age=3600.
    let dirs = CacheDirectives::parse("max-age=3600, s-maxage=60, s-maxage=bad");
    assert_eq!(dirs.s_maxage, Some(60));
    assert_eq!(dirs.max_age, Some(3600));
    assert_eq!(dirs.effective_edge_ttl(), Some(60));

    // Malformed duplicate max-age and stale-while-revalidate must not clear prior valid values.
    let dirs2 = CacheDirectives::parse(
        "max-age=120, max-age=nope, stale-while-revalidate=45, stale-while-revalidate=invalid",
    );
    assert_eq!(dirs2.max_age, Some(120));
    assert_eq!(dirs2.stale_while_revalidate, 45);
    assert_eq!(dirs2.effective_edge_ttl(), Some(120));

    // Valid duplicates keep the stricter minimum regardless of order.
    let min_first = CacheDirectives::parse(
        "max-age=30, max-age=300, s-maxage=15, s-maxage=90, stale-while-revalidate=10, stale-while-revalidate=60",
    );
    assert_eq!(min_first.max_age, Some(30));
    assert_eq!(min_first.s_maxage, Some(15));
    assert_eq!(min_first.stale_while_revalidate, 10);

    let min_second = CacheDirectives::parse(
        "max-age=300, max-age=30, s-maxage=90, s-maxage=15, stale-while-revalidate=60, stale-while-revalidate=10",
    );
    assert_eq!(min_second.max_age, Some(30));
    assert_eq!(min_second.s_maxage, Some(15));
    assert_eq!(min_second.stale_while_revalidate, 10);
}

#[test]
fn edge_cache_key_distinguishes_absent_from_empty_and_dash_vary_headers() {
    let absent_hdrs = BTreeMap::new();
    let mut empty_hdrs = BTreeMap::new();
    empty_hdrs.insert("Accept-Encoding".to_string(), String::new());
    let mut dash_hdrs = BTreeMap::new();
    dash_hdrs.insert("Accept-Encoding".to_string(), "-".to_string());

    let key_absent =
        EdgeCache::build_cache_key("cdn.example", "/app.js", &["Accept-Encoding"], &absent_hdrs)
            .unwrap();
    let key_empty =
        EdgeCache::build_cache_key("cdn.example", "/app.js", &["Accept-Encoding"], &empty_hdrs)
            .unwrap();
    let key_dash =
        EdgeCache::build_cache_key("cdn.example", "/app.js", &["Accept-Encoding"], &dash_hdrs)
            .unwrap();

    assert_ne!(
        key_absent, key_empty,
        "RFC 9111 §4.1: absent Vary header must not collide with present empty header"
    );
    assert_ne!(
        key_absent, key_dash,
        "absent Vary marker must not collide with literal '-' value"
    );
    assert_ne!(key_empty, key_dash);
}
