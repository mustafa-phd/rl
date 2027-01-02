#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::cloud_primitives::{
    CloudPrimitivesError, MAX_SIGV4_EXPIRES_SECS, SigV4Signer, sign_presigned_s3_request,
    verify_presigned_s3_request,
};
use level_20_network_edge::cloud_primitives::{
    PresignedS3SignInput, PresignedS3Target, PresignedS3VerifyInput, SigV4Scope,
    SigV4ValidityWindow,
};
use level_20_network_edge::routing_dns_edge::{
    ChildVerifyingKey, DnssecChainVerifyInput, DnssecRrsetInput, DnssecValidityWindow,
    ParentDsDigest,
};
use level_20_network_edge::routing_dns_edge::{
    DnssecRrset, DnssecSigningKey, Ed25519SigningKey, Ed25519VerifyingKey, RoutingEdgeError,
    compute_ds_digest, verify_dnssec_chain,
};
use level_20_network_edge::transport::{QuicConnection, TransportError};
use level_20_network_edge::zero_trust_security::AccessAssertionInput;
use level_20_network_edge::zero_trust_security::{
    DevicePosture, ZeroTrustError, ZeroTrustVerifier, evaluate_zero_trust_access,
    issue_access_assertion,
};
use std::net::SocketAddr;

fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex");
    }
    out
}

#[test]
fn ed25519_matches_rfc8032_official_test_vectors() {
    // RFC 8032 §7.1 TEST 1 (empty message)
    let sk1 = Ed25519SigningKey::from_bytes(decode_hex::<32>(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let expected_pk1 =
        decode_hex::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let expected_sig1 = decode_hex::<64>(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert_eq!(sk1.verifying_key_bytes(), expected_pk1);
    let sig1 = sk1.sign(b"");
    assert_eq!(sig1, expected_sig1);
    let vk1 = Ed25519VerifyingKey::from_bytes(expected_pk1).unwrap();
    assert!(vk1.verify(b"", &sig1));
    assert!(!vk1.verify(b"x", &sig1));

    // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
    let sk2 = Ed25519SigningKey::from_bytes(decode_hex::<32>(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let expected_pk2 =
        decode_hex::<32>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let expected_sig2 = decode_hex::<64>(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    assert_eq!(sk2.verifying_key_bytes(), expected_pk2);
    let sig2 = sk2.sign(&[0x72]);
    assert_eq!(sig2, expected_sig2);
    assert!(sk2.verifying_key().verify(&[0x72], &sig2));

    // RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
    let sk3 = Ed25519SigningKey::from_bytes(decode_hex::<32>(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    ));
    let expected_pk3 =
        decode_hex::<32>("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    let expected_sig3 = decode_hex::<64>(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );
    assert_eq!(sk3.verifying_key_bytes(), expected_pk3);
    let sig3 = sk3.sign(&[0xaf, 0x82]);
    assert_eq!(sig3, expected_sig3);
    assert!(sk3.verifying_key().verify(&[0xaf, 0x82], &sig3));
}

#[test]
fn ed25519_rejects_small_order_keys_non_canonical_encodings_and_malleable_sigs() {
    // All 8 small-order torsion points on Ed25519 must be rejected by from_bytes
    let small_order_points: [[u8; 32]; 8] = [
        // Order 1: identity point A = I
        decode_hex::<32>("0100000000000000000000000000000000000000000000000000000000000000"),
        // Order 2: y = -1 mod p
        decode_hex::<32>("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        // Order 4: y = 0 (sign 0 and sign 1)
        [0u8; 32],
        decode_hex::<32>("0000000000000000000000000000000000000000000000000000000000000080"),
        // Order 8 torsion points
        decode_hex::<32>("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        decode_hex::<32>("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
        decode_hex::<32>("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        decode_hex::<32>("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    ];
    for pt in &small_order_points {
        assert!(
            Ed25519VerifyingKey::from_bytes(*pt).is_none(),
            "small-order point must be rejected: {pt:02x?}"
        );
    }

    // Non-canonical y >= p encodings must be rejected
    let y_eq_p =
        decode_hex::<32>("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    assert!(Ed25519VerifyingKey::from_bytes(y_eq_p).is_none());
    assert!(Ed25519VerifyingKey::from_bytes([0xFF; 32]).is_none());

    // Identity key A = I with forged (R = I, s = 0) must be rejected by verify_dnssec_chain
    let identity_key = small_order_points[0];
    let ds_for_identity = compute_ds_digest("evil.example", &identity_key);
    let mut forged_id_sig = [0u8; 64];
    forged_id_sig[0] = 1; // R = I, s = 0
    assert_eq!(
        verify_dnssec_chain(DnssecChainVerifyInput {
            zone_name: "evil.example",
            parent_ds_digest: ParentDsDigest::new(ds_for_identity),
            child_verifying_key: ChildVerifyingKey::new(identity_key),
            rrtype: 1,
            validity: DnssecValidityWindow {
                inception: 100,
                expiration: 200
            },
            now_secs: 150,
            canonical_rdata: b"rdata",
            rrsig_ed25519: &forged_id_sig
        }),
        Err(RoutingEdgeError::DnssecSignatureInvalid)
    );

    // Valid key must reject small-order R = I with s = 0, tampered sig, and non-canonical s >= L
    let sk = Ed25519SigningKey::from_bytes([0x33u8; 32]);
    let vk = sk.verifying_key();
    let msg = b"strict-ed25519-check";
    let valid_sig = sk.sign(msg);
    assert!(vk.verify(msg, &valid_sig));
    assert!(!vk.verify(msg, &forged_id_sig));
    assert!(!vk.verify_parts(&[b"strict-", b"ed25519-check"], &forged_id_sig));

    // Tampered signature byte rejected
    let mut tampered = valid_sig;
    tampered[63] ^= 0x01;
    assert!(!vk.verify(msg, &tampered));

    // Non-canonical s = L rejected
    let l_bytes =
        decode_hex::<32>("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut non_canon_sig = valid_sig;
    non_canon_sig[32..].copy_from_slice(&l_bytes);
    assert!(!vk.verify(msg, &non_canon_sig));

    // Multi-part payloads within the 4096-byte zero-allocation stack cap sign and verify cleanly
    let part_a = vec![0xAAu8; 600];
    let part_b = vec![0xBBu8; 700];
    let part_c = vec![0xCCu8; 748];
    let parts: [&[u8]; 3] = [&part_a, &part_b, &part_c];
    let large_sig = sk
        .sign_parts(&parts)
        .expect("2048-byte multi-part payload fits within 4096-byte cap");
    assert!(vk.verify_parts(&parts, &large_sig));
    let mut flat = Vec::with_capacity(2048);
    flat.extend_from_slice(&part_a);
    flat.extend_from_slice(&part_b);
    flat.extend_from_slice(&part_c);
    assert!(vk.verify(&flat, &large_sig));
    let mut bad_part_c = part_c;
    bad_part_c[0] ^= 0xFF;
    assert!(!vk.verify_parts(&[&part_a, &part_b, &bad_part_c], &large_sig));
}

#[test]
fn ed25519_sign_parts_and_verify_parts_enforce_4096_byte_multipart_parity() {
    let sk = Ed25519SigningKey::from_bytes([0x44u8; 32]);
    let vk = sk.verifying_key();

    // Empty multi-part slice (&[]) signs and verifies identically to b""
    let empty_parts: [&[u8]; 0] = [];
    let empty_sig = sk
        .sign_parts(&empty_parts)
        .expect("empty multi-part slice must sign");
    assert_eq!(empty_sig, sk.sign(b""));
    assert!(vk.verify_parts(&empty_parts, &empty_sig));
    assert!(vk.verify(b"", &empty_sig));

    // Boundary multi-part input at exactly 4_096 bytes round-trips cleanly
    let half_a = vec![0x1Au8; 2_048];
    let half_b = vec![0x2Bu8; 2_048];
    let exact_parts: [&[u8]; 2] = [&half_a, &half_b];
    let exact_sig = sk
        .sign_parts(&exact_parts)
        .expect("4096-byte multi-part payload must sign");
    assert!(vk.verify_parts(&exact_parts, &exact_sig));
    let mut exact_flat = Vec::with_capacity(4_096);
    exact_flat.extend_from_slice(&half_a);
    exact_flat.extend_from_slice(&half_b);
    assert_eq!(exact_sig, sk.sign(&exact_flat));
    assert!(vk.verify(&exact_flat, &exact_sig));

    // Multi-part input over 4_096 bytes (4_097 bytes) is rejected by sign_parts and verify_parts
    let extra_byte = [0x3Cu8; 1];
    let over_parts: [&[u8]; 3] = [&half_a, &half_b, &extra_byte];
    assert!(sk.sign_parts(&over_parts).is_none());
    let mut over_flat = exact_flat;
    over_flat.extend_from_slice(&extra_byte);
    let flat_sig = sk.sign(&over_flat);
    assert!(!vk.verify_parts(&over_parts, &flat_sig));

    // Single-part input over 4_096 bytes uses the zero-copy fast path and round-trips cleanly
    let single_large = vec![0x5Du8; 5_000];
    let single_parts: [&[u8]; 1] = [&single_large];
    let single_sig = sk
        .sign_parts(&single_parts)
        .expect("single-part payload > 4096 bytes must sign via fast path");
    assert_eq!(single_sig, sk.sign(&single_large));
    assert!(vk.verify_parts(&single_parts, &single_sig));
    assert!(vk.verify(&single_large, &single_sig));
}

#[test]
fn dnssec_blocks_public_key_forgery_inverted_window_and_null_framing_collisions() {
    let sk = DnssecSigningKey::from_seed([0x7Au8; 32]);
    let vk = sk.verifying_key_bytes();
    let ds = compute_ds_digest("example.com", &vk);
    let rdata = [93, 184, 216, 34];

    // Forgery attempt using only the public key bytes as seed produces a different keypair/sig
    let attacker = DnssecSigningKey::from_seed(vk);
    let forged_sig = attacker.sign_rrset("example.com", 1, 100, 200, &rdata);
    assert_eq!(
        verify_dnssec_chain(DnssecChainVerifyInput {
            zone_name: "example.com",
            parent_ds_digest: ParentDsDigest::new(ds),
            child_verifying_key: ChildVerifyingKey::new(vk),
            rrtype: 1,
            validity: DnssecValidityWindow {
                inception: 100,
                expiration: 200
            },
            now_secs: 150,
            canonical_rdata: &rdata,
            rrsig_ed25519: &forged_sig
        }),
        Err(RoutingEdgeError::DnssecSignatureInvalid)
    );

    // Inverted validity window (inception > expiration) is rejected
    let inv_sig = sk.sign_rrset("example.com", 1, 300, 200, &rdata);
    assert_eq!(
        verify_dnssec_chain(DnssecChainVerifyInput {
            zone_name: "example.com",
            parent_ds_digest: ParentDsDigest::new(ds),
            child_verifying_key: ChildVerifyingKey::new(vk),
            rrtype: 1,
            validity: DnssecValidityWindow {
                inception: 300,
                expiration: 200
            },
            now_secs: 250,
            canonical_rdata: &rdata,
            rrsig_ed25519: &inv_sig
        }),
        Err(RoutingEdgeError::DnssecSignatureExpired)
    );

    // Null-byte framing collisions produce distinct signatures
    let sig_a = sk.sign_rrset("a\0b", 1, 100, 200, b"c");
    let sig_b = sk.sign_rrset("a", 1, 100, 200, b"b\0c");
    assert_ne!(sig_a, sig_b);

    // Sealed typestate verification promotes UnverifiedDnssec -> VerifiedDnssec
    let valid_sig = sk.sign_rrset("example.com", 1, 100, 200, &rdata);
    let unverified = DnssecRrset::new_unverified(DnssecRrsetInput {
        zone_name: "example.com",
        child_verifying_key: ChildVerifyingKey::new(vk),
        rrtype: 1,
        validity: DnssecValidityWindow {
            inception: 100,
            expiration: 200,
        },
        canonical_rdata: rdata.to_vec(),
        rrsig_ed25519: valid_sig,
    });
    let verified = unverified
        .verify(ParentDsDigest::new(ds), 150)
        .expect("valid dnssec chain");
    assert_eq!(verified.rdata(), &rdata);
}

#[test]
fn quic_rejects_unchallenged_migration_and_replayed_retry_tokens() {
    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let new_addr: SocketAddr = "198.51.100.77:60000".parse().unwrap();
    let mut quic = QuicConnection::new([1, 2, 3, 4, 5, 6, 7, 8], client, [0x77u8; 32], false);

    // Retry token is single-use within the 120-second window
    let token = quic.issue_retry_token(client, 1_000);
    assert!(quic.validate_retry_token(client, &token, 1_010).is_ok());
    assert_eq!(
        quic.validate_retry_token(client, &token, 1_050),
        Err(TransportError::InvalidRetryToken)
    );

    // Wrong response token or spoofed CID fails without migrating AND returns the live handle
    let active_challenge = quic.initiate_path_challenge(new_addr, [0x54; 8], 1_060);
    let spoof_tok_err = quic
        .complete_path_migration(active_challenge, [1, 2, 3, 4, 5, 6, 7, 8], [0x53; 8], 1_061)
        .unwrap_err();
    assert_eq!(spoof_tok_err.error, TransportError::InvalidPathResponse);
    assert_eq!(quic.peer_addr(), client);
    let recovered = spoof_tok_err
        .pending
        .expect("spoofed PATH_RESPONSE must return live handle");

    let spoof_cid_err = quic
        .complete_path_migration(recovered, [9, 9, 9, 9, 9, 9, 9, 9], [0x54; 8], 1_061)
        .unwrap_err();
    assert_eq!(spoof_cid_err.error, TransportError::InvalidPathResponse);
    assert_eq!(quic.peer_addr(), client);
    let recovered = spoof_cid_err
        .pending
        .expect("spoofed CID must return live handle");

    let migrated_after_spoof = quic
        .complete_path_migration(recovered, [1, 2, 3, 4, 5, 6, 7, 8], [0x54; 8], 1_061)
        .expect("legitimate PATH_RESPONSE succeeds with recovered handle");
    assert_eq!(migrated_after_spoof.validated_peer_addr(), new_addr);
    assert_eq!(quic.peer_addr(), new_addr);

    // Cross-connection handle is rejected with pending=None so it drops immediately
    let mut other_quic = QuicConnection::new([9, 9, 9, 9, 9, 9, 9, 9], client, [0x77u8; 32], false);
    let foreign_challenge = other_quic.initiate_path_challenge(client, [0x44; 8], 1_061);
    let foreign_err = quic
        .complete_path_migration(
            foreign_challenge,
            [1, 2, 3, 4, 5, 6, 7, 8],
            [0x44; 8],
            1_061,
        )
        .unwrap_err();
    assert_eq!(foreign_err.error, TransportError::InvalidPathResponse);
    assert!(foreign_err.pending.is_none());

    // Stale QuicPathMigration<PathChallenged> targeting the same candidate_addr as a newer challenge
    // must fail constant-time challenge_token verification with pending=None without clearing the newer challenge.
    let stale_challenge = quic.initiate_path_challenge(client, [0x55; 8], 1_062);
    let fresh_challenge = quic.initiate_path_challenge(client, [0x77; 8], 1_063);
    let stale_err = quic
        .complete_path_migration(stale_challenge, [1, 2, 3, 4, 5, 6, 7, 8], [0x77; 8], 1_064)
        .unwrap_err();
    assert_eq!(stale_err.error, TransportError::InvalidPathResponse);
    assert!(stale_err.pending.is_none());
    assert_eq!(quic.peer_addr(), new_addr);

    let validated = quic
        .complete_path_migration(fresh_challenge, [1, 2, 3, 4, 5, 6, 7, 8], [0x77; 8], 1_065)
        .expect("valid migration before expiry");
    assert_eq!(validated.validated_peer_addr(), client);

    // Expired PATH_CHALLENGE clears pending state, returns pending=None, and rejects rolled-back timestamps
    let alt_addr: SocketAddr = "198.51.100.88:60001".parse().unwrap();
    let expired_challenge = quic.initiate_path_challenge(alt_addr, [0x66; 8], 1_100);
    let expired_err = quic
        .complete_path_migration(
            expired_challenge,
            [1, 2, 3, 4, 5, 6, 7, 8],
            [0x66; 8],
            1_200,
        )
        .unwrap_err();
    assert_eq!(expired_err.error, TransportError::InvalidPathResponse);
    assert!(expired_err.pending.is_none());

    let rolled_back_challenge = quic.initiate_path_challenge(alt_addr, [0x67; 8], 1_105);
    let rolled_back_err = quic
        .complete_path_migration(
            rolled_back_challenge,
            [1, 2, 3, 4, 5, 6, 7, 8],
            [0x67; 8],
            1_230,
        )
        .unwrap_err();
    assert_eq!(rolled_back_err.error, TransportError::InvalidPathResponse);
    assert!(rolled_back_err.pending.is_none());
    assert_eq!(quic.peer_addr(), client);
}

#[test]
fn zero_trust_rejects_tampered_posture_mtls_mismatch_future_nbf_and_jti_replay() {
    let mut verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    let posture = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
        cert_sha256: [0x11u8; 32],
    };
    let assertion = issue_access_assertion(
        &verifier,
        AccessAssertionInput {
            principal: "eng-42",
            role: "sre",
            audience: "prod-admin",
            nbf: 120,
            expires_at: 200,
            jti: [0x42; 16],
            posture,
        },
    );

    // Future nbf rejected
    assert_eq!(
        evaluate_zero_trust_access(
            &mut verifier,
            &assertion,
            posture,
            "prod-admin",
            &["sre"],
            119
        ),
        Err(ZeroTrustError::AssertionNotYetValid { nbf: 120, now: 119 })
    );

    // Mismatched mTLS cert_sha256 rejected
    let wrong_mtls = DevicePosture {
        cert_sha256: [0x99u8; 32],
        ..posture
    };
    assert!(matches!(
        evaluate_zero_trust_access(
            &mut verifier,
            &assertion,
            wrong_mtls,
            "prod-admin",
            &["sre"],
            150
        ),
        Err(ZeroTrustError::UnhealthyDevice { .. })
    ));

    // Valid first use succeeds, second use (jti replay) rejected
    let tok = evaluate_zero_trust_access(
        &mut verifier,
        &assertion,
        posture,
        "prod-admin",
        &["sre"],
        150,
    )
    .expect("first use valid");
    assert_eq!(tok.cert_sha256(), &[0x11u8; 32]);
    assert_eq!(
        evaluate_zero_trust_access(
            &mut verifier,
            &assertion,
            posture,
            "prod-admin",
            &["sre"],
            151
        ),
        Err(ZeroTrustError::AssertionReplayed)
    );
}

#[test]
fn sigv4_matches_aws_official_kdf_vector_and_enforces_7day_cap_and_content_sha256() {
    // Official AWS SigV4 KDF test vector:
    // Secret: wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
    // Date: 20150830, Region: us-east-1, Service: iam
    // Expected kSigning: c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9
    let aws_signer = SigV4Signer::from_secret_bytes(b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
    let derived = aws_signer
        .derive_signing_key("20150830", "us-east-1", "iam")
        .unwrap();
    let expected =
        decode_hex::<32>("c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9");
    assert_eq!(derived.as_bytes(), &expected);

    // 7-day (604_800s) expiration cap enforced
    assert_eq!(
        sign_presigned_s3_request(
            &aws_signer,
            PresignedS3SignInput {
                scope: SigV4Scope {
                    date_scope: "20261227",
                    region: "us-east-1"
                },
                target: PresignedS3Target {
                    method: "PUT",
                    bucket: "bucket",
                    key: "obj.bin",
                    content_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                },
                signed_headers: &["host", "x-amz-content-sha256"],
                validity: SigV4ValidityWindow {
                    issued_at: 1_000,
                    expires_at: 1_000 + MAX_SIGV4_EXPIRES_SECS + 1
                }
            }
        ),
        Err(CloudPrimitivesError::PresignedExpirationTooLong {
            duration_secs: MAX_SIGV4_EXPIRES_SECS + 1,
            max_secs: MAX_SIGV4_EXPIRES_SECS,
        })
    );

    // content_sha256 integrity is verified
    let req = sign_presigned_s3_request(
        &aws_signer,
        PresignedS3SignInput {
            scope: SigV4Scope {
                date_scope: "20261227",
                region: "us-east-1",
            },
            target: PresignedS3Target {
                method: "PUT",
                bucket: "bucket",
                key: "obj.bin",
                content_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
            signed_headers: &["host"],
            validity: SigV4ValidityWindow {
                issued_at: 1_000,
                expires_at: 1_000 + 3600,
            },
        },
    )
    .unwrap();
    assert_eq!(
        verify_presigned_s3_request(
            &aws_signer,
            &req,
            PresignedS3VerifyInput {
                scope: SigV4Scope {
                    date_scope: "20261227",
                    region: "us-east-1"
                },
                target: PresignedS3Target {
                    method: "PUT",
                    bucket: "bucket",
                    key: "obj.bin",
                    content_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                },
                now: 2_000
            }
        ),
        Err(CloudPrimitivesError::InvalidPresignedSignature)
    );
}
