use super::ALLOC;
use level_20_network_edge::http_edge::{Http2ResetGuard, HttpEdgeError};
use level_20_network_edge::ip_link::{
    FiveTuple, Icmpv6Message, IpLinkError, NatMode, NatTable, TransportProto, parse_icmpv6,
};
use level_20_network_edge::routing_dns_edge::{
    DnssecSigningKey, Ed25519SigningKey, EdgeCache, RoutingEdgeError, compute_ds_digest,
    verify_dnssec_chain,
};
use level_20_network_edge::tls_pqc_tunnels::{TlsTunnelError, combine_hybrid_pqc_secrets};
use level_20_network_edge::transport::{QuicConnection, QuicStreamBuffer, TransportError};
use level_20_network_edge::zero_trust_security::{
    AccessDenyReason, AuditSink, DevicePosture, DomainCategory, GatewayAuditRecord,
    OutboundGateway, SignedAccessRequest, ZeroTrustError, ZeroTrustVerifier,
    canonicalize_waf_input, evaluate_zero_trust_access,
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};

struct NoopAuditSink;
impl AuditSink for NoopAuditSink {
    fn record(&mut self, _entry: GatewayAuditRecord) {}
}

pub(super) fn check_additional_zero_alloc_budgets() {
    check_quic_retry_and_migrate_budgets();
    check_zero_trust_all_reject_paths();
    check_dnssec_and_vary_reject_budgets();
    check_ed25519_sign_parts_budgets();
    check_http2_gateway_nat_and_pqc_budgets();
    check_wave33_quic_and_icmpv6_budgets();
}

fn check_quic_retry_and_migrate_budgets() {
    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let migrated: SocketAddr = "198.51.100.44:60000".parse().unwrap();
    let cid = [0x12u8; 8];
    let mut quic = QuicConnection::new(cid, client, [0x77u8; 32], false);

    // 1) validate_retry_token: warm up replay store, then assert zero allocs on invalid & replay
    let warmup_tok = quic.issue_retry_token(client, 100);
    assert!(quic.validate_retry_token(client, &warmup_tok, 100).is_ok());

    let forged_tok = quic.issue_retry_token(migrated, 100);
    let bad_retry = ALLOC
        .assert_zero_allocs("QuicConnection::validate_retry_token(forged)", || {
            quic.validate_retry_token(client, &forged_tok, 100)
        });
    assert_eq!(bad_retry, Err(TransportError::InvalidRetryToken));

    let replay_retry = ALLOC
        .assert_zero_allocs("QuicConnection::validate_retry_token(replay)", || {
            quic.validate_retry_token(client, &warmup_tok, 105)
        });
    assert_eq!(replay_retry, Err(TransportError::InvalidRetryToken));

    // 2) complete_path_migration: zero allocs on stale handle, wrong token, and valid migration
    let stale = quic.initiate_path_challenge(migrated, [0xAA; 8], 110);
    let _active = quic.initiate_path_challenge(migrated, [0xAB; 8], 111);
    let stale_err = ALLOC.assert_zero_allocs("complete_path_migration(stale)", || {
        quic.complete_path_migration(stale, cid, [0xAB; 8], 112)
    });
    assert_eq!(stale_err.unwrap_err(), TransportError::InvalidPathResponse);

    let bad = quic.initiate_path_challenge(migrated, [0xAC; 8], 113);
    let wrong_tok = ALLOC.assert_zero_allocs("complete_path_migration(wrong_tok)", || {
        quic.complete_path_migration(bad, cid, [0x00; 8], 114)
    });
    assert_eq!(wrong_tok.unwrap_err(), TransportError::InvalidPathResponse);

    let fresh = quic.initiate_path_challenge(migrated, [0xAD; 8], 115);
    let token = fresh.challenge_token();
    let ok = ALLOC.assert_zero_allocs("complete_path_migration(valid)", || {
        quic.complete_path_migration(fresh, cid, token, 116)
    });
    assert_eq!(ok.unwrap().validated_peer_addr(), migrated);
}

fn check_zero_trust_all_reject_paths() {
    let mut verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    let healthy = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
        cert_sha256: [0x11u8; 32],
    };
    let valid = verifier.issue("eng-1", "sre", "prod-admin", 100, 200, [0x09; 16], healthy);

    // Warm up replay cache with one valid assertion so replay rejection is steady-state zero-alloc
    assert!(
        evaluate_zero_trust_access(&mut verifier, &valid, healthy, "prod-admin", &["sre"], 150)
            .is_ok()
    );

    let forged = SignedAccessRequest::from_wire_parts(
        "eng-1",
        "sre",
        "prod-admin",
        100,
        200,
        [0x10; 16],
        healthy,
        [0xFF; 32],
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("evaluate_zero_trust_access(invalid_sig)", || {
            evaluate_zero_trust_access(&mut verifier, &forged, healthy, "prod-admin", &["sre"], 150)
        }),
        Err(ZeroTrustError::InvalidAssertionSignature)
    );

    let future = verifier.issue("eng-1", "sre", "prod-admin", 300, 400, [0x11; 16], healthy);
    assert_eq!(
        ALLOC.assert_zero_allocs("evaluate_zero_trust_access(not_yet_valid)", || {
            evaluate_zero_trust_access(&mut verifier, &future, healthy, "prod-admin", &["sre"], 150)
        }),
        Err(ZeroTrustError::AssertionNotYetValid { nbf: 300, now: 150 })
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("evaluate_zero_trust_access(expired)", || {
            evaluate_zero_trust_access(&mut verifier, &valid, healthy, "prod-admin", &["sre"], 250)
        }),
        Err(ZeroTrustError::AssertionExpired {
            expires_at: 200,
            now: 250,
        })
    );

    let wrong_cert = DevicePosture {
        cert_sha256: [0x22u8; 32],
        ..healthy
    };
    assert!(matches!(
        ALLOC.assert_zero_allocs("evaluate_zero_trust_access(posture_mismatch)", || {
            evaluate_zero_trust_access(
                &mut verifier,
                &valid,
                wrong_cert,
                "prod-admin",
                &["sre"],
                150,
            )
        }),
        Err(ZeroTrustError::UnhealthyDevice { .. })
    ));

    let unhealthy = DevicePosture {
        disk_encrypted: false,
        ..healthy
    };
    let unhealthy_req = verifier.issue(
        "eng-1",
        "sre",
        "prod-admin",
        100,
        200,
        [0x12; 16],
        unhealthy,
    );
    assert!(matches!(
        ALLOC.assert_zero_allocs("evaluate_zero_trust_access(unhealthy)", || {
            evaluate_zero_trust_access(
                &mut verifier,
                &unhealthy_req,
                unhealthy,
                "prod-admin",
                &["sre"],
                150,
            )
        }),
        Err(ZeroTrustError::UnhealthyDevice { .. })
    ));

    assert_eq!(
        ALLOC.assert_zero_allocs("evaluate_zero_trust_access(audience_mismatch)", || {
            evaluate_zero_trust_access(&mut verifier, &valid, healthy, "billing-api", &["sre"], 150)
        }),
        Err(ZeroTrustError::AccessDenied {
            reason: AccessDenyReason::AudienceMismatch,
        })
    );

    assert_eq!(
        ALLOC.assert_zero_allocs("evaluate_zero_trust_access(replayed)", || {
            evaluate_zero_trust_access(&mut verifier, &valid, healthy, "prod-admin", &["sre"], 150)
        }),
        Err(ZeroTrustError::AssertionReplayed)
    );
}

fn check_dnssec_and_vary_reject_budgets() {
    let sk = DnssecSigningKey::from_seed([0x33u8; 32]);
    let vk_bytes = sk.verifying_key_bytes();
    let ds = compute_ds_digest("example.com", &vk_bytes);
    let rdata = [93, 184, 216, 34];
    let sig = sk.sign_rrset("example.com", 1, 100, 200, &rdata);

    // 4) verify_dnssec_chain reject paths (DS mismatch, expired, bad sig, oversized RDATA & zone)
    let bad_ds = [0xAAu8; 32];
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_dnssec_chain(ds_mismatch)", || {
            verify_dnssec_chain(
                "example.com",
                &bad_ds,
                &vk_bytes,
                1,
                100,
                200,
                150,
                &rdata,
                &sig,
            )
        }),
        Err(RoutingEdgeError::DnssecDsMismatch)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_dnssec_chain(expired)", || {
            verify_dnssec_chain(
                "example.com",
                &ds,
                &vk_bytes,
                1,
                100,
                200,
                250,
                &rdata,
                &sig,
            )
        }),
        Err(RoutingEdgeError::DnssecSignatureExpired)
    );
    let mut bad_sig = sig;
    bad_sig[0] ^= 0xFF;
    let rdata_10k = vec![0x42u8; 10_240];
    let (bad_sig_res, bad_sig_stats) = ALLOC.measure_stats(|| {
        verify_dnssec_chain(
            "example.com",
            &ds,
            &vk_bytes,
            16,
            100,
            200,
            150,
            &rdata_10k,
            &bad_sig,
        )
    });
    assert_eq!(bad_sig_res, Err(RoutingEdgeError::DnssecSignatureInvalid));
    assert!(
        bad_sig_stats.allocs <= 1 && bad_sig_stats.bytes_allocated <= 64,
        "bad_sig must not allocate payload-proportional heap: {bad_sig_stats:?}"
    );

    let sig_10k = sk.sign_rrset("example.com", 16, 100, 200, &rdata_10k);
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_dnssec_chain(10k_valid)", || {
            verify_dnssec_chain(
                "example.com",
                &ds,
                &vk_bytes,
                16,
                100,
                200,
                150,
                &rdata_10k,
                &sig_10k,
            )
        }),
        Ok(())
    );
    let rdata_oversized = vec![0x55u8; 65_536];
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_dnssec_chain(oversized_rdata)", || {
            verify_dnssec_chain(
                "example.com",
                &ds,
                &vk_bytes,
                16,
                100,
                200,
                150,
                &rdata_oversized,
                &sig,
            )
        }),
        Err(RoutingEdgeError::DnssecRdataTooLong)
    );
    let long_zone = "a".repeat(512);
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_dnssec_chain(oversized_zone)", || {
            verify_dnssec_chain(&long_zone, &ds, &vk_bytes, 1, 100, 200, 150, &rdata, &sig)
        }),
        Err(RoutingEdgeError::DnsNameTooLong)
    );

    // Ed25519VerifyingKey::verify_parts > 4 KiB rejects with zero heap allocations
    let ed_sk = Ed25519SigningKey::from_bytes([0x66u8; 32]);
    let ed_vk = ed_sk.verifying_key();
    let chunk_a = vec![0x11u8; 3_000];
    let chunk_b = vec![0x22u8; 2_000];
    let ok_oversized = ALLOC
        .assert_zero_allocs("Ed25519VerifyingKey::verify_parts(oversized)", || {
            ed_vk.verify_parts(&[&chunk_a, &chunk_b], &[0u8; 64])
        });
    assert!(!ok_oversized);

    // Vary: * reject path is also zero-alloc
    let hdrs = BTreeMap::new();
    let vary_star = ALLOC.assert_zero_allocs("EdgeCache::build_cache_key(vary_star)", || {
        EdgeCache::build_cache_key("cdn.example", "/a", &[" * "], &hdrs)
    });
    assert_eq!(vary_star, Err(RoutingEdgeError::UncacheableVaryWildcard));
}

fn check_ed25519_sign_parts_budgets() {
    let ed_sk = Ed25519SigningKey::from_bytes([0x66u8; 32]);
    let ed_vk = ed_sk.verifying_key();

    // Multi-part input > 4_096 bytes returns None with zero heap allocations
    let chunk_a = vec![0x11u8; 3_000];
    let chunk_b = vec![0x22u8; 2_000];
    let oversized_sig = ALLOC
        .assert_zero_allocs("Ed25519SigningKey::sign_parts(oversized)", || {
            ed_sk.sign_parts(&[&chunk_a, &chunk_b])
        });
    assert!(oversized_sig.is_none());

    // Boundary multi-part input at exactly 4_096 bytes round-trips with zero heap allocations
    let half_a = vec![0x33u8; 2_048];
    let half_b = vec![0x44u8; 2_048];
    let boundary_sig = ALLOC
        .assert_zero_allocs("Ed25519SigningKey::sign_parts(4096_boundary)", || {
            ed_sk.sign_parts(&[&half_a, &half_b])
        });
    let boundary_sig = boundary_sig.expect("4096-byte multi-part payload must sign");
    let boundary_ok = ALLOC
        .assert_zero_allocs("Ed25519VerifyingKey::verify_parts(4096_boundary)", || {
            ed_vk.verify_parts(&[&half_a, &half_b], &boundary_sig)
        });
    assert!(boundary_ok);

    // Single-part input > 4_096 bytes round-trips with zero heap allocations
    let single_large = vec![0x55u8; 5_000];
    let single_sig = ALLOC
        .assert_zero_allocs("Ed25519SigningKey::sign_parts(single_large)", || {
            ed_sk.sign_parts(&[&single_large])
        });
    let single_sig = single_sig.expect("single-part payload > 4096 bytes must sign");
    let single_ok = ALLOC
        .assert_zero_allocs("Ed25519VerifyingKey::verify_parts(single_large)", || {
            ed_vk.verify_parts(&[&single_large], &single_sig)
        });
    assert!(single_ok);

    // Empty multi-part slice (&[]) round-trips with zero heap allocations
    let empty_sig = ALLOC.assert_zero_allocs("Ed25519SigningKey::sign_parts(empty)", || {
        ed_sk.sign_parts(&[])
    });
    let empty_sig = empty_sig.expect("empty multi-part slice must sign");
    let empty_ok = ALLOC.assert_zero_allocs("Ed25519VerifyingKey::verify_parts(empty)", || {
        ed_vk.verify_parts(&[], &empty_sig)
    });
    assert!(empty_ok);
}

fn check_http2_gateway_nat_and_pqc_budgets() {
    // 5) Http2ResetGuard::on_rst_stream
    let mut h2 = Http2ResetGuard::new(100, 2, 10);
    assert_eq!(
        ALLOC.assert_zero_allocs("Http2ResetGuard::on_rst_stream(ok)", || {
            h2.on_rst_stream(100)
        }),
        Ok(())
    );
    assert_eq!(h2.on_rst_stream(101), Ok(()));
    assert_eq!(
        ALLOC.assert_zero_allocs("Http2ResetGuard::on_rst_stream(abuse)", || {
            h2.on_rst_stream(102)
        }),
        Err(HttpEdgeError::Http2RapidResetAbuse { resets: 3 })
    );

    // 6) OutboundGateway::evaluate_egress (zero-alloc on invalid DNS incl. 64 KiB, <=1 alloc on valid)
    let mut gw = OutboundGateway::new(vec!["evil.example".to_string()], vec![443], NoopAuditSink);
    let oversized_dns = "a".repeat(65_536);
    for (label, bad_domain) in [
        ("OutboundGateway::evaluate_egress(empty_reject)", ""),
        (
            "OutboundGateway::evaluate_egress(bad_dots_reject)",
            "bad..domain",
        ),
        (
            "OutboundGateway::evaluate_egress(64k_invalid_dns)",
            oversized_dns.as_str(),
        ),
    ] {
        let blocked = ALLOC.assert_zero_allocs(label, || {
            gw.evaluate_egress(
                10,
                Ipv4Addr::new(10, 0, 0, 1),
                bad_domain,
                443,
                DomainCategory::CorporateAllowed,
            )
        });
        assert!(!blocked);
    }
    let (allowed, gw_stats) = ALLOC.measure_stats(|| {
        gw.evaluate_egress(
            11,
            Ipv4Addr::new(10, 0, 0, 1),
            "api.corp.example",
            443,
            DomainCategory::CorporateAllowed,
        )
    });
    assert!(allowed);
    assert!(gw_stats.allocs <= 1, "gateway allocs={}", gw_stats.allocs);

    // 6b) canonicalize_waf_input multi-round error paths are zero-alloc
    for (label, payload) in [
        ("canonicalize_waf_input(%2500)", "/a/%2500"),
        ("canonicalize_waf_input(%ff)", "/a/%ff"),
        ("canonicalize_waf_input(5_round)", "/a/%252525252e"),
    ] {
        let err = ALLOC.assert_zero_allocs(label, || canonicalize_waf_input(payload, 4_096));
        assert_eq!(err, Err(ZeroTrustError::MalformedEncoding));
    }

    // 7) NatTable: CGNAT reject, steady-state outbound hit, and inbound hit/miss
    let mut nat = NatTable::new(
        Ipv4Addr::new(198, 51, 100, 1),
        NatMode::CgnatRfc6598,
        40_000,
        40_010,
        60,
    )
    .unwrap();
    let bad_src = FiveTuple {
        src_ip: Ipv4Addr::new(10, 0, 0, 5),
        src_port: 5000,
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        dst_port: 443,
        proto: TransportProto::Tcp,
    };
    assert_eq!(
        ALLOC.assert_zero_allocs("NatTable::translate_outbound(bad_cgnat)", || {
            nat.translate_outbound(bad_src, 100)
        }),
        Err(IpLinkError::DisallowedCgnatSource {
            ip: Ipv4Addr::new(10, 0, 0, 5),
        })
    );
    let cgnat_flow = FiveTuple {
        src_ip: Ipv4Addr::new(100, 64, 0, 5),
        ..bad_src
    };
    let mapped = nat.translate_outbound(cgnat_flow, 100).unwrap();
    let steady = ALLOC.assert_zero_allocs("NatTable::translate_outbound(steady_hit)", || {
        nat.translate_outbound(cgnat_flow, 100)
    });
    assert_eq!(steady, Ok(mapped));
    let inbound_pkt = FiveTuple {
        src_ip: mapped.dst_ip,
        src_port: mapped.dst_port,
        dst_ip: mapped.src_ip,
        dst_port: mapped.src_port,
        proto: TransportProto::Tcp,
    };
    let inbound = ALLOC.assert_zero_allocs("NatTable::translate_inbound(hit)", || {
        nat.translate_inbound(inbound_pkt, 110)
    });
    assert_eq!(inbound.unwrap().dst_ip, cgnat_flow.src_ip);

    // 8) combine_hybrid_pqc_secrets (valid + zero-secret reject)
    let x25519 = [0x11u8; 32];
    let mlkem = [0x22u8; 32];
    let transcript = [0x33u8; 32];
    let pqc_ok = ALLOC.assert_zero_allocs("combine_hybrid_pqc_secrets(valid)", || {
        combine_hybrid_pqc_secrets(&x25519, &mlkem, &transcript)
    });
    assert!(pqc_ok.is_ok());
    let pqc_err = ALLOC.assert_zero_allocs("combine_hybrid_pqc_secrets(zero_reject)", || {
        combine_hybrid_pqc_secrets(&[0u8; 32], &mlkem, &transcript)
    });
    assert_eq!(pqc_err, Err(TlsTunnelError::WeakHybridSharedSecret));
}

fn check_wave33_quic_and_icmpv6_budgets() {
    // ICMPv6 non-zero code maps to Other with zero heap allocations
    for msg_type in [2u8, 128, 129, 133, 134, 135, 136] {
        let pkt = [msg_type, 1, 0, 0, 0, 0, 0x05, 0x00];
        let parsed = ALLOC.assert_zero_allocs("parse_icmpv6(nonzero_code)", || parse_icmpv6(&pkt));
        assert_eq!(parsed, Ok(Icmpv6Message::Other { msg_type, code: 1 }));
    }

    // QuicStreamBuffer::push_frame rejecting overlapping frames exceeding pending byte cap: 0 allocs
    let mut buf = QuicStreamBuffer::with_frame_limits(16, 16, 4);
    buf.push_frame(4, b"1234").expect("seed 1");
    buf.push_frame(10, b"abcd").expect("seed 2");
    let byte_cap_err = ALLOC.assert_zero_allocs(
        "QuicStreamBuffer::push_frame(overlap_byte_cap_reject)",
        || buf.push_frame(4, b"123456abcd0123456789"),
    );
    assert_eq!(
        byte_cap_err,
        Err(TransportError::StreamBufferLimitExceeded {
            stream_id: 0,
            max_bytes: 16,
        })
    );

    // QuicStreamBuffer::push_frame rejecting overlapping frame exceeding delivered byte cap: 0 allocs
    let mut deliv_buf = QuicStreamBuffer::with_frame_limits(32, 8, 4);
    deliv_buf.push_frame(4, b"1234").expect("seed pending");
    let deliv_cap_err = ALLOC.assert_zero_allocs(
        "QuicStreamBuffer::push_frame(overlap_delivered_cap_reject)",
        || deliv_buf.push_frame(0, b"000012345"),
    );
    assert_eq!(
        deliv_cap_err,
        Err(TransportError::StreamBufferLimitExceeded {
            stream_id: 0,
            max_bytes: 8,
        })
    );

    // QuicStreamBuffer::push_frame rejecting frame exceeding pending frame cap: 0 allocs
    let mut frame_buf = QuicStreamBuffer::with_frame_limits(64, 64, 1);
    frame_buf.push_frame(4, b"1234").expect("seed 1 frame");
    let frame_cap_err = ALLOC
        .assert_zero_allocs("QuicStreamBuffer::push_frame(frame_cap_reject)", || {
            frame_buf.push_frame(10, b"abcd")
        });
    assert_eq!(
        frame_cap_err,
        Err(TransportError::StreamFrameLimitExceeded {
            stream_id: 0,
            max_frames: 1,
        })
    );
    check_edge_queue_budgets();
}

fn check_edge_queue_budgets() {
    use level_20_network_edge::cloud_primitives::{CloudPrimitivesError, EdgeQueue};

    let mut q = EdgeQueue::with_limits(8, 2, 10, 4, 8);
    for i in 0..8u64 {
        let key = format!("warm-{i}");
        let id = q.enqueue(&key, Vec::new(), 10).unwrap().unwrap();
        let tok = q.lease_next(10).unwrap().lease_token;
        q.ack(id, tok, 11).unwrap();
    }

    // Fresh steady-state enqueue allocates at most 1 heap block (single Arc<str> key).
    let (enq_res, enq_stats) = ALLOC.measure_stats(|| q.enqueue("steady-key", Vec::new(), 12));
    let id = enq_res.unwrap().unwrap();
    assert!(
        enq_stats.allocs <= 1,
        "EdgeQueue::enqueue(steady) expected <= 1 alloc, got {}",
        enq_stats.allocs
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::enqueue(dup)", || {
            q.enqueue("steady-key", Vec::new(), 12)
        }),
        Ok(None)
    );
    let tok = ALLOC.assert_zero_allocs("EdgeQueue::lease_next(steady)", || {
        q.lease_next(12).unwrap().lease_token
    });
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::nack(steady)", || q.nack(id, tok, 13)),
        Ok(false)
    );
    let tok2 = ALLOC.assert_zero_allocs("EdgeQueue::lease_next(retry)", || {
        q.lease_next(13).unwrap().lease_token
    });
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::ack(steady)", || q.ack(id, tok2, 14)),
        Ok(())
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::enqueue(acked_dup)", || {
            q.enqueue("steady-key", Vec::new(), 15)
        }),
        Ok(None)
    );
    let mut full = EdgeQueue::new(1, 1, 10);
    let _ = full.enqueue("only-slot", Vec::new(), 0).unwrap().unwrap();
    assert_eq!(
        ALLOC.assert_zero_allocs("EdgeQueue::enqueue(queue_full)", || {
            full.enqueue("overflow", Vec::new(), 0)
        }),
        Err(CloudPrimitivesError::QueueFull { capacity: 1 })
    );
}
