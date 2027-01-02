use level_20_network_edge::routing_dns_edge::{ChildVerifyingKey, DnssecChainVerifyInput, DnssecValidityWindow, ParentDsDigest};
use level_20_network_edge::zero_trust_security::{AccessAssertionInput, SignedAccessWireParts};
pub(crate) mod wave33;
pub(crate) mod wave42;
pub(crate) mod wave45;
use super::ALLOC;
use level_20_network_edge::http_edge::{Http2ResetGuard, HttpEdgeError};
use level_20_network_edge::ip_link::{FiveTuple, IpLinkError, NatMode, NatTable, TransportProto};
use level_20_network_edge::routing_dns_edge::{
    DnssecSigningKey, Ed25519SigningKey, EdgeCache, RoutingEdgeError, compute_ds_digest,
    verify_dnssec_chain,
};
use level_20_network_edge::tls_pqc_tunnels::{TlsTunnelError, combine_hybrid_pqc_secrets};
use level_20_network_edge::transport::{Listen, QuicConnection, TcpConnection, TransportError};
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
    check_tcp_typestate_budgets();
    check_zero_trust_all_reject_paths();
    check_dnssec_and_vary_reject_budgets();
    check_ed25519_sign_parts_budgets();
    check_http2_gateway_nat_and_pqc_budgets();
    wave33::check_wave33_quic_and_icmpv6_budgets();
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

    // 2) complete_path_migration: zero allocs on stale, cross-connection, spoofed recovery, and valid
    let stale = quic.initiate_path_challenge(migrated, [0xAA; 8], 110);
    let _active = quic.initiate_path_challenge(migrated, [0xAB; 8], 111);
    let stale_err = ALLOC
        .assert_zero_allocs("complete_path_migration(stale)", || {
            quic.complete_path_migration(stale, cid, [0xAB; 8], 112)
        })
        .unwrap_err();
    assert_eq!(stale_err.error, TransportError::InvalidPathResponse);
    assert!(stale_err.pending.is_none());

    let mut other_quic = QuicConnection::new([0x99u8; 8], client, [0x77u8; 32], false);
    let foreign = other_quic.initiate_path_challenge(migrated, [0xAF; 8], 112);
    let foreign_err = ALLOC
        .assert_zero_allocs("complete_path_migration(cross_conn)", || {
            quic.complete_path_migration(foreign, cid, [0xAF; 8], 112)
        })
        .unwrap_err();
    assert_eq!(foreign_err.error, TransportError::InvalidPathResponse);
    assert!(foreign_err.pending.is_none());

    let active = quic.initiate_path_challenge(migrated, [0xAC; 8], 113);
    let wrong_tok = ALLOC
        .assert_zero_allocs("complete_path_migration(wrong_tok)", || {
            quic.complete_path_migration(active, cid, [0x00; 8], 114)
        })
        .unwrap_err();
    assert_eq!(wrong_tok.error, TransportError::InvalidPathResponse);
    let recovered = wrong_tok.pending.expect("spoofed response keeps handle");
    let token = recovered.challenge_token();
    let ok = ALLOC.assert_zero_allocs("complete_path_migration(valid_after_spoof)", || {
        quic.complete_path_migration(recovered, cid, token, 116)
    });
    assert_eq!(ok.unwrap().validated_peer_addr(), migrated);
}

fn check_tcp_typestate_budgets() {
    let listener = ALLOC.assert_zero_allocs("TcpConnection::listen", || {
        TcpConnection::<Listen>::listen(5_000, 65_535)
    });
    let (syn_rcvd, syn_ack) =
        ALLOC.assert_zero_allocs("TcpConnection::on_syn", || listener.on_syn(1_000));
    assert_eq!(syn_ack, (5_000, 1_001));
    let (syn_rcvd, seq_err) = ALLOC
        .assert_zero_allocs("TcpConnection::on_handshake_ack(seq_mismatch)", || {
            syn_rcvd.on_handshake_ack(9_999, 5_001)
        })
        .unwrap_err();
    assert_eq!(
        seq_err,
        TransportError::TcpSequenceMismatch {
            expected: 1_001,
            got: 9_999,
        }
    );
    let (syn_rcvd, ack_err) = ALLOC
        .assert_zero_allocs("TcpConnection::on_handshake_ack(ack_mismatch)", || {
            syn_rcvd.on_handshake_ack(1_001, 9_999)
        })
        .unwrap_err();
    assert_eq!(
        ack_err,
        TransportError::TcpSequenceMismatch {
            expected: 5_001,
            got: 9_999,
        }
    );
    let established = ALLOC
        .assert_zero_allocs("TcpConnection::on_handshake_ack(valid)", || {
            syn_rcvd.on_handshake_ack(1_001, 5_001)
        })
        .expect("recovered handshake succeeds");
    let time_wait = ALLOC.assert_zero_allocs("TcpConnection::enter_time_wait", || {
        established.enter_time_wait()
    });
    let closed = ALLOC.assert_zero_allocs("TcpConnection::expire_time_wait", || {
        time_wait.expire_time_wait()
    });
    assert_eq!(closed.recv_window(), 65_535);
}

fn check_zero_trust_all_reject_paths() {
    let mut verifier = ZeroTrustVerifier::new([0x5Au8; 32]);
    let healthy = DevicePosture {
        disk_encrypted: true,
        os_patch_current: true,
        mtls_cert_valid: true,
        cert_sha256: [0x11u8; 32],
    };
    let valid = verifier.issue(AccessAssertionInput { principal: "eng-1", role: "sre", audience: "prod-admin", nbf: 100, expires_at: 200, jti: [0x09; 16], posture: healthy });

    // Warm up replay cache with one valid assertion so replay rejection is steady-state zero-alloc
    assert!(
        evaluate_zero_trust_access(&mut verifier, &valid, healthy, "prod-admin", &["sre"], 150)
            .is_ok()
    );

    let forged = SignedAccessRequest::from_wire_parts(SignedAccessWireParts { claims: AccessAssertionInput { principal: "eng-1", role: "sre", audience: "prod-admin", nbf: 100, expires_at: 200, jti: [0x10; 16], posture: healthy }, signature: [0xFF; 32] });
    assert_eq!(
        ALLOC.assert_zero_allocs("evaluate_zero_trust_access(invalid_sig)", || {
            evaluate_zero_trust_access(&mut verifier, &forged, healthy, "prod-admin", &["sre"], 150)
        }),
        Err(ZeroTrustError::InvalidAssertionSignature)
    );

    let future = verifier.issue(AccessAssertionInput { principal: "eng-1", role: "sre", audience: "prod-admin", nbf: 300, expires_at: 400, jti: [0x11; 16], posture: healthy });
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
    let unhealthy_req = verifier.issue(AccessAssertionInput { principal: "eng-1", role: "sre", audience: "prod-admin", nbf: 100, expires_at: 200, jti: [0x12; 16], posture: unhealthy });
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
            verify_dnssec_chain(DnssecChainVerifyInput { zone_name: "example.com", parent_ds_digest: ParentDsDigest::new(bad_ds), child_verifying_key: ChildVerifyingKey::new(vk_bytes), rrtype: 1, validity: DnssecValidityWindow { inception: 100, expiration: 200 }, now_secs: 150, canonical_rdata: &rdata, rrsig_ed25519: &sig })
        }),
        Err(RoutingEdgeError::DnssecDsMismatch)
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_dnssec_chain(expired)", || {
            verify_dnssec_chain(DnssecChainVerifyInput { zone_name: "example.com", parent_ds_digest: ParentDsDigest::new(ds), child_verifying_key: ChildVerifyingKey::new(vk_bytes), rrtype: 1, validity: DnssecValidityWindow { inception: 100, expiration: 200 }, now_secs: 250, canonical_rdata: &rdata, rrsig_ed25519: &sig })
        }),
        Err(RoutingEdgeError::DnssecSignatureExpired)
    );
    let mut bad_sig = sig;
    bad_sig[0] ^= 0xFF;
    let rdata_10k = vec![0x42u8; 10_240];
    let (bad_sig_res, bad_sig_stats) = ALLOC.measure_stats(|| {
        verify_dnssec_chain(DnssecChainVerifyInput { zone_name: "example.com", parent_ds_digest: ParentDsDigest::new(ds), child_verifying_key: ChildVerifyingKey::new(vk_bytes), rrtype: 16, validity: DnssecValidityWindow { inception: 100, expiration: 200 }, now_secs: 150, canonical_rdata: &rdata_10k, rrsig_ed25519: &bad_sig })
    });
    assert_eq!(bad_sig_res, Err(RoutingEdgeError::DnssecSignatureInvalid));
    assert!(
        bad_sig_stats.allocs <= 1 && bad_sig_stats.bytes_allocated <= 64,
        "bad_sig must not allocate payload-proportional heap: {bad_sig_stats:?}"
    );

    let sig_10k = sk.sign_rrset("example.com", 16, 100, 200, &rdata_10k);
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_dnssec_chain(10k_valid)", || {
            verify_dnssec_chain(DnssecChainVerifyInput { zone_name: "example.com", parent_ds_digest: ParentDsDigest::new(ds), child_verifying_key: ChildVerifyingKey::new(vk_bytes), rrtype: 16, validity: DnssecValidityWindow { inception: 100, expiration: 200 }, now_secs: 150, canonical_rdata: &rdata_10k, rrsig_ed25519: &sig_10k })
        }),
        Ok(())
    );
    let rdata_oversized = vec![0x55u8; 65_536];
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_dnssec_chain(oversized_rdata)", || {
            verify_dnssec_chain(DnssecChainVerifyInput { zone_name: "example.com", parent_ds_digest: ParentDsDigest::new(ds), child_verifying_key: ChildVerifyingKey::new(vk_bytes), rrtype: 16, validity: DnssecValidityWindow { inception: 100, expiration: 200 }, now_secs: 150, canonical_rdata: &rdata_oversized, rrsig_ed25519: &sig })
        }),
        Err(RoutingEdgeError::DnssecRdataTooLong)
    );
    let long_zone = "a".repeat(512);
    assert_eq!(
        ALLOC.assert_zero_allocs("verify_dnssec_chain(oversized_zone)", || {
            verify_dnssec_chain(DnssecChainVerifyInput { zone_name: &long_zone, parent_ds_digest: ParentDsDigest::new(ds), child_verifying_key: ChildVerifyingKey::new(vk_bytes), rrtype: 1, validity: DnssecValidityWindow { inception: 100, expiration: 200 }, now_secs: 150, canonical_rdata: &rdata, rrsig_ed25519: &sig })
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
    // 5) Http2ResetGuard RAII open_stream / Drop / reset
    let h2 = Http2ResetGuard::new(100, 2, 10);
    ALLOC.assert_zero_allocs("Http2ResetGuard::open_stream+drop", || {
        let s = h2.open_stream().expect("permit");
        drop(s);
    });
    assert_eq!(h2.active_streams(), 0);
    assert_eq!(
        ALLOC.assert_zero_allocs("Http2StreamGuard::reset(ok)", || {
            let s = h2.open_stream()?;
            s.reset(100)
        }),
        Ok(())
    );
    assert_eq!(h2.open_stream().and_then(|s| s.reset(101)), Ok(()));
    assert_eq!(
        ALLOC.assert_zero_allocs("Http2StreamGuard::reset(abuse)", || {
            let s = h2.open_stream()?;
            s.reset(102)
        }),
        Err(HttpEdgeError::Http2RapidResetAbuse { resets: 3 })
    );
    assert_eq!(h2.active_streams(), 0);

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

pub(super) fn check_xmlrpc_budgets() {
    use level_20_network_edge::rpc_mqtt::{RpcMqttError, parse_xmlrpc_bounded};
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_xmlrpc_bounded(too_large)", || {
            parse_xmlrpc_bounded("<methodCall><methodName>x</methodName></methodCall>", 16)
        }),
        Err(RpcMqttError::XmlTooLarge { max_bytes: 16 })
    );
    assert_eq!(
        ALLOC.assert_zero_allocs("parse_xmlrpc_bounded(xxe_doctype)", || {
            parse_xmlrpc_bounded("<!DOCTYPE foo><methodCall/>", 256)
        }),
        Err(RpcMqttError::XxeOrDtdForbidden)
    );
    for (label, xml) in [
        ("comment", "<!-- comment --><methodCall/>"),
        (
            "missing_closing_tag",
            "<methodCall><methodName>edge.ping</methodName><params><param><value><string>ok</string></value></param></params>",
        ),
        (
            "invalid_int",
            "<methodCall><methodName>edge.ping</methodName><params><param><value><string>ok</string></value></param><param><value><int>abc</int></value></param></params></methodCall>",
        ),
        (
            "invalid_boolean",
            "<methodCall><methodName>edge.ping</methodName><params><param><value><boolean>2</boolean></value></param></params></methodCall>",
        ),
        (
            "trailing_tokens",
            "<methodCall><methodName>edge.ping</methodName><params><param><value><string>ok</string></value></param></params></methodCall><extra/>",
        ),
    ] {
        assert!(matches!(
            ALLOC.assert_zero_allocs(label, || parse_xmlrpc_bounded(xml, 512)),
            Err(RpcMqttError::MalformedXmlRpc { .. })
        ));
    }
    let (xml_ok, xml_allocs) = ALLOC.measure_stats(|| {
        parse_xmlrpc_bounded(
            "<methodCall><methodName>edge.ping</methodName></methodCall>",
            256,
        )
    });
    assert_eq!(xml_ok.unwrap().method_name, "edge.ping");
    assert!(xml_allocs.allocs <= 1, "allocs={}", xml_allocs.allocs);
}
