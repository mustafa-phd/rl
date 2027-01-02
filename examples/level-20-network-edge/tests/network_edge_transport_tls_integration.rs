#![cfg(test)]
#![forbid(unsafe_code)]

use level_20_network_edge::ip_link::Ipv4Cidr;
use std::net::Ipv4Addr;

#[test]
fn transport_tcp_syn_cookie_udp_guard_and_quic_migration_work() {
    use level_20_network_edge::transport::{
        Closed, CongestionController, Established, Listen, QuicConnection, SynCookieEngine,
        SynReceived, TcpConnection, TimeWait, TransportError, UdpAmplificationGuard,
        decode_quic_varint, encode_quic_varint,
    };
    use std::net::SocketAddr;

    let tcp: TcpConnection<Listen> = TcpConnection::listen(5000, 65_535);
    assert_eq!(tcp.server_isn(), 5000);
    assert_eq!(tcp.recv_window(), 65_535);
    let (syn_rcvd, (srv_isn, ack_num)): (TcpConnection<SynReceived>, (u32, u32)) = tcp.on_syn(1000);
    assert_eq!((srv_isn, ack_num), (5000, 1001));
    assert_eq!(syn_rcvd.next_expected_client_seq(), 1001);
    let established: TcpConnection<Established> = syn_rcvd.on_handshake_ack(1001, 5001).unwrap();
    let time_wait: TcpConnection<TimeWait> = established.enter_time_wait();
    let closed: TcpConnection<Closed> = time_wait.expire_time_wait();
    assert_eq!(closed.recv_window(), 65_535);

    // Sequence/ACK mismatch returns the live SynReceived handle so spoofed ACKs cannot abort handshake
    let (bad_seq_conn, _) = TcpConnection::listen(5000, 65_535).on_syn(1000);
    let (recovered_conn, seq_err) = bad_seq_conn.on_handshake_ack(1002, 5001).unwrap_err();
    assert_eq!(
        seq_err,
        TransportError::TcpSequenceMismatch {
            expected: 1001,
            got: 1002,
        }
    );
    let (recovered_conn, ack_err) = recovered_conn.on_handshake_ack(1001, 5002).unwrap_err();
    assert_eq!(
        ack_err,
        TransportError::TcpSequenceMismatch {
            expected: 5001,
            got: 5002,
        }
    );
    let recovered_est: TcpConnection<Established> =
        recovered_conn.on_handshake_ack(1001, 5001).unwrap();
    assert_eq!(recovered_est.server_isn(), 5000);

    let mut cc = CongestionController::new(2, 8);
    cc.on_rtt_ack();
    assert_eq!(cc.cwnd_mss(), 4);
    cc.on_rtt_ack();
    assert_eq!(cc.cwnd_mss(), 8);
    cc.on_rtt_ack();
    assert_eq!(cc.cwnd_mss(), 9);
    cc.on_packet_loss();
    assert_eq!(cc.cwnd_mss(), 4);

    let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
    let cookie_key = [0x5Au8; 32];
    let engine = SynCookieEngine::new(cookie_key);
    let cookie = engine.issue(client, 443, 777, 10);
    assert!(
        engine
            .verify(client, 443, 778, cookie.wrapping_add(1), 10)
            .is_ok()
    );
    assert!(
        engine
            .verify(client, 443, 778, cookie.wrapping_add(1), 11)
            .is_ok()
    );
    assert_eq!(
        engine.verify(client, 443, 778, cookie.wrapping_add(2), 11),
        Err(TransportError::InvalidSynCookie)
    );

    let guard = UdpAmplificationGuard::new(1200, 3);
    assert!(guard.check_response(400, 1200, false).is_ok());
    assert!(matches!(
        guard.check_response(100, 600, false),
        Err(TransportError::UdpAmplificationBlocked { .. })
    ));
    assert!(guard.check_response(100, 600, true).is_ok());

    let mut varint_buf = [0u8; 8];
    let len = encode_quic_varint(15_293, &mut varint_buf).unwrap();
    assert_eq!(len, 2);
    assert_eq!(decode_quic_varint(&varint_buf[..len]), Ok((15_293, 2)));

    let mut quic = QuicConnection::new([1, 2, 3, 4, 5, 6, 7, 8], client, [0x77u8; 32], false);
    let token = quic.issue_retry_token(client, 1_000);
    assert!(quic.validate_retry_token(client, &token, 1_010).is_ok());
    assert!(quic.is_address_validated());

    // Stream 0 has a missing gap at offset 0, but Stream 4 delivers independently (no HoL blocking).
    quic.push_stream_frame(0, 5, b"world").unwrap();
    quic.push_stream_frame(4, 0, b"fast").unwrap();
    assert_eq!(quic.stream_delivered(0).unwrap(), b"");
    assert_eq!(quic.stream_delivered(4).unwrap(), b"fast");
    quic.push_stream_frame(0, 0, b"hello").unwrap();
    assert_eq!(quic.stream_delivered(0).unwrap(), b"helloworld");

    let cellular: SocketAddr = "198.51.100.44:60000".parse().unwrap();
    let challenged = quic.initiate_path_challenge(cellular, [0xCA; 8], 1_020);
    let validated = quic
        .complete_path_migration(challenged, [1, 2, 3, 4, 5, 6, 7, 8], [0xCA; 8], 1_021)
        .unwrap();
    assert_eq!(validated.validated_peer_addr(), cellular);
    assert_eq!(quic.peer_addr(), cellular);

    // 0-RTT anti-replay & idempotency guard
    assert_eq!(
        quic.admit_zero_rtt(false, [0x11; 16]),
        Err(TransportError::ZeroRttRejected)
    );
    assert!(quic.admit_zero_rtt(true, [0x22; 16]).is_ok());
    assert_eq!(
        quic.admit_zero_rtt(true, [0x22; 16]),
        Err(TransportError::ZeroRttRejected)
    );
}

#[test]
fn http_edge_smuggling_rapid_reset_proxy_and_lb_work() {
    use level_20_network_edge::http_edge::{
        BackendNode, Http1BodyFraming, Http2ResetGuard, HttpEdgeError, L7LoadBalancer,
        ReverseProxySanitizer, validate_http1_framing,
    };

    assert_eq!(
        validate_http1_framing(&[("Content-Length", "42")]),
        Ok(Http1BodyFraming::ContentLength(42))
    );
    assert_eq!(
        validate_http1_framing(&[("Transfer-Encoding", "chunked")]),
        Ok(Http1BodyFraming::Chunked)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "10"), ("Transfer-Encoding", "chunked")]),
        Err(HttpEdgeError::ConflictingFramingHeaders)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "10"), ("Content-Length", "20")]),
        Err(HttpEdgeError::DuplicateContentLength)
    );

    let h2 = Http2ResetGuard::new(2, 2, 10);
    let s1 = h2.open_stream().unwrap();
    let s2 = h2.open_stream().unwrap();
    assert_eq!(
        h2.open_stream().unwrap_err(),
        HttpEdgeError::MaxConcurrentStreamsExceeded { limit: 2 }
    );
    assert!(s1.reset(100).is_ok());
    assert!(s2.reset(100).is_ok());
    let s3 = h2.open_stream().unwrap();
    assert_eq!(
        s3.reset(100),
        Err(HttpEdgeError::Http2RapidResetAbuse { resets: 3 })
    );
    assert_eq!(h2.active_streams(), 0);

    let trusted = vec![Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()];
    let sanitizer = ReverseProxySanitizer::new(trusted);
    let incoming = vec![
        ("Host".into(), "api.example".into()),
        ("Authorization".into(), "Bearer tok".into()),
        (
            "Connection".into(),
            "keep-alive, Host, Authorization".into(),
        ),
        ("Keep-Alive".into(), "timeout=5".into()),
        ("X-Forwarded-For".into(), "1.2.3.4".into()),
    ];
    // Untrusted peer cannot spoof X-Forwarded-For or strip protected headers via Connection
    let out_untrusted = sanitizer
        .sanitize_request_headers(Ipv4Addr::new(203, 0, 113, 9), &incoming)
        .unwrap();
    assert!(
        !out_untrusted
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("keep-alive"))
    );
    assert!(out_untrusted.iter().any(|(k, _)| k == "Host"));
    assert!(out_untrusted.iter().any(|(k, _)| k == "Authorization"));
    assert!(
        out_untrusted
            .iter()
            .any(|(k, v)| k == "X-Forwarded-For" && v == "203.0.113.9")
    );
    // Trusted proxy preserves chain and appends peer
    let out_trusted = sanitizer
        .sanitize_request_headers(Ipv4Addr::new(10, 0, 1, 5), &incoming)
        .unwrap();
    assert!(
        out_trusted
            .iter()
            .any(|(k, v)| k == "X-Forwarded-For" && v == "1.2.3.4, 10.0.1.5")
    );

    let b1 = BackendNode::healthy_with_inflight("app-1", 50);
    let b2 = BackendNode::healthy_with_inflight("app-2", 2);
    let mut lb = L7LoadBalancer::new(vec![b1, b2], 2, 16);
    assert_eq!(lb.select_p2c(42).unwrap().id(), "app-2");
    let first = lb.select_consistent("user:1001").unwrap().id().to_string();
    assert_eq!(lb.select_consistent("user:1001").unwrap().id(), first);

    assert!(!lb.record_failure("app-1"));
    assert!(lb.record_failure("app-1")); // ejected on 2nd failure
    assert_eq!(lb.select_consistent("user:1001").unwrap().id(), "app-2");
    assert!(lb.start_drain("app-2"));
    assert_eq!(
        lb.select_consistent("user:1001"),
        Err(HttpEdgeError::NoHealthyBackend)
    );
    lb.mark_healthy("app-1");
    assert_eq!(lb.select_p2c(7).unwrap().id(), "app-1");
}

#[test]
fn tls_pqc_wireguard_ipsec_and_warp_work() {
    use level_20_network_edge::tls_pqc_tunnels::{
        TLS13_DOWNGRADE_TLS12_SENTINEL, TlsTunnelError, TlsVersion, TunnelEncapsulation,
        TunnelRouteDecision, WarpEncapsulationPolicy, WireGuardCryptokeyRouter, WireGuardPeer,
        calculate_tunnel_mtu, combine_hybrid_pqc_secrets, verify_tls13_downgrade_sentinel,
    };

    let mut rnd = [0xAAu8; 32];
    rnd[24..32].copy_from_slice(&TLS13_DOWNGRADE_TLS12_SENTINEL);
    assert_eq!(
        verify_tls13_downgrade_sentinel(TlsVersion::Tls12, &rnd),
        Err(TlsTunnelError::TlsDowngradeDetected { target: "TLS 1.2" })
    );
    assert!(verify_tls13_downgrade_sentinel(TlsVersion::Tls13, &rnd).is_ok());

    let x = [0x11u8; 32];
    let pq = [0x22u8; 32];
    let tr = [0x33u8; 32];
    let k1 = combine_hybrid_pqc_secrets(&x, &pq, &tr).unwrap();
    let k2 = combine_hybrid_pqc_secrets(&x, &[0x23u8; 32], &tr).unwrap();
    assert_ne!(k1, k2);
    assert_eq!(
        combine_hybrid_pqc_secrets(&[0u8; 32], &pq, &tr),
        Err(TlsTunnelError::WeakHybridSharedSecret)
    );

    let peer_a = [0xA1u8; 32];
    let peer_b = [0xB2u8; 32];
    let wg = WireGuardCryptokeyRouter::new(
        vec![
            WireGuardPeer {
                public_key: peer_a,
                allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 0, 0), 16).unwrap()],
            },
            WireGuardPeer {
                public_key: peer_b,
                allowed_ips: vec![Ipv4Cidr::new(Ipv4Addr::new(10, 20, 5, 0), 24).unwrap()],
            },
        ],
        [0x44u8; 32],
    );
    // Longest-prefix match selects peer_b (/24) over peer_a (/16)
    assert_eq!(wg.route_outbound(Ipv4Addr::new(10, 20, 5, 9)), Some(peer_b));
    assert!(wg.verify_inbound_source(&peer_b, Ipv4Addr::new(10, 20, 5, 9)));
    assert!(!wg.verify_inbound_source(&peer_a, Ipv4Addr::new(10, 20, 5, 9)));
    let cookie = wg.issue_stateless_cookie(Ipv4Addr::new(198, 51, 100, 7), 50);
    assert!(
        wg.verify_stateless_cookie(Ipv4Addr::new(198, 51, 100, 7), &cookie, 50)
            .is_ok()
    );

    let ipsec_natt = calculate_tunnel_mtu(1500, TunnelEncapsulation::IpsecEspTunnelNatT).unwrap();
    assert_eq!(ipsec_natt.inner_mtu, 1422);
    assert_eq!(ipsec_natt.tcp_mss, 1382);
    let wg_mtu = calculate_tunnel_mtu(1500, TunnelEncapsulation::WireGuardIpv4).unwrap();
    assert_eq!(wg_mtu.inner_mtu, 1440);

    let pop_ip = Ipv4Addr::new(162, 159, 192, 1);
    let warp = WarpEncapsulationPolicy::try_new(
        pop_ip,
        true,
        vec![Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap()],
        vec![],
    )
    .unwrap();
    // Edge PoP endpoint must always bypass tunnel to avoid routing loop!
    assert_eq!(warp.decide(pop_ip), TunnelRouteDecision::BypassDirect);
    assert_eq!(
        warp.decide(Ipv4Addr::new(192, 168, 1, 10)),
        TunnelRouteDecision::BypassDirect
    );
    assert_eq!(
        warp.decide(Ipv4Addr::new(93, 184, 216, 34)),
        TunnelRouteDecision::EncapsulateInTunnel
    );
}

#[test]
fn warp_policy_try_new_rejects_cidr_overflow_before_bucket_allocation() {
    use level_20_network_edge::tls_pqc_tunnels::{
        MAX_SPLIT_CIDRS, TlsTunnelError, WarpEncapsulationPolicy,
    };

    let pop_ip = Ipv4Addr::new(162, 159, 192, 1);
    let sample_cidr = Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap();

    // Exact ceiling is accepted
    let at_limit =
        WarpEncapsulationPolicy::try_new(pop_ip, true, vec![sample_cidr; MAX_SPLIT_CIDRS], vec![])
            .expect("exact MAX_SPLIT_CIDRS must be accepted");
    assert_eq!(at_limit.max_split_cidrs(), MAX_SPLIT_CIDRS);

    // Exclusions overflow rejected fail-closed
    let over_exclusions = WarpEncapsulationPolicy::try_new(
        pop_ip,
        true,
        vec![sample_cidr; MAX_SPLIT_CIDRS + 1],
        vec![],
    );
    assert_eq!(
        over_exclusions.unwrap_err(),
        TlsTunnelError::TooManySplitCidrs {
            actual: MAX_SPLIT_CIDRS + 1,
            max: MAX_SPLIT_CIDRS,
        }
    );

    // Inclusions overflow rejected fail-closed
    let over_inclusions = WarpEncapsulationPolicy::try_new(
        pop_ip,
        false,
        vec![],
        vec![sample_cidr; MAX_SPLIT_CIDRS + 1],
    );
    assert_eq!(
        over_inclusions.unwrap_err(),
        TlsTunnelError::TooManySplitCidrs {
            actual: MAX_SPLIT_CIDRS + 1,
            max: MAX_SPLIT_CIDRS,
        }
    );

    // Combined exclusions + inclusions exceeding MAX_SPLIT_CIDRS rejected before bucket allocation
    let half = MAX_SPLIT_CIDRS / 2 + 1;
    let over_combined = WarpEncapsulationPolicy::try_new(
        pop_ip,
        true,
        vec![sample_cidr; half],
        vec![sample_cidr; half],
    );
    assert_eq!(
        over_combined.unwrap_err(),
        TlsTunnelError::TooManySplitCidrs {
            actual: half * 2,
            max: MAX_SPLIT_CIDRS,
        }
    );
}
