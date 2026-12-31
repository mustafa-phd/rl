use super::*;
use crate::routing_dns_edge::RpkiStatus;
use crate::tls_pqc_tunnels::TLS12_SENTINEL;

fn valid_routes() -> Vec<BgpCandidate> {
    vec![
        BgpCandidate {
            local_pref: 300,
            as_path: vec![64_500],
            med: 10,
            rpki: RpkiStatus::Invalid,
            next_hop_id: 1,
        },
        BgpCandidate {
            local_pref: 150,
            as_path: vec![64_501],
            med: 20,
            rpki: RpkiStatus::Valid,
            next_hop_id: 2,
        },
    ]
}

fn valid_backends() -> [BackendLoad; 2] {
    [
        BackendLoad {
            id: 10,
            healthy: true,
            inflight: 25,
        },
        BackendLoad {
            id: 20,
            healthy: true,
            inflight: 4,
        },
    ]
}

#[allow(clippy::too_many_arguments)]
fn sample_request<'a>(
    local_asn: Asn,
    routes: &'a [BgpCandidate],
    dns_packet: &'a [u8],
    icmp_pmtud: Option<&'a [u8]>,
    server_random: &'a [u8; 32],
    http_headers: &'a [(&'a str, &'a str)],
    backends: &'a [BackendLoad],
    blocked_suffixes: &'a [&'a str],
    s3_signer: &'a S3PresignSigner,
    s3_presigned: &'a S3PresignedRequest<'a>,
) -> EdgeIngressRequest<'a> {
    EdgeIngressRequest {
        local_asn,
        routes,
        dns_packet,
        dns_offset: 0,
        icmp_pmtud,
        default_mtu: 1500,
        udp_request_bytes: 400,
        udp_response_bytes: 1200,
        udp_max_mtu_payload: 1200,
        udp_max_factor: 3,
        peer_address_validated: false,
        negotiated_tls: TlsVersion::Tls13,
        server_random,
        tunnel_kind: TunnelKind::WireGuard,
        http_headers,
        backends,
        p2c_idx_a: 0,
        p2c_idx_b: 1,
        raw_http_target: "/api/v1/items",
        waf_max_bytes: 256,
        waf_block_threshold: 5,
        egress_port: 443,
        blocked_suffixes,
        xmlrpc_body: "<methodCall><methodName>ping</methodName></methodCall>",
        xmlrpc_max_bytes: 256,
        s3_signer,
        s3_presigned,
        s3_req_method: "GET",
        s3_req_bucket: "edge-assets",
        s3_req_key: "releases/v1.bin",
        s3_req_content_sha256: "UNSIGNED-PAYLOAD",
        now_secs: 1_500,
        age_secs: 45,
        max_age: 60,
        swr_secs: 120,
        is_private: false,
    }
}

#[test]
fn edge_ingress_combines_all_level_20_lessons() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    ast.assert_non_exhaustive("src/milestone.rs", &["EdgeGatewayError"])
        .expect("حارس #[non_exhaustive] على EdgeGatewayError");

    let local = Asn::new(65_100).expect("non-zero ASN");
    let routes = valid_routes();
    let dns_pkt = [3, b'c', b'd', b'n', 4, b'e', b'd', b'g', b'e', 0];
    let icmp_mtu = [3u8, 4, 0, 0, 0, 0, 0x05, 0x78]; // MTU 1400
    let server_random = [0x11u8; 32];
    let headers = [("Content-Length", "64")];
    let backends = valid_backends();
    let blocked = ["evil.example"];
    let s3_signer = S3PresignSigner::new([0xA5u8; 32]);
    let s3_presigned = s3_signer.sign(
        "GET",
        "edge-assets",
        "releases/v1.bin",
        "UNSIGNED-PAYLOAD",
        1_000,
        2_000,
    );

    let req = sample_request(
        local,
        &routes,
        &dns_pkt,
        Some(&icmp_mtu),
        &server_random,
        &headers,
        &backends,
        &blocked,
        &s3_signer,
        &s3_presigned,
    );
    let decision = evaluate_edge_ingress(&req).expect("valid full-pipeline edge ingress decision");
    assert_eq!(decision.hostname, "cdn.edge");
    assert_eq!(decision.selected_route_idx, 1);
    assert_eq!(decision.effective_mtu, 1400);
    assert_eq!(decision.tunnel_inner_mtu, 1340); // 1400 - 60 (WireGuard)
    assert_eq!(decision.http_framing, Http1Framing::ContentLength(64));
    assert_eq!(decision.selected_backend_id, 20);
    assert_eq!(decision.waf_score, 0);
    assert_eq!(decision.cache_action, CacheAction::ServeFresh);

    // None PMTUD preserves default_mtu and feeds it into tunnel MTU computation
    let mut no_pmtud_req = req;
    no_pmtud_req.icmp_pmtud = None;
    no_pmtud_req.tunnel_kind = TunnelKind::WarpMasque;
    no_pmtud_req.age_secs = 70;
    let no_pmtud = evaluate_edge_ingress(&no_pmtud_req).expect("None PMTUD must keep default_mtu");
    assert_eq!(no_pmtud.effective_mtu, 1500);
    assert_eq!(no_pmtud.tunnel_inner_mtu, 1416); // 1500 - 84 (WarpMasque)
    assert_eq!(no_pmtud.cache_action, CacheAction::ServeStaleAndRevalidate);

    // Larger ICMP MTU (1600) clamps down to default_mtu (1500)
    let icmp_larger = [3u8, 4, 0, 0, 0, 0, 0x06, 0x40];
    let mut clamped_req = req;
    clamped_req.icmp_pmtud = Some(&icmp_larger);
    clamped_req.is_private = true;
    let clamped =
        evaluate_edge_ingress(&clamped_req).expect("larger PMTUD must clamp to default_mtu");
    assert_eq!(clamped.effective_mtu, 1500);
    assert_eq!(clamped.tunnel_inner_mtu, 1440);
    assert_eq!(clamped.cache_action, CacheAction::BypassPrivate);

    // Non-zero dns_offset and 4-hop vs 5-hop DNS compression boundary
    let offset_pkt = [
        3, b'o', b'r', b'g', 0, 4, b'r', b'u', b's', b't', 0xC0, 0x00,
    ];
    let mut offset_req = req;
    offset_req.dns_packet = &offset_pkt;
    offset_req.dns_offset = 5;
    offset_req.icmp_pmtud = None;
    assert_eq!(
        evaluate_edge_ingress(&offset_req)
            .expect("non-zero dns_offset must be respected")
            .hostname,
        "rust.org"
    );

    let chain_pkt = [
        3, b'c', b'o', b'm', 0, 1, b'd', 0xC0, 0, 1, b'c', 0xC0, 5, 1, b'b', 0xC0, 9, 1, b'a',
        0xC0, 13, 1, b'x', 0xC0, 17,
    ];
    let mut four_hop_req = offset_req;
    four_hop_req.dns_packet = &chain_pkt;
    four_hop_req.dns_offset = 17;
    assert_eq!(
        evaluate_edge_ingress(&four_hop_req)
            .expect("4-hop chain must succeed with max_jumps = 4")
            .hostname,
        "a.b.c.d.com"
    );
    let mut five_hop_req = four_hop_req;
    five_hop_req.dns_offset = 21;
    assert_eq!(
        evaluate_edge_ingress(&five_hop_req),
        Err(EdgeGatewayError::Protocol(
            EdgeProtocolError::CompressionLoop
        ))
    );

    // Non-zero WAF anomaly score below block threshold (double-encoded traversal = 3 < 5)
    let mut below_threshold_waf = req;
    below_threshold_waf.raw_http_target = "/files/%252e%252e/etc/passwd";
    let waf_ok = evaluate_edge_ingress(&below_threshold_waf)
        .expect("below-threshold WAF anomaly score must be surfaced without blocking");
    assert_eq!(waf_ok.waf_score, 3);
}

#[test]
fn edge_ingress_fails_closed_at_routing_link_and_transport_stages() {
    let local = Asn::new(65_100).expect("non-zero ASN");
    let routes = valid_routes();
    let dns_pkt = [3, b'c', b'd', b'n', 4, b'e', b'd', b'g', b'e', 0];
    let server_random = [0x11u8; 32];
    let headers = [("Content-Length", "64")];
    let backends = valid_backends();
    let blocked = ["evil.example"];
    let s3_signer = S3PresignSigner::new([0xA5u8; 32]);
    let s3_presigned = s3_signer.sign(
        "GET",
        "edge-assets",
        "releases/v1.bin",
        "UNSIGNED-PAYLOAD",
        1_000,
        2_000,
    );
    let base = sample_request(
        local,
        &routes,
        &dns_pkt,
        None,
        &server_random,
        &headers,
        &backends,
        &blocked,
        &s3_signer,
        &s3_presigned,
    );

    // 20.2 DNS loop
    let loop_pkt = [0xC0, 0x00];
    let mut dns_loop = base;
    dns_loop.dns_packet = &loop_pkt;
    assert_eq!(
        evaluate_edge_ingress(&dns_loop),
        Err(EdgeGatewayError::Protocol(
            EdgeProtocolError::CompressionLoop
        ))
    );

    // 20.2 BGP invalid/looped routes take precedence over PMTUD
    let invalid_only = vec![
        BgpCandidate {
            local_pref: 300,
            as_path: vec![64_500],
            med: 10,
            rpki: RpkiStatus::Invalid,
            next_hop_id: 1,
        },
        BgpCandidate {
            local_pref: 200,
            as_path: vec![64_501, 65_100],
            med: 5,
            rpki: RpkiStatus::Valid,
            next_hop_id: 2,
        },
    ];
    let trunc_icmp = [3u8, 4, 0];
    let mut no_route = base;
    no_route.routes = &invalid_only;
    no_route.icmp_pmtud = Some(&trunc_icmp);
    assert_eq!(
        evaluate_edge_ingress(&no_route),
        Err(EdgeGatewayError::NoValidRoute)
    );

    // 20.1 PMTUD errors
    let mut link_trunc = base;
    link_trunc.icmp_pmtud = Some(&trunc_icmp);
    assert_eq!(
        evaluate_edge_ingress(&link_trunc),
        Err(EdgeGatewayError::Link(IpLinkError::TruncatedPacket))
    );

    let bad_mtu_icmp = [3u8, 4, 0, 0, 0, 0, 0x00, 0x30];
    let mut link_mtu = base;
    link_mtu.icmp_pmtud = Some(&bad_mtu_icmp);
    assert_eq!(
        evaluate_edge_ingress(&link_mtu),
        Err(EdgeGatewayError::Link(IpLinkError::InvalidMtu(48)))
    );

    // 20.3 UDP amplification & MTU exceeded
    let mut udp_amp = base;
    udp_amp.udp_request_bytes = 100;
    udp_amp.udp_response_bytes = 600;
    assert_eq!(
        evaluate_edge_ingress(&udp_amp),
        Err(EdgeGatewayError::Transport(
            TransportDrillError::AmplificationBlocked
        ))
    );

    let mut udp_mtu = base;
    udp_mtu.udp_response_bytes = 1400;
    udp_mtu.peer_address_validated = true;
    assert_eq!(
        evaluate_edge_ingress(&udp_mtu),
        Err(EdgeGatewayError::Transport(
            TransportDrillError::MtuExceeded
        ))
    );
}

#[test]
fn edge_ingress_fails_closed_at_tls_http_zerotrust_rpc_and_cloud_stages() {
    let local = Asn::new(65_100).expect("non-zero ASN");
    let routes = valid_routes();
    let dns_pkt = [3, b'c', b'd', b'n', 4, b'e', b'd', b'g', b'e', 0];
    let server_random = [0x11u8; 32];
    let headers = [("Content-Length", "64")];
    let backends = valid_backends();
    let blocked = ["evil.example"];
    let s3_signer = S3PresignSigner::new([0xA5u8; 32]);
    let s3_presigned = s3_signer.sign(
        "GET",
        "edge-assets",
        "releases/v1.bin",
        "UNSIGNED-PAYLOAD",
        1_000,
        2_000,
    );
    let base = sample_request(
        local,
        &routes,
        &dns_pkt,
        None,
        &server_random,
        &headers,
        &backends,
        &blocked,
        &s3_signer,
        &s3_presigned,
    );

    // 20.5 TLS 1.3 downgrade sentinel & tunnel MTU too small
    let mut downgrade_rnd = [0x42u8; 32];
    downgrade_rnd[24..32].copy_from_slice(&TLS12_SENTINEL);
    let mut tls_downgrade = base;
    tls_downgrade.negotiated_tls = TlsVersion::Tls12;
    tls_downgrade.server_random = &downgrade_rnd;
    assert_eq!(
        evaluate_edge_ingress(&tls_downgrade),
        Err(EdgeGatewayError::TlsTunnel(
            TlsTunnelDrillError::DowngradeDetected
        ))
    );

    let mut small_tunnel_mtu = base;
    small_tunnel_mtu.default_mtu = 100;
    small_tunnel_mtu.tunnel_kind = TunnelKind::WarpMasque;
    assert_eq!(
        evaluate_edge_ingress(&small_tunnel_mtu),
        Err(EdgeGatewayError::TlsTunnel(
            TlsTunnelDrillError::MtuTooSmall
        ))
    );

    // 20.4 HTTP/1.1 CL.TE smuggling & P2C no healthy backend
    let bad_headers = [("Content-Length", "10"), ("Transfer-Encoding", "chunked")];
    let mut http_smuggle = base;
    http_smuggle.http_headers = &bad_headers;
    assert_eq!(
        evaluate_edge_ingress(&http_smuggle),
        Err(EdgeGatewayError::Http(
            HttpEdgeDrillError::ConflictingFraming
        ))
    );

    let unhealthy = [BackendLoad {
        id: 1,
        healthy: false,
        inflight: 0,
    }];
    let mut no_backend = base;
    no_backend.backends = &unhealthy;
    assert_eq!(
        evaluate_edge_ingress(&no_backend),
        Err(EdgeGatewayError::Http(HttpEdgeDrillError::NoHealthyBackend))
    );

    // 20.6 Egress gateway denied (blocked suffix & non-443 port), WAF byte cap, malformed encoding, threshold block
    let blocked_all = ["cdn.edge"];
    let mut egress_denied = base;
    egress_denied.blocked_suffixes = &blocked_all;
    assert_eq!(
        evaluate_edge_ingress(&egress_denied),
        Err(EdgeGatewayError::EgressDenied)
    );

    let mut non_443_egress = base;
    non_443_egress.egress_port = 80;
    assert_eq!(
        evaluate_edge_ingress(&non_443_egress),
        Err(EdgeGatewayError::EgressDenied)
    );

    let mut waf_too_large = base;
    waf_too_large.waf_max_bytes = 4;
    assert_eq!(
        evaluate_edge_ingress(&waf_too_large),
        Err(EdgeGatewayError::ZeroTrust(
            ZeroTrustDrillError::PayloadTooLarge
        ))
    );

    let mut waf_malformed = base;
    waf_malformed.raw_http_target = "/img%00.png";
    assert_eq!(
        evaluate_edge_ingress(&waf_malformed),
        Err(EdgeGatewayError::ZeroTrust(
            ZeroTrustDrillError::MalformedEncoding
        ))
    );

    let mut waf_blocked = base;
    waf_blocked.raw_http_target = "/files/../etc/passwd";
    assert_eq!(
        evaluate_edge_ingress(&waf_blocked),
        Err(EdgeGatewayError::WafBlocked(5))
    );

    // 20.7 XML-RPC byte cap & XXE guard
    let mut rpc_too_large = base;
    rpc_too_large.xmlrpc_max_bytes = 8;
    assert_eq!(
        evaluate_edge_ingress(&rpc_too_large),
        Err(EdgeGatewayError::Rpc(RpcMqttDrillError::PayloadTooLarge))
    );

    let mut rpc_xxe = base;
    rpc_xxe.xmlrpc_body = "<!DOCTYPE foo><methodCall/>";
    assert_eq!(
        evaluate_edge_ingress(&rpc_xxe),
        Err(EdgeGatewayError::Rpc(RpcMqttDrillError::XxeForbidden))
    );

    // 20.8 S3 presigned URL forged signature, expired, & scope mismatch
    assert_s3_presigned_stage_failures(base);
}

fn assert_s3_presigned_stage_failures(base: EdgeIngressRequest<'_>) {
    let wrong_signer = S3PresignSigner::new([0x5Au8; 32]);
    let mut s3_forged = base;
    s3_forged.s3_signer = &wrong_signer;
    assert_eq!(
        evaluate_edge_ingress(&s3_forged),
        Err(EdgeGatewayError::Cloud(CloudDrillError::InvalidSignature))
    );

    let mut s3_expired = base;
    s3_expired.now_secs = 2_000;
    assert_eq!(
        evaluate_edge_ingress(&s3_expired),
        Err(EdgeGatewayError::Cloud(CloudDrillError::PresignedExpired))
    );

    let mut s3_mismatch = base;
    s3_mismatch.s3_req_bucket = "other-bucket";
    assert_eq!(
        evaluate_edge_ingress(&s3_mismatch),
        Err(EdgeGatewayError::Cloud(CloudDrillError::ScopeMismatch))
    );
}
