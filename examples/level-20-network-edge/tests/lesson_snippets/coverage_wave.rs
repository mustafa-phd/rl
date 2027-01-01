use super::*;

#[test]
fn l201_l202_l204_ip_routing_and_proxy_snippets_verify_exact_outputs() {
    let (in_doc, doc_out) = l201_ipv4_doc_net::run();
    assert!(in_doc);
    assert_eq!(doc_out, "host=198.51.100.42 doc_net=true");

    let (spoof_rejected, spoof_out) = l201_neighbor_cache_spoof::run();
    assert!(spoof_rejected);
    assert_eq!(spoof_out, "gateway_spoof_rejected=true");

    let (first_port, second_port, nat_out) = l201_eim_nat_binding::run();
    assert_eq!((first_port, second_port), (40_000, 40_000));
    assert_eq!(nat_out, "first=40000 second=40000 stable=true");

    let (has_loop, bgp_out) = l202_bgp_as_path_loop::run();
    assert!(has_loop);
    assert_eq!(bgp_out, "as_path_loop=true");

    let (parsed, cl_out) = l204_content_length_plus_reject::run();
    assert_eq!(parsed, None);
    assert_eq!(cl_out, "raw=\"+42\" parsed=None");

    let (ejected, eject_out) = l204_outlier_ejection::run();
    assert!(ejected);
    assert_eq!(eject_out, "outlier_ejected=true");

    l204_h2_rapid_reset_window::run();
    assert!(!l204_h2_rapid_reset_window::exceeds_rapid_reset_budget(
        3, 10
    ));
    assert!(!l204_h2_rapid_reset_window::exceeds_rapid_reset_budget(
        10, 10
    ));
    assert!(l204_h2_rapid_reset_window::exceeds_rapid_reset_budget(
        11, 10
    ));
}

#[test]
fn l205_tls_downgrade_alpn_and_pqc_client_hello_snippets_verify_invariants() {
    let (forged_blocked, clean_blocked, gate_out) = l205_tls_downgrade_gate::run();
    assert!(forged_blocked);
    assert!(!clean_blocked);
    assert_eq!(gate_out, "forged_blocked=true clean_blocked=false");
    let (blocked_12, blocked_11, tls13_witness, out) = l205_tls_downgrade_sentinel::run();
    assert!(blocked_12);
    assert!(blocked_11);
    assert_eq!(
        tls13_witness,
        Some(l205_tls_downgrade_sentinel::handshake::TlsVersion::Tls13)
    );
    assert_eq!(
        out,
        "blocked_12=true blocked_11=true tls13_witness=Some(Tls13)"
    );
    let clean_random = [0x11u8; 32];
    let verified = l205_tls_downgrade_sentinel::handshake::verify_downgrade(
        l205_tls_downgrade_sentinel::handshake::TlsVersion::Tls12,
        &clean_random,
    )
    .expect("clean TLS 1.2 handshake passes");
    assert_eq!(
        verified.version(),
        l205_tls_downgrade_sentinel::handshake::TlsVersion::Tls12
    );

    let (negotiated_tls, tls_out) = l205_tls_version_allowlist::run();
    assert_eq!(negotiated_tls, Some(0x0304));
    assert_eq!(tls_out, "negotiated_tls=0x0304");

    let (alpn, alpn_out) = l205_alpn_negotiation::run();
    assert_eq!(alpn, Some("h2"));
    assert_eq!(alpn_out, "alpn=Some(\"h2\")");

    let (hello_bytes, splits, mtu_out) = l205_mlkem768_client_hello_mtu::run();
    assert_eq!(hello_bytes, 1_536);
    assert!(splits);
    assert_eq!(mtu_out, "client_hello_bytes=1536 splits=true");
}

#[test]
fn l206_l207_l208_firewall_rpc_and_cloud_edge_snippets_verify_exact_outputs() {
    let (matched, ct_out) = l206_conntrack_reply_match::run();
    assert!(matched);
    assert_eq!(ct_out, "conntrack_reply_match=true");

    l206_egress_demo_policy::run();
    assert_eq!(
        l206_egress_demo_policy::evaluate_egress_demo(
            443,
            l206_egress_demo_policy::ConntrackPresence::Untracked,
            l206_egress_demo_policy::TcpHandshakeFlags::BareSyn
        ),
        l206_egress_demo_policy::FirewallAction::Allow
    );
    assert_eq!(
        l206_egress_demo_policy::evaluate_egress_demo(
            443,
            l206_egress_demo_policy::ConntrackPresence::Untracked,
            l206_egress_demo_policy::TcpHandshakeFlags::SynAck
        ),
        l206_egress_demo_policy::FirewallAction::Deny
    );
    assert_eq!(
        l206_egress_demo_policy::evaluate_egress_demo(
            22,
            l206_egress_demo_policy::ConntrackPresence::Untracked,
            l206_egress_demo_policy::TcpHandshakeFlags::BareSyn
        ),
        l206_egress_demo_policy::FirewallAction::Deny
    );

    let (encoded, varint_out) = l207_varint_300_encode::run();
    assert_eq!(encoded, [0xAC, 0x02]);
    assert_eq!(varint_out, "encoded=[0xAC, 0x02]");

    let (tag, tag_out) = l207_protobuf_field_tag::run();
    assert_eq!(tag, 0x12);
    assert_eq!(tag_out, "tag_hex=0x12 field=2 wire=2");

    let (duplicate, dup_out) = l208_idempotent_duplicate_skip::run();
    assert!(duplicate);
    assert_eq!(dup_out, "id=msg-101 skip_duplicate=true");

    let (delay, delay_out) = l208_backoff_jitter::run();
    assert_eq!(delay, 237);
    assert_eq!(delay_out, "delay_ms=237");

    let (count, s3_out) = l208_s3_prefix_filter::run();
    assert_eq!(count, 2);
    assert_eq!(s3_out, "logs_prefix_count=2");
}
