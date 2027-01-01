use super::*;

#[test]
fn l20_companion_crate_parity_and_expanded_network_snippets() {
    l201_effective_v6_path_mtu::run();
    assert_eq!(
        l201_effective_v6_path_mtu::effective_v6_path_mtu(&[1_500, 1_280]),
        Some(1_280)
    );
    assert_eq!(
        l201_effective_v6_path_mtu::effective_v6_path_mtu(&[1_500, 1_200]),
        None
    );

    l201_lease_needs_renewal::run();
    assert!(!l201_lease_needs_renewal::lease_needs_renewal(1_799, 3_600));
    assert!(l201_lease_needs_renewal::lease_needs_renewal(1_800, 3_600));

    l201_count_active_sessions::run();
    assert_eq!(
        l201_count_active_sessions::count_active_sessions(&[120, 45, 300, 60], 60),
        2
    );

    l201_clamp_path_mtu::run();
    assert_eq!(l201_clamp_path_mtu::clamp_path_mtu(false, &[68]), Some(68));
    assert_eq!(l201_clamp_path_mtu::clamp_path_mtu(false, &[67]), None);

    l202_pick_pop::run();
    assert_eq!(l202_pick_pop::pick_pop(42, &["fra", "ruh", "iad"]), "fra");

    l202_has_poisoning_header::run();
    assert!(l202_has_poisoning_header::has_poisoning_header(&[(
        "X-Forwarded-Host",
        "evil.test"
    )]));
    assert!(!l202_has_poisoning_header::has_poisoning_header(&[(
        "Host",
        "example.com"
    )]));

    l202_resolve_cname_ttl::run();
    assert_eq!(
        l202_resolve_cname_ttl::resolve_cname_ttl(&[300, 60], 120, 3),
        Some(60)
    );
    assert_eq!(
        l202_resolve_cname_ttl::resolve_cname_ttl(&[10, 20, 30, 40], 50, 3),
        None
    );

    assert_eq!(l203_rwnd_send_budget::run(), 5_840);
    l203_is_in_time_wait::run();
    assert!(l203_is_in_time_wait::is_in_time_wait(100, 159, 30));
    assert!(!l203_is_in_time_wait::is_in_time_wait(100, 160, 30));
    assert!(l203_is_in_time_wait::verify_syn_cookie(
        0x4A2B_1000,
        0x4A2B_1001
    ));
    assert!(!l203_is_in_time_wait::verify_syn_cookie(
        0x4A2B_1000,
        0x4A2B_9999
    ));
    assert!(l203_is_in_time_wait::verify_syn_cookie(u32::MAX, 0));
    assert!(!l203_is_in_time_wait::verify_syn_cookie(u32::MAX, 1));

    assert_eq!(l204_ready_h3_streams::run(), 1);
    assert_eq!(l204_can_strip_header::run(), (false, true));
    assert_eq!(l204_accepts_new_traffic::run(), (true, false, false));

    assert_eq!(l205_handshake_round_trips::run(), (Some(1), Some(2), None));
    assert_eq!(
        l205_select_openvpn_transport::run(),
        ("udp", "tcp-fallback", "blocked")
    );

    assert_eq!(l207_xml_depth_within::run(), (true, false));
    assert_eq!(l207_mqtt_packets_per_publish::run(), (1, 2, 4));
    assert_eq!(l207_remaining_deadline::run(), (Some(800), None));

    assert!(l208_backpressure_triggered::run());
    assert_eq!(l208_replay_or_run::run(), ("cached:ok", "execute"));
    assert_eq!(l208_count_steps_to_rollback::run(), (2, 0));

    // Behavioral parity with companion crate `level_20_network_edge`.
    let cidr = Ipv4Cidr::new(Ipv4Addr::new(192, 0, 2, 0), 24).expect("valid /24");
    assert!(cidr.contains(Ipv4Addr::new(192, 0, 2, 42)));
    assert!(!cidr.contains(Ipv4Addr::new(198, 51, 100, 1)));
    assert_eq!(
        l201_ipv4_prefix_count::ipv4_prefix_address_count(cidr.prefix_len()),
        Some(256)
    );

    let crate_listener = CrateTcpConn::listen(5_000, 65_535);
    let (_crate_syn, crate_syn_ack) = crate_listener.on_syn(1_000);
    let (_core_syn, core_syn_ack) =
        l203_tcp_handshake_core::tcp_handshake::TcpListen::new(5_000).on_syn(1_000);
    assert_eq!(crate_syn_ack, core_syn_ack);
    let snippet_listener = l203_tcp_fsm::tcp_fsm::TcpConnection::listen(5_000, 65_535);
    let (_snippet_syn, snippet_syn_ack) = snippet_listener.on_syn(1_000);
    assert_eq!(crate_syn_ack, snippet_syn_ack);
}
