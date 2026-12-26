use super::*;

#[test]
fn ipv6_extension_headers_enforce_blocked_ports_and_allow_safe_ports() {
    let ext8 = [0u8; 8]; // hdr_ext_len = 0 => (0 + 1) * 8 = 8 بايت
    let mut ext16 = [0u8; 16];
    ext16[1] = 1; // hdr_ext_len = 1 => (1 + 1) * 8 = 16 بايت

    for ext_type in [IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_DSTOPTS] {
        let (drop_tcp, len_dt) = build_ipv6_with_exts(&[(ext_type, &ext8)], IPPROTO_TCP, 45000, 23);
        let (drop_udp, len_du) =
            build_ipv6_with_exts(&[(ext_type, &ext16)], IPPROTO_UDP, 45000, 2323);
        let (pass_https, len_ph) =
            build_ipv6_with_exts(&[(ext_type, &ext8)], IPPROTO_TCP, 45000, 443);

        assert_eq!(xdp_filter_packet(&drop_tcp[..len_dt]), XdpAction::Drop);
        assert_eq!(xdp_filter_packet(&drop_udp[..len_du]), XdpAction::Drop);
        assert_eq!(xdp_filter_packet(&pass_https[..len_ph]), XdpAction::Pass);

        let parsed = parse_xdp_packet(&pass_https[..len_ph]).unwrap().unwrap();
        assert_eq!(parsed.l4_ports, Some((45000, 443)));
        assert!(matches!(
            parsed.l3,
            L3Info::Ipv6 {
                next_header: IPPROTO_TCP,
                ..
            }
        ));
    }

    // سلسلة من 4 ترويسات امتداد (السقف MAX_IPV6_EXT_HEADERS = 4) مع شظية أولية صالحة (حمولة بعد Fragment = 8 + 24 = 32 بايت، مضاعف لـ 8)
    let frag_initial = [0u8, 0, 0x00, 0x01, 0, 0, 0, 1]; // frag_offset = 0, M = 1 (شظية أولية)
    let chain4 = [
        (IPPROTO_HOPOPTS, &ext8[..]),
        (IPPROTO_ROUTING, &ext8[..]),
        (IPPROTO_FRAGMENT, &frag_initial[..]),
        (IPPROTO_DSTOPTS, &ext8[..]),
    ];
    let (mut drop_chain4, len_dc4) = build_ipv6_with_exts(&chain4, IPPROTO_TCP, 50000, 23);
    let (mut pass_chain4, len_pc4) = build_ipv6_with_exts(&chain4, IPPROTO_TCP, 50000, 443);
    let aligned_payload = ((len_dc4 + 4) - (ETH_HLEN + IPV6_HLEN)) as u16;
    drop_chain4[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&aligned_payload.to_be_bytes());
    pass_chain4[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&aligned_payload.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&drop_chain4[..len_dc4 + 4]),
        XdpAction::Drop
    );
    assert_eq!(
        xdp_filter_packet(&pass_chain4[..len_pc4 + 4]),
        XdpAction::Pass
    );
}

#[test]
fn ipv6_extension_walker_fails_closed_on_fragments_opaque_truncated_and_excess_chains() {
    let ext8 = [0u8; 8];

    // 1) شظية IPv6 غير أولية (frag_offset = 1 => 0x0008، وأخرى مع M=1 => 0x0009) تُسقَط Fail-Closed
    let frag_non_initial = [0u8, 0, 0x00, 0x08, 0, 0, 0, 1];
    let (pkt_frag, len_frag) = build_ipv6_with_exts(
        &[(IPPROTO_FRAGMENT, &frag_non_initial)],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(
        parse_xdp_packet(&pkt_frag[..len_frag]),
        Err(ParseError::FragmentedIpv6)
    );
    assert_eq!(xdp_filter_packet(&pkt_frag[..len_frag]), XdpAction::Drop);

    let frag_high = [0u8, 0, 0x01, 0x01, 0, 0, 0, 2];
    let (pkt_frag_hi, len_frag_hi) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_high)], IPPROTO_UDP, 50000, 443);
    assert_eq!(
        parse_xdp_packet(&pkt_frag_hi[..len_frag_hi]),
        Err(ParseError::FragmentedIpv6)
    );
    assert_eq!(
        xdp_filter_packet(&pkt_frag_hi[..len_frag_hi]),
        XdpAction::Drop
    );

    // 2) ترويسات ESP (50) و AH (51) المعتمة تُسقَط Fail-Closed مباشرة أو خلف ترويسة واحدة أو خلف 4 ترويسات امتداد
    let chain4_exts = [
        (IPPROTO_HOPOPTS, &ext8[..]),
        (IPPROTO_ROUTING, &ext8[..]),
        (IPPROTO_DSTOPTS, &ext8[..]),
        (IPPROTO_ROUTING, &ext8[..]),
    ];
    for opaque in [IPPROTO_ESP, IPPROTO_AH] {
        let (direct_opaque, len_do) = build_ipv6_frame(&[], opaque, [0; 16], [0; 16], 50000, 443);
        assert_eq!(
            parse_xdp_packet(&direct_opaque[..len_do]),
            Err(ParseError::OpaqueIpv6Ext)
        );
        assert_eq!(xdp_filter_packet(&direct_opaque[..len_do]), XdpAction::Drop);

        let (chained_opaque, len_co) =
            build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], opaque, 50000, 443);
        assert_eq!(
            parse_xdp_packet(&chained_opaque[..len_co]),
            Err(ParseError::OpaqueIpv6Ext)
        );
        assert_eq!(
            xdp_filter_packet(&chained_opaque[..len_co]),
            XdpAction::Drop
        );

        let (chain4_opaque, len_c4o) = build_ipv6_with_exts(&chain4_exts, opaque, 50000, 443);
        assert_eq!(
            parse_xdp_packet(&chain4_opaque[..len_c4o]),
            Err(ParseError::OpaqueIpv6Ext)
        );
        assert_eq!(
            xdp_filter_packet(&chain4_opaque[..len_c4o]),
            XdpAction::Drop
        );
    }

    // 3) سلسلة تتجاوز MAX_IPV6_EXT_HEADERS (5 ترويسات امتداد، بما فيها 5th IPPROTO_FRAGMENT) تُسقَط Fail-Closed
    let chain5 = [
        (IPPROTO_HOPOPTS, &ext8[..]),
        (IPPROTO_ROUTING, &ext8[..]),
        (IPPROTO_DSTOPTS, &ext8[..]),
        (IPPROTO_ROUTING, &ext8[..]),
        (IPPROTO_DSTOPTS, &ext8[..]),
    ];
    let (pkt_chain5, len_c5) = build_ipv6_with_exts(&chain5, IPPROTO_TCP, 50000, 443);
    assert_eq!(
        parse_xdp_packet(&pkt_chain5[..len_c5]),
        Err(ParseError::TooManyIpv6ExtHeaders)
    );
    assert_eq!(xdp_filter_packet(&pkt_chain5[..len_c5]), XdpAction::Drop);

    let frag_initial_5th = [0u8, 0, 0x00, 0x01, 0, 0, 0, 1];
    let chain5_frag = [
        (IPPROTO_HOPOPTS, &ext8[..]),
        (IPPROTO_ROUTING, &ext8[..]),
        (IPPROTO_DSTOPTS, &ext8[..]),
        (IPPROTO_ROUTING, &ext8[..]),
        (IPPROTO_FRAGMENT, &frag_initial_5th[..]),
    ];
    let (pkt_chain5_frag, len_c5f) = build_ipv6_with_exts(&chain5_frag, IPPROTO_TCP, 50000, 443);
    assert_eq!(
        parse_xdp_packet(&pkt_chain5_frag[..len_c5f]),
        Err(ParseError::TooManyIpv6ExtHeaders)
    );
    assert_eq!(
        xdp_filter_packet(&pkt_chain5_frag[..len_c5f]),
        XdpAction::Drop
    );

    // 4) ترويسة امتداد IPv6 مبتورة (سواء البادئة أو الجسم أو ترويسة Fragment أقصر من 8 بايت)
    let (mut pkt_ext, _) =
        build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], IPPROTO_TCP, 50000, 443);
    pkt_ext[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&pkt_ext[..ETH_HLEN + IPV6_HLEN + 1]),
        Err(ParseError::TruncatedIpv6Ext)
    );
    pkt_ext[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&7u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&pkt_ext[..ETH_HLEN + IPV6_HLEN + 7]),
        Err(ParseError::TruncatedIpv6Ext)
    );
    assert_eq!(
        xdp_filter_packet(&pkt_ext[..ETH_HLEN + IPV6_HLEN + 7]),
        XdpAction::Drop
    );

    let frag_initial = [0u8, 0, 0x00, 0x00, 0, 0, 0, 1];
    let (mut pkt_trunc_frag, _) = build_ipv6_with_exts(
        &[(IPPROTO_FRAGMENT, &frag_initial)],
        IPPROTO_TCP,
        50000,
        443,
    );
    pkt_trunc_frag[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&4u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&pkt_trunc_frag[..ETH_HLEN + IPV6_HLEN + 4]),
        Err(ParseError::TruncatedIpv6Ext)
    );
    assert_eq!(
        xdp_filter_packet(&pkt_trunc_frag[..ETH_HLEN + IPV6_HLEN + 4]),
        XdpAction::Drop
    );
}

#[test]
fn ipv4_fails_closed_on_opaque_esp_and_ah_ipsec() {
    for opaque in [IPPROTO_ESP, IPPROTO_AH] {
        let (direct, len_d) = build_ipv4_frame(&[], 5, opaque, 50000, 443);
        assert_eq!(
            parse_xdp_packet(&direct[..len_d]),
            Err(ParseError::OpaqueIpsec)
        );
        assert_eq!(xdp_filter_packet(&direct[..len_d]), XdpAction::Drop);

        let (with_opts, len_o) = build_ipv4_frame(&[], 6, opaque, 50000, 443);
        assert_eq!(
            parse_xdp_packet(&with_opts[..len_o]),
            Err(ParseError::OpaqueIpsec)
        );
        assert_eq!(xdp_filter_packet(&with_opts[..len_o]), XdpAction::Drop);

        let (vlan_tagged, len_v) = build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, opaque, 50000, 443);
        assert_eq!(
            parse_xdp_packet(&vlan_tagged[..len_v]),
            Err(ParseError::OpaqueIpsec)
        );
        assert_eq!(xdp_filter_packet(&vlan_tagged[..len_v]), XdpAction::Drop);
    }
}

#[test]
fn drops_ethernet_padded_zero_payload_and_invalid_l3_lengths() {
    // 1) إطار Ethernet محشو إلى 60 بايت يحمل IPv4 مع total_length = 20 (صفر بايت حمولة L4)
    for proto in [IPPROTO_TCP, IPPROTO_UDP] {
        let mut padded_v4 = [0u8; 60];
        padded_v4[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        padded_v4[14] = 0x45;
        padded_v4[16..18].copy_from_slice(&(IPV4_MIN_HLEN as u16).to_be_bytes());
        padded_v4[23] = proto;
        // حتى لو وُضع منفذ مسموح (443) في منطقة حشو Ethernet خارج total_length
        padded_v4[36..38].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(parse_xdp_packet(&padded_v4), Err(ParseError::TruncatedL4));
        assert_eq!(xdp_filter_packet(&padded_v4), XdpAction::Drop);
    }

    // 2) IPv4 مع total_length < ipv4_hlen (مشوّه) أو offset + total_length > pkt.len() (مبتور)
    let (mut bad_tot_len, len) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
    bad_tot_len[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&19u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&bad_tot_len[..len]),
        Err(ParseError::MalformedIpv4)
    );
    assert_eq!(xdp_filter_packet(&bad_tot_len[..len]), XdpAction::Drop);

    let (mut oversized_v4, len_ov) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
    oversized_v4[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&100u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&oversized_v4[..len_ov]),
        Err(ParseError::TruncatedIpv4)
    );
    assert_eq!(xdp_filter_packet(&oversized_v4[..len_ov]), XdpAction::Drop);

    // 3) إطار IPv6 محشو بحشو Ethernet مع payload_length = 0 (صفر بايت حمولة L4)
    for proto in [IPPROTO_TCP, IPPROTO_UDP] {
        let mut padded_v6 = [0u8; 74];
        padded_v6[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        padded_v6[14] = 6 << 4;
        padded_v6[18..20].copy_from_slice(&0u16.to_be_bytes());
        padded_v6[20] = proto;
        padded_v6[56..58].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(parse_xdp_packet(&padded_v6), Err(ParseError::TruncatedL4));
        assert_eq!(xdp_filter_packet(&padded_v6), XdpAction::Drop);
    }

    // 4) IPv6 مع payload_length يتجاوز طول الإطار، وامتداد/L4 يتجاوز حدود payload_length رغم وجود حشو
    let (mut oversized_v6, len_ov6) =
        build_ipv6_frame(&[], IPPROTO_TCP, [0; 16], [0; 16], 50000, 443);
    oversized_v6[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&200u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&oversized_v6[..len_ov6]),
        Err(ParseError::TruncatedIpv6)
    );
    assert_eq!(xdp_filter_packet(&oversized_v6[..len_ov6]), XdpAction::Drop);

    let ext8 = [0u8; 8];
    let (mut padded_ext_overflow, _) =
        build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], IPPROTO_TCP, 50000, 443);
    // الإطار الفعلي 80 بايت (حشو Ethernet)، لكن payload_length = 8 فقط فلا مكان لترويسة TCP
    padded_ext_overflow[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&8u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&padded_ext_overflow[..80]),
        Err(ParseError::TruncatedL4)
    );
    assert_eq!(
        xdp_filter_packet(&padded_ext_overflow[..80]),
        XdpAction::Drop
    );
}

#[test]
fn fails_closed_on_unrecognized_rfc7045_extensions_and_tunnels() {
    let ext8 = [0u8; 8];

    // 1) ترويسات امتداد RFC 7045 غير المعروفة (135 Mobility، 139 HIP، 140 Shim6) تُسقَط Fail-Closed
    for unknown_ext in [135u8, 139, 140] {
        let (direct, len_d) = build_ipv6_frame(&[], unknown_ext, [0; 16], [0; 16], 50000, 443);
        assert_eq!(
            parse_xdp_packet(&direct[..len_d]),
            Err(ParseError::UnsupportedProtocol)
        );
        assert_eq!(xdp_filter_packet(&direct[..len_d]), XdpAction::Drop);

        let (chained, len_c) =
            build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], unknown_ext, 50000, 443);
        assert_eq!(
            parse_xdp_packet(&chained[..len_c]),
            Err(ParseError::UnsupportedProtocol)
        );
        assert_eq!(xdp_filter_packet(&chained[..len_c]), XdpAction::Drop);
    }

    // 2) بروتوكولات الأنفاق (4 IP-in-IP، 41 IPv6-in-IPv4، 47 GRE) فوق IPv4 و IPv6 تُسقَط Fail-Closed
    for tunnel_proto in [4u8, 41, 47] {
        let (v4_tun, len_v4) = build_ipv4_frame(&[], 5, tunnel_proto, 50000, 443);
        assert_eq!(
            parse_xdp_packet(&v4_tun[..len_v4]),
            Err(ParseError::UnsupportedProtocol)
        );
        assert_eq!(xdp_filter_packet(&v4_tun[..len_v4]), XdpAction::Drop);

        let (v4_vlan_tun, len_v4v) =
            build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, tunnel_proto, 50000, 443);
        assert_eq!(
            parse_xdp_packet(&v4_vlan_tun[..len_v4v]),
            Err(ParseError::UnsupportedProtocol)
        );
        assert_eq!(xdp_filter_packet(&v4_vlan_tun[..len_v4v]), XdpAction::Drop);

        let (v6_tun, len_v6) = build_ipv6_frame(&[], tunnel_proto, [0; 16], [0; 16], 50000, 443);
        assert_eq!(
            parse_xdp_packet(&v6_tun[..len_v6]),
            Err(ParseError::UnsupportedProtocol)
        );
        assert_eq!(xdp_filter_packet(&v6_tun[..len_v6]), XdpAction::Drop);

        let (v6_ext_tun, len_v6e) =
            build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], tunnel_proto, 50000, 443);
        assert_eq!(
            parse_xdp_packet(&v6_ext_tun[..len_v6e]),
            Err(ParseError::UnsupportedProtocol)
        );
        assert_eq!(xdp_filter_packet(&v6_ext_tun[..len_v6e]), XdpAction::Drop);
    }

    // 3) عدم تطابق العائلة (ICMPv6 فوق IPv4 أو ICMPv4 فوق IPv6) يُسقَط Fail-Closed
    let (icmpv6_over_v4, len_c4) = build_ipv4_frame(&[], 5, IPPROTO_ICMPV6, 0, 443);
    assert_eq!(
        parse_xdp_packet(&icmpv6_over_v4[..len_c4]),
        Err(ParseError::UnsupportedProtocol)
    );
    assert_eq!(
        xdp_filter_packet(&icmpv6_over_v4[..len_c4]),
        XdpAction::Drop
    );

    let (icmpv4_over_v6, len_c6) = build_ipv6_frame(&[], IPPROTO_ICMP, [0; 16], [0; 16], 0, 443);
    assert_eq!(
        parse_xdp_packet(&icmpv4_over_v6[..len_c6]),
        Err(ParseError::UnsupportedProtocol)
    );
    assert_eq!(
        xdp_filter_packet(&icmpv4_over_v6[..len_c6]),
        XdpAction::Drop
    );
}

#[test]
fn peels_legacy_0x9100_qinq_and_drops_triple_tag_overflow() {
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    let single_legacy = [(ETH_P_QINQ1, 10)];
    let (v4_drop, len_v4d) = build_ipv4_frame(&single_legacy, 5, IPPROTO_TCP, 50000, 23);
    let (v4_pass, len_v4p) = build_ipv4_frame(&single_legacy, 5, IPPROTO_TCP, 50000, 443);
    assert_eq!(xdp_filter_packet(&v4_drop[..len_v4d]), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&v4_pass[..len_v4p]), XdpAction::Pass);
    assert_eq!(
        parse_xdp_packet(&v4_pass[..len_v4p])
            .unwrap()
            .unwrap()
            .vlan_depth,
        1
    );

    let double_legacy = [(ETH_P_QINQ1, 10), (ETH_P_8021Q, 20)];
    let (v6_drop, len_v6d) = build_ipv6_frame(&double_legacy, IPPROTO_TCP, src, dst, 40000, 23);
    let (v6_pass, len_v6p) = build_ipv6_frame(&double_legacy, IPPROTO_TCP, src, dst, 40000, 443);
    assert_eq!(xdp_filter_packet(&v6_drop[..len_v6d]), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&v6_pass[..len_v6p]), XdpAction::Pass);
    assert_eq!(
        parse_xdp_packet(&v6_pass[..len_v6p])
            .unwrap()
            .unwrap()
            .vlan_depth,
        2
    );

    // 3 وسوم تتجاوز MAX_VLAN_TAGS (مع 0x9100) -> TooManyVlans / Drop
    let mut triple_legacy = [0u8; 32];
    triple_legacy[12..14].copy_from_slice(&ETH_P_QINQ1.to_be_bytes());
    triple_legacy[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    triple_legacy[20..22].copy_from_slice(&ETH_P_QINQ1.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&triple_legacy),
        Err(ParseError::TooManyVlans)
    );
    assert_eq!(xdp_filter_packet(&triple_legacy), XdpAction::Drop);
}
