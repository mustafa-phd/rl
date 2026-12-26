use super::*;
use core::error::Error;
use core::fmt::Write;
use level_10_nostd::fixed_buf::FixedStr;

#[test]
fn allows_arp_and_drops_unknown_ethertypes_and_short_icmp() {
    // ARP (0x0806) ضمن القائمة البيضاء -> Ok(None) / Pass
    let mut arp = [0u8; 42];
    arp[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    assert_eq!(parse_xdp_packet(&arp), Ok(None));
    assert_eq!(xdp_filter_packet(&arp), XdpAction::Pass);

    // EtherTypes غير معروفة (MPLS 0x8847 وPPPoE 0x8864) مباشرةً أو خلف VLAN -> UnsupportedEtherType / Drop
    for unknown_et in [0x8847u16, 0x8864u16] {
        let mut frame = [0u8; 64];
        frame[12..14].copy_from_slice(&unknown_et.to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&frame),
            Err(ParseError::UnsupportedEtherType)
        );
        assert_eq!(xdp_filter_packet(&frame), XdpAction::Drop);

        let mut vlan_frame = [0u8; 64];
        vlan_frame[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
        vlan_frame[16..18].copy_from_slice(&unknown_et.to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&vlan_frame),
            Err(ParseError::UnsupportedEtherType)
        );
        assert_eq!(xdp_filter_packet(&vlan_frame), XdpAction::Drop);
    }

    // ICMPv4 وICMPv6 بحمولة 0B أو 4B أو 7B (أقصر من ICMP_MIN_HLEN = 8 بايت) -> TruncatedL4 / Drop
    for short_len in [0usize, 4, ICMP_MIN_HLEN - 1] {
        let mut padded_icmpv4 = [0u8; 60];
        padded_icmpv4[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        padded_icmpv4[14] = 0x45;
        padded_icmpv4[16..18].copy_from_slice(&((IPV4_MIN_HLEN + short_len) as u16).to_be_bytes());
        padded_icmpv4[23] = IPPROTO_ICMP;
        assert_eq!(
            parse_xdp_packet(&padded_icmpv4),
            Err(ParseError::TruncatedL4)
        );
        assert_eq!(xdp_filter_packet(&padded_icmpv4), XdpAction::Drop);

        let mut padded_icmpv6 = [0u8; 74];
        padded_icmpv6[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        padded_icmpv6[14] = 6 << 4;
        padded_icmpv6[18..20].copy_from_slice(&(short_len as u16).to_be_bytes());
        padded_icmpv6[20] = IPPROTO_ICMPV6;
        assert_eq!(
            parse_xdp_packet(&padded_icmpv6),
            Err(ParseError::TruncatedL4)
        );
        assert_eq!(xdp_filter_packet(&padded_icmpv6), XdpAction::Drop);
    }
}

#[test]
fn enforces_arp_min_hlen_and_drops_truncated_arp_frames() {
    // 14B Ethernet بدون حمولة ARP و41B (أقصر ببايت واحد من 14 + 28 = 42B) -> TruncatedArp / Drop
    for short_len in [ETH_HLEN, ETH_HLEN + ARP_MIN_HLEN - 1] {
        let mut short_arp = [0u8; 42];
        short_arp[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&short_arp[..short_len]),
            Err(ParseError::TruncatedArp)
        );
        assert_eq!(xdp_filter_packet(&short_arp[..short_len]), XdpAction::Drop);
    }

    // 42B ARP مكتملة -> Ok(None) / Pass
    let mut full_arp = [0u8; ETH_HLEN + ARP_MIN_HLEN];
    full_arp[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    assert_eq!(parse_xdp_packet(&full_arp), Ok(None));
    assert_eq!(xdp_filter_packet(&full_arp), XdpAction::Pass);

    // ARP خلف وسم VLAN 802.1Q: 45B مبتورة -> Drop، و46B مكتملة -> Pass
    let mut vlan_arp = [0u8; ETH_HLEN + VLAN_TAG_LEN + ARP_MIN_HLEN];
    vlan_arp[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    vlan_arp[16..18].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&vlan_arp[..ETH_HLEN + VLAN_TAG_LEN + ARP_MIN_HLEN - 1]),
        Err(ParseError::TruncatedArp)
    );
    assert_eq!(
        xdp_filter_packet(&vlan_arp[..ETH_HLEN + VLAN_TAG_LEN + ARP_MIN_HLEN - 1]),
        XdpAction::Drop
    );
    assert_eq!(parse_xdp_packet(&vlan_arp), Ok(None));
    assert_eq!(xdp_filter_packet(&vlan_arp), XdpAction::Pass);
}

#[test]
fn rejects_rfc5095_rh0_and_rfc8200_misplaced_hop_by_hop() {
    let ext8 = [0u8; 8];

    // 1) RFC 5095: Routing Header Type 0 مع segments_left > 0 -> DeprecatedIpv6Routing / Drop
    let rh0_active = [0u8, 0, 0, 1, 0, 0, 0, 0]; // routing_type = 0, segments_left = 1
    let (pkt_rh0, len_rh0) =
        build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh0_active)], IPPROTO_TCP, 50000, 443);
    assert_eq!(
        parse_xdp_packet(&pkt_rh0[..len_rh0]),
        Err(ParseError::DeprecatedIpv6Routing)
    );
    assert_eq!(xdp_filter_packet(&pkt_rh0[..len_rh0]), XdpAction::Drop);

    // RH0 مع segments_left == 0 لا يُسقَط كـ RH0 نشط (RFC 5095 §3) ويُكمَل فحص المنفذ
    let rh0_zero = [0u8, 0, 0, 0, 0, 0, 0, 0];
    let (pkt_rh0_zero, len_rh0_z) =
        build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh0_zero)], IPPROTO_TCP, 50000, 443);
    assert_eq!(
        xdp_filter_packet(&pkt_rh0_zero[..len_rh0_z]),
        XdpAction::Pass
    );

    // أي نوع توجيه غير معروف (مثل routing_type = 2 لـ Mobile IPv6) مع segments_left > 0 يُرفض وفق RFC 8200 §4.4
    let rh2_active = [0u8, 0, 2, 1, 0, 0, 0, 0];
    let (pkt_rh2, len_rh2) =
        build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_active)], IPPROTO_TCP, 50000, 443);
    assert_eq!(
        parse_xdp_packet(&pkt_rh2[..len_rh2]),
        Err(ParseError::UnsupportedIpv6Routing)
    );
    assert_eq!(xdp_filter_packet(&pkt_rh2[..len_rh2]), XdpAction::Drop);

    // نوع التوجيه نفسه مع segments_left == 0 يُمرَّر وفق RFC 8200 §4.4 ويُكمَل فحص المنفذ
    let rh2_zero = [0u8, 0, 2, 0, 0, 0, 0, 0];
    let (pkt_rh2_zero, len_rh2_z) =
        build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_zero)], IPPROTO_TCP, 50000, 443);
    assert_eq!(
        xdp_filter_packet(&pkt_rh2_zero[..len_rh2_z]),
        XdpAction::Pass
    );

    // 2) RFC 8200 §4.1: IPPROTO_HOPOPTS بعد ترويسة امتداد أخرى أو مكرّرة -> MisplacedIpv6HopByHop / Drop
    let (pkt_misplaced, len_m) = build_ipv6_with_exts(
        &[(IPPROTO_DSTOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(
        parse_xdp_packet(&pkt_misplaced[..len_m]),
        Err(ParseError::MisplacedIpv6HopByHop)
    );
    assert_eq!(xdp_filter_packet(&pkt_misplaced[..len_m]), XdpAction::Drop);

    let (pkt_dup_hbh, len_d) = build_ipv6_with_exts(
        &[(IPPROTO_HOPOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(
        parse_xdp_packet(&pkt_dup_hbh[..len_d]),
        Err(ParseError::MisplacedIpv6HopByHop)
    );
    assert_eq!(xdp_filter_packet(&pkt_dup_hbh[..len_d]), XdpAction::Drop);
}

#[test]
fn enforces_tcp_and_udp_minimum_header_lengths_and_crate_root_reexports() {
    assert_eq!(level_10_nostd::ARP_MIN_HLEN, 28);
    assert_eq!(level_10_nostd::TCP_MIN_HLEN, 20);
    assert_eq!(level_10_nostd::UDP_MIN_HLEN, 8);
    assert_eq!(level_10_nostd::ICMP_MIN_HLEN, 8);

    // ترويسة TCP مبتورة (4 بايت أو 19 بايت) فوق IPv4 و IPv6 -> TruncatedL4 / Drop
    for short_tcp in [L4_PORTS_LEN, TCP_MIN_HLEN - 1] {
        let (mut v4_tcp, _) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
        let tot = (IPV4_MIN_HLEN + short_tcp) as u16;
        v4_tcp[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&tot.to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v4_tcp[..ETH_HLEN + usize::from(tot)]),
            Err(ParseError::TruncatedL4)
        );
        assert_eq!(
            xdp_filter_packet(&v4_tcp[..ETH_HLEN + usize::from(tot)]),
            XdpAction::Drop
        );

        let (mut v6_tcp, _) = build_ipv6_frame(&[], IPPROTO_TCP, [0; 16], [0; 16], 50000, 443);
        v6_tcp[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&(short_tcp as u16).to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v6_tcp[..ETH_HLEN + IPV6_HLEN + short_tcp]),
            Err(ParseError::TruncatedL4)
        );
        assert_eq!(
            xdp_filter_packet(&v6_tcp[..ETH_HLEN + IPV6_HLEN + short_tcp]),
            XdpAction::Drop
        );
    }

    // ترويسة UDP مبتورة (4 بايت أو 7 بايت) فوق IPv4 و IPv6 -> TruncatedL4 / Drop
    for short_udp in [L4_PORTS_LEN, UDP_MIN_HLEN - 1] {
        let (mut v4_udp, _) = build_ipv4_frame(&[], 5, IPPROTO_UDP, 50000, 443);
        let tot = (IPV4_MIN_HLEN + short_udp) as u16;
        v4_udp[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&tot.to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v4_udp[..ETH_HLEN + usize::from(tot)]),
            Err(ParseError::TruncatedL4)
        );
        assert_eq!(
            xdp_filter_packet(&v4_udp[..ETH_HLEN + usize::from(tot)]),
            XdpAction::Drop
        );

        let (mut v6_udp, _) = build_ipv6_frame(&[], IPPROTO_UDP, [0; 16], [0; 16], 50000, 443);
        v6_udp[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&(short_udp as u16).to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v6_udp[..ETH_HLEN + IPV6_HLEN + short_udp]),
            Err(ParseError::TruncatedL4)
        );
        assert_eq!(
            xdp_filter_packet(&v6_udp[..ETH_HLEN + IPV6_HLEN + short_udp]),
            XdpAction::Drop
        );
    }
}

#[test]
fn rejects_unaligned_or_empty_initial_fragments_ipv4_and_ipv6() {
    // IPv4 شظية أولية (MF=1, frag_offset=0) بحمولة 0 أو 20 بايت (ليس مضاعفًا موجبًا لـ 8) -> FragmentedIpv4 / Drop
    for bad_payload in [0usize, 4, TCP_MIN_HLEN] {
        let (mut v4_frag, _) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
        let tot = (IPV4_MIN_HLEN + bad_payload) as u16;
        v4_frag[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&tot.to_be_bytes());
        v4_frag[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v4_frag[..ETH_HLEN + usize::from(tot)]),
            Err(ParseError::FragmentedIpv4)
        );
        assert_eq!(
            xdp_filter_packet(&v4_frag[..ETH_HLEN + usize::from(tot)]),
            XdpAction::Drop
        );
    }

    // IPv6 شظية أولية (M=1, frag_offset=0) بحمولة 0 أو 20 بايت (ليس مضاعفًا موجبًا لـ 8) -> FragmentedIpv6 / Drop
    let frag_m1 = [0u8, 0, 0x00, 0x01, 0, 0, 0, 1];
    for bad_payload in [0usize, 4, TCP_MIN_HLEN] {
        let (mut v6_frag, _) =
            build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_m1)], IPPROTO_TCP, 50000, 443);
        let payload_len = (IPV6_FRAG_HLEN + bad_payload) as u16;
        v6_frag[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&payload_len.to_be_bytes());
        let frame_len = ETH_HLEN + IPV6_HLEN + usize::from(payload_len);
        assert_eq!(
            parse_xdp_packet(&v6_frag[..frame_len]),
            Err(ParseError::FragmentedIpv6)
        );
        assert_eq!(xdp_filter_packet(&v6_frag[..frame_len]), XdpAction::Drop);
    }

    // IPv6 شظية ذرية (M=0, frag_offset=0) بحمولة 20 بايت TCP لا تشترط مضاعفات 8 وتمرّ للمنفذ المسموح
    let frag_atomic = [0u8, 0, 0x00, 0x00, 0, 0, 0, 1];
    let (v6_atomic, len_atomic) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_atomic)], IPPROTO_TCP, 50000, 443);
    assert_eq!(xdp_filter_packet(&v6_atomic[..len_atomic]), XdpAction::Pass);
}

#[test]
fn validates_tcp_data_offset_and_udp_length_per_rfc9293_and_rfc768() {
    // 1) TCP data_offset < 5 (0 و 4) فوق IPv4 و IPv6 -> MalformedL4 / Drop
    for bad_doff in [0u8, 4u8] {
        let (mut v4_tcp, len_v4) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
        v4_tcp[ETH_HLEN + IPV4_MIN_HLEN + 12] = bad_doff << 4;
        assert_eq!(
            parse_xdp_packet(&v4_tcp[..len_v4]),
            Err(ParseError::MalformedL4)
        );
        assert_eq!(xdp_filter_packet(&v4_tcp[..len_v4]), XdpAction::Drop);

        let (mut v6_tcp, len_v6) = build_ipv6_frame(&[], IPPROTO_TCP, [0; 16], [0; 16], 50000, 443);
        v6_tcp[ETH_HLEN + IPV6_HLEN + 12] = bad_doff << 4;
        assert_eq!(
            parse_xdp_packet(&v6_tcp[..len_v6]),
            Err(ParseError::MalformedL4)
        );
        assert_eq!(xdp_filter_packet(&v6_tcp[..len_v6]), XdpAction::Drop);
    }

    // 2) TCP data_offset * 4 > remaining (data_offset = 6 => 24B داخل حمولة 20B فقط) -> MalformedL4 / Drop
    let (mut v4_over_doff, len_v4_od) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
    v4_over_doff[ETH_HLEN + IPV4_MIN_HLEN + 12] = 6 << 4;
    assert_eq!(
        parse_xdp_packet(&v4_over_doff[..len_v4_od]),
        Err(ParseError::MalformedL4)
    );
    assert_eq!(
        xdp_filter_packet(&v4_over_doff[..len_v4_od]),
        XdpAction::Drop
    );

    let (mut v6_over_doff, len_v6_od) =
        build_ipv6_frame(&[], IPPROTO_TCP, [0; 16], [0; 16], 50000, 443);
    v6_over_doff[ETH_HLEN + IPV6_HLEN + 12] = 6 << 4;
    assert_eq!(
        parse_xdp_packet(&v6_over_doff[..len_v6_od]),
        Err(ParseError::MalformedL4)
    );
    assert_eq!(
        xdp_filter_packet(&v6_over_doff[..len_v6_od]),
        XdpAction::Drop
    );

    // 3) TCP مع خيارات صالحة (data_offset == 6 وحمولة L4 بطول 24 بايت) فوق IPv4 و IPv6 -> Pass لـ 443 و Drop لـ 23
    let (mut v4_tcp_opts, _) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
    let v4_opts_total = (IPV4_MIN_HLEN + 24) as u16;
    v4_tcp_opts[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&v4_opts_total.to_be_bytes());
    v4_tcp_opts[ETH_HLEN + IPV4_MIN_HLEN + 12] = 6 << 4;
    let v4_opts_len = ETH_HLEN + usize::from(v4_opts_total);
    assert_eq!(
        parse_xdp_packet(&v4_tcp_opts[..v4_opts_len])
            .unwrap()
            .unwrap()
            .l4_ports,
        Some((50000, 443))
    );
    assert_eq!(
        xdp_filter_packet(&v4_tcp_opts[..v4_opts_len]),
        XdpAction::Pass
    );

    let (mut v6_tcp_opts_drop, _) = build_ipv6_frame(&[], IPPROTO_TCP, [0; 16], [0; 16], 50000, 23);
    v6_tcp_opts_drop[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&24u16.to_be_bytes());
    v6_tcp_opts_drop[ETH_HLEN + IPV6_HLEN + 12] = 6 << 4;
    let v6_opts_len = ETH_HLEN + IPV6_HLEN + 24;
    assert_eq!(
        parse_xdp_packet(&v6_tcp_opts_drop[..v6_opts_len])
            .unwrap()
            .unwrap()
            .l4_ports,
        Some((50000, 23))
    );
    assert_eq!(
        xdp_filter_packet(&v6_tcp_opts_drop[..v6_opts_len]),
        XdpAction::Drop
    );

    assert_udp_rfc768_and_ipv6_fragment_length_rules();
}

fn assert_udp_rfc768_and_ipv6_fragment_length_rules() {
    // 4) UDP length < 8 (0 و 7) و UDP length > remaining (9 مع 8B متاحة) فوق IPv4 و IPv6 -> MalformedL4 / Drop
    for bad_udp_len in [0u16, 7u16, 9u16] {
        let (mut v4_udp, len_v4) = build_ipv4_frame(&[], 5, IPPROTO_UDP, 50000, 443);
        v4_udp[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6]
            .copy_from_slice(&bad_udp_len.to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v4_udp[..len_v4]),
            Err(ParseError::MalformedL4)
        );
        assert_eq!(xdp_filter_packet(&v4_udp[..len_v4]), XdpAction::Drop);

        let (mut v6_udp, len_v6) = build_ipv6_frame(&[], IPPROTO_UDP, [0; 16], [0; 16], 50000, 443);
        v6_udp[ETH_HLEN + IPV6_HLEN + 4..ETH_HLEN + IPV6_HLEN + 6]
            .copy_from_slice(&bad_udp_len.to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v6_udp[..len_v6]),
            Err(ParseError::MalformedL4)
        );
        assert_eq!(xdp_filter_packet(&v6_udp[..len_v6]), XdpAction::Drop);
    }

    // 5) RFC 768 + RFC 8200 §4.5: شظية IPv6 أولية لـ UDP (M=1): تقبل udp_len > remaining وترفض udp_len <= remaining
    let frag_m1 = [0u8, 0, 0x00, 0x01, 0, 0, 0, 1];
    let (mut v6_udp_frag_pass, len_v6_ufp) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_m1)], IPPROTO_UDP, 50000, 443);
    let v6_udp_off = ETH_HLEN + IPV6_HLEN + IPV6_FRAG_HLEN;
    v6_udp_frag_pass[v6_udp_off + 4..v6_udp_off + 6].copy_from_slice(&16u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&v6_udp_frag_pass[..len_v6_ufp])
            .unwrap()
            .unwrap()
            .l4_ports,
        Some((50000, 443))
    );
    assert_eq!(
        xdp_filter_packet(&v6_udp_frag_pass[..len_v6_ufp]),
        XdpAction::Pass
    );

    let (mut v6_udp_frag_drop, len_v6_ufd) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_m1)], IPPROTO_UDP, 50000, 2323);
    v6_udp_frag_drop[v6_udp_off + 4..v6_udp_off + 6].copy_from_slice(&16u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&v6_udp_frag_drop[..len_v6_ufd])
            .unwrap()
            .unwrap()
            .l4_ports,
        Some((50000, 2323))
    );
    assert_eq!(
        xdp_filter_packet(&v6_udp_frag_drop[..len_v6_ufd]),
        XdpAction::Drop
    );

    // شظية IPv6 أولية شاذة لـ UDP (M=1 مع udp_len == remaining == 8) -> MalformedL4 / Drop
    let (v6_udp_frag_deg, len_v6_ufdeg) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_m1)], IPPROTO_UDP, 50000, 443);
    assert_eq!(
        parse_xdp_packet(&v6_udp_frag_deg[..len_v6_ufdeg]),
        Err(ParseError::MalformedL4)
    );
    assert_eq!(
        xdp_filter_packet(&v6_udp_frag_deg[..len_v6_ufdeg]),
        XdpAction::Drop
    );

    // شظية IPv6 ذرية لـ UDP (M=0، frag_offset=0) تفرض القاعدة العادية udp_len <= remaining وتمرّ
    let frag_atomic = [0u8, 0, 0x00, 0x00, 0, 0, 0, 1];
    let (v6_udp_atomic, len_v6_ua) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_atomic)], IPPROTO_UDP, 50000, 443);
    assert_eq!(
        parse_xdp_packet(&v6_udp_atomic[..len_v6_ua])
            .unwrap()
            .unwrap()
            .l4_ports,
        Some((50000, 443))
    );
    assert_eq!(
        xdp_filter_packet(&v6_udp_atomic[..len_v6_ua]),
        XdpAction::Pass
    );
}

#[test]
fn rejects_nested_ipv6_fragment_headers_per_rfc8200() {
    let ext8 = [0u8; 8];
    let frag_atomic = [0u8, 0, 0x00, 0x00, 0, 0, 0, 1];
    let frag_m1 = [0u8, 0, 0x00, 0x01, 0, 0, 0, 2];

    // 1) ترويستا Fragment متتاليتان مباشرة (nh=44 -> 44 -> 6) -> FragmentedIpv6 / Drop
    let (stacked_direct, len_sd) = build_ipv6_with_exts(
        &[
            (IPPROTO_FRAGMENT, &frag_atomic),
            (IPPROTO_FRAGMENT, &frag_atomic),
        ],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(
        parse_xdp_packet(&stacked_direct[..len_sd]),
        Err(ParseError::FragmentedIpv6)
    );
    assert_eq!(
        xdp_filter_packet(&stacked_direct[..len_sd]),
        XdpAction::Drop
    );

    // 2) ترويستا Fragment تفصل بينهما ترويسة امتداد أخرى (nh=44 -> 60 -> 44 -> 6) -> FragmentedIpv6 / Drop
    let (stacked_spaced, len_ss) = build_ipv6_with_exts(
        &[
            (IPPROTO_FRAGMENT, &frag_atomic),
            (IPPROTO_DSTOPTS, &ext8),
            (IPPROTO_FRAGMENT, &frag_m1),
        ],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(
        parse_xdp_packet(&stacked_spaced[..len_ss]),
        Err(ParseError::FragmentedIpv6)
    );
    assert_eq!(
        xdp_filter_packet(&stacked_spaced[..len_ss]),
        XdpAction::Drop
    );
}

fn assert_core_error<E: Error>(err: &E) {
    assert!(err.source().is_none());
}

#[test]
fn fail_open_passes_benign_arp_ipv6_and_icmp_traffic() {
    // 1) ARP (0x0806) — سواء مباشرةً على Ethernet أو خلف وسم 802.1Q VLAN — تمرّ بـ XdpAction::Pass
    let mut arp = [0u8; ETH_HLEN + ARP_MIN_HLEN];
    arp[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    assert_eq!(parse_xdp_packet(&arp), Ok(None));
    assert_eq!(xdp_filter_packet(&arp), XdpAction::Pass);

    let mut vlan_arp = [0u8; ETH_HLEN + VLAN_TAG_LEN + ARP_MIN_HLEN];
    vlan_arp[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    vlan_arp[16..18].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    assert_eq!(parse_xdp_packet(&vlan_arp), Ok(None));
    assert_eq!(xdp_filter_packet(&vlan_arp), XdpAction::Pass);

    // 2) IPv6 (0x86DD) — حركة HTTPS وDNS وICMPv6 السليمة تمرّ بـ XdpAction::Pass
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let (v6_https, len_h) = build_ipv6_frame(&[], IPPROTO_TCP, src, dst, 49152, 443);
    let (v6_dns, len_d) = build_ipv6_frame(&[], IPPROTO_UDP, src, dst, 49153, 53);
    let (v6_icmp, len_i6) = build_ipv6_frame(&[], IPPROTO_ICMPV6, src, dst, 0, 23);
    assert_eq!(xdp_filter_packet(&v6_https[..len_h]), XdpAction::Pass);
    assert_eq!(xdp_filter_packet(&v6_dns[..len_d]), XdpAction::Pass);
    assert_eq!(xdp_filter_packet(&v6_icmp[..len_i6]), XdpAction::Pass);

    // 3) ICMPv4 (IPPROTO_ICMP = 1) — تمرّ بـ XdpAction::Pass حتى لو وُجدت قيمة منفذ محظور في بايتات الترويسة
    let (v4_icmp, len_i4) = build_ipv4_frame(&[], 5, IPPROTO_ICMP, 0, 23);
    assert_eq!(xdp_filter_packet(&v4_icmp[..len_i4]), XdpAction::Pass);
}

#[test]
fn parse_error_implements_display_and_core_error_in_nostd() {
    let variants = [
        ParseError::TruncatedEthernet,
        ParseError::TruncatedVlan,
        ParseError::TooManyVlans,
        ParseError::UnsupportedEtherType,
        ParseError::TruncatedArp,
        ParseError::TruncatedIpv4,
        ParseError::MalformedIpv4,
        ParseError::FragmentedIpv4,
        ParseError::TruncatedIpv6,
        ParseError::MalformedIpv6,
        ParseError::TruncatedIpv6Ext,
        ParseError::DeprecatedIpv6Routing,
        ParseError::UnsupportedIpv6Routing,
        ParseError::MisplacedIpv6HopByHop,
        ParseError::TooManyIpv6ExtHeaders,
        ParseError::FragmentedIpv6,
        ParseError::OpaqueIpv6Ext,
        ParseError::OpaqueIpsec,
        ParseError::UnsupportedProtocol,
        ParseError::TruncatedL4,
        ParseError::MalformedL4,
    ];
    let mut msg = FixedStr::<128>::new();
    for err in variants {
        assert_core_error(&err);
        msg.clear();
        write!(&mut msg, "{err}").unwrap();
        assert!(!msg.as_str().is_empty());
    }
}
