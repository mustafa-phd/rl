use core::error::Error;
use core::fmt::Write;
use level_10_nostd::fixed_buf::FixedStr;
use level_10_nostd::xdp::*;

const fn min_l4_len_for_proto(proto: u8) -> usize {
    match proto {
        IPPROTO_TCP => TCP_MIN_HLEN,
        IPPROTO_UDP => UDP_MIN_HLEN,
        IPPROTO_ICMP | IPPROTO_ICMPV6 => ICMP_MIN_HLEN,
        _ => L4_PORTS_LEN,
    }
}

fn build_ipv4_frame(
    vlans: &[(u16, u16)],
    ihl: u8,
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> ([u8; 80], usize) {
    let mut buf = [0u8; 80];
    let mut off = 12;

    for &(tpid, tci) in vlans {
        buf[off..off + 2].copy_from_slice(&tpid.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&tci.to_be_bytes());
        off += 4;
    }
    buf[off..off + 2].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
    off += 2;

    buf[off] = (4 << 4) | (ihl & 0x0F);
    let ipv4_hlen = (ihl as usize) * 4;
    let l4_len = min_l4_len_for_proto(proto);
    let total_len = (ipv4_hlen + l4_len) as u16;
    buf[off + 2..off + 4].copy_from_slice(&total_len.to_be_bytes());
    buf[off + 9] = proto;
    buf[off + 12..off + 16].copy_from_slice(&[192, 0, 2, 10]);
    buf[off + 16..off + 20].copy_from_slice(&[198, 51, 100, 20]);

    let l4 = off + ipv4_hlen;
    buf[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
    buf[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
    if proto == IPPROTO_TCP {
        buf[l4 + 12] = 5 << 4;
    } else if proto == IPPROTO_UDP {
        buf[l4 + 4..l4 + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
    }

    (buf, l4 + l4_len)
}

fn build_ipv6_frame(
    vlans: &[(u16, u16)],
    next_header: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
) -> ([u8; 96], usize) {
    let mut buf = [0u8; 96];
    let mut off = 12;

    for &(tpid, tci) in vlans {
        buf[off..off + 2].copy_from_slice(&tpid.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&tci.to_be_bytes());
        off += 4;
    }
    buf[off..off + 2].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
    off += 2;

    let l4_len = min_l4_len_for_proto(next_header);
    buf[off] = 6 << 4;
    buf[off + 4..off + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
    buf[off + 6] = next_header;
    buf[off + 8..off + 24].copy_from_slice(&src_ip);
    buf[off + 24..off + 40].copy_from_slice(&dst_ip);

    let l4 = off + IPV6_HLEN;
    buf[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
    buf[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
    if next_header == IPPROTO_TCP {
        buf[l4 + 12] = 5 << 4;
    } else if next_header == IPPROTO_UDP {
        buf[l4 + 4..l4 + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
    }

    (buf, l4 + l4_len)
}

#[test]
fn single_tagged_8021q_ipv4_filters_ports_and_supports_options() {
    let (drop_pkt, drop_len) = build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, IPPROTO_TCP, 50000, 23);
    let (pass_pkt, pass_len) = build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, IPPROTO_TCP, 50000, 443);
    let (opts_pkt, opts_len) = build_ipv4_frame(&[(ETH_P_8021Q, 200)], 6, IPPROTO_UDP, 51000, 2323);
    let (opts_pass_pkt, opts_pass_len) =
        build_ipv4_frame(&[(ETH_P_8021Q, 200)], 6, IPPROTO_TCP, 51000, 443);
    let (blocked_src_tcp, len_bst) =
        build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, IPPROTO_TCP, 23, 443);
    let (blocked_src_udp, len_bsu) =
        build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, IPPROTO_UDP, 2323, 443);

    assert_eq!(xdp_filter_packet(&drop_pkt[..drop_len]), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&pass_pkt[..pass_len]), XdpAction::Pass);
    assert_eq!(xdp_filter_packet(&opts_pkt[..opts_len]), XdpAction::Drop);
    assert_eq!(
        xdp_filter_packet(&opts_pass_pkt[..opts_pass_len]),
        XdpAction::Pass
    );
    let parsed_opts = parse_xdp_packet(&opts_pass_pkt[..opts_pass_len])
        .unwrap()
        .unwrap();
    assert_eq!(parsed_opts.l4_ports, Some((51000, 443)));
    assert_eq!(
        xdp_filter_packet(&blocked_src_tcp[..len_bst]),
        XdpAction::Pass
    );
    assert_eq!(
        xdp_filter_packet(&blocked_src_udp[..len_bsu]),
        XdpAction::Pass
    );

    let parsed = parse_xdp_packet(&pass_pkt[..pass_len]).unwrap().unwrap();
    assert_eq!(parsed.vlan_depth, 1);
    assert_eq!(parsed.l4_ports, Some((50000, 443)));
}

#[test]
fn double_tagged_qinq_ipv6_extracts_addresses_and_enforces_port_policy() {
    let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let vlans = [(ETH_P_8021AD, 10), (ETH_P_8021Q, 20)];

    let (telnet_v6, len_t) = build_ipv6_frame(&vlans, IPPROTO_TCP, src, dst, 40000, 23);
    let (https_v6, len_h) = build_ipv6_frame(&vlans, IPPROTO_TCP, src, dst, 40000, 443);
    let (icmpv6, len_i) = build_ipv6_frame(&vlans, 58, src, dst, 0, 23);
    let (blocked_src_v6_tcp, len_v6_bst) = build_ipv6_frame(&vlans, IPPROTO_TCP, src, dst, 23, 443);
    let (blocked_src_v6_udp, len_v6_bsu) =
        build_ipv6_frame(&vlans, IPPROTO_UDP, src, dst, 2323, 443);

    assert_eq!(xdp_filter_packet(&telnet_v6[..len_t]), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&https_v6[..len_h]), XdpAction::Pass);
    assert_eq!(xdp_filter_packet(&icmpv6[..len_i]), XdpAction::Pass);
    assert_eq!(
        xdp_filter_packet(&blocked_src_v6_tcp[..len_v6_bst]),
        XdpAction::Pass
    );
    assert_eq!(
        xdp_filter_packet(&blocked_src_v6_udp[..len_v6_bsu]),
        XdpAction::Pass
    );

    let parsed = parse_xdp_packet(&https_v6[..len_h]).unwrap().unwrap();
    assert_eq!(parsed.vlan_depth, 2);
    assert_eq!(
        parsed.l3,
        L3Info::Ipv6 {
            src,
            dst,
            next_header: IPPROTO_TCP,
        }
    );
    assert_eq!(parsed.l4_ports, Some((40000, 443)));
}

#[test]
fn fail_closed_on_truncated_vlan_ipv4_ipv6_and_l4_headers() {
    // ترويسة Ethernet مبتورة
    assert_eq!(parse_xdp_packet(&[]), Err(ParseError::TruncatedEthernet));
    assert_eq!(xdp_filter_packet(&[0u8; 13]), XdpAction::Drop);

    // وسم VLAN مبتور (14B Ethernet + 2B فقط من وسم VLAN)
    let mut trunc_vlan = [0u8; 16];
    trunc_vlan[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&trunc_vlan),
        Err(ParseError::TruncatedVlan)
    );
    assert_eq!(xdp_filter_packet(&trunc_vlan), XdpAction::Drop);

    // وسم VLAN ثانٍ مبتور (14B Ethernet + 4B وسم أول + 2B فقط من الوسم الثاني)
    let mut trunc_second_vlan = [0u8; 20];
    trunc_second_vlan[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    trunc_second_vlan[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&trunc_second_vlan),
        Err(ParseError::TruncatedVlan)
    );
    assert_eq!(xdp_filter_packet(&trunc_second_vlan), XdpAction::Drop);

    // 3 وسوم VLAN متداخلة تتجاوز السقف المحدود (2) سواء انتهت بـ 802.1Q أو 802.1ad
    let mut triple_vlan = [0u8; 32];
    triple_vlan[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    triple_vlan[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    triple_vlan[20..22].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&triple_vlan),
        Err(ParseError::TooManyVlans)
    );
    assert_eq!(xdp_filter_packet(&triple_vlan), XdpAction::Drop);

    let mut triple_vlan_ad = [0u8; 32];
    triple_vlan_ad[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    triple_vlan_ad[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    triple_vlan_ad[20..22].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&triple_vlan_ad),
        Err(ParseError::TooManyVlans)
    );
    assert_eq!(xdp_filter_packet(&triple_vlan_ad), XdpAction::Drop);

    // ترويسة IPv6 مبتورة (أقل من 40 بايت بعد Ethernet)
    let (v6, _) = build_ipv6_frame(&[], IPPROTO_TCP, [0; 16], [0; 16], 1234, 443);
    assert_eq!(
        parse_xdp_packet(&v6[..ETH_HLEN + IPV6_HLEN - 1]),
        Err(ParseError::TruncatedIpv6)
    );
    assert_eq!(
        xdp_filter_packet(&v6[..ETH_HLEN + IPV6_HLEN - 1]),
        XdpAction::Drop
    );

    // إصدار IPv6 خاطئ (5 بدل 6)
    let mut bad_v6 = v6;
    bad_v6[ETH_HLEN] = 5 << 4;
    assert_eq!(
        parse_xdp_packet(&bad_v6[..ETH_HLEN + IPV6_HLEN + 4]),
        Err(ParseError::MalformedIpv6)
    );
    assert_eq!(
        xdp_filter_packet(&bad_v6[..ETH_HLEN + IPV6_HLEN + 4]),
        XdpAction::Drop
    );

    // ترويسة L4 مبتورة: إذا بقي payload_length = 4 أطول من الشريحة -> TruncatedIpv6؛
    // وإذا طابق payload_length = 2 طول الشريحة المبتورة -> TruncatedL4
    assert_eq!(
        parse_xdp_packet(&v6[..ETH_HLEN + IPV6_HLEN + 2]),
        Err(ParseError::TruncatedIpv6)
    );
    assert_eq!(
        xdp_filter_packet(&v6[..ETH_HLEN + IPV6_HLEN + 2]),
        XdpAction::Drop
    );
    let mut v6_short_l4 = v6;
    v6_short_l4[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&v6_short_l4[..ETH_HLEN + IPV6_HLEN + 2]),
        Err(ParseError::TruncatedL4)
    );
    assert_eq!(
        xdp_filter_packet(&v6_short_l4[..ETH_HLEN + IPV6_HLEN + 2]),
        XdpAction::Drop
    );

    // ترويسة IPv4 مبتورة (أقل من 20 بايت بعد Ethernet)
    let (v4, len_v4) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 1234, 443);
    assert_eq!(
        parse_xdp_packet(&v4[..ETH_HLEN + IPV4_MIN_HLEN - 1]),
        Err(ParseError::TruncatedIpv4)
    );
    assert_eq!(
        xdp_filter_packet(&v4[..ETH_HLEN + IPV4_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    // خيارات IPv4 مبتورة (IHL = 6 يتطلب 24 بايت لكن المتوفر 23 بايت فقط)
    let (trunc_opts, _) = build_ipv4_frame(&[], 6, IPPROTO_TCP, 1234, 443);
    assert_eq!(
        parse_xdp_packet(&trunc_opts[..ETH_HLEN + 6 * 4 - 1]),
        Err(ParseError::TruncatedIpv4)
    );
    assert_eq!(
        xdp_filter_packet(&trunc_opts[..ETH_HLEN + 6 * 4 - 1]),
        XdpAction::Drop
    );

    // إصدار IPv4 خاطئ (6 بدل 4)
    let mut bad_v4_ver = v4;
    bad_v4_ver[ETH_HLEN] = 0x65;
    assert_eq!(
        parse_xdp_packet(&bad_v4_ver[..len_v4]),
        Err(ParseError::MalformedIpv4)
    );
    assert_eq!(xdp_filter_packet(&bad_v4_ver[..len_v4]), XdpAction::Drop);

    // IPv4 مشوّهة (IHL < 5)
    let (bad_ihl, len) = build_ipv4_frame(&[], 4, IPPROTO_TCP, 1234, 443);
    assert_eq!(
        parse_xdp_packet(&bad_ihl[..len]),
        Err(ParseError::MalformedIpv4)
    );
    assert_eq!(xdp_filter_packet(&bad_ihl[..len]), XdpAction::Drop);

    // بتر ترويسات IPv4 وخياراتها وIPv6 وL4 خلف وسم 802.1Q مفرد ووسمَي QinQ مزدوجين
    let single_vlan: &[(u16, u16)] = &[(ETH_P_8021Q, 100)];
    let qinq_vlans: &[(u16, u16)] = &[(ETH_P_8021AD, 10), (ETH_P_8021Q, 20)];
    for vlans in [single_vlan, qinq_vlans] {
        let l3_off = ETH_HLEN + vlans.len() * VLAN_TAG_LEN;

        let (mut v4_vlan, _) = build_ipv4_frame(vlans, 5, IPPROTO_TCP, 1234, 443);
        assert_eq!(
            parse_xdp_packet(&v4_vlan[..l3_off + IPV4_MIN_HLEN - 1]),
            Err(ParseError::TruncatedIpv4)
        );
        assert_eq!(
            xdp_filter_packet(&v4_vlan[..l3_off + IPV4_MIN_HLEN - 1]),
            XdpAction::Drop
        );
        assert_eq!(
            parse_xdp_packet(&v4_vlan[..l3_off + IPV4_MIN_HLEN + L4_PORTS_LEN - 1]),
            Err(ParseError::TruncatedIpv4)
        );
        v4_vlan[l3_off + 2..l3_off + 4]
            .copy_from_slice(&((IPV4_MIN_HLEN + L4_PORTS_LEN - 1) as u16).to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v4_vlan[..l3_off + IPV4_MIN_HLEN + L4_PORTS_LEN - 1]),
            Err(ParseError::TruncatedL4)
        );
        assert_eq!(
            xdp_filter_packet(&v4_vlan[..l3_off + IPV4_MIN_HLEN + L4_PORTS_LEN - 1]),
            XdpAction::Drop
        );

        let (mut v4_opts_vlan, _) = build_ipv4_frame(vlans, 6, IPPROTO_UDP, 1234, 443);
        assert_eq!(
            parse_xdp_packet(&v4_opts_vlan[..l3_off + 6 * 4 - 1]),
            Err(ParseError::TruncatedIpv4)
        );
        assert_eq!(
            xdp_filter_packet(&v4_opts_vlan[..l3_off + 6 * 4 - 1]),
            XdpAction::Drop
        );
        assert_eq!(
            parse_xdp_packet(&v4_opts_vlan[..l3_off + 6 * 4 + L4_PORTS_LEN - 1]),
            Err(ParseError::TruncatedIpv4)
        );
        v4_opts_vlan[l3_off + 2..l3_off + 4]
            .copy_from_slice(&((6 * 4 + L4_PORTS_LEN - 1) as u16).to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v4_opts_vlan[..l3_off + 6 * 4 + L4_PORTS_LEN - 1]),
            Err(ParseError::TruncatedL4)
        );
        assert_eq!(
            xdp_filter_packet(&v4_opts_vlan[..l3_off + 6 * 4 + L4_PORTS_LEN - 1]),
            XdpAction::Drop
        );

        let (mut v6_vlan, _) = build_ipv6_frame(vlans, IPPROTO_TCP, [0; 16], [0; 16], 1234, 443);
        assert_eq!(
            parse_xdp_packet(&v6_vlan[..l3_off + IPV6_HLEN - 1]),
            Err(ParseError::TruncatedIpv6)
        );
        assert_eq!(
            xdp_filter_packet(&v6_vlan[..l3_off + IPV6_HLEN - 1]),
            XdpAction::Drop
        );
        assert_eq!(
            parse_xdp_packet(&v6_vlan[..l3_off + IPV6_HLEN + L4_PORTS_LEN - 1]),
            Err(ParseError::TruncatedIpv6)
        );
        v6_vlan[l3_off + 4..l3_off + 6].copy_from_slice(&((L4_PORTS_LEN - 1) as u16).to_be_bytes());
        assert_eq!(
            parse_xdp_packet(&v6_vlan[..l3_off + IPV6_HLEN + L4_PORTS_LEN - 1]),
            Err(ParseError::TruncatedL4)
        );
        assert_eq!(
            xdp_filter_packet(&v6_vlan[..l3_off + IPV6_HLEN + L4_PORTS_LEN - 1]),
            XdpAction::Drop
        );
    }
}

#[test]
fn non_ip_ethertypes_and_non_tcp_udp_protocols_pass() {
    // حزمة ARP (EtherType 0x0806) تمرّ إلى مكدّس النواة
    let mut arp = [0u8; 42];
    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    assert_eq!(parse_xdp_packet(&arp), Ok(None));
    assert_eq!(xdp_filter_packet(&arp), XdpAction::Pass);

    // حزمة IPv4 ICMP (بروتوكول 1) تمرّ حتى لو وُجدت القيمة 23 في موضع المنفذ
    let (icmp, len) = build_ipv4_frame(&[], 5, 1, 0, 23);
    assert_eq!(xdp_filter_packet(&icmp[..len]), XdpAction::Pass);

    // حزم ICMP المبتورة أو المجزّأة غير الأولية تُسقط Fail-Closed قبل تمرير البروتوكول
    assert_eq!(
        parse_xdp_packet(&icmp[..ETH_HLEN + IPV4_MIN_HLEN - 1]),
        Err(ParseError::TruncatedIpv4)
    );
    assert_eq!(
        xdp_filter_packet(&icmp[..ETH_HLEN + IPV4_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    let (trunc_icmp_opts, _) = build_ipv4_frame(&[], 6, 1, 0, 23);
    assert_eq!(
        parse_xdp_packet(&trunc_icmp_opts[..ETH_HLEN + 6 * 4 - 1]),
        Err(ParseError::TruncatedIpv4)
    );
    assert_eq!(
        xdp_filter_packet(&trunc_icmp_opts[..ETH_HLEN + 6 * 4 - 1]),
        XdpAction::Drop
    );

    let (mut frag_icmp, len_frag_icmp) = build_ipv4_frame(&[], 5, 1, 0, 23);
    frag_icmp[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x0001u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&frag_icmp[..len_frag_icmp]),
        Err(ParseError::FragmentedIpv4)
    );
    assert_eq!(
        xdp_filter_packet(&frag_icmp[..len_frag_icmp]),
        XdpAction::Drop
    );

    // حزمة IPv6 ICMPv6 (next_header = 58) سليمة تمرّ، لكن المبتورة أو ذات الإصدار الخاطئ تُسقط Fail-Closed
    let (icmpv6, len_icmpv6) = build_ipv6_frame(&[], 58, [0; 16], [0; 16], 0, 23);
    assert_eq!(xdp_filter_packet(&icmpv6[..len_icmpv6]), XdpAction::Pass);
    assert_eq!(
        parse_xdp_packet(&icmpv6[..ETH_HLEN + IPV6_HLEN - 1]),
        Err(ParseError::TruncatedIpv6)
    );
    assert_eq!(
        xdp_filter_packet(&icmpv6[..ETH_HLEN + IPV6_HLEN - 1]),
        XdpAction::Drop
    );

    let mut bad_icmpv6_ver = icmpv6;
    bad_icmpv6_ver[ETH_HLEN] = 5 << 4;
    assert_eq!(
        parse_xdp_packet(&bad_icmpv6_ver[..len_icmpv6]),
        Err(ParseError::MalformedIpv6)
    );
    assert_eq!(
        xdp_filter_packet(&bad_icmpv6_ver[..len_icmpv6]),
        XdpAction::Drop
    );
}

#[test]
fn rejects_non_initial_ipv4_fragments_and_allows_df_or_initial_fragments() {
    // شظية IPv4 غير أولية (frag_offset = 1) حتى لو طابقت بايتات الحمولة منفذًا مسموحًا (443)
    let (mut non_initial, len) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
    non_initial[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x0001u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&non_initial[..len]),
        Err(ParseError::FragmentedIpv4)
    );
    assert_eq!(xdp_filter_packet(&non_initial[..len]), XdpAction::Drop);

    // شظية IPv4 غير أولية بتعيين البتّات العليا فقط للإزاحة (0x0100، البايت السفلي صفر)
    let (mut high_offset_frag, high_len) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
    high_offset_frag[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x0100u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&high_offset_frag[..high_len]),
        Err(ParseError::FragmentedIpv4)
    );
    assert_eq!(
        xdp_filter_packet(&high_offset_frag[..high_len]),
        XdpAction::Drop
    );

    // شظية IPv4 غير أولية مع بتّ MF مفعّل (0x2001) ووسم VLAN 802.1Q ومنفذ مسموح (443)
    let (mut vlan_mf_non_initial, vlan_len) =
        build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, IPPROTO_UDP, 50000, 443);
    let vlan_ip_off = ETH_HLEN + VLAN_TAG_LEN;
    vlan_mf_non_initial[vlan_ip_off + 6..vlan_ip_off + 8].copy_from_slice(&0x2001u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&vlan_mf_non_initial[..vlan_len]),
        Err(ParseError::FragmentedIpv4)
    );
    assert_eq!(
        xdp_filter_packet(&vlan_mf_non_initial[..vlan_len]),
        XdpAction::Drop
    );

    // حزمة غير مجزّأة مع بتّ DF (0x4000، frag_offset == 0) تحلَّل وتُرشَّح بشكل طبيعي
    let (mut df_https, df_len) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
    df_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x4000u16.to_be_bytes());
    let parsed_df = parse_xdp_packet(&df_https[..df_len]).unwrap().unwrap();
    assert_eq!(parsed_df.l4_ports, Some((50000, 443)));
    assert_eq!(xdp_filter_packet(&df_https[..df_len]), XdpAction::Pass);

    let (mut df_telnet, df_t_len) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 23);
    df_telnet[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x4000u16.to_be_bytes());
    assert_eq!(xdp_filter_packet(&df_telnet[..df_t_len]), XdpAction::Drop);

    // شظية أولية مع بتّ MF فقط (0x2000، frag_offset == 0) وحمولة مضاعفة لـ 8 بايت (24 بايت لـ TCP) تحمل ترويسة L4 وتُحلَّل بشكل طبيعي
    let (mut mf_first_https, _) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
    let mf_tcp_total = (IPV4_MIN_HLEN + 24) as u16;
    mf_first_https[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&mf_tcp_total.to_be_bytes());
    mf_first_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    let mf_len = ETH_HLEN + usize::from(mf_tcp_total);
    let parsed_mf = parse_xdp_packet(&mf_first_https[..mf_len])
        .unwrap()
        .unwrap();
    assert_eq!(parsed_mf.l4_ports, Some((50000, 443)));
    assert_eq!(
        xdp_filter_packet(&mf_first_https[..mf_len]),
        XdpAction::Pass
    );

    // شظية أولية صالحة لـ UDP (MF=1، remaining=8، udp_len=16 > 8): تطبّق BLOCKED_PORTS وتمرّر المنافذ المسموحة
    let (mut mf_first_udp_drop, mf_u_drop_len) = build_ipv4_frame(&[], 5, IPPROTO_UDP, 50000, 2323);
    mf_first_udp_drop[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    mf_first_udp_drop[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6]
        .copy_from_slice(&16u16.to_be_bytes());
    let parsed_mf_udp_drop = parse_xdp_packet(&mf_first_udp_drop[..mf_u_drop_len])
        .unwrap()
        .unwrap();
    assert_eq!(parsed_mf_udp_drop.l4_ports, Some((50000, 2323)));
    assert_eq!(
        xdp_filter_packet(&mf_first_udp_drop[..mf_u_drop_len]),
        XdpAction::Drop
    );

    let (mut mf_first_udp_pass, mf_u_pass_len) = build_ipv4_frame(&[], 5, IPPROTO_UDP, 50000, 443);
    mf_first_udp_pass[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    mf_first_udp_pass[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6]
        .copy_from_slice(&16u16.to_be_bytes());
    let parsed_mf_udp_pass = parse_xdp_packet(&mf_first_udp_pass[..mf_u_pass_len])
        .unwrap()
        .unwrap();
    assert_eq!(parsed_mf_udp_pass.l4_ports, Some((50000, 443)));
    assert_eq!(
        xdp_filter_packet(&mf_first_udp_pass[..mf_u_pass_len]),
        XdpAction::Pass
    );

    // شظية أولية شاذة لـ UDP (MF=1 لكن udp_len <= remaining) -> MalformedL4 / Drop
    let (mut mf_udp_degenerate, mf_u_deg_len) = build_ipv4_frame(&[], 5, IPPROTO_UDP, 50000, 443);
    mf_udp_degenerate[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    assert_eq!(
        parse_xdp_packet(&mf_udp_degenerate[..mf_u_deg_len]),
        Err(ParseError::MalformedL4)
    );
    assert_eq!(
        xdp_filter_packet(&mf_udp_degenerate[..mf_u_deg_len]),
        XdpAction::Drop
    );

    // البتّ المحجوز فقط (0x8000، frag_offset == 0) لا يثير رفضًا خاطئًا
    let (mut reserved_bit, res_len) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
    reserved_bit[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x8000u16.to_be_bytes());
    assert_eq!(xdp_filter_packet(&reserved_bit[..res_len]), XdpAction::Pass);
}

/// يبني حزمة IPv6 مع سلسلة ترويسات امتداد اختيارية قبل منافذ L4.
/// كل عنصر في `exts` هو `(ext_type, payload_bytes)` حيث `payload_bytes` هو كامل ترويسة الامتداد.
fn build_ipv6_with_exts(
    exts: &[(u8, &[u8])],
    final_proto: u8,
    src_port: u16,
    dst_port: u16,
) -> ([u8; 160], usize) {
    let mut buf = [0u8; 160];
    buf[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
    let ip_off = ETH_HLEN;
    buf[ip_off] = 6 << 4;
    buf[ip_off + 6] = exts.first().map_or(final_proto, |&(t, _)| t);

    let mut off = ip_off + IPV6_HLEN;
    for (idx, &(_, bytes)) in exts.iter().enumerate() {
        let next_hdr = exts.get(idx + 1).map_or(final_proto, |&(t, _)| t);
        buf[off..off + bytes.len()].copy_from_slice(bytes);
        buf[off] = next_hdr;
        off += bytes.len();
    }

    let l4_len = min_l4_len_for_proto(final_proto);
    buf[off..off + 2].copy_from_slice(&src_port.to_be_bytes());
    buf[off + 2..off + 4].copy_from_slice(&dst_port.to_be_bytes());
    if final_proto == IPPROTO_TCP {
        buf[off + 12] = 5 << 4;
    } else if final_proto == IPPROTO_UDP {
        buf[off + 4..off + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
    }
    let payload_len = (off + l4_len - (ip_off + IPV6_HLEN)) as u16;
    buf[ip_off + 4..ip_off + 6].copy_from_slice(&payload_len.to_be_bytes());
    (buf, off + l4_len)
}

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
