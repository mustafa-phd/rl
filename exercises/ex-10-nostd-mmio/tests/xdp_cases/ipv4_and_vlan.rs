use ex_10_nostd_mmio::{
    ARP_MIN_HLEN, ETH_HLEN, ETH_P_8021AD, ETH_P_8021Q, ETH_P_ARP, ETH_P_IPV4, IPPROTO_AH,
    IPPROTO_ESP, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HLEN, IPV6_HLEN,
    L4_PORTS_LEN, TCP_MIN_HLEN, UDP_MIN_HLEN, VLAN_TAG_LEN, XdpAction, xdp_filter_packet,
};

use super::super::{build_ipv4_packet, build_ipv6_packet};

#[test]
fn xdp_filter_passes_benign_arp_ipv6_and_icmp_traffic() {
    // 1) ARP (0x0806) — مباشرةً على Ethernet وخلف وسم 802.1Q VLAN — تمرّ بـ XdpAction::Pass
    let mut arp = [0u8; ETH_HLEN + ARP_MIN_HLEN];
    arp[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    assert_eq!(xdp_filter_packet(&arp), XdpAction::Pass);

    let mut vlan_arp = [0u8; ETH_HLEN + VLAN_TAG_LEN + ARP_MIN_HLEN];
    vlan_arp[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    vlan_arp[16..18].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    assert_eq!(xdp_filter_packet(&vlan_arp), XdpAction::Pass);

    // 2) IPv6 (0x86DD) — حركة HTTPS وDNS وICMPv6 السليمة تمرّ بـ XdpAction::Pass
    let (v6_https, len_h) = build_ipv6_packet(&[], IPPROTO_TCP, 49152, 443);
    let (v6_dns, len_d) = build_ipv6_packet(&[], IPPROTO_UDP, 49153, 53);
    let (v6_icmp, len_i6) = build_ipv6_packet(&[], IPPROTO_ICMPV6, 0, 23);
    assert_eq!(xdp_filter_packet(&v6_https[..len_h]), XdpAction::Pass);
    assert_eq!(xdp_filter_packet(&v6_dns[..len_d]), XdpAction::Pass);
    assert_eq!(xdp_filter_packet(&v6_icmp[..len_i6]), XdpAction::Pass);

    // 3) ICMPv4 (IPPROTO_ICMP = 1) — تمرّ بـ XdpAction::Pass
    let (v4_icmp, len_i4) = build_ipv4_packet(&[], 5, IPPROTO_ICMP, 0, 23);
    assert_eq!(xdp_filter_packet(&v4_icmp[..len_i4]), XdpAction::Pass);
}

#[test]
fn xdp_filter_drops_blocked_tcp_udp_and_supports_ipv4_options_and_single_vlan() {
    let (telnet_tcp, len_t) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 0, 23);
    let (alt_telnet_udp, len_u) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 0, 2323);
    let (https_tcp, len_h) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 0, 443);
    let (telnet_with_opts, len_o) = build_ipv4_packet(&[], 6, IPPROTO_TCP, 0, 23);
    let (https_with_opts, len_ho) = build_ipv4_packet(&[], 6, IPPROTO_TCP, 0, 443);

    assert_eq!(xdp_filter_packet(&telnet_tcp[..len_t]), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&alt_telnet_udp[..len_u]), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&https_tcp[..len_h]), XdpAction::Pass);
    assert_eq!(
        xdp_filter_packet(&telnet_with_opts[..len_o]),
        XdpAction::Drop
    );
    assert_eq!(
        xdp_filter_packet(&https_with_opts[..len_ho]),
        XdpAction::Pass
    );

    // وسم 802.1Q مفرد (0x8100) + IPv4
    let (vlan_drop, len_vd) = build_ipv4_packet(&[(ETH_P_8021Q, 100)], 5, IPPROTO_TCP, 0, 23);
    let (vlan_pass, len_vp) = build_ipv4_packet(&[(ETH_P_8021Q, 100)], 5, IPPROTO_TCP, 0, 443);
    assert_eq!(xdp_filter_packet(&vlan_drop[..len_vd]), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&vlan_pass[..len_vp]), XdpAction::Pass);

    // منفذ مصدر محظور (23 أو 2323) مع منفذ وجهة مسموح (443) -> Pass (الترشيح على dst_port فقط)
    let (blocked_src_tcp, len_bst) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 23, 443);
    let (blocked_src_udp, len_bsu) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 2323, 443);
    assert_eq!(
        xdp_filter_packet(&blocked_src_tcp[..len_bst]),
        XdpAction::Pass
    );
    assert_eq!(
        xdp_filter_packet(&blocked_src_udp[..len_bsu]),
        XdpAction::Pass
    );
}

#[test]
fn xdp_filter_supports_double_tagged_qinq_and_ipv6() {
    let qinq = [(ETH_P_8021AD, 10), (ETH_P_8021Q, 20)];
    let (qinq_v6_drop, len_d) = build_ipv6_packet(&qinq, IPPROTO_TCP, 0, 23);
    let (qinq_v6_udp_drop, len_ud) = build_ipv6_packet(&qinq, IPPROTO_UDP, 0, 2323);
    let (qinq_v6_pass, len_p) = build_ipv6_packet(&qinq, IPPROTO_TCP, 0, 443);
    let (qinq_icmpv6, len_i) = build_ipv6_packet(&qinq, 58, 0, 23);

    assert_eq!(xdp_filter_packet(&qinq_v6_drop[..len_d]), XdpAction::Drop);
    assert_eq!(
        xdp_filter_packet(&qinq_v6_udp_drop[..len_ud]),
        XdpAction::Drop
    );
    assert_eq!(xdp_filter_packet(&qinq_v6_pass[..len_p]), XdpAction::Pass);
    assert_eq!(xdp_filter_packet(&qinq_icmpv6[..len_i]), XdpAction::Pass);

    // منفذ مصدر محظور (23 أو 2323) مع منفذ وجهة مسموح (443) في IPv6 -> Pass
    let (v6_blocked_src_tcp, len_v6_bst) = build_ipv6_packet(&qinq, IPPROTO_TCP, 23, 443);
    let (v6_blocked_src_udp, len_v6_bsu) = build_ipv6_packet(&qinq, IPPROTO_UDP, 2323, 443);
    assert_eq!(
        xdp_filter_packet(&v6_blocked_src_tcp[..len_v6_bst]),
        XdpAction::Pass
    );
    assert_eq!(
        xdp_filter_packet(&v6_blocked_src_udp[..len_v6_bsu]),
        XdpAction::Pass
    );
}

#[test]
fn xdp_filter_fails_closed_on_truncated_headers_and_passes_non_ip_or_icmp() {
    check_truncated_ethernet_vlan_and_l3_headers();
    check_valid_arp_icmp_and_vlan_nested_truncations();
    check_ipv4_fragmentation_and_mf_alignment_rules();
    check_ipv4_ipsec_tunnels_and_l4_header_lengths();
}

fn check_truncated_ethernet_vlan_and_l3_headers() {
    // ترويسة Ethernet مبتورة -> Drop (Fail-Closed)
    assert_eq!(xdp_filter_packet(&[]), XdpAction::Drop);
    assert_eq!(xdp_filter_packet(&[0u8; 13]), XdpAction::Drop);

    // وسم VLAN مبتور -> Drop (Fail-Closed)
    let mut trunc_vlan = [0u8; 16];
    trunc_vlan[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    assert_eq!(xdp_filter_packet(&trunc_vlan), XdpAction::Drop);

    // وسم VLAN ثانٍ مبتور (14B Ethernet + 4B وسم أول + 2B فقط من الوسم الثاني) -> Drop (Fail-Closed)
    let mut trunc_second_vlan = [0u8; 20];
    trunc_second_vlan[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    trunc_second_vlan[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    assert_eq!(xdp_filter_packet(&trunc_second_vlan), XdpAction::Drop);

    // 3 وسوم VLAN متداخلة (تتجاوز MAX_VLAN_TAGS=2) سواء انتهت بـ 802.1Q أو 802.1ad -> Drop (Fail-Closed)
    let mut triple_vlan = [0u8; 32];
    triple_vlan[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    triple_vlan[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    triple_vlan[20..22].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    assert_eq!(xdp_filter_packet(&triple_vlan), XdpAction::Drop);

    let mut triple_vlan_ad = [0u8; 32];
    triple_vlan_ad[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    triple_vlan_ad[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    triple_vlan_ad[20..22].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
    assert_eq!(xdp_filter_packet(&triple_vlan_ad), XdpAction::Drop);

    // ترويسة IPv4 مبتورة أو مشوّهة (أقل من 20B أو إصدار != 4 أو IHL < 5 أو خيارات/L4 مبتورة) -> Drop
    let (trunc_v4, _) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 0, 443);
    assert_eq!(
        xdp_filter_packet(&trunc_v4[..ETH_HLEN + IPV4_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    let (mut bad_ver, len) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 0, 443);
    bad_ver[14] = 0x65;
    assert_eq!(xdp_filter_packet(&bad_ver[..len]), XdpAction::Drop);

    let (bad_ihl, len_ihl) = build_ipv4_packet(&[], 4, IPPROTO_TCP, 0, 443);
    assert_eq!(xdp_filter_packet(&bad_ihl[..len_ihl]), XdpAction::Drop);

    let (trunc_opts, _) = build_ipv4_packet(&[], 6, IPPROTO_TCP, 0, 443);
    assert_eq!(
        xdp_filter_packet(&trunc_opts[..ETH_HLEN + 6 * 4 - 1]),
        XdpAction::Drop
    );
    assert_eq!(
        xdp_filter_packet(&trunc_opts[..ETH_HLEN + 6 * 4 + L4_PORTS_LEN - 1]),
        XdpAction::Drop
    );
    assert_eq!(
        xdp_filter_packet(&trunc_opts[..ETH_HLEN + 6 * 4 + TCP_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    // ترويسة TCP (< TCP_MIN_HLEN = 20) أو UDP (< UDP_MIN_HLEN = 8) مبتورة حتى مع تطابق total_length/payload_length -> Drop
    let (mut short_v4_tcp, _) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    short_v4_tcp[ETH_HLEN + 2..ETH_HLEN + 4]
        .copy_from_slice(&((IPV4_MIN_HLEN + TCP_MIN_HLEN - 1) as u16).to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&short_v4_tcp[..ETH_HLEN + IPV4_MIN_HLEN + TCP_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    let (mut short_v4_udp, _) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 443);
    short_v4_udp[ETH_HLEN + 2..ETH_HLEN + 4]
        .copy_from_slice(&((IPV4_MIN_HLEN + UDP_MIN_HLEN - 1) as u16).to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&short_v4_udp[..ETH_HLEN + IPV4_MIN_HLEN + UDP_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    // ترويسة IPv6 مبتورة (أقل من 40B) أو إصدار خاطئ أو L4 مبتورة (< TCP_MIN_HLEN / UDP_MIN_HLEN) -> Drop (Fail-Closed)
    let (v6, len_v6) = build_ipv6_packet(&[], IPPROTO_TCP, 0, 443);
    assert_eq!(
        xdp_filter_packet(&v6[..ETH_HLEN + IPV6_HLEN - 1]),
        XdpAction::Drop
    );
    assert_eq!(
        xdp_filter_packet(&v6[..ETH_HLEN + IPV6_HLEN + 2]),
        XdpAction::Drop
    );

    let mut short_v6_tcp = v6;
    short_v6_tcp[ETH_HLEN + 4..ETH_HLEN + 6]
        .copy_from_slice(&((TCP_MIN_HLEN - 1) as u16).to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&short_v6_tcp[..ETH_HLEN + IPV6_HLEN + TCP_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    let (mut short_v6_udp, _) = build_ipv6_packet(&[], IPPROTO_UDP, 50000, 443);
    short_v6_udp[ETH_HLEN + 4..ETH_HLEN + 6]
        .copy_from_slice(&((UDP_MIN_HLEN - 1) as u16).to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&short_v6_udp[..ETH_HLEN + IPV6_HLEN + UDP_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    let mut bad_v6_ver = v6;
    bad_v6_ver[ETH_HLEN] = 5 << 4;
    assert_eq!(xdp_filter_packet(&bad_v6_ver[..len_v6]), XdpAction::Drop);
}

fn check_valid_arp_icmp_and_vlan_nested_truncations() {
    // EtherType غير IP (مثل ARP 0x0806) -> Pass
    let mut arp = [0u8; 42];
    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    assert_eq!(xdp_filter_packet(&arp), XdpAction::Pass);

    // بروتوكول ICMP (1) داخل IPv4 سليم -> Pass، لكن المبتور أو المجزّأ غير الأولي -> Drop
    let (icmp, len_icmp) = build_ipv4_packet(&[], 5, 1, 0, 23);
    assert_eq!(xdp_filter_packet(&icmp[..len_icmp]), XdpAction::Pass);
    assert_eq!(
        xdp_filter_packet(&icmp[..ETH_HLEN + IPV4_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    let (trunc_icmp_opts, _) = build_ipv4_packet(&[], 6, 1, 0, 23);
    assert_eq!(
        xdp_filter_packet(&trunc_icmp_opts[..ETH_HLEN + 6 * 4 - 1]),
        XdpAction::Drop
    );

    // بروتوكول ICMPv6 (58) داخل IPv6 سليم -> Pass، لكن المبتور أو ذو الإصدار الخاطئ -> Drop
    let (icmpv6, len_icmpv6) = build_ipv6_packet(&[], 58, 0, 23);
    assert_eq!(xdp_filter_packet(&icmpv6[..len_icmpv6]), XdpAction::Pass);
    assert_eq!(
        xdp_filter_packet(&icmpv6[..ETH_HLEN + IPV6_HLEN - 1]),
        XdpAction::Drop
    );
    let mut bad_icmpv6_ver = icmpv6;
    bad_icmpv6_ver[ETH_HLEN] = 5 << 4;
    assert_eq!(
        xdp_filter_packet(&bad_icmpv6_ver[..len_icmpv6]),
        XdpAction::Drop
    );

    // بتر ترويسات IPv4 وخياراتها وIPv6 وL4 خلف وسم 802.1Q مفرد ووسمَي QinQ مزدوجين
    let single_vlan: &[(u16, u16)] = &[(ETH_P_8021Q, 100)];
    let qinq_vlans: &[(u16, u16)] = &[(ETH_P_8021AD, 10), (ETH_P_8021Q, 20)];
    for vlans in [single_vlan, qinq_vlans] {
        let l3_off = ETH_HLEN + vlans.len() * VLAN_TAG_LEN;

        let (v4_vlan, _) = build_ipv4_packet(vlans, 5, IPPROTO_TCP, 0, 443);
        assert_eq!(
            xdp_filter_packet(&v4_vlan[..l3_off + IPV4_MIN_HLEN - 1]),
            XdpAction::Drop
        );
        assert_eq!(
            xdp_filter_packet(&v4_vlan[..l3_off + IPV4_MIN_HLEN + L4_PORTS_LEN - 1]),
            XdpAction::Drop
        );

        let (v4_opts_vlan, _) = build_ipv4_packet(vlans, 6, IPPROTO_UDP, 0, 443);
        assert_eq!(
            xdp_filter_packet(&v4_opts_vlan[..l3_off + 6 * 4 - 1]),
            XdpAction::Drop
        );
        assert_eq!(
            xdp_filter_packet(&v4_opts_vlan[..l3_off + 6 * 4 + L4_PORTS_LEN - 1]),
            XdpAction::Drop
        );

        let (v6_vlan, _) = build_ipv6_packet(vlans, IPPROTO_TCP, 0, 443);
        assert_eq!(
            xdp_filter_packet(&v6_vlan[..l3_off + IPV6_HLEN - 1]),
            XdpAction::Drop
        );
        assert_eq!(
            xdp_filter_packet(&v6_vlan[..l3_off + IPV6_HLEN + L4_PORTS_LEN - 1]),
            XdpAction::Drop
        );
    }
}

fn check_ipv4_fragmentation_and_mf_alignment_rules() {
    let (mut frag_icmp, len_frag_icmp) = build_ipv4_packet(&[], 5, 1, 0, 23);
    frag_icmp[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x0001u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&frag_icmp[..len_frag_icmp]),
        XdpAction::Drop
    );

    // شظية IPv4 غير أولية (frag_offset != 0) تُسقط Fail-Closed حتى لو طابقت البايتات منفذًا مسموحًا (443)
    let (mut frag_non_initial, len_frag) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    frag_non_initial[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x0001u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&frag_non_initial[..len_frag]),
        XdpAction::Drop
    );

    let (mut frag_high_bits, len_frag_high) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    frag_high_bits[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x0100u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&frag_high_bits[..len_frag_high]),
        XdpAction::Drop
    );

    let (mut frag_mf_non_initial, len_mf_frag) =
        build_ipv4_packet(&[(ETH_P_8021Q, 100)], 5, IPPROTO_UDP, 50000, 443);
    let vlan_ip_off = ETH_HLEN + VLAN_TAG_LEN;
    frag_mf_non_initial[vlan_ip_off + 6..vlan_ip_off + 8].copy_from_slice(&0x2001u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&frag_mf_non_initial[..len_mf_frag]),
        XdpAction::Drop
    );

    // حزمة IPv4 غير مجزّأة مع علم DF (0x4000) تمرّ طبيعيًا
    let (mut df_https, len_df) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    df_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x4000u16.to_be_bytes());
    assert_eq!(xdp_filter_packet(&df_https[..len_df]), XdpAction::Pass);

    // RFC 791: الشظية الأولية لـ IPv4 (MF = 0x2000، frag_offset == 0) بحمولة غير مضاعفة لـ 8 بايت (20B TCP) -> Drop
    let (mut mf_unaligned_https, len_mf_unaligned) =
        build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    mf_unaligned_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&mf_unaligned_https[..len_mf_unaligned]),
        XdpAction::Drop
    );

    // RFC 791: الشظية الأولية لـ IPv4 (MF = 0x2000، frag_offset == 0) بحمولة مضاعفة لـ 8 بايت (24B TCP أو 8B UDP) تمرّ وتطبّق الحظر
    let (mut mf_first_https, _) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    mf_first_https[ETH_HLEN + 2..ETH_HLEN + 4]
        .copy_from_slice(&((IPV4_MIN_HLEN + 24) as u16).to_be_bytes());
    mf_first_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&mf_first_https[..ETH_HLEN + IPV4_MIN_HLEN + 24]),
        XdpAction::Pass
    );

    let (mut mf_first_telnet, _) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 23);
    mf_first_telnet[ETH_HLEN + 2..ETH_HLEN + 4]
        .copy_from_slice(&((IPV4_MIN_HLEN + 24) as u16).to_be_bytes());
    mf_first_telnet[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&mf_first_telnet[..ETH_HLEN + IPV4_MIN_HLEN + 24]),
        XdpAction::Drop
    );

    // RFC 768: الشظية الأولية لـ UDP (MF=1، remaining=8) تشترط udp_len > remaining وتطبّق BLOCKED_PORTS
    let (mut mf_udp_pass, len_mf_udp_pass) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 443);
    mf_udp_pass[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    mf_udp_pass[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6]
        .copy_from_slice(&16u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&mf_udp_pass[..len_mf_udp_pass]),
        XdpAction::Pass
    );

    let (mut mf_udp_drop, len_mf_udp_drop) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 2323);
    mf_udp_drop[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    mf_udp_drop[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6]
        .copy_from_slice(&16u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&mf_udp_drop[..len_mf_udp_drop]),
        XdpAction::Drop
    );

    // شظية أولية شاذة لـ UDP (MF=1 لكن udp_len == remaining == 8) -> Drop
    let (mut mf_udp_degenerate, len_mf_udp_deg) =
        build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 443);
    mf_udp_degenerate[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&mf_udp_degenerate[..len_mf_udp_deg]),
        XdpAction::Drop
    );

    // البتّ المحجوز فقط (0x8000، frag_offset == 0) لا يثير رفضًا خاطئًا
    let (mut reserved_bit, res_len) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    reserved_bit[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x8000u16.to_be_bytes());
    assert_eq!(xdp_filter_packet(&reserved_bit[..res_len]), XdpAction::Pass);
}

fn check_ipv4_ipsec_tunnels_and_l4_header_lengths() {
    // بروتوكولات IPsec المعتمة ESP (50) و AH (51) فوق IPv4 تُسقَط Fail-Closed أسوةً بـ IPv6
    for opaque in [IPPROTO_ESP, IPPROTO_AH] {
        let (direct_v4_ipsec, len_d) = build_ipv4_packet(&[], 5, opaque, 50000, 443);
        assert_eq!(
            xdp_filter_packet(&direct_v4_ipsec[..len_d]),
            XdpAction::Drop
        );

        let (opts_v4_ipsec, len_o) = build_ipv4_packet(&[], 6, opaque, 50000, 443);
        assert_eq!(xdp_filter_packet(&opts_v4_ipsec[..len_o]), XdpAction::Drop);

        let (vlan_v4_ipsec, len_v) =
            build_ipv4_packet(&[(ETH_P_8021Q, 100)], 5, opaque, 50000, 443);
        assert_eq!(xdp_filter_packet(&vlan_v4_ipsec[..len_v]), XdpAction::Drop);
    }

    // إطار Ethernet محشو إلى 60 بايت يحمل IPv4 مع total_length = 20 (صفر بايت حمولة L4) -> Drop
    for proto in [IPPROTO_TCP, IPPROTO_UDP] {
        let mut padded_v4 = [0u8; 60];
        padded_v4[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        padded_v4[14] = 0x45;
        padded_v4[16..18].copy_from_slice(&(IPV4_MIN_HLEN as u16).to_be_bytes());
        padded_v4[23] = proto;
        padded_v4[36..38].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(xdp_filter_packet(&padded_v4), XdpAction::Drop);
    }

    // IPv4 مع total_length < ipv4_hlen أو offset + total_length > pkt.len() -> Drop
    let (mut bad_tot_len, len_bt) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    bad_tot_len[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&19u16.to_be_bytes());
    assert_eq!(xdp_filter_packet(&bad_tot_len[..len_bt]), XdpAction::Drop);

    let (mut oversized_v4, len_ov4) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    oversized_v4[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&100u16.to_be_bytes());
    assert_eq!(xdp_filter_packet(&oversized_v4[..len_ov4]), XdpAction::Drop);

    // بروتوكولات الأنفاق (4 IP-in-IP، 41 IPv6-in-IPv4، 47 GRE) وICMPv6 فوق IPv4 -> Drop
    for blocked_v4_proto in [4u8, 41, 47, IPPROTO_ICMPV6] {
        let (tun_v4, len_tv4) = build_ipv4_packet(&[], 5, blocked_v4_proto, 50000, 443);
        assert_eq!(xdp_filter_packet(&tun_v4[..len_tv4]), XdpAction::Drop);

        let (tun_v4_vlan, len_tv4v) =
            build_ipv4_packet(&[(ETH_P_8021Q, 100)], 5, blocked_v4_proto, 50000, 443);
        assert_eq!(xdp_filter_packet(&tun_v4_vlan[..len_tv4v]), XdpAction::Drop);
    }

    // RFC 9293 §3.1: TCP data_offset < 5 (0 أو 4) أو data_offset * 4 > remaining -> Drop
    for bad_doff in [0u8, 4u8, 6u8] {
        let (mut v4_bad_tcp, len_v4) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
        v4_bad_tcp[ETH_HLEN + IPV4_MIN_HLEN + 12] = bad_doff << 4;
        assert_eq!(xdp_filter_packet(&v4_bad_tcp[..len_v4]), XdpAction::Drop);

        let (mut v6_bad_tcp, len_v6) = build_ipv6_packet(&[], IPPROTO_TCP, 50000, 443);
        v6_bad_tcp[ETH_HLEN + IPV6_HLEN + 12] = bad_doff << 4;
        assert_eq!(xdp_filter_packet(&v6_bad_tcp[..len_v6]), XdpAction::Drop);
    }

    // RFC 9293 §3.1: TCP بخيارات صالحة (data_offset == 6 مع 24B L4) -> Pass لـ 443 و Drop لـ 23
    let (mut v4_tcp_opts, _) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
    let v4_opts_tot = (IPV4_MIN_HLEN + 24) as u16;
    v4_tcp_opts[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&v4_opts_tot.to_be_bytes());
    v4_tcp_opts[ETH_HLEN + IPV4_MIN_HLEN + 12] = 6 << 4;
    assert_eq!(
        xdp_filter_packet(&v4_tcp_opts[..ETH_HLEN + usize::from(v4_opts_tot)]),
        XdpAction::Pass
    );

    let (mut v6_tcp_opts_drop, _) = build_ipv6_packet(&[], IPPROTO_TCP, 50000, 23);
    v6_tcp_opts_drop[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&24u16.to_be_bytes());
    v6_tcp_opts_drop[ETH_HLEN + IPV6_HLEN + 12] = 6 << 4;
    assert_eq!(
        xdp_filter_packet(&v6_tcp_opts_drop[..ETH_HLEN + IPV6_HLEN + 24]),
        XdpAction::Drop
    );

    // RFC 768: UDP length < 8 (0 أو 7) أو UDP length > remaining (9 مع 8B متاحة) -> Drop
    for bad_udp_len in [0u16, 7u16, 9u16] {
        let (mut v4_bad_udp, len_v4) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 443);
        v4_bad_udp[ETH_HLEN + IPV4_MIN_HLEN + 4..ETH_HLEN + IPV4_MIN_HLEN + 6]
            .copy_from_slice(&bad_udp_len.to_be_bytes());
        assert_eq!(xdp_filter_packet(&v4_bad_udp[..len_v4]), XdpAction::Drop);

        let (mut v6_bad_udp, len_v6) = build_ipv6_packet(&[], IPPROTO_UDP, 50000, 443);
        v6_bad_udp[ETH_HLEN + IPV6_HLEN + 4..ETH_HLEN + IPV6_HLEN + 6]
            .copy_from_slice(&bad_udp_len.to_be_bytes());
        assert_eq!(xdp_filter_packet(&v6_bad_udp[..len_v6]), XdpAction::Drop);
    }
}
