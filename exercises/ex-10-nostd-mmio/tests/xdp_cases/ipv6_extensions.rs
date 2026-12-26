use ex_10_nostd_mmio::{
    ARP_MIN_HLEN, ETH_HLEN, ETH_P_8021Q, ETH_P_ARP, ETH_P_IPV4, ETH_P_IPV6, ETH_P_QINQ1,
    ICMP_MIN_HLEN, IPPROTO_AH, IPPROTO_DSTOPTS, IPPROTO_ESP, IPPROTO_FRAGMENT, IPPROTO_HOPOPTS,
    IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_ROUTING, IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HLEN,
    IPV6_FRAG_HLEN, IPV6_HLEN, VLAN_TAG_LEN, XdpAction, xdp_filter_packet,
};

use super::super::{build_ipv4_packet, build_ipv6_packet, build_ipv6_with_exts};

#[test]
fn xdp_filter_walks_ipv6_extension_headers_and_enforces_ports() {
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
    }

    // سلسلة من 4 ترويسات امتداد (السقف MAX_IPV6_EXT_HEADERS = 4) تشمل شظية أولية (frag_offset = 0, M = 1):
    // وفق RFC 8200 §4.5، حمولة غير مضاعفة لـ 8 بايت بعد Fragment (8B DSTOPTS + 20B TCP = 28B) -> Drop
    let frag_initial = [0u8, 0, 0x00, 0x01, 0, 0, 0, 1];
    let chain4 = [
        (IPPROTO_HOPOPTS, &ext8[..]),
        (IPPROTO_ROUTING, &ext8[..]),
        (IPPROTO_FRAGMENT, &frag_initial[..]),
        (IPPROTO_DSTOPTS, &ext8[..]),
    ];
    let (unaligned_chain4, len_uc4) = build_ipv6_with_exts(&chain4, IPPROTO_TCP, 50000, 443);
    assert_eq!(
        xdp_filter_packet(&unaligned_chain4[..len_uc4]),
        XdpAction::Drop
    );

    // وعند إكمال الحمولة بعد Fragment لتصبح مضاعفًا لـ 8 بايت (8B DSTOPTS + 24B TCP = 32B) تمرّ وتُطبّق سياسة المنافذ
    let (mut drop_chain4, len_dc4) = build_ipv6_with_exts(&chain4, IPPROTO_TCP, 50000, 23);
    let aligned_v6_payload = (len_dc4 + 4 - (ETH_HLEN + IPV6_HLEN)) as u16;
    drop_chain4[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&aligned_v6_payload.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&drop_chain4[..len_dc4 + 4]),
        XdpAction::Drop
    );

    let (mut pass_chain4, len_pc4) = build_ipv6_with_exts(&chain4, IPPROTO_TCP, 50000, 443);
    pass_chain4[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&aligned_v6_payload.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&pass_chain4[..len_pc4 + 4]),
        XdpAction::Pass
    );
}

#[test]
fn xdp_filter_fails_closed_on_ipv6_fragments_opaque_and_excess_extensions() {
    check_ipv6_fragments_opaque_and_excess_extensions();
    check_legacy_qinq_arp_and_short_icmp_headers();
    check_ipv6_routing_hopopts_udp_frag_and_duplicate_frag();
}

fn check_ipv6_fragments_opaque_and_excess_extensions() {
    let ext8 = [0u8; 8];

    // 1) شظية IPv6 غير أولية (frag_offset != 0 في البتّات 0xFFF8) تُسقَط Fail-Closed
    let frag_non_initial = [0u8, 0, 0x00, 0x08, 0, 0, 0, 1];
    let (pkt_frag, len_frag) = build_ipv6_with_exts(
        &[(IPPROTO_FRAGMENT, &frag_non_initial)],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(xdp_filter_packet(&pkt_frag[..len_frag]), XdpAction::Drop);

    let frag_high = [0u8, 0, 0x01, 0x01, 0, 0, 0, 2];
    let (pkt_frag_hi, len_frag_hi) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_high)], IPPROTO_UDP, 50000, 443);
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
        let (direct_opaque, len_do) = build_ipv6_packet(&[], opaque, 50000, 443);
        assert_eq!(xdp_filter_packet(&direct_opaque[..len_do]), XdpAction::Drop);

        let (chained_opaque, len_co) =
            build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], opaque, 50000, 443);
        assert_eq!(
            xdp_filter_packet(&chained_opaque[..len_co]),
            XdpAction::Drop
        );

        let (chain4_opaque, len_c4o) = build_ipv6_with_exts(&chain4_exts, opaque, 50000, 443);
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
        xdp_filter_packet(&pkt_chain5_frag[..len_c5f]),
        XdpAction::Drop
    );

    // 4) ترويسة امتداد IPv6 مبتورة (البادئة أو الجسم أو Fragment أقصر من IPV6_FRAG_HLEN = 8)
    let (pkt_ext, _) = build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], IPPROTO_TCP, 50000, 443);
    assert_eq!(
        xdp_filter_packet(&pkt_ext[..ETH_HLEN + IPV6_HLEN + 1]),
        XdpAction::Drop
    );
    assert_eq!(
        xdp_filter_packet(&pkt_ext[..ETH_HLEN + IPV6_HLEN + 7]),
        XdpAction::Drop
    );

    let frag_initial = [0u8, 0, 0x00, 0x00, 0, 0, 0, 1];
    let (pkt_trunc_frag, _) = build_ipv6_with_exts(
        &[(IPPROTO_FRAGMENT, &frag_initial)],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(
        xdp_filter_packet(&pkt_trunc_frag[..ETH_HLEN + IPV6_HLEN + IPV6_FRAG_HLEN - 1]),
        XdpAction::Drop
    );

    // 5) إطار IPv6 محشو بحشو Ethernet مع payload_length = 0 أو payload_length يتجاوز الإطار أو امتداد يتجاوز payload_length -> Drop
    for proto in [IPPROTO_TCP, IPPROTO_UDP] {
        let mut padded_v6 = [0u8; 74];
        padded_v6[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        padded_v6[14] = 6 << 4;
        padded_v6[18..20].copy_from_slice(&0u16.to_be_bytes());
        padded_v6[20] = proto;
        padded_v6[56..58].copy_from_slice(&443u16.to_be_bytes());
        assert_eq!(xdp_filter_packet(&padded_v6), XdpAction::Drop);
    }

    let (mut oversized_v6, len_ov6) = build_ipv6_packet(&[], IPPROTO_TCP, 50000, 443);
    oversized_v6[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&200u16.to_be_bytes());
    assert_eq!(xdp_filter_packet(&oversized_v6[..len_ov6]), XdpAction::Drop);

    let (mut padded_ext_overflow, _) =
        build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], IPPROTO_TCP, 50000, 443);
    padded_ext_overflow[ETH_HLEN + 4..ETH_HLEN + 6].copy_from_slice(&8u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&padded_ext_overflow[..80]),
        XdpAction::Drop
    );

    // 6) امتدادات RFC 7045 غير المعروفة (135/139/140) والأنفاق (4/41/47) وICMPv4 (1) فوق IPv6 -> Drop (Fail-Closed)
    for blocked_v6_proto in [135u8, 139, 140, 4, 41, 47, IPPROTO_ICMP] {
        let (direct_v6, len_dv6) = build_ipv6_packet(&[], blocked_v6_proto, 50000, 443);
        assert_eq!(xdp_filter_packet(&direct_v6[..len_dv6]), XdpAction::Drop);

        let (chained_v6, len_cv6) =
            build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], blocked_v6_proto, 50000, 443);
        assert_eq!(xdp_filter_packet(&chained_v6[..len_cv6]), XdpAction::Drop);
    }
}

fn check_legacy_qinq_arp_and_short_icmp_headers() {
    // 7) وسم QinQ القديم 0x9100 (ETH_P_QINQ1): يُقشَّر ضمن MAX_VLAN_TAGS = 2 ويُسقَط عند 3 وسوم
    let legacy_qinq = [(ETH_P_QINQ1, 10), (ETH_P_8021Q, 20)];
    let (legacy_v4_drop, len_l4d) = build_ipv4_packet(&legacy_qinq, 5, IPPROTO_TCP, 50000, 23);
    let (legacy_v4_pass, len_l4p) = build_ipv4_packet(&legacy_qinq, 5, IPPROTO_TCP, 50000, 443);
    assert_eq!(
        xdp_filter_packet(&legacy_v4_drop[..len_l4d]),
        XdpAction::Drop
    );
    assert_eq!(
        xdp_filter_packet(&legacy_v4_pass[..len_l4p]),
        XdpAction::Pass
    );

    let (legacy_v6_drop, len_l6d) = build_ipv6_packet(&legacy_qinq, IPPROTO_TCP, 50000, 23);
    let (legacy_v6_pass, len_l6p) = build_ipv6_packet(&legacy_qinq, IPPROTO_TCP, 50000, 443);
    assert_eq!(
        xdp_filter_packet(&legacy_v6_drop[..len_l6d]),
        XdpAction::Drop
    );
    assert_eq!(
        xdp_filter_packet(&legacy_v6_pass[..len_l6p]),
        XdpAction::Pass
    );

    let mut triple_legacy_qinq = [0u8; 32];
    triple_legacy_qinq[12..14].copy_from_slice(&ETH_P_QINQ1.to_be_bytes());
    triple_legacy_qinq[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    triple_legacy_qinq[20..22].copy_from_slice(&ETH_P_QINQ1.to_be_bytes());
    assert_eq!(xdp_filter_packet(&triple_legacy_qinq), XdpAction::Drop);

    // 8) قائمة غير-IP البيضاء: ARP (0x0806) يمرّ عند اكتمال ARP_MIN_HLEN = 28 بايت (42B إجمالًا) ويُسقَط عند البتر
    let mut arp = [0u8; ETH_HLEN + ARP_MIN_HLEN];
    arp[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    assert_eq!(xdp_filter_packet(&arp), XdpAction::Pass);
    assert_eq!(xdp_filter_packet(&arp[..ETH_HLEN]), XdpAction::Drop);
    assert_eq!(
        xdp_filter_packet(&arp[..ETH_HLEN + ARP_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    let mut vlan_arp = [0u8; ETH_HLEN + VLAN_TAG_LEN + ARP_MIN_HLEN];
    vlan_arp[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
    vlan_arp[16..18].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    assert_eq!(xdp_filter_packet(&vlan_arp), XdpAction::Pass);
    assert_eq!(
        xdp_filter_packet(&vlan_arp[..ETH_HLEN + VLAN_TAG_LEN + ARP_MIN_HLEN - 1]),
        XdpAction::Drop
    );

    for unknown_ethertype in [0x8847u16, 0x8864u16] {
        let mut frame = [0u8; 64];
        frame[12..14].copy_from_slice(&unknown_ethertype.to_be_bytes());
        assert_eq!(xdp_filter_packet(&frame), XdpAction::Drop);

        let mut vlan_frame = [0u8; 64];
        vlan_frame[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
        vlan_frame[16..18].copy_from_slice(&unknown_ethertype.to_be_bytes());
        assert_eq!(xdp_filter_packet(&vlan_frame), XdpAction::Drop);
    }

    // 9) التحقق من الحد الأدنى لترويسة ICMP/ICMPv6 (ICMP_MIN_HLEN = 8 بايت): 0B أو 4B أو 7B -> Drop
    for short_icmp_len in [0usize, 4, ICMP_MIN_HLEN - 1] {
        let mut padded_icmpv4 = [0u8; 60];
        padded_icmpv4[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        padded_icmpv4[14] = 0x45;
        padded_icmpv4[16..18]
            .copy_from_slice(&((IPV4_MIN_HLEN + short_icmp_len) as u16).to_be_bytes());
        padded_icmpv4[23] = IPPROTO_ICMP;
        assert_eq!(xdp_filter_packet(&padded_icmpv4), XdpAction::Drop);

        let mut padded_icmpv6 = [0u8; 74];
        padded_icmpv6[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        padded_icmpv6[14] = 6 << 4;
        padded_icmpv6[18..20].copy_from_slice(&(short_icmp_len as u16).to_be_bytes());
        padded_icmpv6[20] = IPPROTO_ICMPV6;
        assert_eq!(xdp_filter_packet(&padded_icmpv6), XdpAction::Drop);
    }
}

fn check_ipv6_routing_hopopts_udp_frag_and_duplicate_frag() {
    let ext8 = [0u8; 8];

    // 10) RFC 5095 وRFC 8200 §4.4: رفض كل ترويسة توجيه تحمل `segments_left > 0` (بما يشمل RH0 وRH2) وقبول `segments_left == 0` فقط
    let rh0_active = [0u8, 0, 0, 1, 0, 0, 0, 0];
    let (pkt_rh0, len_rh0) =
        build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh0_active)], IPPROTO_TCP, 50000, 443);
    assert_eq!(xdp_filter_packet(&pkt_rh0[..len_rh0]), XdpAction::Drop);

    let rh0_done = [0u8, 0, 0, 0, 0, 0, 0, 0];
    let (pkt_rh0_done, len_rh0_done) =
        build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh0_done)], IPPROTO_TCP, 50000, 443);
    assert_eq!(
        xdp_filter_packet(&pkt_rh0_done[..len_rh0_done]),
        XdpAction::Pass
    );

    let rh2_active = [0u8, 0, 2, 1, 0, 0, 0, 0];
    let (pkt_rh2, len_rh2) =
        build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_active)], IPPROTO_TCP, 50000, 443);
    assert_eq!(xdp_filter_packet(&pkt_rh2[..len_rh2]), XdpAction::Drop);

    let rh2_done = [0u8, 0, 2, 0, 0, 0, 0, 0];
    let (pkt_rh2_done, len_rh2_done) =
        build_ipv6_with_exts(&[(IPPROTO_ROUTING, &rh2_done)], IPPROTO_TCP, 50000, 443);
    assert_eq!(
        xdp_filter_packet(&pkt_rh2_done[..len_rh2_done]),
        XdpAction::Pass
    );

    // 11) RFC 8200 §4.1: قبول IPPROTO_HOPOPTS في التكرار 0 فقط وإسقاط أي ظهور لاحق لها (Fail-Closed)
    let (pkt_late_hop_after_dst, len_lh1) = build_ipv6_with_exts(
        &[(IPPROTO_DSTOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(
        xdp_filter_packet(&pkt_late_hop_after_dst[..len_lh1]),
        XdpAction::Drop
    );

    let (pkt_dup_hop, len_lh2) = build_ipv6_with_exts(
        &[(IPPROTO_HOPOPTS, &ext8), (IPPROTO_HOPOPTS, &ext8)],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(xdp_filter_packet(&pkt_dup_hop[..len_lh2]), XdpAction::Drop);

    // 12) RFC 768 + RFC 8200 §4.5: شظية IPv6 أولية لـ UDP (M=1) تقبل udp_len > remaining وترفض udp_len <= remaining
    let frag_m1 = [0u8, 0, 0x00, 0x01, 0, 0, 0, 1];
    let v6_udp_off = ETH_HLEN + IPV6_HLEN + IPV6_FRAG_HLEN;
    let (mut v6_udp_mf_pass, len_v6_ump) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_m1)], IPPROTO_UDP, 50000, 443);
    v6_udp_mf_pass[v6_udp_off + 4..v6_udp_off + 6].copy_from_slice(&16u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&v6_udp_mf_pass[..len_v6_ump]),
        XdpAction::Pass
    );

    let (mut v6_udp_mf_drop, len_v6_umd) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_m1)], IPPROTO_UDP, 50000, 2323);
    v6_udp_mf_drop[v6_udp_off + 4..v6_udp_off + 6].copy_from_slice(&16u16.to_be_bytes());
    assert_eq!(
        xdp_filter_packet(&v6_udp_mf_drop[..len_v6_umd]),
        XdpAction::Drop
    );

    let (v6_udp_mf_deg, len_v6_umdeg) =
        build_ipv6_with_exts(&[(IPPROTO_FRAGMENT, &frag_m1)], IPPROTO_UDP, 50000, 443);
    assert_eq!(
        xdp_filter_packet(&v6_udp_mf_deg[..len_v6_umdeg]),
        XdpAction::Drop
    );

    // 13) RFC 8200 §4.5: رفض تكديس ترويستَي IPPROTO_FRAGMENT (nh=44 -> 44 -> 6 أو nh=44 -> 60 -> 44 -> 6)
    let frag_atomic = [0u8, 0, 0x00, 0x00, 0, 0, 0, 1];
    let (pkt_dup_frag, len_df1) = build_ipv6_with_exts(
        &[
            (IPPROTO_FRAGMENT, &frag_atomic),
            (IPPROTO_FRAGMENT, &frag_atomic),
        ],
        IPPROTO_TCP,
        50000,
        443,
    );
    assert_eq!(xdp_filter_packet(&pkt_dup_frag[..len_df1]), XdpAction::Drop);

    let (pkt_spaced_frag, len_df2) = build_ipv6_with_exts(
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
        xdp_filter_packet(&pkt_spaced_frag[..len_df2]),
        XdpAction::Drop
    );
}
