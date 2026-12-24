//! التمرين 5 (درس 10.4): مرشّح حزم `XDP` بفحوصات حدود eBPF Verifier الصريحة
//! وتتبع محدود لترويسات امتداد IPv6 بسياسة الإغلاق الآمن (`Fail-Closed`).

/// قرار مرشّح `XDP` عند بطاقة الشبكة.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAction {
    Pass,
    Drop,
}

pub const ETH_HLEN: usize = 14;
pub const VLAN_TAG_LEN: usize = 4;
pub const MAX_VLAN_TAGS: usize = 2;
pub const IPV4_MIN_HLEN: usize = 20;
pub const IPV6_HLEN: usize = 40;
/// طول ترويسة شظية IPv6 (`Fragment Header`, RFC 8200) بالبايت.
pub const IPV6_FRAG_HLEN: usize = 8;
/// الحد الأقصى لترويسات امتداد IPv6 المسموح بتتبّعها قبل الإسقاط بسياسة Fail-Closed.
pub const MAX_IPV6_EXT_HEADERS: usize = 4;
pub const L4_PORTS_LEN: usize = 4;
pub const ETH_P_IPV4: u16 = 0x0800;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88A8;
pub const ETH_P_IPV6: u16 = 0x86DD;
/// رقم ترويسة امتداد IPv6 `Hop-by-Hop Options`.
pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
/// رقم ترويسة امتداد IPv6 `Routing`.
pub const IPPROTO_ROUTING: u8 = 43;
/// رقم ترويسة امتداد IPv6 `Fragment`.
pub const IPPROTO_FRAGMENT: u8 = 44;
/// رقم ترويسة IPsec `ESP` المعتمة (تُسقَط Fail-Closed لعدم إمكانية فحص L4).
pub const IPPROTO_ESP: u8 = 50;
/// رقم ترويسة IPsec `AH` المعتمة (تُسقَط Fail-Closed).
pub const IPPROTO_AH: u8 = 51;
/// رقم ترويسة امتداد IPv6 `Destination Options`.
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const BLOCKED_PORTS: [u16; 2] = [23, 2323];

/// رشّح حزمة شبكة خام وفق قيود مدقّق eBPF (حساب إزاحات محروس من الفيضان، حلقات محدودة،
/// سياسة إغلاق آمن **Fail-Closed** للترويسات المبتورة/المشوّهة وتجاوز الامتدادات، وبلا `panic!`).
///
/// ثوابت البروتوكول والأمان:
/// 1. **Ethernet (`ETH_HLEN = 14`):** الإطارات المبتورة تُسقَط (`Drop`)؛ يُقرأ `EtherType` بترتيب الشبكة (Big-Endian) عند البايتَين `12..14`.
/// 2. **وسوم `802.1Q` (`0x8100`) و`QinQ` (`0x88A8`) بسقف `MAX_VLAN_TAGS = 2`:**
///    - قشّر حتى وسمين (`VLAN_TAG_LEN = 4` لكل وسم، و`EtherType` الداخلي في آخر بايتين من الوسم).
///    - أي وسم مبتور أو تكديس يتجاوز وسمين يُسقَط (`Drop`).
/// 3. **الطبقة الثالثة (`L3`):**
///    - **`ETH_P_IPV4`:** طول أساسي `20` بايت، `version == 4`، `IHL >= 5`، اكتمال طول الترويسة الكامل (`IHL * 4`) داخل الحزمة،
///      ورفض شظايا IPv4 غير الأولية (إزاحة التجزئة ذات 13-بت في البايتَين `6..8` غير صفرية) مع قبول `DF`/`MF` عند `frag_offset == 0`،
///      وإسقاط بروتوكولات IPsec المعتمة `IPPROTO_ESP` (`50`) / `IPPROTO_AH` (`51`) بسياسة **Fail-Closed** (`Drop`).
///      أما بقية البروتوكولات غير `TCP`/`UDP` (مثل `ICMP = 1`) في حزمة IPv4 سليمة فتمرّ (`Pass`).
///    - **`ETH_P_IPV6`:** طول ثابت `40` بايت و`version == 6` مع تتبّع محدود لترويسات امتداد IPv6 حتى
///      `MAX_IPV6_EXT_HEADERS = 4` (`IPPROTO_HOPOPTS`، `IPPROTO_ROUTING`، `IPPROTO_DSTOPTS` بطول `(hdr_ext_len + 1) * 8`،
///      و`IPPROTO_FRAGMENT` بطول `IPV6_FRAG_HLEN = 8` مع قبول الشظية الأولية فقط حيث `(frag[2..4] & 0xFFF8) == 0`).
///      يُسقَط بسياسة **Fail-Closed** (`Drop`) أي ترويسة امتداد مبتورة، أو تجاوز لسقف 4 ترويسات،
///      أو شظية IPv6 غير أولية (`frag_offset != 0`)، أو ترويسة معتمة `IPPROTO_ESP` (`50`) / `IPPROTO_AH` (`51`).
///      أما بروتوكولات النقل النهائية غير `TCP`/`UDP` (مثل `ICMPv6 = 58`) فتمرّ (`Pass`).
///    - **أي `EtherType` غير IP (مثل `ARP`):** يمرّ (`Pass`).
/// 4. **الطبقة الرابعة (`L4` لـ `TCP`/`UDP`):**
///    - يشترط اكتمال منفذَي المصدر والوجهة (`L4_PORTS_LEN = 4`) وإلا `Drop`.
///    - الترشيح يطبَّق على منفذ الوجهة فقط (`dst_port` في البايتَين `2..4` من ترويسة L4) مقابل `BLOCKED_PORTS`.
#[must_use = "يجب تنفيذ قرار مرشّح XDP (Pass/Drop) وعدم تجاهله"]
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn xdp_filter_packet(pkt: &[u8]) -> XdpAction {
    todo!(
        "نفّذ مرشّح XDP وفق ثوابت البروتوكول والأمان وتتبع امتدادات IPv6 بسياسة Fail-Closed وبلا panic!"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_packet(
        vlans: &[(u16, u16)],
        ihl: u8,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> ([u8; 64], usize) {
        let mut pkt = [0u8; 64];
        let mut off = 12;
        for &(tpid, tci) in vlans {
            pkt[off..off + 2].copy_from_slice(&tpid.to_be_bytes());
            pkt[off + 2..off + 4].copy_from_slice(&tci.to_be_bytes());
            off += 4;
        }
        pkt[off..off + 2].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        off += 2;
        pkt[off] = (4 << 4) | (ihl & 0x0F);
        pkt[off + 9] = proto;
        let l4 = off + (ihl as usize) * 4;
        if l4 + 4 <= pkt.len() {
            pkt[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
            pkt[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
        }
        (pkt, l4 + 4)
    }

    fn build_ipv6_packet(
        vlans: &[(u16, u16)],
        next_header: u8,
        src_port: u16,
        dst_port: u16,
    ) -> ([u8; 80], usize) {
        let mut pkt = [0u8; 80];
        let mut off = 12;
        for &(tpid, tci) in vlans {
            pkt[off..off + 2].copy_from_slice(&tpid.to_be_bytes());
            pkt[off + 2..off + 4].copy_from_slice(&tci.to_be_bytes());
            off += 4;
        }
        pkt[off..off + 2].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        off += 2;
        pkt[off] = 6 << 4;
        pkt[off + 6] = next_header;
        let l4 = off + IPV6_HLEN;
        pkt[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
        pkt[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
        (pkt, l4 + 4)
    }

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

        buf[off..off + 2].copy_from_slice(&src_port.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&dst_port.to_be_bytes());
        (buf, off + 4)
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
    fn xdp_filter_fails_closed_on_truncated_or_malformed_headers_and_passes_non_ip() {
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

        // ترويسة IPv6 مبتورة (أقل من 40B) أو إصدار خاطئ أو L4 مبتورة -> Drop (Fail-Closed)
        let (v6, _) = build_ipv6_packet(&[], IPPROTO_TCP, 0, 443);
        assert_eq!(
            xdp_filter_packet(&v6[..ETH_HLEN + IPV6_HLEN - 1]),
            XdpAction::Drop
        );
        assert_eq!(
            xdp_filter_packet(&v6[..ETH_HLEN + IPV6_HLEN + 2]),
            XdpAction::Drop
        );

        let mut bad_v6_ver = v6;
        bad_v6_ver[ETH_HLEN] = 5 << 4;
        assert_eq!(
            xdp_filter_packet(&bad_v6_ver[..ETH_HLEN + IPV6_HLEN + 4]),
            XdpAction::Drop
        );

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

        let (mut frag_high_bits, len_frag_high) =
            build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
        frag_high_bits[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x0100u16.to_be_bytes());
        assert_eq!(
            xdp_filter_packet(&frag_high_bits[..len_frag_high]),
            XdpAction::Drop
        );

        let (mut frag_mf_non_initial, len_mf_frag) =
            build_ipv4_packet(&[(ETH_P_8021Q, 100)], 5, IPPROTO_UDP, 50000, 443);
        let vlan_ip_off = ETH_HLEN + VLAN_TAG_LEN;
        frag_mf_non_initial[vlan_ip_off + 6..vlan_ip_off + 8]
            .copy_from_slice(&0x2001u16.to_be_bytes());
        assert_eq!(
            xdp_filter_packet(&frag_mf_non_initial[..len_mf_frag]),
            XdpAction::Drop
        );

        // حزمة IPv4 غير مجزّأة مع علم DF (0x4000) وشظية أولية مع علم MF (0x2000، frag_offset == 0) تمرّان طبيعيًا
        let (mut df_https, len_df) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
        df_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x4000u16.to_be_bytes());
        assert_eq!(xdp_filter_packet(&df_https[..len_df]), XdpAction::Pass);

        let (mut mf_first_https, len_mf) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
        mf_first_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(
            xdp_filter_packet(&mf_first_https[..len_mf]),
            XdpAction::Pass
        );

        let (mut mf_first_telnet, len_mf_t) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 23);
        mf_first_telnet[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(
            xdp_filter_packet(&mf_first_telnet[..len_mf_t]),
            XdpAction::Drop
        );

        // البتّ المحجوز فقط (0x8000، frag_offset == 0) لا يثير رفضًا خاطئًا
        let (mut reserved_bit, res_len) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
        reserved_bit[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x8000u16.to_be_bytes());
        assert_eq!(xdp_filter_packet(&reserved_bit[..res_len]), XdpAction::Pass);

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
    }

    #[test]
    fn xdp_filter_walks_ipv6_extension_headers_and_enforces_ports() {
        let ext8 = [0u8; 8]; // hdr_ext_len = 0 => (0 + 1) * 8 = 8 بايت
        let mut ext16 = [0u8; 16];
        ext16[1] = 1; // hdr_ext_len = 1 => (1 + 1) * 8 = 16 بايت

        for ext_type in [IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_DSTOPTS] {
            let (drop_tcp, len_dt) =
                build_ipv6_with_exts(&[(ext_type, &ext8)], IPPROTO_TCP, 45000, 23);
            let (drop_udp, len_du) =
                build_ipv6_with_exts(&[(ext_type, &ext16)], IPPROTO_UDP, 45000, 2323);
            let (pass_https, len_ph) =
                build_ipv6_with_exts(&[(ext_type, &ext8)], IPPROTO_TCP, 45000, 443);

            assert_eq!(xdp_filter_packet(&drop_tcp[..len_dt]), XdpAction::Drop);
            assert_eq!(xdp_filter_packet(&drop_udp[..len_du]), XdpAction::Drop);
            assert_eq!(xdp_filter_packet(&pass_https[..len_ph]), XdpAction::Pass);
        }

        // سلسلة من 4 ترويسات امتداد (السقف MAX_IPV6_EXT_HEADERS = 4) تشمل شظية أولية (frag_offset = 0, M = 1)
        let frag_initial = [0u8, 0, 0x00, 0x01, 0, 0, 0, 1];
        let chain4 = [
            (IPPROTO_HOPOPTS, &ext8[..]),
            (IPPROTO_ROUTING, &ext8[..]),
            (IPPROTO_FRAGMENT, &frag_initial[..]),
            (IPPROTO_DSTOPTS, &ext8[..]),
        ];
        let (drop_chain4, len_dc4) = build_ipv6_with_exts(&chain4, IPPROTO_TCP, 50000, 23);
        let (pass_chain4, len_pc4) = build_ipv6_with_exts(&chain4, IPPROTO_TCP, 50000, 443);
        assert_eq!(xdp_filter_packet(&drop_chain4[..len_dc4]), XdpAction::Drop);
        assert_eq!(xdp_filter_packet(&pass_chain4[..len_pc4]), XdpAction::Pass);
    }

    #[test]
    fn xdp_filter_fails_closed_on_ipv6_fragments_opaque_and_excess_extensions() {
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
        let (pkt_chain5_frag, len_c5f) =
            build_ipv6_with_exts(&chain5_frag, IPPROTO_TCP, 50000, 443);
        assert_eq!(
            xdp_filter_packet(&pkt_chain5_frag[..len_c5f]),
            XdpAction::Drop
        );

        // 4) ترويسة امتداد IPv6 مبتورة (البادئة أو الجسم أو Fragment أقصر من IPV6_FRAG_HLEN = 8)
        let (pkt_ext, _) =
            build_ipv6_with_exts(&[(IPPROTO_HOPOPTS, &ext8)], IPPROTO_TCP, 50000, 443);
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
    }
}
