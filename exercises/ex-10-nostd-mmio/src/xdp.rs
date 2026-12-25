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
/// الحد الأدنى لطول ترويسة TCP الأساسية بالبايت (RFC 9293).
pub const TCP_MIN_HLEN: usize = 20;
/// الحد الأدنى لطول ترويسة UDP بالبايت (RFC 768).
pub const UDP_MIN_HLEN: usize = 8;
/// الحد الأدنى لطول ترويسة ICMPv4 أو ICMPv6 بالبايت (RFC 792 / RFC 4443: 8 بايت).
pub const ICMP_MIN_HLEN: usize = 8;
/// الحد الأدنى لطول حمولة ARP لـ Ethernet/IPv4 (RFC 826: 28 بايت بعد ترويسة Ethernet/VLAN).
pub const ARP_MIN_HLEN: usize = 28;
pub const ETH_P_IPV4: u16 = 0x0800;
/// معرّف EtherType لبروتوكول ARP (مسموح به صراحةً ضمن قائمة غير-IP البيضاء).
pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88A8;
/// معرّف EtherType لوسم QinQ القديم (`0x9100`).
pub const ETH_P_QINQ1: u16 = 0x9100;
pub const ETH_P_IPV6: u16 = 0x86DD;
/// رقم ترويسة امتداد IPv6 `Hop-by-Hop Options`.
pub const IPPROTO_HOPOPTS: u8 = 0;
/// رقم بروتوكول ICMPv4 (مسموح به صراحةً فوق IPv4 ضمن القائمة البيضاء).
pub const IPPROTO_ICMP: u8 = 1;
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
/// رقم بروتوكول ICMPv6 (مسموح به صراحةً فوق IPv6 ضمن القائمة البيضاء).
pub const IPPROTO_ICMPV6: u8 = 58;
/// رقم ترويسة امتداد IPv6 `Destination Options`.
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const BLOCKED_PORTS: [u16; 2] = [23, 2323];

/// رشّح حزمة شبكة خام وفق قيود مدقّق eBPF (حساب إزاحات محروس من الفيضان، حلقات محدودة،
/// سياسة إغلاق آمن **Fail-Closed** للترويسات المبتورة/المشوّهة والأنفاق وتجاوز الامتدادات، وبلا `panic!`).
///
/// يمرّ الفحص بأربع مراحل متتابعة؛ أي فشل في مرحلة واحدة يُسقِط الحزمة فورًا (`XdpAction::Drop`):
///
/// 1. **Ethernet (`ETH_HLEN = 14`) ووسوم VLAN/QinQ (`MAX_VLAN_TAGS = 2`):**
///    - الإطار الأقصر من `14` بايت يُسقَط (`Drop`)؛ يُقرأ `EtherType` بترتيب الشبكة (Big-Endian) عند `12..14`.
///    - تُقشَّر حتى وسمين (`VLAN_TAG_LEN = 4` لكل وسم) من `0x8100` (`802.1Q`) أو `0x88A8` (`802.1ad`)
///      أو `0x9100` (`QinQ` القديم)؛ أي وسم مبتور أو تكديس يتجاوز وسمين يُسقَط (`Drop`).
/// 2. **قائمة `EtherType` المغلقة (`Fail-Closed`):**
///    - يُمرَّر `ETH_P_ARP` (`0x0806`) فقط بشرط اكتمال `ARP_MIN_HLEN = 28` بايت بعد Ethernet/VLAN (`RFC 826`)، وإلا `Drop`.
///    - تُوجَّه `ETH_P_IPV4` (`0x0800`) و`ETH_P_IPV6` (`0x86DD`) إلى فحص الطبقة الثالثة أدناه.
///    - أي `EtherType` غير مدرج (مثل `MPLS = 0x8847` أو `PPPoE = 0x8864`) يُسقَط (`Drop`).
/// 3. **الطبقة الثالثة (`L3`) وتقييد الشريحة والشظايا وامتدادات IPv6:**
///    - **`ETH_P_IPV4`:** يشترط `IPV4_MIN_HLEN = 20` و`version == 4` و`IHL >= 5`، و`total_length >= IHL * 4`
///      و`offset + total_length <= pkt.len()`، مع قصّ تحليل L4 داخل `offset..offset + total_length` فقط
///      لمنع قراءة حشو Ethernet الصفري.
///      - **قواعد الشظايا (RFC 791):** تُرفَض كل شظية غير أولية (`(flags_frag & 0x1FFF) != 0`).
///        وعند الشظية الأولية مع تفعيل `MF = 1` (`0x2000`, `frag_offset == 0`)، يجب أن يكون طول حمولة
///        الشظية (`total_length - IHL * 4`) مضاعفًا موجبًا لـ `8` بايت (`> 0 && % 8 == 0`) وإلا `Drop`؛
///        أما `DF` (`0x4000`) والبتّ المحجوز مع `frag_offset == 0` فتُقبل طبيعيًا.
///      - **قائمة البروتوكولات البيضاء:** لغير `TCP`/`UDP` يُمرَّر `IPPROTO_ICMP` (`1`) فقط بشرط اكتمال
///        `ICMP_MIN_HLEN = 8` بايت، وتُسقَط IPsec (`50`/`51`) والأنفاق (`4`/`41`/`47`) وأي بروتوكول آخر.
///    - **`ETH_P_IPV6`:** يشترط `IPV6_HLEN = 40` و`version == 6` و`offset + 40 + payload_length <= pkt.len()`،
///      مع قصّ تتبّع الامتدادات وتحليل L4 بهذه الشريحة فقط.
///      - **تتبّع الامتدادات (`MAX_IPV6_EXT_HEADERS = 4`):**
///        - `IPPROTO_HOPOPTS` (`0`): يُقبل في التكرار `0` فقط (`RFC 8200 §4.1`) ويُسقَط في أي موضع لاحق.
///        - `IPPROTO_ROUTING` (`43`): وفق `RFC 5095` و`RFC 8200 §4.4` تُرفَض **كل** ترويسة توجيه تحمل
///          `segments_left > 0` مهما كان `routing_type` (بما يشمل `RH0` و`RH2` وأي نوع غير معروف)؛
///          تُمرَّر ترويسة التوجيه فقط عندما يكون `segments_left == 0`.
///        - `IPPROTO_DSTOPTS` (`60`): طول `(hdr_ext_len + 1) * 8`.
///        - `IPPROTO_FRAGMENT` (`44`, طول `IPV6_FRAG_HLEN = 8`, `RFC 8200 §4.5`): يُسمح بترويسة `Fragment`
///          واحدة على الأكثر في الحزمة ويُسقَط أي تكرار لها (`nh=44 -> 44`) فورًا. وتُرفَض كل شظية غير أولية
///          (`(frag[2..4] & 0xFFF8) != 0`). وعند الشظية الأولية مع `M = 1` (`0x0001`) يجب أن يكون طول
///          الحمولة المتبقية بعد ترويسة الشظية مضاعفًا موجبًا لـ `8` بايت (`> 0 && % 8 == 0`) وإلا `Drop`.
///        - يُسقَط أي امتداد مبتور أو تجاوز 4 ترويسات أو `ESP`/`AH` (`50`/`51`) أو امتدادات `RFC 7045`
///          (`135`/`139`/`140`) أو الأنفاق (`4`/`41`/`47`).
///      - **قائمة البروتوكولات البيضاء:** لغير `TCP`/`UDP` يُمرَّر `IPPROTO_ICMPV6` (`58`) فقط بشرط اكتمال
///        `ICMP_MIN_HLEN = 8` بايت داخل `payload_length`.
/// 4. **الطبقة الرابعة (`L4` لـ `TCP`/`UDP`):**
///    - لا يكفي وجود `L4_PORTS_LEN = 4` بايت فقط؛ يجب اكتمال الحد الأدنى المعياري لترويسة البروتوكول داخل
///      حدود L3 المعلنة: `TCP_MIN_HLEN = 20` بايت لـ `TCP` (`RFC 9293`) و`UDP_MIN_HLEN = 8` بايت لـ `UDP`
///      (`RFC 768`)، وإلا `Drop`.
///    - **تحقق حقول الطول الداخلية (`RFC 9293 §3.1` و`RFC 768`):**
///      - في `TCP`: يجب أن يكون حقل `data_offset` (أعلى 4 بتّات من البايت 12 في ترويسة TCP) مساويًا لـ `5` على الأقل
///        (`data_offset >= 5`) وألا يتجاوز `data_offset * 4` الطول المتبقي من حزمة L3 (`data_offset * 4 <= remaining`)،
///        مع حساب محروس من الفيضان، وإلا `Drop`.
///      - في `UDP`: حقل `length` (البايتان `4..6` في ترويسة UDP بترتيب Big-Endian) يعبّر عن طول رزمة UDP الكاملة:
///        في الحزمة الكاملة أو الشظية الذرية (`MF = 0` / `M = 0`) يجب أن يحقّق `UDP_MIN_HLEN <= length <= remaining`؛
///        أما في الشظية الأولية المتبوعة بشظايا (`MF = 1` أو `M = 1`) فيجب أن يتجاوز الطول المتبقي
///        (`length > remaining`) وإلا `Drop`.
///    - يُطبَّق الحظر على منفذ الوجهة فقط (`dst_port` في البايتَين `2..4` من ترويسة L4) مقابل `BLOCKED_PORTS`.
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

    const fn min_l4_len(proto: u8) -> usize {
        match proto {
            IPPROTO_TCP => TCP_MIN_HLEN,
            IPPROTO_UDP => UDP_MIN_HLEN,
            IPPROTO_ICMP | IPPROTO_ICMPV6 => ICMP_MIN_HLEN,
            _ => L4_PORTS_LEN,
        }
    }

    fn build_ipv4_packet(
        vlans: &[(u16, u16)],
        ihl: u8,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> ([u8; 96], usize) {
        let mut pkt = [0u8; 96];
        let mut off = 12;
        for &(tpid, tci) in vlans {
            pkt[off..off + 2].copy_from_slice(&tpid.to_be_bytes());
            pkt[off + 2..off + 4].copy_from_slice(&tci.to_be_bytes());
            off += 4;
        }
        pkt[off..off + 2].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        off += 2;
        pkt[off] = (4 << 4) | (ihl & 0x0F);
        let ipv4_hlen = (ihl as usize) * 4;
        let l4_len = min_l4_len(proto);
        let total_len = (ipv4_hlen + l4_len) as u16;
        pkt[off + 2..off + 4].copy_from_slice(&total_len.to_be_bytes());
        pkt[off + 9] = proto;
        let l4 = off + ipv4_hlen;
        if l4 + l4_len <= pkt.len() {
            pkt[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
            pkt[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
            if proto == IPPROTO_TCP {
                pkt[l4 + 12] = 5 << 4;
            } else if proto == IPPROTO_UDP {
                pkt[l4 + 4..l4 + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            }
        }
        (pkt, l4 + l4_len)
    }

    fn build_ipv6_packet(
        vlans: &[(u16, u16)],
        next_header: u8,
        src_port: u16,
        dst_port: u16,
    ) -> ([u8; 96], usize) {
        let mut pkt = [0u8; 96];
        let mut off = 12;
        for &(tpid, tci) in vlans {
            pkt[off..off + 2].copy_from_slice(&tpid.to_be_bytes());
            pkt[off + 2..off + 4].copy_from_slice(&tci.to_be_bytes());
            off += 4;
        }
        pkt[off..off + 2].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        off += 2;
        pkt[off] = 6 << 4;
        let l4_len = min_l4_len(next_header);
        pkt[off + 4..off + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
        pkt[off + 6] = next_header;
        let l4 = off + IPV6_HLEN;
        pkt[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
        pkt[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
        if next_header == IPPROTO_TCP {
            pkt[l4 + 12] = 5 << 4;
        } else if next_header == IPPROTO_UDP {
            pkt[l4 + 4..l4 + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
        }
        (pkt, l4 + l4_len)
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

        let l4_len = min_l4_len(final_proto);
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

        let (mut mf_udp_drop, len_mf_udp_drop) =
            build_ipv4_packet(&[], 5, IPPROTO_UDP, 50000, 2323);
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
}
