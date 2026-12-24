//! الدرس 10.4: محلّل ومرشّح حزم `XDP` نقي لـ `#![no_std]` (بصفر `unsafe` وصفر `panic!`)
//! يدعم تقشير وسوم **802.1Q VLAN (`0x8100`)** و**QinQ (`0x88A8`)** بسقف محدود،
//! وترويسات **IPv4 (`0x0800`)** و**IPv6 (`0x86DD`)** مع تتبّع محدود لترويسات امتداد IPv6
//! بسياسة إغلاق آمن (**Fail-Closed**).

/// قرار مرشّح `XDP` عند بطاقة الشبكة.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAction {
    /// تمرير الحزمة إلى مكدّس الشبكة في النواة (`XDP_PASS`).
    Pass,
    /// إسقاط الحزمة فورًا قبل تخصيص `sk_buff` (`XDP_DROP`).
    Drop,
}

/// طول ترويسة Ethernet II الأساسية بالبايت (MAC الوجهة + MAC المصدر + EtherType).
pub const ETH_HLEN: usize = 14;
/// طول وسم VLAN واحد (TCI 2B + EtherType الداخلي 2B).
pub const VLAN_TAG_LEN: usize = 4;
/// الحد الأقصى لوسوم VLAN المتداخلة المسموح بتقشيرها (802.1Q مفرد أو QinQ مزدوج).
pub const MAX_VLAN_TAGS: usize = 2;
/// طول ترويسة IPv4 الأساسية دون خيارات (`IHL = 5`).
pub const IPV4_MIN_HLEN: usize = 20;
/// طول ترويسة IPv6 الثابتة بالبايت.
pub const IPV6_HLEN: usize = 40;
/// طول ترويسة شظية IPv6 (`Fragment Header`, RFC 8200) بالبايت.
pub const IPV6_FRAG_HLEN: usize = 8;
/// الحد الأقصى لترويسات امتداد IPv6 المسموح بتتبّعها قبل الإسقاط بسياسة Fail-Closed.
pub const MAX_IPV6_EXT_HEADERS: usize = 4;
/// طول حقلي منفذ المصدر ومنفذ الوجهة في بداية ترويسة TCP/UDP.
pub const L4_PORTS_LEN: usize = 4;

/// معرّف EtherType لبروتوكول IPv4.
pub const ETH_P_IPV4: u16 = 0x0800;
/// معرّف EtherType لوسم 802.1Q VLAN (C-TAG).
pub const ETH_P_8021Q: u16 = 0x8100;
/// معرّف EtherType لوسم 802.1ad QinQ (S-TAG).
pub const ETH_P_8021AD: u16 = 0x88A8;
/// معرّف EtherType لبروتوكول IPv6.
pub const ETH_P_IPV6: u16 = 0x86DD;

/// رقم ترويسة امتداد IPv6 `Hop-by-Hop Options`.
pub const IPPROTO_HOPOPTS: u8 = 0;
/// رقم بروتوكول ICMPv4 (مسموح به صراحةً فوق IPv4 ضمن القائمة البيضاء).
pub const IPPROTO_ICMP: u8 = 1;
/// رقم بروتوكول النقل TCP في حقل IPv4 `protocol` أو IPv6 `next_header`.
pub const IPPROTO_TCP: u8 = 6;
/// رقم بروتوكول النقل UDP في حقل IPv4 `protocol` أو IPv6 `next_header`.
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

/// المنافذ المحظورة عند بطاقة الشبكة (Telnet والمنفذ البديل).
pub const BLOCKED_PORTS: [u16; 2] = [23, 2323];

/// أخطاء التحليل الصارم لحزمة شبكة (تُترجم جميعها إلى `XdpAction::Drop` بسياسة Fail-Closed).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// ترويسة Ethernet أقصر من 14 بايت.
    TruncatedEthernet,
    /// وسم 802.1Q أو QinQ مبتور قبل إكمال 4 بايت.
    TruncatedVlan,
    /// تداخل وسوم VLAN يتجاوز السقف المحدود (`MAX_VLAN_TAGS = 2`).
    TooManyVlans,
    /// ترويسة IPv4 مبتورة أو طول خياراتها يتجاوز طول الحزمة.
    TruncatedIpv4,
    /// ترويسة IPv4 مشوّهة (`version != 4` أو `IHL < 5`).
    MalformedIpv4,
    /// شظية IPv4 غير أولية (`frag_offset != 0`) لا تحمل ترويسة L4.
    FragmentedIpv4,
    /// ترويسة IPv6 الثابتة أقصر من 40 بايت.
    TruncatedIpv6,
    /// حقل إصدار IPv6 لا يساوي `6`.
    MalformedIpv6,
    /// ترويسة امتداد IPv6 مبتورة أو طولها يتجاوز طول الحزمة.
    TruncatedIpv6Ext,
    /// سلسلة ترويسات امتداد IPv6 تتجاوز السقف المحدود (`MAX_IPV6_EXT_HEADERS = 4`).
    TooManyIpv6ExtHeaders,
    /// شظية IPv6 غير أولية (`frag_offset != 0`) لا تحمل ترويسة L4.
    FragmentedIpv6,
    /// ترويسة امتداد IPv6 معتمة (`ESP = 50` أو `AH = 51`) لا يمكن فحص منافذ L4 خلفها.
    OpaqueIpv6Ext,
    /// بروتوكول IPsec معتم (`ESP = 50` أو `AH = 51`) فوق IPv4 لا يمكن فحص منافذ L4 خلفه.
    OpaqueIpsec,
    /// بروتوكول نقل أو نفق أو ترويسة امتداد IPv6 غير مدرجة في القائمة البيضاء (مثل الأنفاق `4`/`41`/`47` أو امتدادات RFC 7045 `135`/`139`/`140`).
    UnsupportedProtocol,
    /// ترويسة TCP/UDP مبتورة قبل إكمال منفذَي المصدر والوجهة (4 بايت).
    TruncatedL4,
}

/// بيانات الطبقة الثالثة (L3) المستخرجة من الحزمة دون تخصيص Heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L3Info {
    Ipv4 {
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
    },
    Ipv6 {
        src: [u8; 16],
        dst: [u8; 16],
        next_header: u8,
    },
}

/// نتيجة التحليل الصفري النسخ لحزمة IPv4 أو IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPacket {
    /// عدد وسوم VLAN التي جرى تقشيرها (`0` أو `1` أو `2`).
    pub vlan_depth: u8,
    /// بيانات ترويسة IPv4 أو IPv6.
    pub l3: L3Info,
    /// `(src_port, dst_port)` إذا كان بروتوكول النقل TCP أو UDP، وإلا `None`.
    pub l4_ports: Option<(u16, u16)>,
}

/// يقرأ شريحة ثابتة الطول عند إزاحة محددة بحساب آمن (`checked_add`) يوافق استدلال مدقّق eBPF.
#[inline]
fn read_be_u16(pkt: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = pkt.get(offset..end)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// يحلّل حزمة Ethernet مع تقشير محدود لوسوم 802.1Q (`0x8100`) وQinQ (`0x88A8`)
/// ثم يستخرج ترويسة IPv4 (`0x0800`) أو IPv6 (`0x86DD`) ومنافذ TCP/UDP.
///
/// - يعيد `Ok(None)` لبروتوكولات EtherType غير IP (مثل ARP `0x0806`).
/// - يعيد `Ok(Some(ParsedPacket))` لحزمة IPv4/IPv6 سليمة.
/// - يعيد `Err(ParseError)` لأي ترويسة مبتورة أو مشوّهة أو تجاوز لسقف VLAN (سياسة Fail-Closed).
pub fn parse_xdp_packet(pkt: &[u8]) -> Result<Option<ParsedPacket>, ParseError> {
    if pkt.len() < ETH_HLEN {
        return Err(ParseError::TruncatedEthernet);
    }

    let mut ethertype = read_be_u16(pkt, 12).ok_or(ParseError::TruncatedEthernet)?;
    let mut offset = ETH_HLEN;
    let mut vlan_depth: u8 = 0;

    // حلقة محدودة السقف (حتى وسمين فقط: 802.1Q أو QinQ) يقبلها مدقّق eBPF ساكنًا.
    for _ in 0..MAX_VLAN_TAGS {
        if ethertype != ETH_P_8021Q && ethertype != ETH_P_8021AD {
            break;
        }
        let next_offset = offset
            .checked_add(VLAN_TAG_LEN)
            .ok_or(ParseError::TruncatedVlan)?;
        if next_offset > pkt.len() {
            return Err(ParseError::TruncatedVlan);
        }
        let inner_type_offset = offset.checked_add(2).ok_or(ParseError::TruncatedVlan)?;
        ethertype = read_be_u16(pkt, inner_type_offset).ok_or(ParseError::TruncatedVlan)?;
        offset = next_offset;
        vlan_depth += 1;
    }

    // رفض أي تداخل يتجاوز وسمين (إغلاق آمن ضد التحايل بتكديس وسوم VLAN).
    if ethertype == ETH_P_8021Q || ethertype == ETH_P_8021AD {
        return Err(ParseError::TooManyVlans);
    }

    match ethertype {
        ETH_P_IPV4 => parse_ipv4(pkt, offset, vlan_depth).map(Some),
        ETH_P_IPV6 => parse_ipv6(pkt, offset, vlan_depth).map(Some),
        _ => Ok(None),
    }
}

fn parse_ipv4(pkt: &[u8], offset: usize, vlan_depth: u8) -> Result<ParsedPacket, ParseError> {
    let min_end = offset
        .checked_add(IPV4_MIN_HLEN)
        .ok_or(ParseError::TruncatedIpv4)?;
    let hdr = pkt.get(offset..min_end).ok_or(ParseError::TruncatedIpv4)?;

    let version = hdr[0] >> 4;
    let ihl = (hdr[0] & 0x0F) as usize;
    if version != 4 || ihl < 5 {
        return Err(ParseError::MalformedIpv4);
    }

    let ipv4_hlen = ihl.checked_mul(4).ok_or(ParseError::TruncatedIpv4)?;
    let l4_offset = offset
        .checked_add(ipv4_hlen)
        .ok_or(ParseError::TruncatedIpv4)?;
    if l4_offset > pkt.len() {
        return Err(ParseError::TruncatedIpv4);
    }

    // التحقق من حقل total_length (البايتان 2..4) وتقييد تحليل L4 بحدود حزمة IPv4 المعلنة
    // لمنع تهريب حزم محشوّة بحشو Ethernet الصفري (60 بايت مع total_length = 20).
    let total_length = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    if total_length < ipv4_hlen {
        return Err(ParseError::MalformedIpv4);
    }
    let ip_end = offset
        .checked_add(total_length)
        .ok_or(ParseError::TruncatedIpv4)?;
    let ip_pkt = pkt.get(offset..ip_end).ok_or(ParseError::TruncatedIpv4)?;

    // رفض شظايا IPv4 غير الأولية (`frag_offset != 0`) بسياسة Fail-Closed لأنها لا تحمل ترويسة L4.
    if (u16::from_be_bytes([hdr[6], hdr[7]]) & 0x1FFF) != 0 {
        return Err(ParseError::FragmentedIpv4);
    }

    let proto = hdr[9];
    let src = [hdr[12], hdr[13], hdr[14], hdr[15]];
    let dst = [hdr[16], hdr[17], hdr[18], hdr[19]];
    let l4_ports = match proto {
        IPPROTO_TCP | IPPROTO_UDP => Some(parse_l4_ports(ip_pkt, ipv4_hlen)?),
        IPPROTO_ICMP => None,
        IPPROTO_ESP | IPPROTO_AH => return Err(ParseError::OpaqueIpsec),
        _ => return Err(ParseError::UnsupportedProtocol),
    };

    Ok(ParsedPacket {
        vlan_depth,
        l3: L3Info::Ipv4 { src, dst, proto },
        l4_ports,
    })
}

fn parse_ipv6(pkt: &[u8], offset: usize, vlan_depth: u8) -> Result<ParsedPacket, ParseError> {
    let ipv6_end = offset
        .checked_add(IPV6_HLEN)
        .ok_or(ParseError::TruncatedIpv6)?;
    let hdr = pkt.get(offset..ipv6_end).ok_or(ParseError::TruncatedIpv6)?;

    let version = hdr[0] >> 4;
    if version != 6 {
        return Err(ParseError::MalformedIpv6);
    }

    // التحقق من حقل payload_length (البايتان 4..6) وتقييد تتبّع الامتدادات وتحليل L4
    // بحدود حزمة IPv6 المعلنة فقط دون قراءة حشو Ethernet اللاحق.
    let payload_length = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    let ip_end = ipv6_end
        .checked_add(payload_length)
        .ok_or(ParseError::TruncatedIpv6)?;
    let ip_pkt = pkt.get(offset..ip_end).ok_or(ParseError::TruncatedIpv6)?;

    let mut next_header = hdr[6];
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&hdr[8..24]);
    dst.copy_from_slice(&hdr[24..40]);

    let mut cursor = IPV6_HLEN;

    // حلقة محدودة السقف (حتى MAX_IPV6_EXT_HEADERS = 4) لتتبّع ترويسات امتداد IPv6
    // بحساب آمن (checked_add / checked_mul) داخل شريحة IPv6 المعلنة وبإغلاق آمن (Fail-Closed).
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_header {
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS => {
                let prefix_end = cursor.checked_add(2).ok_or(ParseError::TruncatedIpv6Ext)?;
                let prefix = ip_pkt
                    .get(cursor..prefix_end)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let ext_units = usize::from(prefix[1])
                    .checked_add(1)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let ext_len = ext_units
                    .checked_mul(8)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let next_cursor = cursor
                    .checked_add(ext_len)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                if next_cursor > ip_pkt.len() {
                    return Err(ParseError::TruncatedIpv6Ext);
                }
                next_header = prefix[0];
                cursor = next_cursor;
            }
            IPPROTO_FRAGMENT => {
                let next_cursor = cursor
                    .checked_add(IPV6_FRAG_HLEN)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let frag = ip_pkt
                    .get(cursor..next_cursor)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                // في ترويسة شظية IPv6 (RFC 8200 §4.5): أعلى 13 بتّ من البايتين [2..4] هي frag_offset
                if (u16::from_be_bytes([frag[2], frag[3]]) & 0xFFF8) != 0 {
                    return Err(ParseError::FragmentedIpv6);
                }
                next_header = frag[0];
                cursor = next_cursor;
            }
            IPPROTO_ESP | IPPROTO_AH => {
                return Err(ParseError::OpaqueIpv6Ext);
            }
            _ => break,
        }
    }

    // رفض أي سلسلة امتداد تتجاوز السقف المحدود أو تنتهي بترويسة معتمة أو بروتوكول غير مدرج بالقائمة البيضاء (Fail-Closed).
    let l4_ports = match next_header {
        IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | IPPROTO_DSTOPTS => {
            return Err(ParseError::TooManyIpv6ExtHeaders);
        }
        IPPROTO_ESP | IPPROTO_AH => {
            return Err(ParseError::OpaqueIpv6Ext);
        }
        IPPROTO_TCP | IPPROTO_UDP => Some(parse_l4_ports(ip_pkt, cursor)?),
        IPPROTO_ICMPV6 => None,
        _ => return Err(ParseError::UnsupportedProtocol),
    };

    Ok(ParsedPacket {
        vlan_depth,
        l3: L3Info::Ipv6 {
            src,
            dst,
            next_header,
        },
        l4_ports,
    })
}

fn parse_l4_ports(ip_pkt: &[u8], l4_offset: usize) -> Result<(u16, u16), ParseError> {
    let l4_end = l4_offset
        .checked_add(L4_PORTS_LEN)
        .ok_or(ParseError::TruncatedL4)?;
    let l4 = ip_pkt
        .get(l4_offset..l4_end)
        .ok_or(ParseError::TruncatedL4)?;
    let src_port = u16::from_be_bytes([l4[0], l4[1]]);
    let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
    Ok((src_port, dst_port))
}

/// مرشّح حزم `XDP` صفري الاعتماديات بسياسة Fail-Closed للترويسات المبتورة/المشوّهة والأنفاق وتجاوز الامتدادات.
///
/// - يُسقط أي إطار مبتور أو مشوّه أو يتجاوز وسمَي VLAN (`XdpAction::Drop`).
/// - يتحقّق من طول IPv4 المعلن (`total_length >= IHL * 4` و`offset + total_length <= pkt.len()`)
///   وطول حمولة IPv6 (`offset + IPV6_HLEN + payload_length <= pkt.len()`) ويقيّد تحليل L4 بالحدود المعلنة فقط.
/// - يُسقِط Fail-Closed حزم IPv4 المعتمة بترويسات IPsec (`IPPROTO_ESP = 50` أو `IPPROTO_AH = 51`)
///   والأنفاق (`4` IP-in-IP، `41` IPv6-in-IPv4، `47` GRE) وأي بروتوكول غير مدرج بالقائمة البيضاء.
/// - يتتبّع ترويسات امتداد IPv6 (`Hop-by-Hop` و`Routing` و`Destination Options` والشظية الأولية `Fragment`)
///   بحلقة محدودة السقف (`MAX_IPV6_EXT_HEADERS = 4`)، ويُسقِط Fail-Closed الشظايا غير الأولية (`frag_offset != 0`)
///   وترويسات `ESP` (`50`) و`AH` (`51`) وامتدادات RFC 7045 غير المعروفة (`135`/`139`/`140`) والأنفاق (`4`/`41`/`47`).
/// - يمرّر بروتوكولات EtherType غير IP (مثل ARP `0x0806`) وبروتوكول `ICMP` (`1`) فوق IPv4 و`ICMPv6` (`58`) فوق IPv6.
/// - يُسقط حزم TCP/UDP (فوق IPv4 أو IPv6، بوسوم VLAN أو ترويسات امتداد IPv6 أو دونها) المتجهة إلى أحد `BLOCKED_PORTS`.
#[must_use = "يجب تنفيذ قرار مرشّح XDP (Pass/Drop) وعدم تجاهله"]
pub fn xdp_filter_packet(pkt: &[u8]) -> XdpAction {
    let parsed = match parse_xdp_packet(pkt) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => return XdpAction::Pass,
        Err(_) => return XdpAction::Drop,
    };

    if let Some((_src_port, dst_port)) = parsed.l4_ports {
        for &blocked in &BLOCKED_PORTS {
            if dst_port == blocked {
                return XdpAction::Drop;
            }
        }
    }

    XdpAction::Pass
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_frame(
        vlans: &[(u16, u16)],
        ihl: u8,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> ([u8; 64], usize) {
        let mut buf = [0u8; 64];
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
        let total_len = (ipv4_hlen + L4_PORTS_LEN) as u16;
        buf[off + 2..off + 4].copy_from_slice(&total_len.to_be_bytes());
        buf[off + 9] = proto;
        buf[off + 12..off + 16].copy_from_slice(&[192, 0, 2, 10]);
        buf[off + 16..off + 20].copy_from_slice(&[198, 51, 100, 20]);

        let l4 = off + ipv4_hlen;
        buf[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
        buf[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());

        (buf, l4 + 4)
    }

    fn build_ipv6_frame(
        vlans: &[(u16, u16)],
        next_header: u8,
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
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
        buf[off..off + 2].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        off += 2;

        buf[off] = 6 << 4;
        buf[off + 4..off + 6].copy_from_slice(&(L4_PORTS_LEN as u16).to_be_bytes());
        buf[off + 6] = next_header;
        buf[off + 8..off + 24].copy_from_slice(&src_ip);
        buf[off + 24..off + 40].copy_from_slice(&dst_ip);

        let l4 = off + IPV6_HLEN;
        buf[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
        buf[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());

        (buf, l4 + 4)
    }

    #[test]
    fn single_tagged_8021q_ipv4_filters_ports_and_supports_options() {
        let (drop_pkt, drop_len) =
            build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, IPPROTO_TCP, 50000, 23);
        let (pass_pkt, pass_len) =
            build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, IPPROTO_TCP, 50000, 443);
        let (opts_pkt, opts_len) =
            build_ipv4_frame(&[(ETH_P_8021Q, 200)], 6, IPPROTO_UDP, 51000, 2323);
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
        let (blocked_src_v6_tcp, len_v6_bst) =
            build_ipv6_frame(&vlans, IPPROTO_TCP, src, dst, 23, 443);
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

            let (mut v6_vlan, _) =
                build_ipv6_frame(vlans, IPPROTO_TCP, [0; 16], [0; 16], 1234, 443);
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
            v6_vlan[l3_off + 4..l3_off + 6]
                .copy_from_slice(&((L4_PORTS_LEN - 1) as u16).to_be_bytes());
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
        vlan_mf_non_initial[vlan_ip_off + 6..vlan_ip_off + 8]
            .copy_from_slice(&0x2001u16.to_be_bytes());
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

        // شظية أولية مع بتّ MF فقط (0x2000، frag_offset == 0) تحمل ترويسة L4 وتُحلَّل بشكل طبيعي
        let (mut mf_first_https, mf_len) = build_ipv4_frame(&[], 5, IPPROTO_TCP, 50000, 443);
        mf_first_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
        let parsed_mf = parse_xdp_packet(&mf_first_https[..mf_len])
            .unwrap()
            .unwrap();
        assert_eq!(parsed_mf.l4_ports, Some((50000, 443)));
        assert_eq!(
            xdp_filter_packet(&mf_first_https[..mf_len]),
            XdpAction::Pass
        );

        let (mut mf_first_telnet, mf_t_len) = build_ipv4_frame(&[], 5, IPPROTO_UDP, 50000, 2323);
        mf_first_telnet[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(
            xdp_filter_packet(&mf_first_telnet[..mf_t_len]),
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

        buf[off..off + 2].copy_from_slice(&src_port.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&dst_port.to_be_bytes());
        let payload_len = (off + 4 - (ip_off + IPV6_HLEN)) as u16;
        buf[ip_off + 4..ip_off + 6].copy_from_slice(&payload_len.to_be_bytes());
        (buf, off + 4)
    }

    #[test]
    fn ipv6_extension_headers_enforce_blocked_ports_and_allow_safe_ports() {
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

        // سلسلة من 4 ترويسات امتداد (السقف MAX_IPV6_EXT_HEADERS = 4) قبل TCP على منفذ محظور
        let frag_initial = [0u8, 0, 0x00, 0x01, 0, 0, 0, 1]; // frag_offset = 0, M = 1 (شظية أولية)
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
            let (direct_opaque, len_do) =
                build_ipv6_frame(&[], opaque, [0; 16], [0; 16], 50000, 443);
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
        let (pkt_chain5_frag, len_c5f) =
            build_ipv6_with_exts(&chain5_frag, IPPROTO_TCP, 50000, 443);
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

            let (vlan_tagged, len_v) =
                build_ipv4_frame(&[(ETH_P_8021Q, 100)], 5, opaque, 50000, 443);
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

            let (v6_tun, len_v6) =
                build_ipv6_frame(&[], tunnel_proto, [0; 16], [0; 16], 50000, 443);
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

        let (icmpv4_over_v6, len_c6) =
            build_ipv6_frame(&[], IPPROTO_ICMP, [0; 16], [0; 16], 0, 443);
        assert_eq!(
            parse_xdp_packet(&icmpv4_over_v6[..len_c6]),
            Err(ParseError::UnsupportedProtocol)
        );
        assert_eq!(
            xdp_filter_packet(&icmpv4_over_v6[..len_c6]),
            XdpAction::Drop
        );
    }
}
