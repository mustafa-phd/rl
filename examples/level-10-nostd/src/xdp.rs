//! الدرس 10.4: محلّل ومرشّح حزم `XDP` نقي لـ `#![no_std]` (بصفر `unsafe` وصفر `panic!`)
//! يدعم تقشير وسوم **802.1Q VLAN (`0x8100`)** و**QinQ (`0x88A8`)** بسقف محدود،
//! وترويسات **IPv4 (`0x0800`)** و**IPv6 (`0x86DD`)** مع تتبّع محدود لترويسات امتداد IPv6
//! بسياسة إغلاق آمن (**Fail-Closed**).

use core::error::Error;
use core::fmt;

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
/// الحد الأدنى لطول ترويسة TCP الأساسية بالبايت (RFC 9293).
pub const TCP_MIN_HLEN: usize = 20;
/// الحد الأدنى لطول ترويسة UDP بالبايت (RFC 768).
pub const UDP_MIN_HLEN: usize = 8;
/// الحد الأدنى لطول ترويسة ICMPv4 أو ICMPv6 بالبايت (RFC 792 / RFC 4443: النوع + الرمز + مجموع التدقيق + 4 بايت بقية الترويسة = 8 بايت).
pub const ICMP_MIN_HLEN: usize = 8;
/// الحد الأدنى لطول حمولة ARP لـ Ethernet/IPv4 (RFC 826: 28 بايت بعد ترويسة Ethernet/VLAN).
pub const ARP_MIN_HLEN: usize = 28;

/// معرّف EtherType لبروتوكول IPv4.
pub const ETH_P_IPV4: u16 = 0x0800;
/// معرّف EtherType لبروتوكول ARP (مسموح به صراحةً ضمن قائمة غير-IP البيضاء).
pub const ETH_P_ARP: u16 = 0x0806;
/// معرّف EtherType لوسم 802.1Q VLAN (C-TAG).
pub const ETH_P_8021Q: u16 = 0x8100;
/// معرّف EtherType لوسم 802.1ad QinQ (S-TAG).
pub const ETH_P_8021AD: u16 = 0x88A8;
/// معرّف EtherType لوسم QinQ القديم (`0x9100`).
pub const ETH_P_QINQ1: u16 = 0x9100;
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
    /// معرّف EtherType غير مدرج في القائمة البيضاء (مثل MPLS `0x8847` أو PPPoE `0x8864`).
    UnsupportedEtherType,
    /// حمولة ARP أقصر من الحد الأدنى المعياري (`ARP_MIN_HLEN = 28` بايت، RFC 826).
    TruncatedArp,
    /// ترويسة IPv4 مبتورة أو طول خياراتها يتجاوز طول الحزمة.
    TruncatedIpv4,
    /// ترويسة IPv4 مشوّهة (`version != 4` أو `IHL < 5`).
    MalformedIpv4,
    /// شظية IPv4 غير أولية (`frag_offset != 0`) أو شظية أولية (`MF = 1`) بطول حمولة ليس مضاعفًا موجبًا لـ 8 بايت.
    FragmentedIpv4,
    /// ترويسة IPv6 الثابتة أقصر من 40 بايت.
    TruncatedIpv6,
    /// حقل إصدار IPv6 لا يساوي `6`.
    MalformedIpv6,
    /// ترويسة امتداد IPv6 مبتورة أو طولها يتجاوز طول الحزمة.
    TruncatedIpv6Ext,
    /// ترويسة توجيه IPv6 من النوع المهمل RH0 مع `segments_left > 0` (RFC 5095).
    DeprecatedIpv6Routing,
    /// ترويسة توجيه IPv6 بنوع غير معروف مع `segments_left > 0` (RFC 8200 §4.4).
    UnsupportedIpv6Routing,
    /// ترويسة امتداد `Hop-by-Hop` (`IPPROTO_HOPOPTS = 0`) في موضع غير الترويسة الأولى (RFC 8200 §4.1).
    MisplacedIpv6HopByHop,
    /// سلسلة ترويسات امتداد IPv6 تتجاوز السقف المحدود (`MAX_IPV6_EXT_HEADERS = 4`).
    TooManyIpv6ExtHeaders,
    /// شظية IPv6 غير أولية (`frag_offset != 0`) أو ترويسة `Fragment` مكرّرة (RFC 8200 §4.5) أو شظية أولية (`M = 1`) بطول حمولة ليس مضاعفًا موجبًا لـ 8 بايت.
    FragmentedIpv6,
    /// ترويسة امتداد IPv6 معتمة (`ESP = 50` أو `AH = 51`) لا يمكن فحص منافذ L4 خلفها.
    OpaqueIpv6Ext,
    /// بروتوكول IPsec معتم (`ESP = 50` أو `AH = 51`) فوق IPv4 لا يمكن فحص منافذ L4 خلفه.
    OpaqueIpsec,
    /// بروتوكول نقل أو نفق أو ترويسة امتداد IPv6 غير مدرجة في القائمة البيضاء (مثل الأنفاق `4`/`41`/`47` أو امتدادات RFC 7045 `135`/`139`/`140`).
    UnsupportedProtocol,
    /// ترويسة L4 مبتورة دون الحد الأدنى المعياري (`TCP_MIN_HLEN = 20`، `UDP_MIN_HLEN = 8`، `ICMP_MIN_HLEN = 8`).
    TruncatedL4,
    /// حقل طول ترويسة L4 مشوّه (`TCP data_offset < 5` أو `data_offset * 4 > remaining` أو `UDP length` غير متوافق مع حالة التجزئة).
    MalformedL4,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedEthernet => f.write_str("ترويسة Ethernet مبتورة"),
            Self::TruncatedVlan => f.write_str("وسم VLAN مبتور"),
            Self::TooManyVlans => f.write_str("تجاوز الحد الأقصى لوسوم VLAN"),
            Self::UnsupportedEtherType => f.write_str("معرّف EtherType غير مدعوم"),
            Self::TruncatedArp => f.write_str("حمولة ARP مبتورة"),
            Self::TruncatedIpv4 => f.write_str("ترويسة IPv4 مبتورة"),
            Self::MalformedIpv4 => f.write_str("ترويسة IPv4 مشوّهة"),
            Self::FragmentedIpv4 => f.write_str("شظية IPv4 مرفوضة بسياسة Fail-Closed"),
            Self::TruncatedIpv6 => f.write_str("ترويسة IPv6 مبتورة"),
            Self::MalformedIpv6 => f.write_str("ترويسة IPv6 مشوّهة"),
            Self::TruncatedIpv6Ext => f.write_str("ترويسة امتداد IPv6 مبتورة"),
            Self::DeprecatedIpv6Routing => f.write_str("ترويسة توجيه IPv6 مهملة (RH0)"),
            Self::UnsupportedIpv6Routing => f.write_str("ترويسة توجيه IPv6 غير مدعومة"),
            Self::MisplacedIpv6HopByHop => f.write_str("ترويسة Hop-by-Hop في موضع غير صالح"),
            Self::TooManyIpv6ExtHeaders => f.write_str("تجاوز الحد الأقصى لترويسات امتداد IPv6"),
            Self::FragmentedIpv6 => f.write_str("شظية IPv6 مرفوضة بسياسة Fail-Closed"),
            Self::OpaqueIpv6Ext => f.write_str("ترويسة امتداد IPv6 معتمة (ESP/AH)"),
            Self::OpaqueIpsec => f.write_str("بروتوكول IPsec معتم (ESP/AH)"),
            Self::UnsupportedProtocol => f.write_str("بروتوكول طبقة نقل غير مدعوم"),
            Self::TruncatedL4 => f.write_str("ترويسة L4 مبتورة"),
            Self::MalformedL4 => {
                f.write_str("حقل طول ترويسة L4 (TCP data_offset أو UDP length) غير صالح")
            }
        }
    }
}

impl Error for ParseError {}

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
    let bytes: [u8; 2] = pkt.get(offset..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

#[inline]
const fn is_vlan_tpid(ethertype: u16) -> bool {
    matches!(ethertype, ETH_P_8021Q | ETH_P_8021AD | ETH_P_QINQ1)
}

/// يحلّل حزمة Ethernet مع تقشير محدود لوسوم 802.1Q (`0x8100`) و802.1ad QinQ (`0x88A8`)
/// وQinQ القديم (`0x9100`) ثم يستخرج ترويسة IPv4 (`0x0800`) أو IPv6 (`0x86DD`) ومنافذ TCP/UDP.
///
/// - يعيد `Ok(None)` لبروتوكول `ETH_P_ARP` (`0x0806`) فقط بشرط اكتمال `ARP_MIN_HLEN = 28` بايت (RFC 826).
/// - يعيد `Ok(Some(ParsedPacket))` لحزمة IPv4/IPv6 سليمة.
/// - يعيد `Err(ParseError)` لأي ترويسة مبتورة أو مشوّهة أو تجاوز لسقف VLAN أو EtherType غير معروف (سياسة Fail-Closed).
pub fn parse_xdp_packet(pkt: &[u8]) -> Result<Option<ParsedPacket>, ParseError> {
    if pkt.len() < ETH_HLEN {
        return Err(ParseError::TruncatedEthernet);
    }

    let mut ethertype = read_be_u16(pkt, 12).ok_or(ParseError::TruncatedEthernet)?;
    let mut offset = ETH_HLEN;
    let mut vlan_depth: u8 = 0;

    // حلقة محدودة السقف (حتى وسمين فقط: 802.1Q أو 802.1ad أو QinQ القديم 0x9100) يقبلها مدقّق eBPF ساكنًا.
    for _ in 0..MAX_VLAN_TAGS {
        if !is_vlan_tpid(ethertype) {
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
    if is_vlan_tpid(ethertype) {
        return Err(ParseError::TooManyVlans);
    }

    match ethertype {
        ETH_P_IPV4 => parse_ipv4(pkt, offset, vlan_depth).map(Some),
        ETH_P_IPV6 => parse_ipv6(pkt, offset, vlan_depth).map(Some),
        ETH_P_ARP => {
            let arp_end = offset
                .checked_add(ARP_MIN_HLEN)
                .ok_or(ParseError::TruncatedArp)?;
            if arp_end > pkt.len() {
                return Err(ParseError::TruncatedArp);
            }
            Ok(None)
        }
        _ => Err(ParseError::UnsupportedEtherType),
    }
}

fn parse_ipv4(pkt: &[u8], offset: usize, vlan_depth: u8) -> Result<ParsedPacket, ParseError> {
    let min_end = offset
        .checked_add(IPV4_MIN_HLEN)
        .ok_or(ParseError::TruncatedIpv4)?;
    let hdr: &[u8; IPV4_MIN_HLEN] = pkt
        .get(offset..min_end)
        .and_then(|s| s.try_into().ok())
        .ok_or(ParseError::TruncatedIpv4)?;
    let [
        ver_ihl,
        _,
        tot0,
        tot1,
        _,
        _,
        ff0,
        ff1,
        _,
        proto,
        _,
        _,
        s0,
        s1,
        s2,
        s3,
        d0,
        d1,
        d2,
        d3,
    ] = *hdr;

    let version = ver_ihl >> 4;
    let ihl = (ver_ihl & 0x0F) as usize;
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
    let total_length = usize::from(u16::from_be_bytes([tot0, tot1]));
    if total_length < ipv4_hlen {
        return Err(ParseError::MalformedIpv4);
    }
    let ip_end = offset
        .checked_add(total_length)
        .ok_or(ParseError::TruncatedIpv4)?;
    let ip_pkt = pkt.get(offset..ip_end).ok_or(ParseError::TruncatedIpv4)?;

    // رفض شظايا IPv4 غير الأولية (`frag_offset != 0`) والشظايا الأولية (`MF = 1`, `frag_offset == 0`)
    // التي لا يكون طول حمولتها مضاعفًا موجبًا لـ 8 بايت (RFC 791) بسياسة Fail-Closed.
    let flags_frag = u16::from_be_bytes([ff0, ff1]);
    if (flags_frag & 0x1FFF) != 0 {
        return Err(ParseError::FragmentedIpv4);
    }
    let is_more_fragments = (flags_frag & 0x2000) != 0;
    if is_more_fragments {
        let frag_payload_len = ip_pkt.len().saturating_sub(ipv4_hlen);
        if frag_payload_len == 0 || !frag_payload_len.is_multiple_of(8) {
            return Err(ParseError::FragmentedIpv4);
        }
    }

    let src = [s0, s1, s2, s3];
    let dst = [d0, d1, d2, d3];
    let l4_ports = match proto {
        IPPROTO_TCP => Some(parse_tcp_ports(ip_pkt, ipv4_hlen)?),
        IPPROTO_UDP => Some(parse_udp_ports(ip_pkt, ipv4_hlen, is_more_fragments)?),
        IPPROTO_ICMP => {
            ensure_min_l4_len(ip_pkt, ipv4_hlen, ICMP_MIN_HLEN)?;
            None
        }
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
    let (&[ver_tc, _, _, _, pl0, pl1, mut next_header, _], addr_bytes) = hdr
        .split_first_chunk::<8>()
        .ok_or(ParseError::TruncatedIpv6)?;
    let (&src, dst_slice) = addr_bytes
        .split_first_chunk::<16>()
        .ok_or(ParseError::TruncatedIpv6)?;
    let dst: [u8; 16] = dst_slice
        .try_into()
        .map_err(|_| ParseError::TruncatedIpv6)?;

    let version = ver_tc >> 4;
    if version != 6 {
        return Err(ParseError::MalformedIpv6);
    }

    // التحقق من حقل payload_length (البايتان 4..6) وتقييد تتبّع الامتدادات وتحليل L4
    // بحدود حزمة IPv6 المعلنة فقط دون قراءة حشو Ethernet اللاحق.
    let payload_length = usize::from(u16::from_be_bytes([pl0, pl1]));
    let ip_end = ipv6_end
        .checked_add(payload_length)
        .ok_or(ParseError::TruncatedIpv6)?;
    let ip_pkt = pkt.get(offset..ip_end).ok_or(ParseError::TruncatedIpv6)?;

    let mut cursor = IPV6_HLEN;
    let mut seen_fragment = false;
    let mut is_more_fragments = false;

    // حلقة محدودة السقف (حتى MAX_IPV6_EXT_HEADERS = 4) لتتبّع ترويسات امتداد IPv6
    // بحساب آمن (checked_add / checked_mul) داخل شريحة IPv6 المعلنة وبإغلاق آمن (Fail-Closed).
    for ext_idx in 0..MAX_IPV6_EXT_HEADERS {
        match next_header {
            IPPROTO_HOPOPTS if ext_idx != 0 => {
                // RFC 8200 §4.1: يجب أن تظهر ترويسة Hop-by-Hop أولًا فورًا بعد ترويسة IPv6 فقط.
                return Err(ParseError::MisplacedIpv6HopByHop);
            }
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS => {
                let prefix_end = cursor.checked_add(2).ok_or(ParseError::TruncatedIpv6Ext)?;
                let [ext_next, ext_hdr_len] = ip_pkt
                    .get(cursor..prefix_end)
                    .and_then(|s| <[u8; 2]>::try_from(s).ok())
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let ext_units = usize::from(ext_hdr_len)
                    .checked_add(1)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let ext_len = ext_units
                    .checked_mul(8)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let next_cursor = cursor
                    .checked_add(ext_len)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let ext = ip_pkt
                    .get(cursor..next_cursor)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                if next_header == IPPROTO_ROUTING {
                    // RFC 5095 وRFC 8200 §4.4: رفض ترويسة RH0 وأي نوع توجيه غير معروف عند `segments_left > 0`؛
                    // لا تُمرَّر ترويسة التوجيه إلا عندما يكون `segments_left == 0`.
                    let [_, _, routing_type, segments_left, ..] = *ext else {
                        return Err(ParseError::TruncatedIpv6Ext);
                    };
                    if segments_left > 0 {
                        return Err(if routing_type == 0 {
                            ParseError::DeprecatedIpv6Routing
                        } else {
                            ParseError::UnsupportedIpv6Routing
                        });
                    }
                }
                next_header = ext_next;
                cursor = next_cursor;
            }
            IPPROTO_FRAGMENT => {
                // RFC 8200 §4.5: يُحظر تكديس أكثر من ترويسة Fragment واحدة في الحزمة نفسها.
                if seen_fragment {
                    return Err(ParseError::FragmentedIpv6);
                }
                seen_fragment = true;
                let next_cursor = cursor
                    .checked_add(IPV6_FRAG_HLEN)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let frag = ip_pkt
                    .get(cursor..next_cursor)
                    .ok_or(ParseError::TruncatedIpv6Ext)?;
                let [frag_next, _, fo0, fo1, ..] = *frag else {
                    return Err(ParseError::TruncatedIpv6Ext);
                };
                // في ترويسة شظية IPv6 (RFC 8200 §4.5): أعلى 13 بتّ من البايتين [2..4] هي frag_offset
                // والبتّ الأدنى (0x0001) هو علم M (More Fragments).
                let frag_off_flags = u16::from_be_bytes([fo0, fo1]);
                if (frag_off_flags & 0xFFF8) != 0 {
                    return Err(ParseError::FragmentedIpv6);
                }
                if (frag_off_flags & 0x0001) != 0 {
                    let frag_payload_len = ip_pkt.len().saturating_sub(next_cursor);
                    if frag_payload_len == 0 || !frag_payload_len.is_multiple_of(8) {
                        return Err(ParseError::FragmentedIpv6);
                    }
                    is_more_fragments = true;
                }
                next_header = frag_next;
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
        IPPROTO_TCP => Some(parse_tcp_ports(ip_pkt, cursor)?),
        IPPROTO_UDP => Some(parse_udp_ports(ip_pkt, cursor, is_more_fragments)?),
        IPPROTO_ICMPV6 => {
            ensure_min_l4_len(ip_pkt, cursor, ICMP_MIN_HLEN)?;
            None
        }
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

fn ensure_min_l4_len(ip_pkt: &[u8], l4_offset: usize, min_len: usize) -> Result<(), ParseError> {
    let l4_end = l4_offset
        .checked_add(min_len)
        .ok_or(ParseError::TruncatedL4)?;
    if l4_end > ip_pkt.len() {
        return Err(ParseError::TruncatedL4);
    }
    Ok(())
}

fn parse_tcp_ports(ip_pkt: &[u8], l4_offset: usize) -> Result<(u16, u16), ParseError> {
    let min_end = l4_offset
        .checked_add(TCP_MIN_HLEN)
        .ok_or(ParseError::TruncatedL4)?;
    let tcp = ip_pkt
        .get(l4_offset..min_end)
        .ok_or(ParseError::TruncatedL4)?;
    let [sp0, sp1, dp0, dp1, _, _, _, _, _, _, _, _, off_byte, ..] = *tcp else {
        return Err(ParseError::TruncatedL4);
    };
    // RFC 9293 §3.1: حقل Data Offset (أعلى 4 بتّات من البايت 12) بعدد كلمات 32-بت:
    // يجب أن يكون `>= 5` (20 بايت) وألا يتجاوز الطول المتبقي من حزمة L3.
    let data_offset = usize::from(off_byte >> 4);
    if data_offset < 5 {
        return Err(ParseError::MalformedL4);
    }
    let tcp_hlen = data_offset.checked_mul(4).ok_or(ParseError::MalformedL4)?;
    let remaining = ip_pkt
        .len()
        .checked_sub(l4_offset)
        .ok_or(ParseError::MalformedL4)?;
    if tcp_hlen > remaining {
        return Err(ParseError::MalformedL4);
    }
    let src_port = u16::from_be_bytes([sp0, sp1]);
    let dst_port = u16::from_be_bytes([dp0, dp1]);
    Ok((src_port, dst_port))
}

fn parse_udp_ports(
    ip_pkt: &[u8],
    l4_offset: usize,
    is_more_fragments: bool,
) -> Result<(u16, u16), ParseError> {
    let min_end = l4_offset
        .checked_add(UDP_MIN_HLEN)
        .ok_or(ParseError::TruncatedL4)?;
    let udp = ip_pkt
        .get(l4_offset..min_end)
        .ok_or(ParseError::TruncatedL4)?;
    let [sp0, sp1, dp0, dp1, len0, len1, ..] = *udp else {
        return Err(ParseError::TruncatedL4);
    };
    // RFC 768: حقل UDP Length (البايتان 4..6) يعبّر عن طول رزمة UDP الكاملة:
    // - عند عدم وجود شظايا لاحقة (`is_more_fragments == false`): يجب أن يحقّق `UDP_MIN_HLEN <= udp_len <= remaining`.
    // - في الشظية الأولية المتبوعة بشظايا (`MF = 1` / `M = 1`): يجب أن يتجاوز طول الشظية الحالية (`udp_len > remaining`).
    let udp_len = usize::from(u16::from_be_bytes([len0, len1]));
    let remaining = ip_pkt
        .len()
        .checked_sub(l4_offset)
        .ok_or(ParseError::MalformedL4)?;
    let valid_len = if is_more_fragments {
        udp_len > remaining
    } else {
        udp_len >= UDP_MIN_HLEN && udp_len <= remaining
    };
    if !valid_len {
        return Err(ParseError::MalformedL4);
    }
    let src_port = u16::from_be_bytes([sp0, sp1]);
    let dst_port = u16::from_be_bytes([dp0, dp1]);
    Ok((src_port, dst_port))
}

/// مرشّح حزم `XDP` صفري الاعتماديات بسياسة Fail-Closed للترويسات المبتورة/المشوّهة والأنفاق وتجاوز الامتدادات.
///
/// - يُسقط أي إطار مبتور أو مشوّه أو يتجاوز وسمَي VLAN (`XdpAction::Drop`).
/// - يتحقّق من طول IPv4 المعلن (`total_length >= IHL * 4` و`offset + total_length <= pkt.len()`)
///   وطول حمولة IPv6 (`offset + IPV6_HLEN + payload_length <= pkt.len()`) ويقيّد تحليل L4 بالحدود المعلنة فقط.
/// - يفرض الحدود الدنيا لترويسات L4 (`TCP_MIN_HLEN = 20`، `UDP_MIN_HLEN = 8`، `ICMP_MIN_HLEN = 8`)
///   ويتحقّق من صحة حقل `TCP data_offset` (`>= 5` و`data_offset * 4 <= remaining` وفق RFC 9293 §3.1)
///   وحقل `UDP length` (`UDP_MIN_HLEN <= length <= remaining` للحزمة الكاملة أو الشظية الذرية،
///   و`length > remaining` للشظية الأولية عند `MF = 1` / `M = 1` وفق RFC 768) بحساب محروس من الفيضان،
///   ويُسقِط الشظايا الأولية (`MF = 1` / `M = 1` عند `frag_offset == 0`) إذا لم يكن طول حمولتها مضاعفًا موجبًا لـ 8 بايت.
/// - يُسقِط Fail-Closed حزم IPv4 المعتمة بترويسات IPsec (`IPPROTO_ESP = 50` أو `IPPROTO_AH = 51`)
///   والأنفاق (`4` IP-in-IP، `41` IPv6-in-IPv4، `47` GRE) وأي بروتوكول غير مدرج بالقائمة البيضاء.
/// - يتتبّع ترويسات امتداد IPv6 (`Hop-by-Hop` في التكرار `0` فقط وفق RFC 8200 §4.1، و`Routing` مع رفض RH0
///   وأي نوع توجيه غير معروف عند `segments_left > 0` وفق RFC 5095 وRFC 8200 §4.4، و`Destination Options`،
///   وترويسة `Fragment` واحدة على الأكثر وفق RFC 8200 §4.5) بحلقة محدودة السقف (`MAX_IPV6_EXT_HEADERS = 4`)،
///   ويُسقِط Fail-Closed الشظايا غير الأولية (`frag_offset != 0`) وتكرار ترويسة `Fragment` وترويسات `ESP` (`50`)
///   و`AH` (`51`) وامتدادات RFC 7045 غير المعروفة (`135`/`139`/`140`) والأنفاق (`4`/`41`/`47`).
/// - يمرّر خارج IPv4/IPv6 بروتوكول `ETH_P_ARP` (`0x0806`) فقط بشرط اكتمال `ARP_MIN_HLEN = 28` بايت (RFC 826)،
///   ويمرّر `IPPROTO_ICMP` (`1`) فوق IPv4 و`IPPROTO_ICMPV6` (`58`) فوق IPv6 بشرط اكتمال `ICMP_MIN_HLEN = 8` بايت،
///   ويُسقِط أي `EtherType` غير معروف (`MPLS = 0x8847`، `PPPoE = 0x8864`) بسياسة Fail-Closed.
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
