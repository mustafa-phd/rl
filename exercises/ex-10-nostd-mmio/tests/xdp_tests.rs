//! اختبارات التمرين 5 (درس 10.4): مرشّح حزم `XDP` بفحوصات حدود eBPF Verifier الصريحة
//! وتتبع محدود لترويسات امتداد IPv6 بسياسة الإغلاق الآمن (`Fail-Closed`).

#![cfg(test)]
mod xdp_cases;

use ex_10_nostd_mmio::{
    ETH_HLEN, ETH_P_IPV4, ETH_P_IPV6, ICMP_MIN_HLEN, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP,
    IPPROTO_UDP, IPV6_HLEN, L4_PORTS_LEN, TCP_MIN_HLEN, UDP_MIN_HLEN,
};

pub(crate) const fn min_l4_len(proto: u8) -> usize {
    match proto {
        IPPROTO_TCP => TCP_MIN_HLEN,
        IPPROTO_UDP => UDP_MIN_HLEN,
        IPPROTO_ICMP | IPPROTO_ICMPV6 => ICMP_MIN_HLEN,
        _ => L4_PORTS_LEN,
    }
}

pub(crate) fn build_ipv4_packet(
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

pub(crate) fn build_ipv6_packet(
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

pub(crate) fn build_ipv6_with_exts(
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
