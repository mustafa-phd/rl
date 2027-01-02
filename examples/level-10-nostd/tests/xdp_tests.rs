#![cfg(test)]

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

#[path = "xdp_tests/ipv4_vlan.rs"]
mod ipv4_vlan;
#[path = "xdp_tests/ipv6_extensions.rs"]
mod ipv6_extensions;
#[path = "xdp_tests/l4_and_arp.rs"]
mod l4_and_arp;
