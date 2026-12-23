//! حارس SSRF لمنع الطلبات الصادرة إلى الشبكات الخاصة وعناوين السحابة (`169.254.169.254`) وIPv4-mapped IPv6.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;

/// أخطاء التحقق من عناوين SSRF الصادرة.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SsrfError {
    #[error("SSRF target IP address is blocked (private, loopback, link-local, or reserved)")]
    BlockedIp,
}

/// يعيد `true` فقط إذا كان عنوان IP عامًا وآمنًا لطلبات الخادم الصادرة (حماية ضد SSRF).
///
/// يرفض:
/// - IPv4: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` (IMDS),
///   `0.0.0.0/8`, `100.64.0.0/10` (CGNAT), multicast, broadcast, documentation, والمدى المحجوز.
/// - IPv6: `::1`, `::`, `fc00::/7` (ULA), `fe80::/10` (link-local), `ff00::/8` (multicast),
///   `2001:db8::/32` (documentation)، و **IPv4-mapped IPv6** مثل `::ffff:169.254.169.254`.
pub fn is_safe_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_safe_ipv4(v4),
        IpAddr::V6(v6) => is_safe_ipv6(v6),
    }
}

fn is_safe_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_this_network = a == 0;
    let is_benchmark = a == 198 && (b == 18 || b == 19);
    let is_ietf_protocol = a == 192 && b == 0 && c == 0;
    let is_reserved = a >= 240;

    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || v4.is_unspecified()
        || is_cgnat
        || is_this_network
        || is_benchmark
        || is_ietf_protocol
        || is_reserved)
}

fn is_safe_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_safe_ipv4(mapped_v4);
    }

    let segs = v6.segments();
    // Global Unicast allowlist: require 2000::/3 so non-global space (loopback, unspecified,
    // ULA, link-local, site-local, multicast, NAT64, discard, IPv4-compatible, and SIIT
    // ::ffff:0:0/96) fails closed.
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }

    // Exclude reserved/special-purpose sub-ranges inside 2000::/3:
    // - 2001::/32 (Teredo)
    // - 2001:2::/48 (benchmarking)
    // - 2001:10::/28 & 2001:20::/28 (ORCHID / ORCHIDv2)
    // - 2001:db8::/32 & 3fff::/20 (documentation)
    // - 2002::/16 (6to4)
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
    let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000;
    let is_orchid =
        segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020);
    let is_documentation = (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000);
    let is_6to4 = segs[0] == 0x2002;

    !(is_teredo || is_benchmarking || is_orchid || is_documentation || is_6to4)
}

/// يتحقق من أن `SocketAddr` المثبَّت بعد حل DNS يشير إلى عنوان عام آمن.
pub fn validate_ssrf_socket_addr(addr: SocketAddr) -> Result<SocketAddr, SsrfError> {
    if is_safe_ssrf_ip(addr.ip()) {
        Ok(addr)
    } else {
        Err(SsrfError::BlockedIp)
    }
}
