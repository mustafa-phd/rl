//! تصنيف عناوين `IP` القياسي للحماية ضد `SSRF` (`is_safe_ssrf_ip`).
//!
//! يوفّر نقطة حقيقة واحدة (`#![forbid(unsafe_code)]` وبصفر تبعيات خارجية) لرفض العناوين
//! الخاصة والمحلية والمحجوزة عبر `IPv4` و`IPv6` و`IPv4-mapped IPv6` قبل أي اتصال صادر.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// يعيد `true` فقط إذا كان عنوان IP عامًا وآمنًا لطلبات الخادم الصادرة (حماية ضد SSRF).
///
/// يرفض:
/// - IPv4: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` (IMDS),
///   `0.0.0.0/8`, `100.64.0.0/10` (CGNAT), `192.0.0.0/24` (IETF Protocol Assignments),
///   `192.88.99.0/24` (RFC 7526 6to4 Relay Anycast), `198.18.0.0/15` (benchmark),
///   multicast, broadcast, documentation, والمدى المحجوز (`240.0.0.0/4`).
/// - IPv6: `::1`, `::`, `fc00::/7` (ULA), `fe80::/10` (link-local), `ff00::/8` (multicast),
///   `2001::/32` (Teredo), `2001:2::/48` (benchmarking), `2001:10::/28` & `2001:20::/28` (ORCHID),
///   `2001:db8::/32` & `3fff::/20` (documentation), `2002::/16` (6to4)،
///   و **IPv4-mapped IPv6** مثل `::ffff:169.254.169.254` (يفكّ التغليف ويفحص IPv4).
#[must_use]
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
    let is_6to4_relay = a == 192 && b == 88 && c == 99;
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
        || is_6to4_relay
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_special_use_and_mapped_ssrf_ips() {
        for blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:192.88.99.1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
        ] {
            let ip: IpAddr = blocked.parse().expect("valid IP literal");
            assert!(!is_safe_ssrf_ip(ip), "must block {blocked}");
        }
    }

    #[test]
    fn allows_public_ipv4_ipv6_and_mapped_public_ipv4() {
        for allowed in [
            "1.1.1.1",
            "93.184.216.34",
            "192.88.98.1",
            "192.88.100.1",
            "2606:4700:4700::1111",
            "2606:2800:220:1::1",
            "::ffff:93.184.216.34",
        ] {
            let ip: IpAddr = allowed.parse().expect("valid IP literal");
            assert!(is_safe_ssrf_ip(ip), "must allow {allowed}");
        }
    }
}
