use super::*;

#[test]
fn rfc6598_cgnat_range_boundaries() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("ip_link.rs"))
        .expect("ip_link.rs must parse cleanly");
    ast.assert_non_exhaustive("src/ip_link.rs", &["IpLinkError"])
        .expect("حارس #[non_exhaustive] على IpLinkError");
    ast.assert_newtype_private("src/ip_link.rs", "PrefixLenV4")
        .expect("حارس خصوصية الحقل الداخلي في PrefixLenV4");
    ast.assert_newtype_private("src/ip_link.rs", "CgnatPort")
        .expect("حارس خصوصية الحقل الداخلي في CgnatPort");

    assert_eq!(PrefixLenV4::new(33), Err(IpLinkError::InvalidPrefixLen(33)));
    assert_eq!(CgnatPort::new(1023), None);
    assert_eq!(CgnatPort::new(1024).map(CgnatPort::get), Some(1024));

    assert!(is_rfc6598_cgnat(Ipv4Addr::new(100, 64, 0, 0)));
    assert!(is_rfc6598_cgnat(Ipv4Addr::new(100, 127, 255, 255)));
    assert!(!is_rfc6598_cgnat(Ipv4Addr::new(100, 63, 255, 255)));
    assert!(!is_rfc6598_cgnat(Ipv4Addr::new(100, 128, 0, 0)));
    assert!(!is_rfc6598_cgnat(Ipv4Addr::new(10, 0, 0, 1)));
}

#[test]
fn ipv4_cidr_contains_handles_zero_and_host_prefixes() {
    let p0 = PrefixLenV4::new(0).expect("/0 valid");
    assert!(ipv4_prefix_contains(
        Ipv4Addr::new(0, 0, 0, 0),
        p0,
        Ipv4Addr::new(203, 0, 113, 7)
    ));

    let p24 = PrefixLenV4::new(24).expect("/24 valid");
    assert!(ipv4_prefix_contains(
        Ipv4Addr::new(192, 0, 2, 0),
        p24,
        Ipv4Addr::new(192, 0, 2, 200)
    ));
    // Non-canonical CIDR network address with non-zero host bits must also be masked
    assert!(ipv4_prefix_contains(
        Ipv4Addr::new(192, 0, 2, 99),
        p24,
        Ipv4Addr::new(192, 0, 2, 1)
    ));
    assert!(!ipv4_prefix_contains(
        Ipv4Addr::new(192, 0, 2, 99),
        p24,
        Ipv4Addr::new(192, 0, 3, 1)
    ));
    assert!(!ipv4_prefix_contains(
        Ipv4Addr::new(192, 0, 2, 0),
        p24,
        Ipv4Addr::new(192, 0, 3, 1)
    ));

    let p32 = PrefixLenV4::new(32).expect("/32 valid");
    assert!(ipv4_prefix_contains(
        Ipv4Addr::new(198, 51, 100, 9),
        p32,
        Ipv4Addr::new(198, 51, 100, 9)
    ));
    assert!(!ipv4_prefix_contains(
        Ipv4Addr::new(198, 51, 100, 9),
        p32,
        Ipv4Addr::new(198, 51, 100, 10)
    ));

    // Non-byte CIDR boundaries (/10, /20, /25) reject naive octet-slice comparisons
    let p10 = PrefixLenV4::new(10).expect("/10 valid");
    assert!(ipv4_prefix_contains(
        Ipv4Addr::new(100, 64, 0, 0),
        p10,
        Ipv4Addr::new(100, 127, 255, 255)
    ));
    assert!(ipv4_prefix_contains(
        Ipv4Addr::new(100, 99, 1, 2),
        p10,
        Ipv4Addr::new(100, 64, 0, 1)
    ));
    assert!(!ipv4_prefix_contains(
        Ipv4Addr::new(100, 64, 0, 0),
        p10,
        Ipv4Addr::new(100, 63, 255, 255)
    ));
    assert!(!ipv4_prefix_contains(
        Ipv4Addr::new(100, 64, 0, 0),
        p10,
        Ipv4Addr::new(100, 128, 0, 0)
    ));

    let p20 = PrefixLenV4::new(20).expect("/20 valid");
    assert!(ipv4_prefix_contains(
        Ipv4Addr::new(198, 18, 16, 0),
        p20,
        Ipv4Addr::new(198, 18, 31, 255)
    ));
    assert!(!ipv4_prefix_contains(
        Ipv4Addr::new(198, 18, 16, 0),
        p20,
        Ipv4Addr::new(198, 18, 15, 255)
    ));
    assert!(!ipv4_prefix_contains(
        Ipv4Addr::new(198, 18, 16, 0),
        p20,
        Ipv4Addr::new(198, 18, 32, 0)
    ));

    let p25 = PrefixLenV4::new(25).expect("/25 valid");
    assert!(ipv4_prefix_contains(
        Ipv4Addr::new(192, 0, 2, 128),
        p25,
        Ipv4Addr::new(192, 0, 2, 255)
    ));
    assert!(!ipv4_prefix_contains(
        Ipv4Addr::new(192, 0, 2, 128),
        p25,
        Ipv4Addr::new(192, 0, 2, 127)
    ));
    assert!(ipv4_prefix_contains(
        Ipv4Addr::new(192, 0, 2, 0),
        p25,
        Ipv4Addr::new(192, 0, 2, 127)
    ));
    assert!(!ipv4_prefix_contains(
        Ipv4Addr::new(192, 0, 2, 0),
        p25,
        Ipv4Addr::new(192, 0, 2, 128)
    ));
}

#[test]
fn parse_icmp_v4_and_v6_pmtud_packets() {
    let v4_ok = [3u8, 4, 0, 0, 0, 0, 0x05, 0x78]; // MTU = 1400
    assert_eq!(parse_icmp_frag_needed_mtu(&v4_ok), Ok(1400));
    let v4_min_ok = [3u8, 4, 0, 0, 0, 0, 0x00, 0x44]; // MTU = 68 (RFC 791 floor)
    assert_eq!(parse_icmp_frag_needed_mtu(&v4_min_ok), Ok(68));

    let v4_below_min = [3u8, 4, 0, 0, 0, 0, 0x00, 0x43]; // MTU = 67 < 68
    assert_eq!(
        parse_icmp_frag_needed_mtu(&v4_below_min),
        Err(IpLinkError::InvalidMtu(67))
    );
    let v4_small = [3u8, 4, 0, 0, 0, 0, 0x00, 0x30]; // MTU = 48 < 68
    assert_eq!(
        parse_icmp_frag_needed_mtu(&v4_small),
        Err(IpLinkError::InvalidMtu(48))
    );
    assert_eq!(
        parse_icmp_frag_needed_mtu(&[3, 4, 0]),
        Err(IpLinkError::TruncatedPacket)
    );
    assert_eq!(
        parse_icmp_frag_needed_mtu(&[8, 0, 0, 0, 0, 0, 0x05, 0x78]),
        Err(IpLinkError::TruncatedPacket)
    );
    // Type=3 with Code!=4 must be rejected; packets >8 bytes with Type=3 Code=4 must succeed
    assert_eq!(
        parse_icmp_frag_needed_mtu(&[3, 3, 0, 0, 0, 0, 0x05, 0x78]),
        Err(IpLinkError::TruncatedPacket)
    );
    let v4_longer = [3u8, 4, 0, 0, 0, 0, 0x05, 0x78, 0xAA, 0xBB, 0xCC, 0xDD];
    assert_eq!(parse_icmp_frag_needed_mtu(&v4_longer), Ok(1400));

    let v6_ok = [2u8, 0, 0, 0, 0, 0, 0x05, 0x00]; // MTU = 1280
    assert_eq!(parse_icmpv6_packet_too_big_mtu(&v6_ok), Ok(1280));
    let v6_longer = [2u8, 0, 0, 0, 0, 0, 0x05, 0x00, 0x11, 0x22, 0x33, 0x44];
    assert_eq!(parse_icmpv6_packet_too_big_mtu(&v6_longer), Ok(1280));

    // Full 4-byte ICMPv6 MTU > 65535 (0x0001_0000 = 65536)
    let v6_four_byte_mtu = [2u8, 0, 0, 0, 0x00, 0x01, 0x00, 0x00];
    assert_eq!(
        parse_icmpv6_packet_too_big_mtu(&v6_four_byte_mtu),
        Ok(65_536)
    );

    let v6_too_small = [2u8, 0, 0, 0, 0, 0, 0x04, 0xFF]; // MTU = 1279 < 1280
    assert_eq!(
        parse_icmpv6_packet_too_big_mtu(&v6_too_small),
        Err(IpLinkError::InvalidMtu(1279))
    );
    assert_eq!(
        parse_icmpv6_packet_too_big_mtu(&[2, 0, 0, 0, 0]),
        Err(IpLinkError::TruncatedPacket)
    );
    assert_eq!(
        parse_icmpv6_packet_too_big_mtu(&[2, 1, 0, 0, 0, 0, 0x05, 0x00]),
        Err(IpLinkError::TruncatedPacket)
    );
    // Type!=2 with Code=0 must be rejected
    assert_eq!(
        parse_icmpv6_packet_too_big_mtu(&[1, 0, 0, 0, 0, 0, 0x05, 0x00]),
        Err(IpLinkError::TruncatedPacket)
    );
}

#[test]
fn cgnat_port_allocation_wraps_and_reports_exhaustion() {
    let base = CgnatPort::new(40_000).expect("valid dynamic port");
    let mut pool = [false; 3];
    let p1 = allocate_cgnat_port(&mut pool, base, 2).expect("slot 2");
    let p2 = allocate_cgnat_port(&mut pool, base, 2).expect("wrap to slot 0");
    let p3 = allocate_cgnat_port(&mut pool, base, 2).expect("slot 1");
    assert_eq!(p1.get(), 40_002);
    assert_eq!(p2.get(), 40_000);
    assert_eq!(p3.get(), 40_001);
    assert_eq!(
        allocate_cgnat_port(&mut pool, base, 0),
        Err(IpLinkError::PoolExhausted)
    );

    let mut empty: [bool; 0] = [];
    assert_eq!(
        allocate_cgnat_port(&mut empty, base, 0),
        Err(IpLinkError::PoolExhausted)
    );

    // preferred_offset >= pool.len() must wrap via modulo without panicking
    let mut wrap_pool = [false; 3];
    let wrapped = allocate_cgnat_port(&mut wrap_pool, base, 5).expect("5 % 3 == slot 2");
    assert_eq!(wrapped.get(), 40_002);
    assert_eq!(wrap_pool, [false, false, true]);

    let max_base = CgnatPort::new(u16::MAX).expect("65535 valid");
    let mut overflow_pool = [true, false];
    assert_eq!(
        allocate_cgnat_port(&mut overflow_pool, max_base, 1),
        Err(IpLinkError::PoolExhausted)
    );
    // Pool must remain unmutated on Err
    assert_eq!(overflow_pool, [true, false]);
}
