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
}

#[test]
fn parse_icmp_v4_and_v6_pmtud_packets() {
    let v4_ok = [3u8, 4, 0, 0, 0, 0, 0x05, 0x78]; // MTU = 1400
    assert_eq!(parse_icmp_frag_needed_mtu(&v4_ok), Ok(1400));

    let v4_small = [3u8, 4, 0, 0, 0, 0, 0x00, 0x30]; // MTU = 48 < 68
    assert_eq!(
        parse_icmp_frag_needed_mtu(&v4_small),
        Err(IpLinkError::InvalidMtu(48))
    );
    assert_eq!(
        parse_icmp_frag_needed_mtu(&[3, 4, 0]),
        Err(IpLinkError::TruncatedPacket)
    );

    let v6_ok = [2u8, 0, 0, 0, 0, 0, 0x05, 0x00]; // MTU = 1280
    assert_eq!(parse_icmpv6_packet_too_big_mtu(&v6_ok), Ok(1280));

    let v6_too_small = [2u8, 0, 0, 0, 0, 0, 0x04, 0xFF]; // MTU = 1279 < 1280
    assert_eq!(
        parse_icmpv6_packet_too_big_mtu(&v6_too_small),
        Err(IpLinkError::InvalidMtu(1279))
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
}
