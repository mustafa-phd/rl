use super::*;

#[test]
fn ssrf_guard_blocks_private_imds_and_ipv4_mapped_ipv6() {
    let blocked = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "0.1.2.3",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "fec0::1",
        "100::1",
        "::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::127.0.0.1",
        "2002:7f00:0001::1",
        "2001:0000::1",
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.5",
        "::ffff:0:169.254.169.254",
        "2001:2::1",
        "2001:10::1",
        "2001:20::1",
        "3fff::1",
    ];
    for raw in blocked {
        let ip = IpAddr::from_str(raw).unwrap();
        assert!(!is_safe_ssrf_ip(ip), "expected SSRF guard to block {raw}");
    }

    let allowed = [
        "93.184.216.34",
        "1.1.1.1",
        "2606:2800:220:1:248:1893:25c8:1946",
    ];
    for raw in allowed {
        let ip = IpAddr::from_str(raw).unwrap();
        assert!(is_safe_ssrf_ip(ip), "expected SSRF guard to allow {raw}");
    }
}

#[test]
fn open_redirect_validator_blocks_bypasses() {
    let allowed = ["app.example.com", "docs.example.com"];
    assert_eq!(
        validate_safe_redirect("/dashboard?tab=security", &allowed).unwrap(),
        "/dashboard?tab=security"
    );
    assert_eq!(
        validate_safe_redirect("https://docs.example.com/guide", &allowed).unwrap(),
        "https://docs.example.com/guide"
    );
    assert_eq!(
        validate_safe_redirect("https://docs.example.com:443/guide?v=1#top", &allowed).unwrap(),
        "https://docs.example.com:443/guide?v=1#top"
    );
    assert_eq!(
        validate_safe_redirect("https://docs.example.com?next=1", &allowed).unwrap(),
        "https://docs.example.com?next=1"
    );

    for bad in [
        "//evil.com",
        "/\\evil.com",
        "/%5cevil.com",
        "/%5Cevil.com",
        "/%2f%2fevil.com",
        "/%2fevil.com",
        "/%2F%2Fevil.com",
        "/%2f%5cevil.com",
        "/%255cevil.com",
        "/%255Cevil.com",
        "/%252f%252fevil.com",
        "/%09/evil.com",
        "/%0d%0aSet-Cookie:pwn=1",
        "/%20//evil.com",
        "/%5",
        "/%ZZevil.com",
        "javascript:alert(1)",
        "https://evil.com/phish",
        "https://app.example.com@evil.com",
        "https://app.example.com%40evil.com",
        "https://user@app.example.com/home",
        "https://user%40app.example.com/home",
        "https://app.example.com/%5cevil.com",
        "https://evil.com?app.example.com",
        "https://evil.com#app.example.com",
        "https://app.example.com:notaport/guide",
        "https://app.example.com:99999/guide",
        "https://app.example.com:0/guide",
        "https://app.example.com:/guide",
        "https://app.example.com:443:80/guide",
        "https://app.example.com\r\n/guide",
        "http://app.example.com/downgrade",
    ] {
        assert_eq!(
            validate_safe_redirect(bad, &allowed),
            Err(RedirectError::UnsafeRedirect),
            "expected redirect to reject {bad}"
        );
    }

    // مسار نسبي شرعي يحوي ترميزًا سليمًا داخل الاستعلام يظل مسموحًا
    assert_eq!(
        validate_safe_redirect("/search?q=rust%20security&next=%2Fhome", &allowed).unwrap(),
        "/search?q=rust%20security&next=%2Fhome"
    );
    // `@` الشرعية داخل المسار أو الاستعلام (خارج مكوّن المرجع (`authority`)) تُقبل بأمان
    assert_eq!(
        validate_safe_redirect("https://app.example.com/@alice", &allowed).unwrap(),
        "https://app.example.com/@alice"
    );
    assert_eq!(
        validate_safe_redirect("https://app.example.com/reset?email=a@b.com", &allowed).unwrap(),
        "https://app.example.com/reset?email=a@b.com"
    );
}

#[test]
fn open_redirect_enforces_port_allowlist() {
    let allowed = ["app.example.com", "docs.example.com"];

    // Default HTTPS allowlist permits implicit port and explicit :443 only
    assert!(validate_safe_redirect("https://app.example.com/home", &allowed).is_ok());
    assert!(validate_safe_redirect("https://app.example.com:443/home", &allowed).is_ok());

    for disallowed_port in [
        "https://app.example.com:80/home",
        "https://app.example.com:8080/home",
        "https://app.example.com:8443/home",
        "https://docs.example.com:9000/admin",
    ] {
        assert_eq!(
            validate_safe_redirect(disallowed_port, &allowed),
            Err(RedirectError::UnsafeRedirect),
            "expected disallowed port to be rejected: {disallowed_port}"
        );
    }

    // Custom port allowlist permits explicitly listed ports and rejects others
    assert!(
        validate_safe_redirect_with_ports(
            "https://app.example.com:8443/home",
            &allowed,
            &[443, 8443]
        )
        .is_ok()
    );
    assert_eq!(
        validate_safe_redirect_with_ports(
            "https://app.example.com:8080/home",
            &allowed,
            &[443, 8443]
        ),
        Err(RedirectError::UnsafeRedirect)
    );

    // Bracketed IPv6 literals with implicit or explicit port
    let ipv6_allowed = ["[::1]", "[2001:db8::1]"];
    assert!(validate_safe_redirect("https://[::1]/home", &ipv6_allowed).is_ok());
    assert!(validate_safe_redirect("https://[2001:db8::1]:443/home", &ipv6_allowed).is_ok());
    assert!(
        validate_safe_redirect_with_ports(
            "https://[2001:db8::1]:8443/home",
            &ipv6_allowed,
            &[443, 8443]
        )
        .is_ok()
    );
    for bad_ipv6 in [
        "https://[::1]:8080/home",
        "https://[::2]/home",
        "https://[not-ipv6]/home",
        "https://[::1/home",
        "https://[::1]extra/home",
        "https://::1/home",
    ] {
        assert_eq!(
            validate_safe_redirect(bad_ipv6, &ipv6_allowed),
            Err(RedirectError::UnsafeRedirect),
            "expected invalid/disallowed IPv6 redirect to be rejected: {bad_ipv6}"
        );
    }

    // Canonical IPv6 matching ([2001:db8::01] == [2001:db8::1])
    assert!(validate_safe_redirect("https://[2001:db8::01]/home", &ipv6_allowed).is_ok());
    assert!(
        validate_safe_redirect(
            "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443/home",
            &ipv6_allowed
        )
        .is_ok()
    );

    // DNS label and stray bracket rejection even when echoed in allowlist
    let overlong_label = "a".repeat(64);
    for bad_host in [
        "-bad.example.com",
        "bad-.example.com",
        "a..example.com",
        "app[1].example.com",
        "app.example.com]",
        overlong_label.as_str(),
    ] {
        let target = format!("https://{bad_host}/home");
        assert_eq!(
            validate_safe_redirect(&target, &[bad_host]),
            Err(RedirectError::UnsafeRedirect),
            "expected invalid DNS/bracket redirect to be rejected: {target}"
        );
    }
}

#[test]
fn ssrf_pinned_webhook_target_blocks_numeric_ip_pinning_bypasses() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let public_pinned = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);

    // Valid domain URL bound to validated public IP
    let domain_ok =
        validate_pinned_webhook_target("https://hooks.example.com/events", public_pinned)
            .expect("public domain with matching pinned public IP must succeed");
    assert_eq!(domain_ok.host(), "hooks.example.com");
    assert_eq!(domain_ok.pinned_addr(), public_pinned);

    // Valid public IP literal matching pinned IP and port
    let ip_ok = validate_pinned_webhook_target("https://93.184.216.34/events", public_pinned)
        .expect("matching public IP literal must succeed");
    assert_eq!(ip_ok.pinned_addr(), public_pinned);

    // Numeric IP literals pointing to loopback/IMDS/private/CGNAT/IPv6/legacy-IPv4 must fail
    // even when caller supplies a safe pinned public SocketAddr (reqwest::ClientBuilder::resolve
    // ignores overrides for numeric IP URLs).
    for bypass_url in [
        "http://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
        "https://100.64.0.1/cgnat",
        "https://[::1]/admin",
        "https://[::ffff:127.0.0.1]/admin",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://2130706433/admin",
        "https://0x7f000001/admin",
        "https://0177.0.0.1/admin",
        "https://localhost/admin",
        "https://1.1.1.1/different-public-ip",
    ] {
        assert!(
            validate_pinned_webhook_target(bypass_url, public_pinned).is_err(),
            "validate_pinned_webhook_target must reject bypass URL {bypass_url}"
        );
    }

    // Unsafe pinned SocketAddr must always be rejected even for a domain URL
    let loopback_pinned = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    assert_eq!(
        validate_pinned_webhook_target("https://hooks.example.com/events", loopback_pinned),
        Err(SsrfError::BlockedIp)
    );
}
