use std::net::Ipv4Addr;

use authority_primitives::{
    AuthorityError, AuthorityHost, HostHeader, HttpOrigin, HttpsIssuer, HttpsUrl, OwnedAuthority,
    ValidatedAuthority, parse_strict_port,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn assert_authority_validation_performs_zero_heap_allocations() {
    let host_ok = ALLOC.assert_zero_allocs("ValidatedAuthority<HostHeader>::parse(dns)", || {
        ValidatedAuthority::<HostHeader>::parse("App.Example.com:8443")
    });
    assert!(host_ok.is_ok());

    let host_v6 = ALLOC.assert_zero_allocs("ValidatedAuthority<HostHeader>::parse(ipv6)", || {
        ValidatedAuthority::<HostHeader>::parse("[2001:db8::01]:443")
    });
    assert!(host_v6.is_ok());

    let host_bad = ALLOC.assert_zero_allocs("ValidatedAuthority<HostHeader>::parse(bad)", || {
        ValidatedAuthority::<HostHeader>::parse("bad[1].example.com")
    });
    assert!(host_bad.is_err());

    let https_url = ALLOC.assert_zero_allocs("ValidatedAuthority<HttpsUrl> parse & eq", || {
        let a = ValidatedAuthority::<HttpsUrl>::parse_url("https://[2001:db8::01]/jwks.json")?;
        let b = ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]:443")?;
        Ok::<bool, AuthorityError>(a == b)
    });
    assert_eq!(https_url, Ok(true));

    let origin_eq = ALLOC.assert_zero_allocs("ValidatedAuthority<HttpOrigin> parse & eq", || {
        let a = ValidatedAuthority::<HttpOrigin>::parse_origin("https://[2001:db8::01]")?;
        let b = ValidatedAuthority::<HttpOrigin>::parse_referer("https://[2001:db8::1]:443/home")?;
        Ok::<bool, AuthorityError>(a == b)
    });
    assert_eq!(origin_eq, Ok(true));

    let bare_host = ALLOC.assert_zero_allocs("AuthorityHost::parse_bare", || {
        AuthorityHost::parse_bare("[2001:db8::01]")
    });
    assert!(bare_host.is_ok());

    let port = ALLOC.assert_zero_allocs("parse_strict_port", || parse_strict_port("8443"));
    assert_eq!(port, Some(8443));

    let owned_ipv4 = ALLOC
        .assert_zero_allocs("OwnedAuthority<HostHeader>::parse(ipv4)", || {
            OwnedAuthority::<HostHeader>::parse("127.0.0.1:8080")
        })
        .unwrap();
    assert_eq!(owned_ipv4.host(), AuthorityHost::Ipv4(Ipv4Addr::LOCALHOST));
}

fn assert_https_issuer_cached_accessors_perform_zero_heap_allocations() {
    let owned_dns = String::from("https://idp.example.com:8443/realms/prod");
    let dns_issuer = ALLOC
        .assert_zero_allocs("HttpsIssuer::from_string", || {
            HttpsIssuer::from_string(owned_dns)
        })
        .unwrap();

    let (dns_port, dns_path) = ALLOC.assert_zero_allocs("HttpsIssuer(dns) accessors", || {
        let auth = dns_issuer.authority();
        (auth.port(), dns_issuer.path().len())
    });
    assert_eq!(dns_port, 8443);
    assert_eq!(dns_path, "/realms/prod".len());

    let ipv6_issuer = HttpsIssuer::parse("https://[2001:db8::01]/oauth2").unwrap();
    let (v6_port, v6_path) = ALLOC.assert_zero_allocs("HttpsIssuer(ipv6) accessors", || {
        let auth = ipv6_issuer.authority();
        (auth.port(), ipv6_issuer.path().len())
    });
    assert_eq!(v6_port, 443);
    assert_eq!(v6_path, "/oauth2".len());

    let matched = ALLOC.assert_zero_allocs("HttpsIssuer::matches_str", || {
        dns_issuer.matches_str("https://idp.example.com:8443/realms/prod")
    });
    assert_eq!(matched, Ok(true));
}

#[test]
fn authority_primitives_allocation_budgets_hold_sequentially() {
    assert_authority_validation_performs_zero_heap_allocations();
    assert_https_issuer_cached_accessors_perform_zero_heap_allocations();
}
