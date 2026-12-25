use std::net::Ipv4Addr;

use authority_primitives::{
    AuthorityError, AuthorityHost, HostHeader, HttpOrigin, HttpsIssuer, HttpsUrl, OwnedAuthority,
    ValidatedAuthority, parse_strict_port,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

fn assert_authority_validation_performs_zero_heap_allocations() {
    let (host_ok, d1) =
        measure_allocs(|| ValidatedAuthority::<HostHeader>::parse("App.Example.com:8443"));
    assert!(host_ok.is_ok());
    assert_eq!(d1, AllocDelta::ZERO);

    let (host_v6, d2) =
        measure_allocs(|| ValidatedAuthority::<HostHeader>::parse("[2001:db8::01]:443"));
    assert!(host_v6.is_ok());
    assert_eq!(d2, AllocDelta::ZERO);

    let (host_bad, d3) =
        measure_allocs(|| ValidatedAuthority::<HostHeader>::parse("bad[1].example.com"));
    assert!(host_bad.is_err());
    assert_eq!(d3, AllocDelta::ZERO);

    let (https_url, d4) = measure_allocs(|| {
        let a = ValidatedAuthority::<HttpsUrl>::parse_url("https://[2001:db8::01]/jwks.json")?;
        let b = ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]:443")?;
        Ok::<bool, AuthorityError>(a == b)
    });
    assert_eq!(https_url, Ok(true));
    assert_eq!(d4, AllocDelta::ZERO);

    let (origin_eq, d5) = measure_allocs(|| {
        let a = ValidatedAuthority::<HttpOrigin>::parse_origin("https://[2001:db8::01]")?;
        let b = ValidatedAuthority::<HttpOrigin>::parse_referer("https://[2001:db8::1]:443/home")?;
        Ok::<bool, AuthorityError>(a == b)
    });
    assert_eq!(origin_eq, Ok(true));
    assert_eq!(d5, AllocDelta::ZERO);

    let (bare_host, d6) = measure_allocs(|| AuthorityHost::parse_bare("[2001:db8::01]"));
    assert!(bare_host.is_ok());
    assert_eq!(d6, AllocDelta::ZERO);

    let (port, d7) = measure_allocs(|| parse_strict_port("8443"));
    assert_eq!(port, Some(8443));
    assert_eq!(d7, AllocDelta::ZERO);

    let (owned_ipv4, d8) = measure_allocs(|| OwnedAuthority::<HostHeader>::parse("127.0.0.1:8080"));
    let owned_ipv4 = owned_ipv4.unwrap();
    assert_eq!(owned_ipv4.host(), AuthorityHost::Ipv4(Ipv4Addr::LOCALHOST));
    assert_eq!(d8, AllocDelta::ZERO);
}

fn assert_https_issuer_cached_accessors_perform_zero_heap_allocations() {
    let owned_dns = String::from("https://idp.example.com:8443/realms/prod");
    let (dns_issuer, d_from_string) = measure_allocs(|| HttpsIssuer::from_string(owned_dns));
    let dns_issuer = dns_issuer.unwrap();
    assert_eq!(d_from_string, AllocDelta::ZERO);

    let ((dns_port, dns_path), d_dns_access) = measure_allocs(|| {
        let auth = dns_issuer.authority();
        (auth.port(), dns_issuer.path().len())
    });
    assert_eq!(dns_port, 8443);
    assert_eq!(dns_path, "/realms/prod".len());
    assert_eq!(d_dns_access, AllocDelta::ZERO);

    let ipv6_issuer = HttpsIssuer::parse("https://[2001:db8::01]/oauth2").unwrap();
    let ((v6_port, v6_path), d_v6_access) = measure_allocs(|| {
        let auth = ipv6_issuer.authority();
        (auth.port(), ipv6_issuer.path().len())
    });
    assert_eq!(v6_port, 443);
    assert_eq!(v6_path, "/oauth2".len());
    assert_eq!(d_v6_access, AllocDelta::ZERO);

    let (matched, d_match) =
        measure_allocs(|| dns_issuer.matches_str("https://idp.example.com:8443/realms/prod"));
    assert_eq!(matched, Ok(true));
    assert_eq!(d_match, AllocDelta::ZERO);
}

#[test]
fn authority_primitives_allocation_budgets_hold_sequentially() {
    assert_authority_validation_performs_zero_heap_allocations();
    assert_https_issuer_cached_accessors_perform_zero_heap_allocations();
}
