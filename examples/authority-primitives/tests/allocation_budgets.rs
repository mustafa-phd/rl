use authority_primitives::{
    AuthorityError, AuthorityHost, HostHeader, HttpOrigin, HttpsUrl, ValidatedAuthority,
    parse_strict_port,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

#[test]
fn authority_validation_performs_zero_heap_allocations() {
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
}
