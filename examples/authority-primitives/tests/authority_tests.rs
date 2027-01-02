#![cfg(test)]
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};

use authority_primitives::{
    AuthorityError, AuthorityHost, AuthorityScheme, CorsAllowOrigin, CorsCredentialsMode,
    HostHeader, HttpOrigin, HttpsIssuer, HttpsUrl, OwnedAuthority, ValidatedAuthority,
    is_valid_dns_name, parse_strict_port,
};

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[test]
fn canonical_ipv6_and_case_insensitive_dns_equality() {
    let a = AuthorityHost::parse_bare("[2001:db8::01]").unwrap();
    let b = AuthorityHost::parse_bare("[2001:0DB8:0000:0000:0000:0000:0000:0001]").unwrap();
    let c = AuthorityHost::parse_bare("[2001:db8::1]").unwrap();
    assert_eq!(a, b);
    assert_eq!(b, c);

    let dns_a = AuthorityHost::parse_bare("Auth.Example.COM").unwrap();
    let dns_b = AuthorityHost::parse_bare("auth.example.com").unwrap();
    assert_eq!(dns_a, dns_b);
    assert_ne!(a, dns_a);
}

#[test]
fn rfc1035_dns_label_and_length_boundaries() {
    let label_63 = "a".repeat(63);
    let label_64 = "a".repeat(64);
    assert!(is_valid_dns_name(&label_63));
    assert!(!is_valid_dns_name(&label_64));

    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes (valid)
    let name_253 = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(61));
    assert_eq!(name_253.len(), 253);
    assert!(is_valid_dns_name(&name_253));

    // 254 bytes (invalid)
    let name_254 = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(62));
    assert_eq!(name_254.len(), 254);
    assert!(!is_valid_dns_name(&name_254));

    for invalid in [
        "",
        ".example.com",
        "example.com.",
        "a..example.com",
        "-leading.example.com",
        "trailing-.example.com",
        "bad_char.example.com",
        "bad[1].example.com",
        "bad.example.com]",
        "bad label.example.com",
    ] {
        assert!(
            !is_valid_dns_name(invalid),
            "expected invalid DNS name to fail: {invalid:?}"
        );
    }
}

#[test]
fn strict_port_validation() {
    assert_eq!(parse_strict_port("1"), Some(1));
    assert_eq!(parse_strict_port("80"), Some(80));
    assert_eq!(parse_strict_port("443"), Some(443));
    assert_eq!(parse_strict_port("65535"), Some(65535));

    for invalid in [
        "", "0", "00", "080", "0443", "+443", "-1", "65536", "99999", "443a", " 443",
    ] {
        assert_eq!(parse_strict_port(invalid), None, "port={invalid:?}");
    }
}

#[test]
fn host_header_policy_validates_and_rejects_stray_brackets_and_bad_labels() {
    let ok_dns = ValidatedAuthority::<HostHeader>::parse("App.Example.com:8443").unwrap();
    assert_eq!(
        ok_dns.host(),
        AuthorityHost::parse_bare("app.example.com").unwrap()
    );
    assert_eq!(ok_dns.explicit_port(), Some(8443));
    assert_eq!(ok_dns.effective_port(), Some(8443));
    assert_eq!(ok_dns.scheme(), None);

    let ok_ipv6 = ValidatedAuthority::<HostHeader>::parse("[2001:db8::01]").unwrap();
    let ok_ipv6_canon = ValidatedAuthority::<HostHeader>::parse("[2001:db8::1]").unwrap();
    assert_eq!(ok_ipv6, ok_ipv6_canon);
    assert_eq!(ok_ipv6.effective_port(), None);

    for bad in [
        "",
        "app[1].example.com",
        "app.example.com]",
        "app.example.com:[443]",
        "[2001:db8::1]]",
        "[[2001:db8::1]]",
        "-bad.example.com",
        "bad-.example.com",
        "a..example.com",
        "app.example.com:0443",
        "app.example.com:0",
        "evil@app.example.com",
        "app.example.com/path",
    ] {
        assert!(
            ValidatedAuthority::<HostHeader>::parse(bad).is_err(),
            "expected HostHeader to reject: {bad:?}"
        );
    }
}

#[test]
fn https_url_policy_normalizes_default_port_and_ipv6() {
    let a = ValidatedAuthority::<HttpsUrl>::parse_url("https://[2001:db8::01]/jwks.json").unwrap();
    let b = ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]:443").unwrap();
    assert_eq!(a, b);
    assert_eq!(a.port(), 443);

    let c =
        ValidatedAuthority::<HttpsUrl>::parse_url("https://[2001:db8::1]:8443/jwks.json").unwrap();
    assert_ne!(a, c);
    assert_eq!(c.port(), 8443);

    for bad in [
        "http://example.com/jwks.json",
        "https://-bad.example.com/jwks.json",
        "https://bad-.example.com/jwks.json",
        "https://auth[1].example.com/jwks.json",
        "https://auth.example.com]/jwks.json",
        "https://user@example.com/jwks.json",
        "https://example.com:0443/jwks.json",
    ] {
        assert!(
            ValidatedAuthority::<HttpsUrl>::parse_url(bad).is_err(),
            "expected HttpsUrl to reject: {bad:?}"
        );
    }
}

#[test]
fn http_origin_policy_normalizes_schemes_ports_and_ipv6() {
    let https_a = ValidatedAuthority::<HttpOrigin>::parse_origin("https://[2001:db8::01]").unwrap();
    let https_b = ValidatedAuthority::<HttpOrigin>::parse_referer(
        "https://[2001:db8::1]:443/settings?tab=1#top",
    )
    .unwrap();
    assert_eq!(https_a, https_b);
    assert_eq!(https_a.origin_scheme(), AuthorityScheme::Https);
    assert_eq!(https_a.port(), 443);

    let http_a = ValidatedAuthority::<HttpOrigin>::parse_origin("http://[::1]").unwrap();
    let http_b =
        ValidatedAuthority::<HttpOrigin>::parse_origin("http://[0:0:0:0:0:0:0:1]:80").unwrap();
    assert_eq!(http_a, http_b);
    assert_eq!(http_a.origin_scheme(), AuthorityScheme::Http);
    assert_eq!(http_a.port(), 80);

    let https_loopback = ValidatedAuthority::<HttpOrigin>::parse_origin("https://[::1]").unwrap();
    assert_ne!(http_a, https_loopback);

    // Bare origin rejects path/query/fragment
    assert_eq!(
        ValidatedAuthority::<HttpOrigin>::parse_origin("https://example.com/"),
        Err(AuthorityError::UnexpectedSuffix)
    );
    // Stray brackets and invalid DNS labels rejected
    for bad in [
        "https://app[1].example.com",
        "https://app.example.com]",
        "https://-bad.example.com",
        "https://bad-.example.com",
        "https://a..example.com",
    ] {
        assert!(
            ValidatedAuthority::<HttpOrigin>::parse_origin(bad).is_err(),
            "expected HttpOrigin::parse_origin to reject: {bad:?}"
        );
        assert!(
            ValidatedAuthority::<HttpOrigin>::parse_referer(bad).is_err(),
            "expected HttpOrigin::parse_referer to reject: {bad:?}"
        );
    }
}

#[test]
fn rejects_numeric_ipv4_dns_forms_and_preserves_numeric_subdomains() {
    // Non-canonical numeric IPv4 forms (decimal, hex, octal, shortened) are rejected everywhere
    for numeric_ipv4 in [
        "2130706433",
        "0x7f000001",
        "0X7F000001",
        "0177.0.0.1",
        "017700000001",
        "127.1",
        "0x7f.0x00.0x00.0x01",
        "127.0.0.01",
    ] {
        assert!(
            !is_valid_dns_name(numeric_ipv4),
            "numeric IPv4 form must not parse as DNS name: {numeric_ipv4:?}"
        );
        assert_eq!(
            ValidatedAuthority::<HostHeader>::parse(numeric_ipv4),
            Err(AuthorityError::InvalidDnsLabel),
            "HostHeader must reject non-canonical numeric IPv4 form: {numeric_ipv4:?}"
        );
        assert_eq!(
            ValidatedAuthority::<HttpsUrl>::parse_url(&format!("https://{numeric_ipv4}/jwks")),
            Err(AuthorityError::InvalidDnsLabel),
            "HttpsUrl must reject numeric IPv4 form: {numeric_ipv4:?}"
        );
    }

    // Canonical dotted-quad IPv4 is not a DNS name (and rejected in HttpsUrl, HttpOrigin,
    // HttpsIssuer, and parse_bare), while accepted as typed AuthorityHost::Ipv4 in HostHeader.
    assert!(!is_valid_dns_name("127.0.0.1"));
    assert_eq!(
        AuthorityHost::parse_bare("127.0.0.1"),
        Err(AuthorityError::InvalidDnsLabel)
    );
    assert_eq!(
        ValidatedAuthority::<HttpsUrl>::parse_url("https://127.0.0.1/jwks"),
        Err(AuthorityError::InvalidDnsLabel)
    );
    assert_eq!(
        ValidatedAuthority::<HttpsUrl>::parse_authority("127.0.0.1:443"),
        Err(AuthorityError::InvalidDnsLabel)
    );
    assert_eq!(
        ValidatedAuthority::<HttpOrigin>::parse_origin("http://127.0.0.1:8080"),
        Err(AuthorityError::InvalidDnsLabel)
    );
    assert_eq!(
        ValidatedAuthority::<HttpOrigin>::parse_referer("https://127.0.0.1/home"),
        Err(AuthorityError::InvalidDnsLabel)
    );
    assert_eq!(
        HttpsIssuer::parse("https://127.0.0.1"),
        Err(AuthorityError::InvalidDnsLabel)
    );

    let ipv4_with_port = ValidatedAuthority::<HostHeader>::parse("127.0.0.1:8080").unwrap();
    assert_eq!(
        ipv4_with_port.host(),
        AuthorityHost::Ipv4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(ipv4_with_port.explicit_port(), Some(8080));
    assert_eq!(ipv4_with_port.effective_port(), Some(8080));
    assert_eq!(ipv4_with_port.host().to_string(), "127.0.0.1");

    let ipv4_bare = ValidatedAuthority::<HostHeader>::parse("127.0.0.1").unwrap();
    assert_eq!(ipv4_bare.host(), AuthorityHost::Ipv4(Ipv4Addr::LOCALHOST));
    assert_eq!(ipv4_bare.explicit_port(), None);
    assert_eq!(ipv4_bare.effective_port(), None);

    let owned_ipv4 = OwnedAuthority::<HostHeader>::parse("127.0.0.1:8080").unwrap();
    assert_eq!(owned_ipv4.host(), AuthorityHost::Ipv4(Ipv4Addr::LOCALHOST));
    assert_eq!(owned_ipv4, ipv4_with_port);
    assert_eq!(ipv4_with_port, owned_ipv4);
    assert_eq!(hash_of(&owned_ipv4), hash_of(&ipv4_with_port));
    assert_eq!(owned_ipv4.to_string(), "127.0.0.1:8080");
    assert_ne!(
        owned_ipv4.host(),
        AuthorityHost::parse_bare("localhost").unwrap()
    );
    assert_ne!(owned_ipv4.host(), AuthorityHost::Ipv6(Ipv6Addr::LOCALHOST));

    // Numeric non-final labels remain valid DNS names
    for valid_dns in ["123.example.com", "10.0.example.com", "0x1.example.com"] {
        assert!(
            is_valid_dns_name(valid_dns),
            "expected valid DNS name with numeric subdomain: {valid_dns:?}"
        );
        assert!(ValidatedAuthority::<HostHeader>::parse(valid_dns).is_ok());
    }
}

#[test]
fn case_insensitive_schemes_and_at_sign_in_non_authority_segments() {
    let lower =
        ValidatedAuthority::<HttpsUrl>::parse_url("https://example.com/@alice/profile").unwrap();
    let upper =
        ValidatedAuthority::<HttpsUrl>::parse_url("HTTPS://Example.COM/@alice/profile").unwrap();
    let mixed =
        ValidatedAuthority::<HttpsUrl>::parse_url("HtTpS://example.com/search?email=a@b.com#@top")
            .unwrap();
    assert_eq!(lower, upper);
    assert_eq!(lower, mixed);
    assert_eq!(upper.port(), 443);

    // `@` inside authority remains rejected as user-info smuggling
    for bad in [
        "HTTPS://user@example.com/profile",
        "https://example.com@evil.com/profile",
    ] {
        assert_eq!(
            ValidatedAuthority::<HttpsUrl>::parse_url(bad),
            Err(AuthorityError::InvalidCharacters),
            "expected @ in authority to be rejected: {bad:?}"
        );
    }

    // Case-insensitive HTTP and HTTPS schemes in HttpOrigin
    let orig_https = ValidatedAuthority::<HttpOrigin>::parse_origin("HTTPS://Example.COM").unwrap();
    let ref_https =
        ValidatedAuthority::<HttpOrigin>::parse_referer("HtTpS://example.com:443/@alice?k=v@x")
            .unwrap();
    assert_eq!(orig_https, ref_https);
    assert_eq!(orig_https.origin_scheme(), AuthorityScheme::Https);

    let orig_http = ValidatedAuthority::<HttpOrigin>::parse_origin("HTTP://example.com").unwrap();
    let ref_http =
        ValidatedAuthority::<HttpOrigin>::parse_referer("HtTp://EXAMPLE.COM:80/path").unwrap();
    assert_eq!(orig_http, ref_http);
    assert_eq!(orig_http.origin_scheme(), AuthorityScheme::Http);
}

#[test]
fn owned_authority_preserves_canonical_equality_and_policy_semantics() {
    let owned = OwnedAuthority::<HttpOrigin>::parse_origin("HTTPS://Auth.Example.COM").unwrap();
    let borrowed_default_port =
        ValidatedAuthority::<HttpOrigin>::parse_origin("https://auth.example.com:443").unwrap();
    assert_eq!(owned, borrowed_default_port);
    assert_eq!(borrowed_default_port, owned);
    assert_eq!(owned.as_validated(), borrowed_default_port);
    assert_eq!(owned.origin_scheme(), AuthorityScheme::Https);
    assert_eq!(owned.port(), 443);
    assert_eq!(owned.to_string(), "https://auth.example.com");

    let ipv6_a = OwnedAuthority::<HttpOrigin>::parse_origin("https://[2001:db8::01]").unwrap();
    let ipv6_b = OwnedAuthority::<HttpOrigin>::parse_origin("https://[2001:db8::1]:443").unwrap();
    assert_eq!(ipv6_a, ipv6_b);

    let diff_port =
        OwnedAuthority::<HttpOrigin>::parse_origin("https://auth.example.com:8443").unwrap();
    assert_ne!(owned, diff_port);
    assert_eq!(diff_port.to_string(), "https://auth.example.com:8443");

    let host = OwnedAuthority::<HostHeader>::parse("App.Example.COM:8080").unwrap();
    assert_eq!(host.scheme(), None);
    assert_eq!(host.explicit_port(), Some(8080));
    assert_eq!(host.to_string(), "app.example.com:8080");

    let https =
        OwnedAuthority::<HttpsUrl>::parse_url("https://jwks.example.com/keys.json").unwrap();
    assert_eq!(https.port(), 443);
    assert_eq!(https.to_string(), "https://jwks.example.com");
}

#[test]
fn cors_allow_origin_enforces_wildcard_credentials_and_origin_syntax() {
    assert_eq!(
        CorsAllowOrigin::parse_with_credentials("*", CorsCredentialsMode::DisallowCredentials),
        Ok(CorsAllowOrigin::Wildcard)
    );
    assert!(CorsAllowOrigin::Wildcard.is_wildcard());
    assert_eq!(CorsAllowOrigin::Wildcard.as_exact(), None);
    assert_eq!(CorsAllowOrigin::Wildcard.to_string(), "*");

    assert_eq!(
        CorsAllowOrigin::parse_with_credentials("*", CorsCredentialsMode::AllowCredentials),
        Err(AuthorityError::WildcardWithCredentials)
    );
    assert_eq!(
        CorsAllowOrigin::parse_with_credentials(" * ", CorsCredentialsMode::AllowCredentials),
        Err(AuthorityError::WildcardWithCredentials)
    );
    assert_eq!(
        CorsAllowOrigin::parse_with_credentials(" * ", CorsCredentialsMode::DisallowCredentials),
        Err(AuthorityError::InvalidCharacters)
    );

    let exact = CorsAllowOrigin::parse_with_credentials(
        "https://app.example.com:8443",
        CorsCredentialsMode::AllowCredentials,
    )
    .unwrap();
    assert!(!exact.is_wildcard());
    assert_eq!(exact.as_exact().unwrap().port(), 8443);
    assert_eq!(exact.to_string(), "https://app.example.com:8443");

    for bad in [
        "",
        "   ",
        "null",
        "NULL",
        "javascript:alert(1)",
        "https://app.example.com\r\nX-Injected: 1",
        "https://app.example.com\nX-Injected: 1",
        "https://app.example.com/",
        "https://app.example.com/path",
        "https://a.example.com, https://b.example.com",
        "https://a.example.com,https://b.example.com",
        "https://user@app.example.com",
        "ftp://app.example.com",
    ] {
        assert!(
            CorsAllowOrigin::parse_with_credentials(bad, CorsCredentialsMode::DisallowCredentials)
                .is_err(),
            "expected CorsAllowOrigin to reject (DisallowCredentials): {bad:?}"
        );
        assert!(
            CorsAllowOrigin::parse_with_credentials(bad, CorsCredentialsMode::AllowCredentials)
                .is_err(),
            "expected CorsAllowOrigin to reject (AllowCredentials): {bad:?}"
        );
    }
}

#[test]
fn https_issuer_enforces_rfc8414_and_rfc9207_rules() {
    let root = HttpsIssuer::parse("https://idp.example.com").unwrap();
    assert_eq!(root.as_str(), "https://idp.example.com");
    assert_eq!(root.path(), "");
    assert_eq!(root.authority().port(), 443);
    assert_eq!(root.matches_str("https://idp.example.com"), Ok(true));
    // RFC 9207 exact string comparison: trailing slash does not match root
    assert_eq!(root.matches_str("https://idp.example.com/"), Ok(false));

    let tenant = HttpsIssuer::parse("https://idp.example.com:8443/realms/prod").unwrap();
    assert_eq!(tenant.path(), "/realms/prod");
    assert_eq!(tenant.authority().port(), 8443);

    let ipv6 = HttpsIssuer::parse("https://[2001:db8::1]/oauth2").unwrap();
    assert_eq!(ipv6.path(), "/oauth2");
    assert_eq!(ipv6.authority().port(), 443);

    for bad in [
        "",
        "   ",
        "http://idp.example.com",
        "ftp://idp.example.com",
        "idp.example.com",
        "https://",
        "https://user@idp.example.com",
        "https://user:pass@idp.example.com/realms/prod",
        "https://idp.example.com?foo=bar",
        "https://idp.example.com/realms/prod?x=1",
        "https://idp.example.com#frag",
        "https://idp.example.com/realms/prod#frag",
        "https://idp.example.com\\evil",
        "https://idp.example.com/path with space",
        "https://idp.example.com\r\nX-Evil: 1",
        "https://idp.example.com/realms/prod\x00",
        "https://-bad.example.com",
        "https://idp.example.com:0443",
        "https://127.0.0.1",
    ] {
        assert!(
            HttpsIssuer::parse(bad).is_err(),
            "expected HttpsIssuer::parse to reject: {bad:?}"
        );
        assert!(
            HttpsIssuer::validate_str(bad).is_err(),
            "expected HttpsIssuer::validate_str to reject: {bad:?}"
        );
    }
}

#[test]
fn https_issuer_cached_authority_and_path_cover_dns_ipv6_ports_and_paths() {
    // 1. Mixed-case DNS with default port and no path (via parse)
    let dns_default = HttpsIssuer::parse("HTTPS://IdP.Example.COM").unwrap();
    let auth = dns_default.authority();
    assert_eq!(auth.scheme(), Some(AuthorityScheme::Https));
    assert_eq!(
        auth.host(),
        AuthorityHost::parse_bare("idp.example.com").unwrap()
    );
    assert_eq!(auth.explicit_port(), None);
    assert_eq!(auth.effective_port(), Some(443));
    assert_eq!(auth.port(), 443);
    assert_eq!(dns_default.path(), "");
    assert_eq!(
        auth,
        ValidatedAuthority::<HttpsUrl>::parse_authority("idp.example.com:443").unwrap()
    );

    // 2. DNS with explicit port and nested path (via from_string)
    let dns_port_path = HttpsIssuer::from_string(String::from(
        "https://auth.example.com:8443/tenants/acme/v2",
    ))
    .unwrap();
    let auth = dns_port_path.authority();
    assert_eq!(
        auth.host(),
        AuthorityHost::parse_bare("auth.example.com").unwrap()
    );
    assert_eq!(auth.explicit_port(), Some(8443));
    assert_eq!(auth.effective_port(), Some(8443));
    assert_eq!(auth.port(), 8443);
    assert_eq!(dns_port_path.path(), "/tenants/acme/v2");

    // 3. DNS with root trailing slash
    let dns_slash = HttpsIssuer::parse("https://auth.example.com/").unwrap();
    assert_eq!(dns_slash.path(), "/");
    assert_eq!(
        dns_slash.authority().host(),
        AuthorityHost::parse_bare("auth.example.com").unwrap()
    );
    assert_eq!(dns_slash.authority().explicit_port(), None);
    assert_eq!(dns_slash.authority().port(), 443);

    // 4. IPv6 with non-canonical form, default port, and no path
    let ipv6_default = HttpsIssuer::parse("https://[2001:db8::01]").unwrap();
    let expected_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    assert_eq!(
        ipv6_default.authority().host(),
        AuthorityHost::Ipv6(expected_v6)
    );
    assert_eq!(ipv6_default.authority().explicit_port(), None);
    assert_eq!(ipv6_default.authority().effective_port(), Some(443));
    assert_eq!(ipv6_default.authority().port(), 443);
    assert_eq!(ipv6_default.path(), "");

    // 5. IPv6 with explicit port and path (via from_string)
    let ipv6_port_path =
        HttpsIssuer::from_string(String::from("https://[2001:db8::01]:9443/oauth2/issuer"))
            .unwrap();
    assert_eq!(
        ipv6_port_path.authority().host(),
        AuthorityHost::Ipv6(expected_v6)
    );
    assert_eq!(ipv6_port_path.authority().explicit_port(), Some(9443));
    assert_eq!(ipv6_port_path.authority().effective_port(), Some(9443));
    assert_eq!(ipv6_port_path.authority().port(), 9443);
    assert_eq!(ipv6_port_path.path(), "/oauth2/issuer");

    // 6. Equality, Hash, Display, Clone, and into_string preserve RFC 9207 exact string semantics
    let clone_a = HttpsIssuer::parse("https://idp.example.com:8443/realms/a").unwrap();
    let clone_b =
        HttpsIssuer::from_string(String::from("https://idp.example.com:8443/realms/a")).unwrap();
    assert_eq!(clone_a, clone_b);
    assert_eq!(hash_of(&clone_a), hash_of(&clone_b));
    assert_eq!(clone_a.to_string(), "https://idp.example.com:8443/realms/a");
    assert_eq!(
        clone_b.into_string(),
        "https://idp.example.com:8443/realms/a"
    );
}
