use super::*;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::thread;

#[test]
fn test_is_safe_ssrf_ip() {
    ex_guard_kit::ParsedSource::parse(include_str!("ssrf_graphql.rs"))
        .expect("ssrf_graphql.rs must parse cleanly")
        .assert_non_exhaustive("src/protocol_dos/ssrf_graphql.rs", &["ProtocolError"])
        .expect("حارس #[non_exhaustive] على ProtocolError");
    ex_guard_kit::ParsedSource::parse(include_str!("parsing_cache.rs"))
        .expect("parsing_cache.rs must parse cleanly")
        .assert_non_exhaustive("src/protocol_dos/parsing_cache.rs", &["DosError"])
        .expect("حارس #[non_exhaustive] على DosError");

    let blocked = [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "0.1.2.3",
        "255.255.255.255",
        "224.0.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "192.0.0.1",
        "198.18.0.1",
        "198.19.255.254",
        "240.0.0.1",
        "250.1.2.3",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "2001:db8::1",
        "100::1",
        "::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::127.0.0.1",
        "2002:7f00:0001::1",
        "2001:0000::1",
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
        "::ffff:0:169.254.169.254",
        "2001:2::1",
        "2001:10::1",
        "2001:20::1",
        "3fff::1",
    ];
    for raw in blocked {
        let ip = IpAddr::from_str(raw).expect("valid test IP");
        assert!(!is_safe_ssrf_ip(ip), "must block {raw}");
    }

    let allowed = [
        "93.184.216.34",
        "1.1.1.1",
        "2606:2800:220:1:248:1893:25c8:1946",
        "::ffff:93.184.216.34",
    ];
    for raw in allowed {
        let ip = IpAddr::from_str(raw).expect("valid test IP");
        assert!(is_safe_ssrf_ip(ip), "must allow {raw}");
    }

    assert_host_level_numeric_ip_ssrf_pinning();
}

fn assert_host_level_numeric_ip_ssrf_pinning() {
    for legacy_numeric in [
        "2130706433",
        "2130706433.",
        "0x7f000001",
        "0X7F.0.0.1",
        "0177.0.0.1",
        "127.1",
        "127.0.1",
    ] {
        assert!(
            looks_like_legacy_numeric_ipv4(legacy_numeric),
            "must detect legacy numeric IPv4 host: {legacy_numeric}"
        );
    }
    for non_numeric in ["hooks.example.com", "", "1.2.3.4.5", "0x", "127..1"] {
        assert!(
            !looks_like_legacy_numeric_ipv4(non_numeric),
            "must not misclassify non-numeric host: {non_numeric}"
        );
    }

    let public_pin_80 = SocketAddr::from_str("93.184.216.34:80").expect("valid socket addr");
    let public_pin_443 = SocketAddr::from_str("93.184.216.34:443").expect("valid socket addr");
    let private_pin_443 = SocketAddr::from_str("127.0.0.1:443").expect("valid socket addr");

    for blocked_url in [
        "http://2130706433/int-loopback",
        "http://0x7f000001/hex-loopback",
        "http://0177.0.0.1/octal-loopback",
        "http://127.1/short-loopback",
        "http://localhost/admin",
        "http://LOCALHOST./admin",
        "http://api.localhost/admin",
        "http://api.LocalHost./admin",
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/admin",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
    ] {
        assert_eq!(
            validate_pinned_webhook_target(blocked_url, public_pin_80),
            Err(ProtocolError::SsrfBlockedIp),
            "must block numeric/localhost SSRF URL even with public pin: {blocked_url}"
        );
    }

    assert_eq!(
        validate_pinned_webhook_target("https://hooks.example.com/events", private_pin_443),
        Err(ProtocolError::SsrfBlockedIp)
    );
    assert_eq!(
        validate_pinned_webhook_target("https://1.1.1.1/hook", public_pin_443),
        Err(ProtocolError::SsrfPinnedIpMismatch)
    );
    for invalid_url in [
        "ftp://hooks.example.com/events",
        "https://user@hooks.example.com/events",
        "http://hooks.example.com/events",
    ] {
        assert_eq!(
            validate_pinned_webhook_target(invalid_url, public_pin_443),
            Err(ProtocolError::SsrfInvalidUrl),
            "must reject invalid scheme/userinfo/port mismatch: {invalid_url}"
        );
    }

    assert_eq!(
        validate_pinned_webhook_target("https://93.184.216.34/hook", public_pin_443),
        Ok(public_pin_443)
    );
    assert_eq!(
        validate_pinned_webhook_target("https://hooks.example.com/events", public_pin_443),
        Ok(public_pin_443)
    );
}

#[test]
fn test_validate_safe_redirect() {
    let allowed = ["app.example.com", "docs.example.com"];
    assert!(validate_safe_redirect("/dashboard?tab=1", &allowed));
    assert!(validate_safe_redirect(
        "https://docs.example.com/security",
        &allowed
    ));
    assert!(validate_safe_redirect(
        "https://docs.example.com:443/security",
        &allowed
    ));
    assert!(validate_safe_redirect(
        "https://APP.EXAMPLE.COM/dashboard",
        &allowed
    ));
    assert!(!validate_safe_redirect("", &allowed));
    assert!(!validate_safe_redirect(
        "http://app.example.com/login",
        &allowed
    ));
    assert!(!validate_safe_redirect("//evil.com", &allowed));
    assert!(!validate_safe_redirect("/\\evil.com", &allowed));
    assert!(!validate_safe_redirect("/%5cevil.com", &allowed));
    assert!(!validate_safe_redirect("/%5Cevil.com", &allowed));
    assert!(!validate_safe_redirect("/%2f%2fevil.com", &allowed));
    assert!(!validate_safe_redirect("/%2fevil.com", &allowed));
    assert!(!validate_safe_redirect("/%2f%5cevil.com", &allowed));
    assert!(!validate_safe_redirect("/%255cevil.com", &allowed));
    assert!(!validate_safe_redirect("/%252f%252fevil.com", &allowed));
    assert!(!validate_safe_redirect("/%2525252561", &allowed));
    assert!(!validate_safe_redirect("/%5", &allowed));
    assert!(!validate_safe_redirect("/%ZZevil.com", &allowed));
    assert!(!validate_safe_redirect("/%20//evil.com", &allowed));
    assert!(!validate_safe_redirect("/%09/evil.com", &allowed));
    assert!(!validate_safe_redirect("/%0d%0aSet-Cookie:a=1", &allowed));
    assert!(!validate_safe_redirect("/%C2%85/evil.com", &allowed));
    assert!(!validate_safe_redirect("/%C2%A0/evil.com", &allowed));
    assert!(!validate_safe_redirect("/%E2%80%A8/evil.com", &allowed));
    assert!(!validate_safe_redirect(
        "https://app.example.com/path%C2%85",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com/path%C2%A0",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com/path%E2%80%A8",
        &allowed
    ));
    assert!(validate_safe_redirect(
        "/search?q=rust%20security&next=%2Fhome",
        &allowed
    ));
    assert!(!validate_safe_redirect("javascript:alert(1)", &allowed));
    assert!(!validate_safe_redirect(
        "https://app.example.com@evil.com",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com%40evil.com",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com/%5cevil.com",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com?@evil.com",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://evil.com?app.example.com",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://evil.com#app.example.com",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com:notaport/login",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com:99999/login",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com:0/login",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com:0443/login",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com:00080/login",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com:+443/login",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com:8080/login",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com:8443/login",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com:/login",
        &allowed
    ));
    assert!(!validate_safe_redirect(
        "https://app.example.com\t/login",
        &allowed
    ));
    assert!(!validate_safe_redirect("https://evil.com/login", &allowed));

    // Bracketed IPv6 literals with implicit or explicit port 443
    let ipv6_allowed = ["[::1]", "[2001:db8::1]"];
    assert!(validate_safe_redirect("https://[::1]/home", &ipv6_allowed));
    assert!(validate_safe_redirect(
        "https://[2001:db8::1]:443/home",
        &ipv6_allowed
    ));
    for bad_ipv6 in [
        "https://[::1]:8080/home",
        "https://[::2]/home",
        "https://[not-ipv6]/home",
        "https://[::1/home",
        "https://[::1]extra/home",
        "https://::1/home",
    ] {
        assert!(
            !validate_safe_redirect(bad_ipv6, &ipv6_allowed),
            "expected invalid/disallowed IPv6 redirect to be rejected: {bad_ipv6}"
        );
    }
}

#[test]
fn test_check_graphql_budget() {
    assert_eq!(
        GraphQlLimits::try_new(0, 2),
        Err(ProtocolError::InvalidGraphQlLimits)
    );
    assert_eq!(
        GraphQlLimits::try_new(3, 0),
        Err(ProtocolError::InvalidGraphQlLimits)
    );
    assert_eq!(
        GraphQlLimits::try_new(usize::MAX, 2),
        Err(ProtocolError::InvalidGraphQlLimits)
    );
    assert_eq!(
        GraphQlLimits::try_new(3, usize::MAX),
        Err(ProtocolError::InvalidGraphQlLimits)
    );
    let limits = GraphQlLimits::try_new(3, 2).expect("valid GraphQL limits");
    assert_eq!((limits.max_depth(), limits.max_aliases()), (3, 2));

    let ok_query = r#"
        # comment with {{{ and : should be ignored
        query {
            u1: user(id: 1, note: "{not:depth}") {
                profile { name }
            }
        }
    "#;
    let stats = check_graphql_budget(ok_query, limits).expect("valid query");
    assert_eq!(
        stats,
        GraphQlStats {
            max_depth_seen: 3,
            aliases_seen: 1,
        }
    );

    let too_deep = "{ a { b { c { d } } } }";
    assert_eq!(
        check_graphql_budget(too_deep, limits),
        Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
    );

    let too_deep_input_obj = "{ search(filter: { a: { b: { c: { d: 1 } } } }) { id } }";
    assert_eq!(
        check_graphql_budget(too_deep_input_obj, limits),
        Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
    );

    let bounded_input_obj = "query { user(filter: { a: { b: { c: 1 } } }) { name } }";
    assert_eq!(
        check_graphql_budget(bounded_input_obj, limits),
        Ok(GraphQlStats {
            max_depth_seen: 2,
            aliases_seen: 0,
        })
    );

    let escaped_quote_query = r#"{ user(note: "a\" {{{ : ") { id } }"#;
    assert_eq!(
        check_graphql_budget(escaped_quote_query, limits),
        Ok(GraphQlStats {
            max_depth_seen: 2,
            aliases_seen: 0,
        })
    );

    let escaped_backslash_too_deep = r#"{ user(note: "\\") { a { b { c { d } } } } }"#;
    assert_eq!(
        check_graphql_budget(escaped_backslash_too_deep, limits),
        Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
    );

    let block_string_query = r#"{ post(body: """hello \""" {{{ : }}} world""") { id } }"#;
    assert_eq!(
        check_graphql_budget(block_string_query, limits),
        Ok(GraphQlStats {
            max_depth_seen: 2,
            aliases_seen: 0,
        })
    );

    let too_many_aliases = "{ a: login b: login c: login }";
    assert_eq!(
        check_graphql_budget(too_many_aliases, limits),
        Err(ProtocolError::GraphQlAliasLimitExceeded { max_aliases: 2 })
    );

    for malformed in [
        "{ a { b }",
        "{ user(id: 1 { name } }",
        "{ user(id: 1)) { name } }",
        r#"{ user(name: "unterminated) { id } }"#,
        r#"{ user(bio: """unterminated) { id } }"#,
    ] {
        assert_eq!(
            check_graphql_budget(malformed, limits),
            Err(ProtocolError::GraphQlMalformed),
            "must reject malformed query: {malformed}"
        );
    }
}

#[test]
fn test_idempotent_reservation_guard() {
    let guard = Arc::new(IdempotentReservationGuard::with_max_keys(100, 4));

    assert_eq!(
        guard.reserve("", 10),
        Err(ProtocolError::InvalidReservation)
    );
    assert_eq!(
        guard.reserve("k0", 0),
        Err(ProtocolError::InvalidReservation)
    );

    assert_eq!(
        guard.reserve("order-1", 60),
        Ok(ReservationOutcome::Reserved { remaining: 40 })
    );
    // Replay with same key & amount must not double-deduct
    assert_eq!(
        guard.reserve("order-1", 60),
        Ok(ReservationOutcome::Replayed { remaining: 40 })
    );
    // Reusing key with different amount must fail with conflict
    assert_eq!(
        guard.reserve("order-1", 20),
        Err(ProtocolError::IdempotencyConflict)
    );
    // Overrun must fail cleanly
    assert_eq!(
        guard.reserve("order-2", 50),
        Err(ProtocolError::LimitOverrun)
    );

    // Concurrent single-packet race simulation: only 1 of 4 threads can reserve remaining 40
    let mut handles = Vec::new();
    for idx in 0..4 {
        let g = Arc::clone(&guard);
        handles.push(thread::spawn(move || g.reserve(&format!("race-{idx}"), 40)));
    }
    let mut successes = 0usize;
    for h in handles {
        if matches!(
            h.join().expect("thread should not panic"),
            Ok(ReservationOutcome::Reserved { .. })
        ) {
            successes += 1;
        }
    }
    assert_eq!(successes, 1);
    assert_eq!(guard.remaining(), Ok(0));

    // FIFO max_keys eviction: oldest key is evicted when capacity is exceeded
    let fifo = IdempotentReservationGuard::with_max_keys(100, 2);
    assert_eq!(
        fifo.reserve("k1", 10),
        Ok(ReservationOutcome::Reserved { remaining: 90 })
    );
    assert_eq!(
        fifo.reserve("k2", 10),
        Ok(ReservationOutcome::Reserved { remaining: 80 })
    );
    assert_eq!(
        fifo.reserve("k3", 10),
        Ok(ReservationOutcome::Reserved { remaining: 70 })
    );
    // k2 is still tracked; k1 was evicted so re-submitting it reserves again
    assert_eq!(
        fifo.reserve("k2", 10),
        Ok(ReservationOutcome::Replayed { remaining: 70 })
    );
    assert_eq!(
        fifo.reserve("k1", 10),
        Ok(ReservationOutcome::Reserved { remaining: 60 })
    );

    // max_keys == 0 must clamp to 1
    let clamped = IdempotentReservationGuard::with_max_keys(100, 0);
    assert_eq!(
        clamped.reserve("a", 10),
        Ok(ReservationOutcome::Reserved { remaining: 90 })
    );
    assert_eq!(
        clamped.reserve("a", 10),
        Ok(ReservationOutcome::Replayed { remaining: 90 })
    );
    assert_eq!(
        clamped.reserve("b", 10),
        Ok(ReservationOutcome::Reserved { remaining: 80 })
    );
    assert_eq!(
        clamped.reserve("a", 10),
        Ok(ReservationOutcome::Reserved { remaining: 70 })
    );

    // Default constructor IdempotentReservationGuard::new
    let default_guard = IdempotentReservationGuard::new(50);
    assert_eq!(
        default_guard.reserve("d1", 20),
        Ok(ReservationOutcome::Reserved { remaining: 30 })
    );
    assert_eq!(
        default_guard.reserve("d1", 20),
        Ok(ReservationOutcome::Replayed { remaining: 30 })
    );
    assert_eq!(default_guard.remaining(), Ok(30));
}
