use std::net::{IpAddr, SocketAddr};

use authority_primitives::{HostHeader, ValidatedAuthority, is_safe_ssrf_ip};
use level_06_web_security::protocol::{
    parse_http1_framing, validate_h2_downgrade_headers, validate_pinned_webhook_target,
};

use super::*;

#[test]
fn l65_ssrf_ip_authority_and_pinned_endpoint_parity() {
    l65_is_public_ip::run();
    for blocked in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.169.254",
        "192.0.2.1",
        "198.18.0.1",
        "192.0.0.1",
        "192.88.99.1",
        "100.64.0.1",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "3fff::1",
        "2001:db8::1",
        "2002::1",
        "2001::1",
        "::ffff:0.0.0.0",
        "::ffff:127.0.0.1",
        "::ffff:100.64.0.1",
        "::ffff:192.88.99.1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(!l65_is_public_ip::is_public_ip(ip), "must block {blocked}");
        assert!(
            !is_safe_ssrf_ip(ip),
            "authority_primitives must block {blocked}"
        );
        assert!(!level_06_web_security::protocol::is_safe_ssrf_ip(ip));
    }
    for ok in [
        "93.184.216.34",
        "2606:4700:4700::1111",
        "2606:2800:220:1::1",
    ] {
        let ip: IpAddr = ok.parse().unwrap();
        assert!(l65_is_public_ip::is_public_ip(ip));
        assert!(is_safe_ssrf_ip(ip));
    }

    l65_parse_authority::run();
    assert!(l65_parse_authority::parse_authority("api.example.com:443").is_some());
    for bad in [
        ".",
        "-evil.com",
        "evil-.com",
        "evil;com",
        "foo[1].com",
        "a..b.com",
        "0x7f000001",
        "api.example.com:+443",
        "api.example.com:-443",
        "api.example.com:080",
    ] {
        assert!(
            l65_parse_authority::parse_authority(bad).is_none(),
            "must reject {bad}"
        );
    }
    assert!(ValidatedAuthority::<HostHeader>::parse("0x7f000001").is_err());
    assert!(ValidatedAuthority::<HostHeader>::parse("u@example.com").is_err());
    assert_eq!(
        ValidatedAuthority::<HostHeader>::parse("[2001:db8::1]:443")
            .unwrap()
            .explicit_port(),
        Some(443)
    );
    assert_eq!(
        ValidatedAuthority::<HostHeader>::parse("example.com")
            .unwrap()
            .explicit_port(),
        None
    );

    assert_l65_pinned_public_endpoint_parity();
}

fn assert_l65_pinned_public_endpoint_parity() {
    l65_pinned_public_endpoint::run();
    let pub_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let priv_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    assert!(
        l65_pinned_public_endpoint::PinnedPublicEndpoint::try_new("api.example.com", pub_addr)
            .is_some()
    );
    assert!(
        l65_pinned_public_endpoint::PinnedPublicEndpoint::try_new("user@evil.com", pub_addr)
            .is_none()
    );
    for mismatched_host in [
        "[::1]",
        "127.0.0.1",
        "0x7f000001",
        "8.8.8.8",
        "evil.com,good.com",
        "evil.com;x=1",
        "api..example.com",
        "evil.com\"injected",
        "-evil.com",
        "evil-.com",
        "api.example.com.",
    ] {
        assert!(
            l65_pinned_public_endpoint::PinnedPublicEndpoint::try_new(mismatched_host, pub_addr)
                .is_none(),
            "PinnedPublicEndpoint must reject mismatched or invalid host {mismatched_host}"
        );
    }
    assert!(
        l65_pinned_public_endpoint::PinnedPublicEndpoint::try_new("93.184.216.34", pub_addr)
            .is_some()
    );
    for blocked_socket in [
        "0.0.0.1:443",
        "127.0.0.1:443",
        "169.254.169.254:80",
        "192.0.0.1:443",
        "192.88.99.1:443",
        "198.18.0.1:443",
        "240.0.0.1:443",
        "[2001::1]:443",
        "[2001:2::1]:443",
        "[2001:10::1]:443",
        "[3fff::1]:443",
        "[::ffff:0.0.0.1]:443",
        "[::ffff:192.88.99.1]:443",
    ] {
        let socket: SocketAddr = blocked_socket.parse().unwrap();
        assert!(
            l65_pinned_public_endpoint::PinnedPublicEndpoint::try_new("api.example.com", socket)
                .is_none(),
            "PinnedPublicEndpoint must reject blocked socket {blocked_socket}"
        );
    }

    for bad_url in [
        "https://0x7f000001/cb",
        "https://0177.0.0.1/cb",
        "https://[::1]/cb",
        "https://sub.localhost/cb",
    ] {
        assert!(validate_pinned_webhook_target(bad_url, pub_addr).is_err());
    }
    assert!(validate_pinned_webhook_target("https://hook.example/cb", priv_addr).is_err());
    assert!(
        validate_pinned_webhook_target(
            "https://[2606:4700:4700::1111]/cb",
            "[2606:4700:4700::1111]:443".parse().unwrap(),
        )
        .is_ok()
    );
}

#[tokio::test]
async fn l65_send_pinned_https_request_blocks_ssrf_and_verifies_real_reqwest_url() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let public_pin: SocketAddr = "93.184.216.34:443".parse().unwrap();

    // 1) All unsafe paths, numeric/IP hosts, and host-mismatch injections must be rejected
    //    before any network I/O occurs (deterministic and offline-safe).
    for (host, path) in [
        ("api.example.com", "//evil.com/leak"),
        ("api.example.com", "/ok@evil.com"),
        ("api.example.com", "/ok\\evil"),
        ("api.example.com", "relative/path"),
        ("127.0.0.1", "/admin"),
        ("0x7f000001", "/admin"),
        ("[::1]", "/admin"),
        ("api.example.com:8443", "/v1/events"),
        ("API.EXAMPLE.COM", "/v1/events"),
    ] {
        assert!(
            l65_send_pinned_https_request::send_pinned_https_request(host, path, public_pin)
                .await
                .is_err(),
            "must reject ({host}, {path}) offline before connecting"
        );
    }

    // 2) All non-public pinned sockets and non-443 port mismatches must be rejected offline.
    for blocked_pin in [
        "127.0.0.1:443",
        "169.254.169.254:443",
        "100.64.0.1:443",
        "10.0.0.1:443",
        "[::1]:443",
        "[::ffff:169.254.169.254]:443",
        "93.184.216.34:8443",
    ] {
        let pin: SocketAddr = blocked_pin.parse().unwrap();
        assert!(
            l65_send_pinned_https_request::send_pinned_https_request(
                "api.example.com",
                "/v1/events",
                pin
            )
            .await
            .is_err(),
            "must reject pinned socket {blocked_pin}"
        );
    }

    // 3) Verify real `url::Url` parsing distinguishes `Host::Domain` from IPv4/IPv6 literals
    //    and real `reqwest::ClientBuilder` with `resolve()` + `redirect(Policy::none())`
    //    refuses to follow HTTP 302 redirects against a local loopback listener (100% offline).
    let parsed_domain = url::Url::parse("https://api.example.com/v1/events").unwrap();
    assert_eq!(parsed_domain.scheme(), "https");
    assert_eq!(parsed_domain.port_or_known_default(), Some(443));
    assert!(matches!(
        parsed_domain.host(),
        Some(url::Host::Domain("api.example.com"))
    ));
    let parsed_hex_ip = url::Url::parse("https://0x7f000001/admin").unwrap();
    assert!(matches!(parsed_hex_ip.host(), Some(url::Host::Ipv4(_))));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await.unwrap();
        sock.write_all(
            b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::builder()
        .resolve("api.example.com", local_addr)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = client
        .get(format!(
            "http://api.example.com:{}/v1/events",
            local_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
    server.await.unwrap();
}

#[test]
fn l65_http1_and_chunked_smuggling_guards() {
    use l65_chunked_body_iter::{ChunkParseError, ChunkedBodyIter, ChunkedDecodeLimits};

    let limits = ChunkedDecodeLimits::default();
    l65_chunked_body_iter::run();
    for bad in [
        b"+4\r\nRust\r\n0\r\n\r\n".as_slice(),
        b"-4\r\nRust\r\n0\r\n\r\n".as_slice(),
        b" 4\r\nRust\r\n0\r\n\r\n".as_slice(),
        b"0x4\r\nRust\r\n0\r\n\r\n".as_slice(),
    ] {
        assert!(ChunkedBodyIter::new(bad, limits).next_chunk().is_err());
    }
    assert_eq!(
        ChunkedBodyIter::new(b"", limits).next_chunk(),
        Err(ChunkParseError::TruncatedSize)
    );
    assert_eq!(
        ChunkedBodyIter::new(b"4\r\nRu", limits).next_chunk(),
        Err(ChunkParseError::TruncatedPayload)
    );
    let mut eof_after = ChunkedBodyIter::new(b"4\r\nRust\r\n", limits);
    assert_eq!(eof_after.next_chunk(), Ok(Some(b"Rust".as_slice())));
    assert_eq!(eof_after.next_chunk(), Err(ChunkParseError::TruncatedSize));

    let mut fused = ChunkedBodyIter::new(b"4\r\nRust\r\n0\r\n\r\n", limits);
    assert_eq!(fused.next_chunk(), Ok(Some(b"Rust".as_slice())));
    assert_eq!(fused.next_chunk(), Ok(None));
    assert_eq!(fused.next_chunk(), Ok(None));

    l65_parse_strict_chunk_size::run();
    for bad in ["+4", "-4", " 4", "0x4", ""] {
        assert!(l65_parse_strict_chunk_size::parse_strict_chunk_size(bad).is_err());
    }
    assert_eq!(
        l65_parse_strict_chunk_size::parse_strict_chunk_size("4"),
        Ok(4)
    );

    l65_check_h1_framing::run();
    assert!(
        l65_check_h1_framing::check_h1_framing(&[("X_Custom", "ok"), ("Content-Length", "4")])
            .is_ok()
    );
    assert!(
        l65_check_h1_framing::check_h1_framing(&[
            ("X-Custom_1!#$%&'*+-.^_`|~", "ok"),
            ("Content-Length", " \t42\t ")
        ])
        .is_ok()
    );
    assert!(
        l65_check_h1_framing::check_h1_framing(&[("Transfer-Encoding", " \tchunked\t ")]).is_ok()
    );
    for bad_hdrs in [
        &[("", "1")][..],
        &[("Transfer-Encoding ", "chunked")][..],
        &[("X Bad", "1")][..],
        &[("X:Bad", "1")][..],
        &[("X-Ok", "a\x00b")][..],
        &[("X-Ok", "a\x7fb")][..],
        &[("Content-Length", "5"), ("Transfer-Encoding", "chunked")][..],
        &[("Content-Length", "5"), ("Content-Length", "5")][..],
        &[("Content-Length", "+5")][..],
        &[("Content-Length", "18446744073709551616")][..],
        &[("Content-Length", "")][..],
        &[("Transfer-Encoding", "gzip")][..],
        &[("Transfer-Encoding", "chunked\r\n")][..],
        &[("Transfer-Encoding", "\x0bchunked")][..],
        &[("Transfer-Encoding", "\u{00a0}chunked")][..],
    ] {
        assert!(l65_check_h1_framing::check_h1_framing(bad_hdrs).is_err());
    }
    assert!(parse_http1_framing("POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n").is_err());
    assert!(parse_http1_framing("POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n").is_err());
    assert!(parse_http1_framing("POST / HTTP/1.1\r\nX-Fold: a\r\n b\r\n\r\n").is_err());
}

#[test]
fn l65_is_safe_h2_pair_rfc9113_guards() {
    l65_is_safe_h2_pair::run();
    assert!(l65_is_safe_h2_pair::is_safe_h2_pair(":method", "POST"));
    assert!(l65_is_safe_h2_pair::is_safe_h2_pair(":scheme", "https"));
    assert!(l65_is_safe_h2_pair::is_safe_h2_pair(
        ":authority",
        "api.example.com:443"
    ));
    assert!(l65_is_safe_h2_pair::is_safe_h2_pair(
        ":authority",
        "[2606:4700:4700::1111]:443"
    ));
    assert!(l65_is_safe_h2_pair::is_safe_h2_pair(":path", "/orders"));
    assert!(l65_is_safe_h2_pair::is_safe_h2_pair("x-ok", "value"));
    for (k, v) in [
        ("x\r\ny", "1"),
        ("X-Upper", "1"),
        (":", "1"),
        (":method", "GET /admin HTTP/1.1"),
        (":method", ""),
        (":scheme", "https://evil.com/"),
        (":scheme", "1http"),
        (":authority", "evil.com@good.com /admin"),
        (":authority", "evil.com@good.com"),
        (":authority", "evil.com,good.com"),
        (":authority", "evil.com;x=1"),
        (":authority", "api..example.com"),
        (":authority", "evil.com\"injected"),
        (":authority", "-evil.com"),
        (":authority", "evil-.com"),
        (":authority", "0x7f000001"),
        (":authority", "api.example.com:+443"),
        (":authority", "api.example.com:0443"),
        ("x-ok", " leading "),
        ("x-ok", "\tleading"),
        ("x-ok", "trailing\t"),
        ("host:evil.com", "x"),
        ("x-bad-\u{00e9}", "1"),
        ("x-ok", "bad\r\nval"),
        ("connection", "keep-alive"),
        ("keep-alive", "timeout=5"),
        ("proxy-connection", "keep-alive"),
        ("te", "chunked"),
    ] {
        assert!(
            !l65_is_safe_h2_pair::is_safe_h2_pair(k, v),
            "is_safe_h2_pair must reject ({k:?}, {v:?})"
        );
    }
}

#[test]
fn l65_http2_downgrade_smuggling_guards() {
    assert!(
        validate_h2_downgrade_headers(
            &[(":authority", "api.example.com"), ("content-length", "+5")],
            5
        )
        .is_err()
    );
    assert!(validate_h2_downgrade_headers(&[(":authority", "api.example.com")], 5).is_err());
    assert!(validate_h2_downgrade_headers(&[(":authority", "evil@api.example.com")], 0).is_err());
    assert!(validate_h2_downgrade_headers(&[("host", "api.example.com:0443")], 0).is_err());
    assert!(
        validate_h2_downgrade_headers(
            &[
                ("host", "api.example.com"),
                (":authority", "api.example.com")
            ],
            0
        )
        .is_err()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":authority", "api.example.com"),
                ("host", "evil.example.com")
            ],
            0
        )
        .is_err()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "API.Example.com:443"),
                (":path", "/pay"),
                ("host", "api.example.com:443"),
                ("content-length", "5")
            ],
            5
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "[2001:0db8::0001]:443"),
                (":path", "/"),
                ("host", "[2001:db8::1]:443")
            ],
            0
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "OPTIONS"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "*")
            ],
            0
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443")
            ],
            0
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443")
            ],
            5
        )
        .is_err()
    );
    for bad_rfc9113 in [
        &[
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "/"),
        ][..],
        &[
            (":method", "GET"),
            (":authority", "api.example.com"),
            (":path", "/"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "no-leading-slash"),
        ][..],
        &[(":method", "CONNECT"), ("host", "proxy.example.com:443")][..],
        &[
            (":method", "CONNECT"),
            (":authority", "proxy.example.com:443"),
            (":path", "/"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "ftp"),
            (":authority", "api.example.com"),
            (":path", "/file"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "/pay#frag"),
        ][..],
    ] {
        assert!(validate_h2_downgrade_headers(bad_rfc9113, 0).is_err());
    }
}
