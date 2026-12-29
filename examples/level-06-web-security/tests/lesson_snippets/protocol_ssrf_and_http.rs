use std::net::{IpAddr, SocketAddr};

use authority_primitives::{HostHeader, ValidatedAuthority, is_safe_ssrf_ip};
use level_06_web_security::protocol::{
    parse_http1_framing, validate_h2_downgrade_headers, validate_pinned_webhook_target,
};

use super::*;

#[allow(dead_code)]
pub(crate) mod url_stub {
    pub enum Host<'a> {
        Domain(&'a str),
        Ipv4,
    }
}

#[allow(dead_code)]
pub(crate) mod reqwest_stub {
    use std::net::SocketAddr;
    use std::time::Duration;

    pub mod redirect {
        pub struct Policy;
        impl Policy {
            pub fn none() -> Self {
                Self
            }
        }
    }

    pub struct Url {
        scheme: String,
        host: String,
        path: String,
        port: u16,
    }

    impl Url {
        pub fn parse(raw: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let (scheme, rest) = raw.split_once("://").ok_or("missing scheme")?;
            let (authority, path_rest) = match rest.split_once('/') {
                Some((auth, p)) => (auth, format!("/{p}")),
                None => (rest, "/".to_string()),
            };
            if authority.contains('@') || authority.is_empty() {
                return Err("bad authority".into());
            }
            let (host, port) = match authority.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') => (h, p.parse::<u16>()?),
                _ => (authority, if scheme == "https" { 443 } else { 80 }),
            };
            Ok(Self {
                scheme: scheme.to_string(),
                host: host.to_string(),
                path: path_rest,
                port,
            })
        }
        pub fn scheme(&self) -> &str {
            &self.scheme
        }
        pub fn host_str(&self) -> Option<&str> {
            Some(&self.host)
        }
        pub fn port_or_known_default(&self) -> Option<u16> {
            Some(self.port)
        }
        pub fn host(&self) -> Option<super::url_stub::Host<'_>> {
            if self.host.parse::<std::net::Ipv4Addr>().is_ok() {
                Some(super::url_stub::Host::Ipv4)
            } else {
                Some(super::url_stub::Host::Domain(&self.host))
            }
        }
    }

    pub struct ClientBuilder {
        resolved: Option<(String, SocketAddr)>,
        no_redirect: bool,
    }
    pub struct Client {
        resolved: Option<(String, SocketAddr)>,
        no_redirect: bool,
    }
    pub struct RequestBuilder {
        resolved: Option<(String, SocketAddr)>,
        no_redirect: bool,
        url_host: String,
        url_path: String,
    }
    pub struct Response {
        chunks: Vec<Vec<u8>>,
        index: usize,
    }

    impl Client {
        pub fn builder() -> ClientBuilder {
            ClientBuilder {
                resolved: None,
                no_redirect: false,
            }
        }
        pub fn get(&self, url: Url) -> RequestBuilder {
            RequestBuilder {
                resolved: self.resolved.clone(),
                no_redirect: self.no_redirect,
                url_host: url.host,
                url_path: url.path,
            }
        }
    }

    impl ClientBuilder {
        pub fn resolve(mut self, host: &str, addr: SocketAddr) -> Self {
            self.resolved = Some((host.to_string(), addr));
            self
        }
        pub fn redirect(mut self, _policy: redirect::Policy) -> Self {
            self.no_redirect = true;
            self
        }
        pub fn build(self) -> Result<Client, Box<dyn std::error::Error>> {
            Ok(Client {
                resolved: self.resolved,
                no_redirect: self.no_redirect,
            })
        }
    }

    impl RequestBuilder {
        pub fn timeout(self, _dur: Duration) -> Self {
            self
        }
        pub async fn send(self) -> Result<Response, Box<dyn std::error::Error>> {
            assert!(self.no_redirect, "redirect policy must be Policy::none()");
            let (host, addr) = self.resolved.expect("resolve() must pin host");
            assert_eq!(host, self.url_host);
            let chunks = if self.url_path == "/oversized" {
                vec![vec![b'x'; 40_000], vec![b'y'; 40_000]]
            } else {
                vec![format!("pinned:{host}->{addr}").into_bytes()]
            };
            Ok(Response { chunks, index: 0 })
        }
    }

    impl Response {
        pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
            if self.index < self.chunks.len() {
                let next = self.chunks[self.index].clone();
                self.index += 1;
                Ok(Some(next))
            } else {
                Ok(None)
            }
        }
    }
}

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

    l65_pinned_public_endpoint::run();
    let pub_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let priv_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    assert!(
        l65_pinned_public_endpoint::PinnedPublicEndpoint::try_new(
            "api.example.com",
            pub_addr,
            |_| true
        )
        .is_some()
    );
    assert!(
        l65_pinned_public_endpoint::PinnedPublicEndpoint::try_new(
            "user@evil.com",
            pub_addr,
            |_| true
        )
        .is_none()
    );
    assert!(
        l65_pinned_public_endpoint::PinnedPublicEndpoint::try_new(
            "api.example.com",
            priv_addr,
            |ip| !ip.is_loopback()
        )
        .is_none()
    );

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
async fn l65_send_pinned_https_request_blocks_ssrf_and_oversized_bodies() {
    let public_pin: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let ok = l65_send_pinned_https_request::send_pinned_https_request(
        "api.example.com",
        "/v1/events",
        public_pin,
    )
    .await
    .expect("valid pinned HTTPS request must succeed");
    assert_eq!(ok, "pinned:api.example.com->93.184.216.34:443");

    for (host, path) in [
        ("api.example.com", "//evil.com/leak"),
        ("127.0.0.1", "/admin"),
        ("0x7f000001", "/admin"),
        ("api.example.com", "/oversized"),
    ] {
        assert!(
            l65_send_pinned_https_request::send_pinned_https_request(host, path, public_pin)
                .await
                .is_err()
        );
    }
    for blocked_pin in [
        "127.0.0.1:443",
        "169.254.169.254:443",
        "100.64.0.1:443",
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
            .is_err()
        );
    }
}

#[test]
fn l65_http1_and_chunked_smuggling_guards() {
    use l65_chunked_body_iter::{ChunkParseError, ChunkedBodyIter};

    l65_chunked_body_iter::run();
    for bad in [
        b"+4\r\nRust\r\n0\r\n\r\n".as_slice(),
        b"-4\r\nRust\r\n0\r\n\r\n".as_slice(),
        b" 4\r\nRust\r\n0\r\n\r\n".as_slice(),
        b"0x4\r\nRust\r\n0\r\n\r\n".as_slice(),
    ] {
        assert!(ChunkedBodyIter::new(bad, 1024).next_chunk().is_err());
    }
    assert_eq!(
        ChunkedBodyIter::new(b"", 1024).next_chunk(),
        Err(ChunkParseError::TruncatedSize)
    );
    assert_eq!(
        ChunkedBodyIter::new(b"4\r\nRu", 1024).next_chunk(),
        Err(ChunkParseError::TruncatedPayload)
    );
    let mut eof_after = ChunkedBodyIter::new(b"4\r\nRust\r\n", 1024);
    assert_eq!(eof_after.next_chunk(), Ok(Some(b"Rust".as_slice())));
    assert_eq!(eof_after.next_chunk(), Err(ChunkParseError::TruncatedSize));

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
fn l65_http2_downgrade_smuggling_guards() {
    l65_is_safe_h2_pair::run();
    assert!(l65_is_safe_h2_pair::is_safe_h2_pair(":path", "/orders"));
    assert!(l65_is_safe_h2_pair::is_safe_h2_pair("x-ok", "value"));
    for (k, v) in [
        ("x\r\ny", "1"),
        ("X-Upper", "1"),
        (":", "1"),
        ("host:evil.com", "x"),
        ("x-bad-\u{00e9}", "1"),
        ("x-ok", "bad\r\nval"),
        ("connection", "keep-alive"),
        ("keep-alive", "timeout=5"),
        ("proxy-connection", "keep-alive"),
        ("te", "chunked"),
    ] {
        assert!(!l65_is_safe_h2_pair::is_safe_h2_pair(k, v));
    }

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
