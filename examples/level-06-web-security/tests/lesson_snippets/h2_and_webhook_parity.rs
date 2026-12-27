#[test]
fn lesson_6_5c_webhook_guard_rejects_boundary_and_future_skew_replay() {
    use std::collections::HashMap;
    use std::path::Path;

    #[derive(Debug, PartialEq, Eq)]
    enum WebhookReject {
        EmptyNonce,
        StaleTimestamp,
        InvalidMac,
        ReplayDetected,
        CapacityExceeded,
    }
    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        a.iter()
            .zip(b)
            .fold(0u8, |acc, (&x, &y)| acc | std::hint::black_box(x ^ y))
            == 0
    }
    trait MacVerifier {
        fn verify_hmac(&self, ts: i64, nonce: &str, body: &[u8], sig: &str) -> bool;
    }
    struct WebhookGuard<M> {
        verifier: M,
        window_secs: u64,
        max_nonces: usize,
        seen_nonces: HashMap<String, i64>,
    }
    impl<M: MacVerifier> WebhookGuard<M> {
        fn verify_webhook(
            &mut self,
            now_unix: i64,
            ts: i64,
            nonce: &str,
            body: &[u8],
            sig: &str,
        ) -> Result<(), WebhookReject> {
            if nonce.is_empty() {
                return Err(WebhookReject::EmptyNonce);
            }
            if now_unix.abs_diff(ts) > self.window_secs {
                return Err(WebhookReject::StaleTimestamp);
            }
            if !self.verifier.verify_hmac(ts, nonce, body, sig) {
                return Err(WebhookReject::InvalidMac);
            }
            self.seen_nonces.retain(|_, exp| *exp >= now_unix);
            if self.seen_nonces.contains_key(nonce) {
                return Err(WebhookReject::ReplayDetected);
            }
            if self.seen_nonces.len() >= self.max_nonces {
                return Err(WebhookReject::CapacityExceeded);
            }
            let exp = ts.saturating_add(self.window_secs as i64);
            self.seen_nonces.insert(nonce.to_string(), exp);
            Ok(())
        }
    }
    struct StubHmac;
    impl MacVerifier for StubHmac {
        fn verify_hmac(&self, timestamp: i64, n: &str, body: &[u8], sig: &str) -> bool {
            let expected = format!("hmac:{timestamp}:{}:{n}:{}:{body:?}", n.len(), body.len());
            ct_eq(sig.as_bytes(), expected.as_bytes())
        }
    }

    let mut g = WebhookGuard {
        verifier: StubHmac,
        window_secs: 300,
        max_nonces: 4,
        seen_nonces: HashMap::new(),
    };
    let s1 = format!("hmac:1000:5:evt_1:2:{:?}", b"{}");
    // 1) Unskewed 2x replay at exact boundary now == ts + window_secs (1300) must fail
    assert_eq!(g.verify_webhook(1000, 1000, "evt_1", b"{}", &s1), Ok(()));
    assert_eq!(
        g.verify_webhook(1300, 1000, "evt_1", b"{}", &s1),
        Err(WebhookReject::ReplayDetected)
    );
    // 2) Future-skewed 2x and 3x replay (now = 700, 1000, 1300 for ts = 1000) must fail
    let s2 = format!("hmac:1000:5:evt_2:2:{:?}", b"{}");
    assert_eq!(g.verify_webhook(700, 1000, "evt_2", b"{}", &s2), Ok(()));
    assert_eq!(
        g.verify_webhook(1000, 1000, "evt_2", b"{}", &s2),
        Err(WebhookReject::ReplayDetected)
    );
    assert_eq!(
        g.verify_webhook(1300, 1000, "evt_2", b"{}", &s2),
        Err(WebhookReject::ReplayDetected)
    );

    let l65c = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
    ))
    .expect("Lesson 6.5c must exist");
    assert!(
        l65c.contains("level_06_web_security::protocol::{WebhookError, WebhookVerifier}")
            && l65c.contains("ReplayedNonce"),
        "Lesson 6.5c WebhookGuard must delegate to level_06_web_security::protocol::WebhookVerifier"
    );
}

#[test]
fn lesson_6_5c_preflight_depth_and_redirect_reject_bypass_vectors() {
    use std::path::Path;

    fn preflight_depth(q: &str, max_bytes: usize, max_depth: usize) -> Result<usize, &'static str> {
        if q.len() > max_bytes {
            return Err("too large");
        }
        let (b, mut i, mut d, mut peak) = (q.as_bytes(), 0, 0usize, 0usize);
        while i < b.len() {
            match b[i] {
                b'#' => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    if i >= b.len() {
                        return Err("malformed");
                    }
                    i += 1;
                }
                b'{' => {
                    d += 1;
                    peak = peak.max(d);
                    if peak > max_depth {
                        return Err("depth");
                    }
                    i += 1;
                }
                b'}' => {
                    d = d.checked_sub(1).ok_or("unbalanced")?;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        if d != 0 { Err("malformed") } else { Ok(peak) }
    }

    fn safe_redirect_path(next: &str) -> Option<&str> {
        let low = next.to_ascii_lowercase();
        let ok = next.starts_with('/')
            && !next.starts_with("//")
            && !next.chars().any(|c| c == '\\' || c.is_control())
            && !["%5c", "%2f", "%25", "%09", "%0a", "%0d"]
                .iter()
                .any(|p| low.contains(p));
        ok.then_some(next)
    }

    // GraphQL preflight_depth bypasses: escaped quote, escaped backslash, and # comment quote
    assert_eq!(
        preflight_depth(r#"query { u(n: "{a}") { id } }"#, 256, 3),
        Ok(2)
    );
    assert!(preflight_depth(r#"query { u(n: "\"") { a { b { c { d } } } } }"#, 256, 3).is_err());
    assert!(preflight_depth(r#"query { u(n: "\\") { a { b { c { d } } } } }"#, 256, 3).is_err());
    assert!(preflight_depth("# \"\n{ a { b { c { d { e } } } } }", 256, 3).is_err());

    // Open Redirect / CRLF percent-encoding vectors
    assert_eq!(safe_redirect_path("/dashboard"), Some("/dashboard"));
    assert!(safe_redirect_path("/%0a/evil.com").is_none());
    assert!(safe_redirect_path("/%0d%0aSet-Cookie:a=b").is_none());
    assert!(safe_redirect_path("/%5cevil.com").is_none());
    assert!(safe_redirect_path("/%09evil.com").is_none());

    let l65c = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
    ))
    .expect("Lesson 6.5c must exist");
    assert!(
        l65c.contains("\"%0a\", \"%0d\"")
            && (l65c.contains("b'#' =>") || l65c.contains("b[i] == b'#'")),
        "Lesson 6.5c must block %0a/%0d in safe_redirect_path and skip # comments in preflight_depth"
    );
}

#[test]
fn lesson_6_5_is_safe_h2_pair_rejects_crlf_and_hop_by_hop() {
    fn is_safe_h2_pair(name: &str, val: &str) -> bool {
        let is_tchar =
            |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b);
        let body = name.strip_prefix(':').unwrap_or(name);
        let ok_name = !body.is_empty() && body.bytes().all(is_tchar);
        let bad_val = val
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | 0 | 0x7f) || (b < 0x20 && b != b'\t'));
        let hop = matches!(
            name,
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade"
        );
        let bad_path = name == ":path"
            && (val.is_empty() || val.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#'));
        ok_name && !bad_val && !hop && !bad_path
    }

    assert!(is_safe_h2_pair(":path", "/orders"));
    assert!(!is_safe_h2_pair("x\r\ny", "1"));
    assert!(!is_safe_h2_pair("X-Upper", "1"));
    assert!(!is_safe_h2_pair(":", "1"));
    assert!(!is_safe_h2_pair("keep-alive", "timeout=5"));
    assert!(!is_safe_h2_pair("proxy-connection", "keep-alive"));
}

fn parse_h2_auth(v: &str) -> Option<(&str, Option<u16>)> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    if v.is_empty()
        || !v.is_ascii()
        || v.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b"@/\\?#".contains(&b))
    {
        return None;
    }
    let port = |p: &str| {
        (!p.is_empty() && !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<u16>().ok().filter(|&n| n > 0))
            .flatten()
    };
    if let Some((ip, r)) = v.strip_prefix('[').and_then(|s| s.split_once(']')) {
        ip.parse::<Ipv6Addr>().ok()?;
        let prt = if r.is_empty() {
            None
        } else {
            Some(port(r.strip_prefix(':')?)?)
        };
        return Some((v, prt));
    }
    let (h, p) = match v.split_once(':') {
        Some((h, p)) => (h, Some(port(p)?)),
        None => (v, None),
    };
    if h.parse::<Ipv4Addr>().is_ok() {
        return Some((v, p));
    }
    let last = h.rsplit('.').next().unwrap_or("");
    let num = last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_hexdigit()));
    (!h.is_empty()
        && h.len() <= 253
        && !h.starts_with('.')
        && !h.ends_with('.')
        && !h.contains("..")
        && !num
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then_some((v, p))
}

fn validate_h2_final_parity(hdrs: &[(&str, &str)], body_len: usize) -> Result<(), &'static str> {
    let is_tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    let (mut reg, mut m, mut sc, mut pa, mut auth, mut host, mut cl) =
        (false, None, None, None, None, None, None::<usize>);
    for &(k, v) in hdrs {
        let ok_k = k.starts_with(':')
            || (!k.is_empty() && k.bytes().all(|b| !b.is_ascii_uppercase() && is_tchar(b)));
        let bad_v = v.starts_with([' ', '\t'])
            || v.ends_with([' ', '\t'])
            || v.bytes()
                .any(|b| matches!(b, 0 | b'\r' | b'\n' | 0x7f) || (b < 0x20 && b != b'\t'));
        if !ok_k || bad_v {
            return Err("bad header");
        }
        if !k.starts_with(':') {
            reg = true;
        }
        match k {
            _ if k.starts_with(':') && reg => return Err("pseudo after regular"),
            ":method" if m.is_none() && !v.is_empty() && v.bytes().all(is_tchar) => m = Some(v),
            ":scheme" if sc.is_none() => sc = Some(v),
            ":path" if pa.is_none() => pa = Some(v),
            ":authority" if auth.is_none() => auth = Some(parse_h2_auth(v).ok_or("bad auth")?),
            _ if k.starts_with(':') => return Err("bad/dup pseudo"),
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade" => {
                return Err("hop");
            }
            "te" if !v.eq_ignore_ascii_case("trailers") => return Err("bad te"),
            "host" if host.is_none() => host = Some(parse_h2_auth(v).ok_or("bad host")?),
            "content-length"
                if cl.is_none() && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) =>
            {
                cl = Some(v.parse().map_err(|_| "cl")?)
            }
            "host" | "content-length" => return Err("bad/dup host or CL"),
            _ => {}
        }
    }
    let m = m.ok_or("no :method")?;
    if m != "CONNECT" {
        let (s, p) = (sc.ok_or("no :scheme")?, pa.ok_or("no :path")?);
        if !matches!(s, "http" | "https")
            || p.is_empty()
            || p.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#')
            || !(p.starts_with('/') || (m == "OPTIONS" && p == "*"))
        {
            return Err("bad h2");
        }
    } else if auth.is_none_or(|(_, p)| p.is_none())
        || sc.is_some()
        || pa.is_some()
        || cl.is_some()
        || body_len > 0
    {
        return Err("bad");
    }
    if (auth.is_none() && host.is_none())
        || cl.map_or(body_len > 0, |n| n != body_len)
        || auth
            .zip(host)
            .is_some_and(|((a, _), (h, _))| !a.eq_ignore_ascii_case(h))
    {
        Err("mismatch")
    } else {
        Ok(())
    }
}

#[test]
fn lesson_6_5_parse_auth_and_validate_h2_final_parity() {
    use std::path::Path;

    assert_eq!(
        parse_h2_auth("[2606:4700:4700::1111]:443"),
        Some(("[2606:4700:4700::1111]:443", Some(443)))
    );
    for bad_auth in [".", "-evil.com", "0x7f000001"] {
        assert!(parse_h2_auth(bad_auth).is_none(), "must reject {bad_auth}");
    }
    assert!(
        validate_h2_final_parity(
            &[
                (":method", "CONNECT"),
                (":authority", "[2606:4700:4700::1111]:443")
            ],
            0
        )
        .is_ok()
    );
    assert!(
        validate_h2_final_parity(&[(":method", "CONNECT"), (":authority", "example.com")], 0)
            .is_err()
    );
    assert!(
        validate_h2_final_parity(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                (":authority", "example.com"),
                ("proxy-connection", "keep-alive"),
            ],
            0
        )
        .is_err()
    );

    let l65 = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md",
    ))
    .expect("Lesson 6.5 must exist");
    assert!(
        l65.contains("validate_h2_downgrade_headers") && l65.contains("Ipv6Addr"),
        "Lesson 6.5 must delegate HTTP/2 downgrade validation to validate_h2_downgrade_headers and accept bracketed IPv6"
    );
}

#[test]
fn lesson_6_5_ip_guards_align_with_appendix_is_public_pin() {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::Path;

    fn is_pub_v4(v: Ipv4Addr) -> bool {
        !(v.is_private()
            || v.is_loopback()
            || v.is_link_local()
            || v.is_unspecified()
            || v.is_broadcast()
            || v.is_documentation()
            || v.is_multicast()
            || matches!(
                v.octets(),
                [0 | 240.., ..]
                    | [100, 64..=127, ..]
                    | [192, 0, 0, _]
                    | [192, 88, 99, _]
                    | [198, 18 | 19, ..]
            ))
    }
    fn is_pub_ip(a: IpAddr) -> bool {
        match a {
            IpAddr::V4(v) => is_pub_v4(v),
            IpAddr::V6(v) => v.to_ipv4_mapped().map_or_else(
                || {
                    let s = v.segments();
                    let r = s[0] == 0x2001
                        && (matches!(s[1], 0 | 0x0db8)
                            || (s[1] == 2 && s[2] == 0)
                            || matches!(s[1] & 0xfff0, 0x10 | 0x20));
                    s[0] >> 13 == 1
                        && s[0] != 0x2002
                        && !r
                        && !(s[0] == 0x3fff && s[1] & 0xf000 == 0)
                },
                is_pub_v4,
            ),
        }
    }

    let blocked = [
        "192.0.2.1",
        "198.18.0.1",
        "192.0.0.1",
        "3fff::1",
        "2001:2::1",
        "2001:10::1",
    ];
    for ip_str in blocked {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(!is_pub_ip(ip), "must reject reserved IP {ip_str}");
        assert!(
            !level_06_web_security::protocol::is_safe_ssrf_ip(ip),
            "crate parity must also reject {ip_str}"
        );
    }
    for ok_str in ["93.184.216.34", "2606:4700:4700::1111"] {
        let ip: IpAddr = ok_str.parse().unwrap();
        assert!(is_pub_ip(ip), "must allow public IP {ok_str}");
    }

    let l65 = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md",
    ))
    .expect("Lesson 6.5 must exist");
    assert!(
        (l65.contains("[198,18|19,..]") || l65.contains("[198, 18 | 19, ..]"))
            && l65.contains("0x3fff"),
        "Lesson 6.5 is_pub_ip and is_public_ip must align with Appendix is_public_pin"
    );
}
