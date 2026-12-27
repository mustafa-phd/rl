use level_06_web_security::protocol::{is_safe_ssrf_ip, validate_h2_downgrade_headers};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let reserved = a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || reserved)
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let s = v6.segments();
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    let reserved = (s[0] == 0x2001 && matches!(s[1], 0x0000 | 0x0db8))
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)
        || (s[0] == 0x2001 && matches!(s[1] & 0xfff0, 0x0010 | 0x0020))
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000)
        || s[0] == 0x2002;
    !reserved
}

struct PinnedPublicEndpoint {
    _host: String,
    _addr: SocketAddr,
}

impl PinnedPublicEndpoint {
    fn from_resolved(host: &str, resolved: SocketAddr) -> Result<Self, &'static str> {
        let ok = match resolved.ip() {
            IpAddr::V4(v4) => is_public_ipv4(v4),
            IpAddr::V6(v6) => is_public_ipv6(v6),
        };
        if !ok {
            return Err("SSRF blocked");
        }
        Ok(Self {
            _host: host.to_string(),
            _addr: resolved,
        })
    }
}

fn is_http_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn validate_framing_headers(lines: &[&str]) -> Result<&'static str, &'static str> {
    let (mut has_cl, mut has_te) = (false, false);
    for &line in lines {
        if line.starts_with([' ', '\t']) {
            return Err("obs-fold rejected");
        }
        let (name, raw_val) = line.split_once(':').ok_or("malformed header")?;
        if name.is_empty() || !name.bytes().all(is_http_token) {
            return Err("bad name");
        }
        if raw_val
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err("control byte in header value");
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if has_cl
                || val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
                || val.parse::<usize>().is_err()
            {
                return Err("bad CL");
            }
            has_cl = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if has_te || !val.eq_ignore_ascii_case("chunked") {
                return Err("TE.TE rejected");
            }
            has_te = true;
        }
    }
    match (has_cl, has_te) {
        (true, true) => Err("CL.TE rejected"),
        (false, true) => Ok("chunked"),
        (true, false) => Ok("content-length"),
        (false, false) => Ok("no-body"),
    }
}

fn assert_l65_h2_downgrade_basic_parity() {
    // Lesson 6.5 Section 6 parity assertions routed directly to the public crate validator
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
        validate_h2_downgrade_headers(&[(":status", "200"), (":authority", "api.example.com")], 0)
            .is_err()
    );
    assert!(validate_h2_downgrade_headers(&[("content-length", "0")], 0).is_err());
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":authority", "api.example.com"),
                ("host", "evil.example.com"),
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
                ("content-length", "5"),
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
                ("host", "[2001:db8::1]:443"),
            ],
            0
        )
        .is_ok()
    );
}

fn assert_l65_h2_rfc9113_edge_cases() {
    // RFC 9113 §8.3.1 & §8.5 positive and negative edge cases
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "OPTIONS"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "*"),
            ],
            0
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
            ],
            0
        )
        .is_ok()
    );
    for bad_rfc9113 in [
        // Missing :method, :scheme, or :path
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
        ][..],
        // Non-leading-'/' :path under http/https and GET *
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "no-leading-slash"),
        ][..],
        &[
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", "api.example.com"),
            (":path", "*"),
        ][..],
        // Malformed CONNECT (missing :authority, or carrying :scheme / :path / content-length)
        &[(":method", "CONNECT"), ("host", "proxy.example.com:443")][..],
        &[
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "proxy.example.com:443"),
        ][..],
        &[
            (":method", "CONNECT"),
            (":authority", "proxy.example.com:443"),
            (":path", "/"),
        ][..],
        &[
            (":method", "CONNECT"),
            (":authority", "proxy.example.com:443"),
            ("content-length", "0"),
        ][..],
        // Non-HTTP(S) schemes, '#' fragments, and non-ASCII bytes in :path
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
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", "/café"),
        ][..],
    ] {
        assert!(
            validate_h2_downgrade_headers(bad_rfc9113, 0).is_err(),
            "RFC 9113 validator must reject {bad_rfc9113:?}"
        );
    }
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
            ],
            5
        )
        .is_err()
    );
}

#[test]
fn lesson_6_5_ssrf_and_http_framing_redteam_parity() {
    for blocked in [
        "0.0.0.0",
        "100.64.0.1",
        "::ffff:0.0.0.0",
        "::ffff:100.64.0.1",
        "2002::1",
        "2001::1",
        "2001:db8::1",
        "3fff::1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(!is_safe_ssrf_ip(ip), "companion crate must block {blocked}");
        assert!(
            PinnedPublicEndpoint::from_resolved("x", SocketAddr::new(ip, 80)).is_err(),
            "lesson PinnedPublicEndpoint must block {blocked}"
        );
    }

    assert_eq!(
        validate_framing_headers(&["X_Custom: ok", "Content-Length: 4"]),
        Ok("content-length")
    );
    assert!(validate_framing_headers(&["X-Val: bad\x00byte"]).is_err());

    assert_l65_h2_downgrade_basic_parity();
    assert_l65_h2_rfc9113_edge_cases();

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.5 must exist");
    assert!(
        (lesson_src.contains("is_public_ipv4(mapped)") || lesson_src.contains("is_public_ipv4(m)"))
            && lesson_src.contains("parse_authority"),
        "Lesson 6.5 must delegate mapped IPv4 and enforce canonical authority parity"
    );
}

fn decode_once(input: &str) -> Result<(String, bool), &'static str> {
    let (b, mut out, mut changed, mut i) =
        (input.as_bytes(), Vec::with_capacity(input.len()), false, 0);
    while i < b.len() {
        if b[i] == b'%' {
            let pair = input.get(i + 1..i + 3).ok_or("truncated %")?;
            if !pair.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("bad hex");
            }
            out.push(u8::from_str_radix(pair, 16).map_err(|_| "bad hex")?);
            changed = true;
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok((
        String::from_utf8(out).map_err(|_| "invalid utf-8")?,
        changed,
    ))
}

fn check_cache_deception(raw_path: &str) -> Result<String, &'static str> {
    if !raw_path.starts_with('/') || raw_path.contains("//") {
        return Err("unsafe cache path");
    }
    let mut canon_segs = Vec::new();
    for seg in raw_path[1..].split('/') {
        let (dec, _) = decode_once(seg)?;
        if decode_once(&dec)?.1 {
            return Err("double encoding rejected");
        }
        if dec.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
            || matches!(dec.split(';').next(), Some("." | ".."))
        {
            return Err("unsafe cache segment rejected");
        }
        canon_segs.push(dec.replace('/', "%2F"));
    }
    let canonical = format!("/{}", canon_segs.join("/"));
    let lower = canonical.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches(|c: char| c == '/' || c.is_whitespace());
    let under_account = trimmed == "/account"
        || (trimmed.starts_with("/account")
            && matches!(trimmed.as_bytes().get(8), Some(b'/' | b'.' | b';' | b'%')));
    if under_account
        && (lower.contains(';') || trimmed.ends_with(".css") || trimmed.ends_with(".js"))
    {
        return Err("Web Cache Deception rejected");
    }
    Ok(canonical)
}

fn encode_component(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0f) as usize]));
        }
    }
    out
}

fn canonicalize_query(
    path: &str,
    query: Option<&str>,
    allowed: &[&str],
) -> Result<String, &'static str> {
    let mut kept = BTreeMap::new();
    if let Some(q) = query {
        if q.contains([';', '#']) || q.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("Parameter Cloaking rejected");
        }
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (rk, rv) = pair.split_once('=').unwrap_or((pair, ""));
            let ((k, _), (v, _)) = (decode_once(rk)?, decode_once(rv)?);
            if decode_once(&k)?.1
                || decode_once(&v)?.1
                || k.bytes().any(|b| b < 0x20 || b == 0x7f)
                || v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err("unsafe encoded query param");
            }
            if allowed.contains(&k.as_str()) && kept.insert(k, v).is_some() {
                return Err("duplicate HPP param rejected");
            }
        }
    }
    let qs: Vec<String> = kept
        .into_iter()
        .map(|(k, v)| format!("{}={}", encode_component(&k), encode_component(&v)))
        .collect();
    Ok(if qs.is_empty() {
        path.into()
    } else {
        format!("{path}?{}", qs.join("&"))
    })
}

fn split_quoted_csv(raw: &str) -> Result<Vec<String>, &'static str> {
    let (mut items, mut cur, mut in_q, mut esc) = (Vec::new(), String::new(), false, false);
    for b in raw.bytes() {
        if !b.is_ascii() || (b < 0x20 && b != b'\t') || b == 0x7f {
            return Err("non-ASCII or control byte rejected");
        }
        let ch = char::from(b);
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        match b {
            b'\\' if in_q => esc = true,
            b'"' => {
                in_q = !in_q;
                cur.push('"');
            }
            b',' if !in_q => {
                let item = cur.trim();
                if item.is_empty() {
                    return Err("empty CSV item rejected");
                }
                items.push(item.to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if in_q || esc {
        return Err("unclosed quote or dangling escape");
    }
    let tail = cur.trim();
    if tail.is_empty() {
        return Err("trailing comma or empty header rejected");
    }
    items.push(tail.to_string());
    Ok(items)
}

#[test]
fn lesson_6_5b_cache_csv_and_checkout_redteam_parity() {
    assert_eq!(
        check_cache_deception("/docs/user%2fprofile"),
        Ok("/docs/user%2Fprofile".into())
    );
    assert_ne!(
        check_cache_deception("/docs/user%2fprofile"),
        check_cache_deception("/docs/user/profile")
    );
    assert!(check_cache_deception("/account%2fsettings.css").is_err());
    assert_eq!(
        canonicalize_query("/docs", Some("lang=ar%26page%3d2"), &["lang"]),
        Ok("/docs?lang=ar%26page%3D2".into())
    );
    assert!(split_quoted_csv("no-store, ").is_err());
    assert!(split_quoted_csv("no-store, café").is_err());

    let lesson_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../level-06-web-and-application-security/05b-cache-poisoning-and-race-conditions.md",
    );
    let lesson_src = std::fs::read_to_string(&lesson_path).expect("Lesson 6.5b must exist");
    assert!(
        lesson_src.contains("checked_mul(")
            && lesson_src.contains("!b.is_ascii()")
            && lesson_src.contains("decode_strict("),
        "Lesson 6.5b must use checked_mul, reject non-ASCII in CSV, and enforce decode_strict"
    );
}
