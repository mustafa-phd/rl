use super::{compile_and_run_l06_std_snippet, extract_l06_rust_block};
use authority_primitives::is_safe_ssrf_ip;
use std::net::IpAddr;
use std::path::Path;

fn assert_live_l64_jpeg_sof_snippets(l64: &str) {
    for (tag, needle) in [
        ("hardening_l64_jpeg_sof_dims", "fn jpeg_sof_dims("),
        ("hardening_l64_scan_jpeg_sof", "fn scan_jpeg_sof("),
        ("hardening_l64_parse_jpeg_sof", "fn parse_jpeg_sof("),
    ] {
        let block = extract_l06_rust_block(l64, needle);
        let fn_name = needle.trim_start_matches("fn ").trim_end_matches('(');
        let asserts = format!(
            r#"
            assert!({fn_name}(&[0xFF, 0xD8, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
            assert!({fn_name}(&[0xFF, 0xD8, 0xFF, 0xFF, 0xE0]).is_err());
            let with_standalone = [
                0xFF, 0xD8, 0xFF, 0x01, 0xFF, 0xD0, 0xFF, 0xD7,
                0xFF, 0xC2, 0x00, 0x07, 0x08, 0x00, 0x09, 0x00, 0x0B,
            ];
            assert_eq!({fn_name}(&with_standalone), Ok((11, 9)));
            for sof in [0xC5u8, 0xC7, 0xC9, 0xCB, 0xCD, 0xCF] {{
                let frame = [
                    0xFF, 0xD8, 0xFF, sof, 0x00, 0x07, 0x08, 0x00, 0x03, 0x00, 0x05,
                ];
                assert_eq!({fn_name}(&frame), Ok((5, 3)));
            }}
            let sof_after_sos = [
                0xFF, 0xD8, 0xFF, 0xDA, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
            ];
            assert!({fn_name}(&sof_after_sos).is_err());
            let sof_after_eoi = [
                0xFF, 0xD8, 0xFF, 0xD9, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
            ];
            assert!({fn_name}(&sof_after_eoi).is_err());
            "#
        );
        compile_and_run_l06_std_snippet(tag, &block, &asserts);
    }
}

fn assert_hardening_l64_jpeg_sof(level_dir: &Path) {
    // 1) Lesson 6.4: JPEG SOF scanner negative regressions (0xFF fill EOF, standalone markers, SOS/EOI, all SOF)
    fn scan_jpeg_sof(b: &[u8]) -> Result<(u32, u32), &'static str> {
        if b.len() < 4 || b[..2] != [0xFF, 0xD8] {
            return Err("not JPEG");
        }
        let mut i = 2usize;
        while i < b.len() && b[i] == 0xFF {
            while b.get(i) == Some(&0xFF) {
                i += 1;
            }
            let m = *b.get(i).ok_or("eof")?;
            if matches!(m, 0x01 | 0xD0..=0xD7) {
                i += 1;
                continue;
            }
            if matches!(m, 0xDA | 0xD9) {
                break;
            }
            let l = usize::from(u16::from_be_bytes([
                *b.get(i + 1).ok_or("eof")?,
                *b.get(i + 2).ok_or("eof")?,
            ]));
            let end = (i + 1)
                .checked_add(l)
                .filter(|&e| l >= 2 && e <= b.len())
                .ok_or("len")?;
            if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) && l >= 7 {
                let h = u32::from(u16::from_be_bytes([b[i + 4], b[i + 5]]));
                let w = u32::from(u16::from_be_bytes([b[i + 6], b[i + 7]]));
                return Ok((w, h));
            }
            i = end;
        }
        Err("no SOF")
    }
    assert_eq!(
        scan_jpeg_sof(&[0xFF, 0xD8, 0xFF, 0xFF, 0xFF, 0xFF]),
        Err("eof")
    );
    assert_eq!(scan_jpeg_sof(&[0xFF, 0xD8, 0xFF, 0xFF, 0xE0]), Err("eof"));
    let with_standalone = [
        0xFF, 0xD8, 0xFF, 0x01, 0xFF, 0xD0, 0xFF, 0xC2, 0x00, 0x07, 0x08, 0x00, 0x09, 0x00, 0x0B,
    ];
    assert_eq!(scan_jpeg_sof(&with_standalone), Ok((11, 9)));
    for sof in [0xC5u8, 0xC9, 0xCD] {
        let frame = [
            0xFF, 0xD8, 0xFF, sof, 0x00, 0x07, 0x08, 0x00, 0x03, 0x00, 0x05,
        ];
        assert_eq!(scan_jpeg_sof(&frame), Ok((5, 3)));
    }
    let sof_after_sos = [
        0xFF, 0xD8, 0xFF, 0xDA, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
    ];
    assert_eq!(scan_jpeg_sof(&sof_after_sos), Err("no SOF"));
    let sof_after_eoi = [
        0xFF, 0xD8, 0xFF, 0xD9, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
    ];
    assert_eq!(scan_jpeg_sof(&sof_after_eoi), Err("no SOF"));

    let l64 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .expect("Lesson 6.4 must exist");
    assert_live_l64_jpeg_sof_snippets(&l64);
}

fn assert_hardening_l65_ssrf_and_pinned() {
    // 2) Lesson 6.5: SSRF special-use IP ranges + pinned host validation
    for blocked in [
        "192.88.99.1",
        "2002::1",
        "2001::1",
        "2001:db8::1",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:192.88.99.1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(!is_safe_ssrf_ip(ip), "SSRF guard must block {blocked}");
    }
    assert!(is_safe_ssrf_ip("93.184.216.34".parse().unwrap()));
    assert!(is_safe_ssrf_ip("2606:2800:220:1::1".parse().unwrap()));

    fn validate_pinned_target(host: &str, pinned: IpAddr, url: &str) -> Result<(), &'static str> {
        let rest = url.strip_prefix("https://").ok_or("url")?;
        let url_host = rest.split('/').next().unwrap_or("");
        if url_host != host {
            return Err("url");
        }
        let ip_lit = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty()
            || ip_lit.parse::<IpAddr>().is_ok()
            || host.starts_with("0x")
            || host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || !is_safe_ssrf_ip(pinned)
        {
            return Err("ssrf");
        }
        Ok(())
    }
    let pub_ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(
        validate_pinned_target("[::1]", pub_ip, "https://[::1]/hook"),
        Err("ssrf")
    );
    assert_eq!(
        validate_pinned_target("0x7f000001", pub_ip, "https://0x7f000001/hook"),
        Err("ssrf")
    );
    assert_eq!(
        validate_pinned_target("2130706433", pub_ip, "https://2130706433/hook"),
        Err("ssrf")
    );
    assert_eq!(
        validate_pinned_target("api.example.com", pub_ip, "https://evil.example/hook"),
        Err("url")
    );
    assert_eq!(
        validate_pinned_target(
            "api.example.com",
            "2001:db8::1".parse().unwrap(),
            "https://api.example.com/hook"
        ),
        Err("ssrf")
    );
    assert_eq!(
        validate_pinned_target("api.example.com", pub_ip, "https://api.example.com/hook"),
        Ok(())
    );
}

fn assert_hardening_l65_h2_and_l65c_graphql(level_dir: &Path) {
    // 3) Lesson 6.5: HTTP/2 downgrade tchar + OWS validation
    fn is_tchar(b: u8) -> bool {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b)
    }
    fn validate_h2_final(hdrs: &[(&str, &str)]) -> Result<(), &'static str> {
        let mut reg = false;
        for &(n, v) in hdrs {
            if n.is_empty()
                || v.starts_with([' ', '\t'])
                || v.ends_with([' ', '\t'])
                || v.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
            {
                return Err("ctl");
            }
            if n.starts_with(':') {
                if reg {
                    return Err("order");
                }
            } else {
                reg = true;
                if !n.bytes().all(is_tchar)
                    || matches!(n, "connection" | "transfer-encoding" | "upgrade")
                    || (n == "te" && v != "trailers")
                {
                    return Err("h2");
                }
            }
        }
        Ok(())
    }
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("host:evil.com", "x")]),
        Err("h2")
    );
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("x-bad-\u{00e9}", "1")]),
        Err("h2")
    );
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("x-ok", " lead")]),
        Err("ctl")
    );
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("x-ok", "trail\t")]),
        Err("ctl")
    );
    assert_eq!(
        validate_h2_final(&[(":method", "GET"), ("x-ok", "value")]),
        Ok(())
    );

    let l65 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .expect("Lesson 6.5 must exist");
    assert!(
        l65.contains("192, 88, 99")
            && l65.contains("0x2002")
            && l65.contains("0x0db8")
            && l65.contains("is_tchar")
            && (l65.contains("host_str()") || l65.contains("validate_pinned_webhook_target")),
        "Lesson 6.5 must include special-use IPv4/IPv6 SSRF blocks, pinned URL validation, and H2 tchar/OWS guards"
    );

    // 4) Lesson 6.5c: GraphQL block-string scanning + typed ActorContext role
    fn scan_graphql_budget(q: &str, max_depth: usize) -> Result<(), &'static str> {
        let (b, mut i, mut d) = (q.as_bytes(), 0, 0usize);
        while i < b.len() {
            if b[i..].starts_with(b"\"\"\"") {
                i += 3;
                while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                    i += if b[i..].starts_with(b"\\\"\"\"") {
                        4
                    } else {
                        1
                    };
                }
                i = (i + 3).min(b.len());
                continue;
            }
            if b[i] == b'#' {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b[i] == b'"' {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                continue;
            }
            if b[i] == b'{' {
                d += 1;
                if d > max_depth {
                    return Err("depth");
                }
            } else if b[i] == b'}' {
                d = d.saturating_sub(1);
            } else if b[i..].starts_with(b"__schema") || b[i..].starts_with(b"__type") {
                return Err("intro");
            }
            i += 1;
        }
        Ok(())
    }
    assert_eq!(
        scan_graphql_budget(
            "query { note(s: \"\"\"__schema \\\"\"\" still string\"\"\") __schema { types { name } } }",
            4
        ),
        Err("intro")
    );
    assert_eq!(
        scan_graphql_budget(
            "query { note(s: \"\"\"__schema \\\"\"\" safe\"\"\") { id } }",
            4
        ),
        Ok(())
    );
    let l65c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .expect("Lesson 6.5c must exist");
    assert!(
        l65c.contains("Role::Admin")
            && !l65c.contains("pub admin: bool")
            && l65c.contains("\\\"\"\""),
        "Lesson 6.5c must use typed Role enum in ActorContext and parse GraphQL triple-quoted block strings"
    );
}

fn assert_hardening_l66_route_classification(level_dir: &Path) {
    // 5) Lesson 6.6: Route classification strips ?/#, rejects whitespace/control (<=0x20), and pairs LoadShedLayer
    fn decode_ascii_path(raw: &str) -> Result<String, &'static str> {
        let (b, mut out, mut i) = (raw.as_bytes(), String::with_capacity(raw.len()), 0);
        while i < b.len() {
            if b[i] == b'%' {
                let s =
                    std::str::from_utf8(b.get(i + 1..i + 3).ok_or("pct")?).map_err(|_| "utf8")?;
                let c = u8::from_str_radix(s, 16).map_err(|_| "hex")?;
                if c <= 0x20 || matches!(c, b'%' | b'\\' | b'/' | b'#') {
                    return Err("bad");
                }
                out.push(c as char);
                i += 3;
            } else {
                if b[i] <= 0x20 || b[i] == b'\\' {
                    return Err("bad");
                }
                out.push(b[i] as char);
                i += 1;
            }
        }
        Ok(out)
    }
    #[derive(Debug, PartialEq, Eq)]
    enum RouteClass {
        InternalOnly,
        Public,
    }
    fn classify_route(raw: &str) -> Result<RouteClass, &'static str> {
        let path_only = raw.split(['?', '#']).next().unwrap_or("");
        let d = decode_ascii_path(path_only)?;
        let low = d.to_ascii_lowercase();
        if low.contains("/../") || low.ends_with("/..") {
            return Err("trav");
        }
        if low == "/metrics" || low.starts_with("/metrics/") {
            return Ok(RouteClass::InternalOnly);
        }
        Ok(RouteClass::Public)
    }
    assert_eq!(classify_route("/metrics?a=1"), Ok(RouteClass::InternalOnly));
    assert_eq!(classify_route("/metrics#x"), Ok(RouteClass::InternalOnly));
    assert_eq!(classify_route("/%6detrics"), Ok(RouteClass::InternalOnly));
    assert_eq!(
        classify_route("/%6detrics/prometheus"),
        Ok(RouteClass::InternalOnly)
    );
    assert_eq!(classify_route("/metrics%20"), Err("bad"));
    assert_eq!(classify_route("/metrics "), Err("bad"));
    assert_eq!(classify_route("/public/ok?a=1"), Ok(RouteClass::Public));

    let l66 = std::fs::read_to_string(level_dir.join("06-infrastructure-dos-and-patch-bypass.md"))
        .expect("Lesson 6.6 must exist");
    assert!(
        l66.contains("HandleErrorLayer")
            && l66.contains("LoadShedLayer")
            && l66.contains("ConcurrencyLimitLayer")
            && l66.contains("split(['?', '#'])")
            && l66.contains("<= 0x20"),
        "Lesson 6.6 must pair LoadShedLayer with HandleErrorLayer + ConcurrencyLimitLayer and harden classify_route"
    );
}

#[test]
fn level_06_hardening_regression_guards() {
    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");
    assert_hardening_l64_jpeg_sof(&level_dir);
    assert_hardening_l65_ssrf_and_pinned();
    assert_hardening_l65_h2_and_l65c_graphql(&level_dir);
    assert_hardening_l66_route_classification(&level_dir);
}
