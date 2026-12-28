use super::{compile_and_run_l06_std_snippet, extract_l06_rust_block};
use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher;
use std::path::Path;

fn assert_bypass_01_graphql_cr_comments() {
    // 1) GraphQL standalone CR (\r) comment termination (Lesson 6.5c)
    fn preflight_depth(q: &str, max_bytes: usize, max_depth: usize) -> Result<usize, &'static str> {
        if q.len() > max_bytes {
            return Err("too large");
        }
        let (mut d, mut peak, mut s, mut esc, mut cmt) = (0usize, 0usize, false, false, false);
        for b in q.bytes() {
            if cmt {
                cmt = !matches!(b, b'\n' | b'\r');
            } else if s {
                (s, esc) = (esc || b != b'"', !esc && b == b'\\');
            } else if b == b'#' {
                cmt = true;
            } else if b == b'"' {
                s = true;
            } else if b == b'{' {
                if d == max_depth {
                    return Err("depth");
                }
                d += 1;
            } else if b == b'}' {
                d = d.checked_sub(1).ok_or("unbalanced")?;
            }
            peak = peak.max(d);
        }
        if s || d != 0 {
            Err("malformed")
        } else {
            Ok(peak)
        }
    }

    fn scan_graphql_budget(d: &str, md: usize, ma: usize) -> Result<(usize, usize), &'static str> {
        let (b, mut i, mut dep, mut peak, mut ali, mut par) =
            (d.as_bytes(), 0, 0usize, 0, 0, 0usize);
        while i < b.len() {
            match b[i] {
                b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
                b'#' => {
                    while i < b.len() && !matches!(b[i], b'\n' | b'\r') {
                        i += 1;
                    }
                }
                b'"' if b[i..].starts_with(b"\"\"\"") => {
                    i += 3;
                    while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                        i += if b[i..].starts_with(b"\\\"\"\"") {
                            4
                        } else {
                            1
                        };
                    }
                    if !b[i..].starts_with(b"\"\"\"") {
                        return Err("UnterminatedString");
                    }
                    i += 3;
                }
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    if i >= b.len() {
                        return Err("UnterminatedString");
                    }
                    i += 1;
                }
                c if c.is_ascii_alphabetic() || c == b'_' => {
                    let s = i;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                        i += 1;
                    }
                    if matches!(&d[s..i], "__schema" | "__type") {
                        return Err("Introspection");
                    }
                }
                c => {
                    i += 1;
                    match c {
                        b'(' => par += 1,
                        b')' => par = par.checked_sub(1).ok_or("Malformed")?,
                        b'{' => dep += 1,
                        b'}' => dep = dep.checked_sub(1).ok_or("Malformed")?,
                        b':' if par == 0 => ali += 1,
                        _ => {}
                    }
                    peak = peak.max(dep);
                }
            }
        }
        if dep != 0 || par != 0 {
            return Err("Malformed");
        }
        if peak > md || ali > ma {
            return Err("BudgetExceeded");
        }
        Ok((peak, ali))
    }

    assert!(preflight_depth("query { #x\r a1: __schema { types { name } }\n }", 256, 2).is_err());
    assert!(scan_graphql_budget("query { #x\r a1: __schema { types { name } }\n }", 4, 2).is_err());
    assert_eq!(
        preflight_depth("query { #x\r user { id }\n }", 256, 3),
        Ok(2)
    );
}

fn assert_bypass_02_to_05_order_h1_tsv_csrf() {
    // 2) Encapsulated order_flow::ShippedOrder (Lesson 6.5b)
    mod order_flow {
        pub struct PendingOrder {
            id: u64,
            cents: u64,
        }
        pub struct PaidOrder {
            id: u64,
            receipt: String,
        }
        pub struct ShippedOrder(u64, String);
        impl PendingOrder {
            pub fn new(id: u64, cents: u64) -> Self {
                Self { id, cents }
            }
            pub fn pay(self, r: &str) -> Option<PaidOrder> {
                (self.cents > 0 && !r.trim().is_empty()).then(|| PaidOrder {
                    id: self.id,
                    receipt: r.into(),
                })
            }
        }
        impl PaidOrder {
            pub fn ship(self) -> ShippedOrder {
                ShippedOrder(self.id, self.receipt)
            }
        }
        impl ShippedOrder {
            pub fn id(&self) -> u64 {
                self.0
            }
            pub fn receipt(&self) -> &str {
                &self.1
            }
        }
    }
    let shipped = order_flow::PendingOrder::new(42, 2500)
        .pay("r1")
        .unwrap()
        .ship();
    assert_eq!((shipped.id(), shipped.receipt()), (42, "r1"));

    // 3) HTTP/1.1 RFC 9110 tchar header name validation (Lesson 6.5)
    fn check_h1_framing(headers: &[(&str, &str)]) -> Result<(), &'static str> {
        let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        let (mut cl, mut te) = (false, false);
        for &(name, val) in headers {
            if name.is_empty() || !name.bytes().all(tchar) {
                return Err("bad name");
            }
            if name.eq_ignore_ascii_case("content-length") {
                if cl || val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("bad CL");
                }
                cl = true;
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if te || !val.trim().eq_ignore_ascii_case("chunked") {
                    return Err("bad TE");
                }
                te = true;
            }
        }
        if cl && te {
            Err("CL.TE rejected")
        } else {
            Ok(())
        }
    }
    assert!(
        check_h1_framing(&[("Content-Length", "6"), ("Transfer-Encoding ", "chunked")]).is_err()
    );
    assert!(check_h1_framing(&[("", "6")]).is_err());
    assert!(check_h1_framing(&[("Content-Length", "+5")]).is_err());
    assert!(check_h1_framing(&[("Content-Length", "6")]).is_ok());

    // 4) TSV mid-cell breakout (Lesson 6.2)
    #[derive(Debug, PartialEq, Eq)]
    enum CellRisk {
        Safe,
        Control(char),
        Formula(char),
    }
    fn is_invis(c: char) -> bool {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '\u{00AD}' | '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{FEFF}'
            )
    }
    fn classify_tsv_cell(raw: &str) -> CellRisk {
        if let Some(c) = raw.chars().find(|&c| matches!(c, '\t' | '\r' | '\n')) {
            return CellRisk::Control(c);
        }
        match raw.trim_start_matches(is_invis).chars().next() {
            Some(t @ ('=' | '+' | '-' | '@')) => CellRisk::Formula(t),
            _ => CellRisk::Safe,
        }
    }
    assert_eq!(classify_tsv_cell("ok\t=CMD|x"), CellRisk::Control('\t'));
    assert_eq!(classify_tsv_cell("ok\n=1+1"), CellRisk::Control('\n'));
    assert_eq!(classify_tsv_cell("ok\r=1+1"), CellRisk::Control('\r'));
    assert_eq!(classify_tsv_cell("\u{FEFF}=1+1"), CellRisk::Formula('='));
    assert_eq!(classify_tsv_cell("\u{200F}مرحبا"), CellRisk::Safe);

    // 5) CSRF empty session_id rejection (Lesson 6.3)
    fn verify_csrf(sid: &str, ck: &str, hdr: &str, sign: fn(&str, &str) -> String) -> bool {
        if sid.is_empty() || !secret_primitives::constant_time_eq(ck.as_bytes(), hdr.as_bytes()) {
            return false;
        }
        let Some((nonce, tag)) = hdr.split_once('.') else {
            return false;
        };
        !nonce.is_empty()
            && secret_primitives::constant_time_eq(sign(sid, nonce).as_bytes(), tag.as_bytes())
    }
    let sign = |sid: &str, n: &str| format!("{}:{sid}:{}:{n}", sid.len(), n.len());
    let empty_tok = format!("n1.{}", sign("", "n1"));
    assert!(!verify_csrf("", &empty_tok, &empty_tok, sign));
}

fn assert_bypass_06_to_08_cookie_jpeg_query() {
    // 6) RFC 6265 cookie-octet (excluding ':') in rot (Lesson 6.1c)
    fn ok_cookie(x: &str) -> bool {
        !x.is_empty()
            && x.bytes()
                .all(|b| matches!(b, 0x21..=0x7E if !b"\",:;\\".contains(&b)))
    }
    fn rot(
        m: &mut HashMap<&str, (u64, u64)>,
        s: &str,
        v: &str,
        n: &str,
    ) -> Result<u64, &'static str> {
        if !ok_cookie(s) || !ok_cookie(v) || !ok_cookie(n) {
            return Err("bad");
        }
        let Some(&(u, st)) = m.get(s) else {
            return Err("bad");
        };
        if std::hint::black_box(st ^ m.hasher().hash_one(v)) != 0 {
            m.retain(|_, (id, _)| *id != u);
            return Err("theft");
        }
        let nh = m.hasher().hash_one(n);
        if std::hint::black_box(st ^ nh) == 0 {
            return Err("dup");
        }
        if let Some(e) = m.get_mut(s) {
            e.1 = nh;
        }
        Ok(u)
    }
    let mut m = HashMap::new();
    m.insert("s", (42, m.hasher().hash_one("v1")));
    assert_eq!(rot(&mut m, "s", "v1", "a:b"), Err("bad"));
    assert_eq!(rot(&mut m, "s", "v1", "a;b"), Err("bad"));
    assert_eq!(rot(&mut m, "s:1", "v1", "v2"), Err("bad"));
    assert_eq!(rot(&mut m, "s", "v1;x", "v2"), Err("bad"));
    assert_eq!(rot(&mut m, "s", "v1", "v2"), Ok(42));

    // 7) JPEG SOF marker & zero-length segment hardening (Lesson 6.4)
    fn jpeg_sof_dims(b: &[u8]) -> Result<(u32, u32), &'static str> {
        if !b.starts_with(&[0xFF, 0xD8]) {
            return Err("not JPEG");
        }
        let (mut i, be) = (2, |s: &[u8]| u16::from_be_bytes([s[0], s[1]]) as u32);
        while b.get(i) == Some(&0xFF) {
            while b.get(i) == Some(&0xFF) {
                i += 1;
            }
            let (m, p) = (*b.get(i).ok_or("eof")?, i + 1);
            if matches!(m, 0x00 | 0xD8) {
                return Err("bad marker");
            }
            if matches!(m, 0x01 | 0xD0..=0xD7) {
                i = p;
                continue;
            }
            if matches!(m, 0xDA | 0xD9) {
                break;
            }
            let l = be(b.get(p..p + 2).ok_or("eof")?) as usize;
            i = p
                .checked_add(l)
                .filter(|&e| l >= 2 && e <= b.len())
                .ok_or("len")?;
            let sof = matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
            if sof && l >= 7 {
                return Ok((be(&b[i - l + 5..]), be(&b[i - l + 3..])));
            }
        }
        Err("missing SOF")
    }
    assert!(
        jpeg_sof_dims(&[
            0xFF, 0xD8, 0xFF, 0x00, 0, 2, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6
        ])
        .is_err()
    );
    assert!(
        jpeg_sof_dims(&[
            0xFF, 0xD8, 0xFF, 0xD8, 0, 2, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6
        ])
        .is_err()
    );
    assert!(
        jpeg_sof_dims(&[
            0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6
        ])
        .is_err()
    );
    assert_eq!(
        jpeg_sof_dims(&[0xFF, 0xD8, 0xFF, 0xD0, 0xFF, 0xC0, 0, 7, 8, 0, 4, 0, 6]),
        Ok((6, 4))
    );

    // 8) Double-encoding rejection in canonicalize_query_full (Lesson 6.5b)
    fn decode_once(s: &str) -> Result<String, &'static str> {
        let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
        while i < b.len() {
            if b[i] == b'%' {
                let p = s.get(i + 1..i + 3).ok_or("truncated %")?;
                if !p.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err("bad hex");
                }
                out.push(u8::from_str_radix(p, 16).map_err(|_| "bad hex")?);
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8(out).map_err(|_| "bad utf-8")
    }
    fn decode_strict(s: &str) -> Result<String, &'static str> {
        let d = decode_once(s)?;
        if d.contains('%') && decode_once(&d).is_ok_and(|y| y != d) {
            return Err("double encoding");
        }
        Ok(d)
    }
    fn canonicalize_query_full(
        path: &str,
        q: Option<&str>,
        allow: &[&str],
    ) -> Result<String, &'static str> {
        let mut kept = BTreeMap::new();
        for pair in q.unwrap_or("").split('&').filter(|s| !s.is_empty()) {
            if pair.contains([';', '#']) || pair.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("Parameter Cloaking rejected");
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let (dk, dv) = (decode_strict(k)?, decode_strict(v)?);
            if allow.contains(&dk.as_str()) && kept.insert(dk, dv).is_some() {
                return Err("duplicate HPP param rejected");
            }
        }
        let qs: Vec<_> = kept.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
        Ok(if qs.is_empty() {
            path.into()
        } else {
            format!("{path}?{}", qs.join("&"))
        })
    }
    assert!(canonicalize_query_full("/d", Some("lang=a%2520b"), &["lang"]).is_err());
    assert_eq!(
        canonicalize_query_full("/d", Some("lang=a%20b&utm=1"), &["lang"]),
        Ok("/d?lang=a b".into())
    );
}

fn assert_live_l04_jpeg_invalid_markers(l04: &str) {
    for (tag, needle) in [
        ("seven_bypass_l04_jpeg_sof_dims", "fn jpeg_sof_dims("),
        ("seven_bypass_l04_scan_jpeg_sof", "fn scan_jpeg_sof("),
        ("seven_bypass_l04_parse_jpeg_sof", "fn parse_jpeg_sof("),
    ] {
        let block = extract_l06_rust_block(l04, needle);
        let fn_name = needle.trim_start_matches("fn ").trim_end_matches('(');
        let asserts = format!(
            r#"
            let stuffed_zero_then_sof = [
                0xFF, 0xD8, 0xFF, 0x00, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
            ];
            let nested_soi_then_sof = [
                0xFF, 0xD8, 0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
            ];
            let valid_sof = [
                0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x07, 0x08, 0x00, 0x04, 0x00, 0x06,
            ];
            assert!({fn_name}(&stuffed_zero_then_sof).is_err());
            assert!({fn_name}(&nested_soi_then_sof).is_err());
            assert_eq!({fn_name}(&valid_sof), Ok((6, 4)));
            "#
        );
        compile_and_run_l06_std_snippet(tag, &block, &asserts);
    }
}

fn assert_live_l05_h1_tchar_and_smuggling(l05: &str) {
    for (tag, needle) in [
        ("seven_bypass_l05_check_h1_framing", "fn check_h1_framing("),
        (
            "seven_bypass_l05_check_smuggling_headers",
            "fn check_smuggling_headers(",
        ),
    ] {
        let block = extract_l06_rust_block(l05, needle);
        let fn_name = needle.trim_start_matches("fn ").trim_end_matches('(');
        let asserts = format!(
            r#"
            assert!({fn_name}(&[("", "1")]).is_err());
            assert!({fn_name}(&[("Transfer-Encoding ", "chunked")]).is_err());
            assert!({fn_name}(&[("X Bad", "1")]).is_err());
            assert!({fn_name}(&[("X:Bad", "1")]).is_err());
            assert!({fn_name}(&[("X-Ok", "a\x00b")]).is_err());
            assert!({fn_name}(&[("X-Ok", "a\x7fb")]).is_err());
            assert!({fn_name}(&[("Content-Length", "5"), ("Transfer-Encoding", "chunked")]).is_err());
            assert!({fn_name}(&[("Content-Length", "5"), ("Content-Length", "5")]).is_err());
            assert!({fn_name}(&[("Content-Length", "+5")]).is_err());
            assert!({fn_name}(&[("Transfer-Encoding", "gzip")]).is_err());
            assert!({fn_name}(&[("X-Custom_1!#$%&'*+-.^_`|~", "ok"), ("Content-Length", " \t42\t ")]).is_ok());
            assert!({fn_name}(&[("Transfer-Encoding", " \tchunked\t ")]).is_ok());
            "#
        );
        compile_and_run_l06_std_snippet(tag, &block, &asserts);
    }
}

fn assert_seven_bypass_markdown_parity() {
    // Live Markdown parity checks across all fixed Level 6 lessons
    let level_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../level-06-web-and-application-security");
    let l01c =
        std::fs::read_to_string(level_dir.join("01c-account-recovery-and-enterprise-identity.md"))
            .unwrap();
    assert!(
        (l01c.contains("is_cookie_part(sel)")
            && l01c.contains("is_cookie_part(cur)")
            && l01c.contains("is_cookie_part(next)"))
            || l01c.contains("p.iter().all(|s| is_cookie_part(s))")
    );

    let l02 = std::fs::read_to_string(level_dir.join("02-authorization-idor-and-data-exposure.md"))
        .unwrap();
    assert!(
        l02.contains("a.ids() == (1, 1, auth::Role::Admin)")
            || (l02.contains("pub const fn ids(a: &Actor) -> (u64, u64, Role)")
                && l02.contains("\"a\" => Ok(Self((1, 1), Role::Admin))"))
    );
    assert!(l02.contains("raw.chars().find(|&c| matches!(c, '\\t' | '\\r' | '\\n'))"));

    let l03 =
        std::fs::read_to_string(level_dir.join("03-csrf-clickjacking-cors-and-cswsh.md")).unwrap();
    assert!(
        l03.contains("if s.is_empty() || nonce.is_empty() || nonce.contains('.')")
            || l03.contains("!s.is_empty() && !n.is_empty() && !n.contains('.')")
    );
    assert!(l03.contains("if sid.is_empty() || !ct_eq(ck.as_bytes(), hdr.as_bytes())"));

    let l04 =
        std::fs::read_to_string(level_dir.join("04-injection-xss-file-upload-and-parsing.md"))
            .unwrap();
    assert!(l04.contains("libsql = \"0.10\"") && !l04.contains("libsql = \"0.9\""));
    assert_live_l04_jpeg_invalid_markers(&l04);

    let l05 = std::fs::read_to_string(level_dir.join("05-protocol-ssrf-and-request-smuggling.md"))
        .unwrap();
    assert_live_l05_h1_tchar_and_smuggling(&l05);
    assert!(l05.contains("validate_h2_downgrade_headers"));

    let l05b =
        std::fs::read_to_string(level_dir.join("05b-cache-poisoning-and-race-conditions.md"))
            .unwrap();
    assert!(
        l05b.contains("pub struct ShippedOrder(u64, String);")
            || l05b.contains(
                "pub struct ShippedOrder(#[allow(dead_code)] u64, #[allow(dead_code)] String);"
            )
    );
    assert!(!l05b.contains("pub struct ShippedOrder(pub u64, pub String);"));
    assert!(l05b.contains("fn decode_strict(") || l05b.contains("decode_strict: fn(&str)"));

    let l05c =
        std::fs::read_to_string(level_dir.join("05c-routing-webhooks-and-graphql-security.md"))
            .unwrap();
    assert!(
        l05c.contains("!matches!(b[i], b'\\n' | b'\\r')")
            || l05c.contains("!matches!(c, b'\\n' | b'\\r')")
    );
}

#[test]
fn lesson_6_red_team_regression_guards_all_seven_bypass_classes() {
    assert_bypass_01_graphql_cr_comments();
    assert_bypass_02_to_05_order_h1_tsv_csrf();
    assert_bypass_06_to_08_cookie_jpeg_query();
    assert_seven_bypass_markdown_parity();
}
