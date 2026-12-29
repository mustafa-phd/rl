use super::*;

#[test]
fn live_extra_l64_escape_html_text_and_js() {
    let l04 = read_l06_lesson("04-injection-xss-file-upload-and-parsing.md");
    let block = extract_l06_rust_block(&l04, "fn encode_for_context(");
    compile_and_run_l06_std_snippet(
        "live_extra_l64_encode_for_context",
        &block,
        r##"
        assert_eq!(
            encode_for_context(
                OutputContext::HtmlText,
                r#"<img src=x onerror="alert('1')">&"#,
            ),
            "&lt;img src=x onerror=&quot;alert(&#x27;1&#x27;)&quot;&gt;&amp;"
        );
        assert_eq!(
            encode_for_context(OutputContext::JsString, "a\u{2028}b</script>"),
            r"a\nb\u003C/script\u003E"
        );
        assert_eq!(escape_js_string("a\u{2028}b</script>"), r"a\nb\u003C/script\u003E");
        "##,
    );
}

#[tokio::test]
async fn live_extra_l64_find_role_by_email_in_memory_libsql() {
    let db = libsql::Builder::new_local(":memory:")
        .build()
        .await
        .expect("in-memory libsql db must open");
    let conn = db.connect().expect("libsql connection must open");
    conn.execute("CREATE TABLE users (email TEXT, role TEXT)", ())
        .await
        .unwrap();
    conn.execute(
        "INSERT INTO users VALUES ('sara@example.com', 'auditor')",
        (),
    )
    .await
    .unwrap();

    let found = l64_find_role_by_email::find_role_by_email(&conn, "sara@example.com")
        .await
        .unwrap();
    assert_eq!(found.as_deref(), Some("auditor"));

    let injected = l64_find_role_by_email::find_role_by_email(&conn, "' OR '1'='1")
        .await
        .unwrap();
    assert_eq!(injected, None);
}

#[test]
fn live_extra_l64_validate_upload() {
    use l64_validate_upload::{UploadGuardError, validate_upload};

    let jpeg = [
        0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0, 2, 0, 3, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0,
        0x3F, 0, 0x12, 0xFF, 0xD9,
    ];
    assert_eq!(
        validate_upload("avatar.jpg", &jpeg, 4_096, 25_000_000),
        Ok(("image/jpeg", "attachment", "nosniff"))
    );
    assert_eq!(
        validate_upload("../evil.jpg", &jpeg, 4_096, 25_000_000),
        Err(UploadGuardError::InvalidFilename)
    );
    assert_eq!(
        validate_upload("bad\x00name.jpg", &jpeg, 4_096, 25_000_000),
        Err(UploadGuardError::InvalidFilename)
    );
    assert!(matches!(
        validate_upload("avatar.png", b"<svg onload=alert(1)>", 4_096, 25_000_000),
        Err(UploadGuardError::RejectedImage(_))
    ));
}

#[test]
fn live_extra_l63_validate_request() {
    let l03 = read_l06_lesson("03-csrf-clickjacking-cors-and-cswsh.md");
    let block = extract_l06_rust_block(&l03, "pub fn validate_request(");
    compile_and_run_l06_lib_consumer(
        "live_extra_l63_validate_request",
        &block,
        r#"
        use l06_snippet::{EndpointKind, RequestValidationError, validate_request};
        assert_eq!(
            validate_request(
                Some("https://app.example.com"),
                Some("same-origin"),
                Some("application/json; charset=utf-8"),
                EndpointKind::JsonApi,
            ),
            Ok(())
        );
        assert_eq!(
            validate_request(
                Some("https://app.example.com"),
                Some("cross-site"),
                Some("application/json"),
                EndpointKind::JsonApi,
            ),
            Err(RequestValidationError::ForbiddenFetchSite)
        );
        assert_eq!(
            validate_request(
                Some("https://evil.example"),
                Some("same-origin"),
                Some("application/json"),
                EndpointKind::JsonApi,
            ),
            Err(RequestValidationError::OriginMismatch)
        );
        assert_eq!(
            validate_request(
                Some("https://app.example.com"),
                Some("same-origin"),
                Some("text/plain"),
                EndpointKind::JsonApi,
            ),
            Err(RequestValidationError::ExpectedJsonContentType)
        );
        "#,
    );
}

const REQWEST_URL_STUB: &str = r#"
mod url {
    #[allow(dead_code)]
    pub enum Host<'a> {
        Domain(&'a str),
        Ipv4,
    }
}

mod reqwest {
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

        pub fn host(&self) -> Option<crate::url::Host<'_>> {
            if self.host.parse::<std::net::Ipv4Addr>().is_ok() {
                Some(crate::url::Host::Ipv4)
            } else {
                Some(crate::url::Host::Domain(&self.host))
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
"#;

const SEND_PINNED_MAIN: &str = r#"
fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, Poll, Wake, Waker};
    struct NoopWake;
    impl Wake for NoopWake {
        fn wake(self: std::sync::Arc<Self>) {}
    }
    let waker = Waker::from(std::sync::Arc::new(NoopWake));
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("stub future unexpectedly returned Pending"),
    }
}

fn main() {
    let public_pin: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let private_pin: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let imds_pin: SocketAddr = "169.254.169.254:443".parse().unwrap();
    let cgnat_pin: SocketAddr = "100.64.0.1:443".parse().unwrap();
    let mapped_v6_pin: SocketAddr = "[::ffff:169.254.169.254]:443".parse().unwrap();
    let wrong_port: SocketAddr = "93.184.216.34:8443".parse().unwrap();

    let ok = block_on(send_pinned_https_request(
        "api.example.com",
        "/v1/events",
        public_pin,
    ))
    .expect("valid pinned HTTPS request must succeed");
    assert_eq!(ok, "pinned:api.example.com->93.184.216.34:443");

    assert!(block_on(send_pinned_https_request(
        "api.example.com",
        "//evil.com/leak",
        public_pin,
    ))
    .is_err());
    assert!(block_on(send_pinned_https_request(
        "127.0.0.1",
        "/admin",
        public_pin,
    ))
    .is_err());
    assert!(block_on(send_pinned_https_request(
        "0x7f000001",
        "/admin",
        public_pin,
    ))
    .is_err());
    for blocked_pin in [private_pin, imds_pin, cgnat_pin, mapped_v6_pin, wrong_port] {
        assert!(block_on(send_pinned_https_request(
            "api.example.com",
            "/v1/events",
            blocked_pin,
        ))
        .is_err());
    }
    assert!(block_on(send_pinned_https_request(
        "api.example.com",
        "/oversized",
        public_pin,
    ))
    .is_err());
}
"#;

#[test]
fn live_extra_l65_send_pinned_https_request() {
    use std::process::Command;

    let l05 = read_l06_lesson("05-protocol-ssrf-and-request-smuggling.md");
    let block = extract_l06_rust_block(&l05, "async fn send_pinned_https_request(");

    let dir = std::env::temp_dir().join(format!("rl_l06_send_pinned_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("main.rs");
    let bin = dir.join("runner");

    let harness = format!("{REQWEST_URL_STUB}\n{block}\n{SEND_PINNED_MAIN}");
    std::fs::write(&src, harness).unwrap();
    let compile = Command::new("rustc")
        .args(["--edition=2024", "-D", "warnings"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc must compile send_pinned_https_request harness");
    assert!(
        compile.status.success(),
        "send_pinned_https_request failed to compile:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&bin)
        .output()
        .expect("send_pinned_https_request harness must run");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "send_pinned_https_request assertions failed:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn live_extra_l65b_check_cache_entry() {
    let l05b = read_l06_lesson("05b-cache-poisoning-and-race-conditions.md");
    let block = extract_l06_rust_block(&l05b, "fn check_cache_entry(");
    compile_and_run_l06_std_snippet(
        "live_extra_l65b_check_cache_entry",
        &block,
        r#"
        assert!(check_cache_entry("HEAD", 0, &[("Accept", "application/json")]).is_ok());
        assert!(check_cache_entry("POST", 0, &[]).is_err());
        assert!(check_cache_entry("GET", 1, &[]).is_err());
        assert!(check_cache_entry("GET", 0, &[("X-Original-URL", "/admin")]).is_err());
        "#,
    );
}

#[test]
fn live_extra_l66_streaming_inflation_guard_and_parse_tlv() {
    let l06 = read_l06_lesson("06-infrastructure-dos-and-patch-bypass.md");

    let b_guard = extract_l06_rust_block(&l06, "struct StreamingInflationGuard");
    compile_and_run_l06_std_snippet(
        "live_extra_l66_streaming_inflation_guard",
        &b_guard,
        r#"
        let mut g = StreamingInflationGuard::new(64, 8);
        assert_eq!(g.record_chunk(4, 32), Ok(()));
        assert_eq!(g.record_chunk(1, 33), Err(InflationError::ExpandedCeilingExceeded));
        assert_eq!(g.record_chunk(1, 20), Err(InflationError::CompressionRatioExceeded));
        assert_eq!(g.record_chunk(4, 32), Ok(()));
        "#,
    );

    let b_tlv = extract_l06_rust_block(&l06, "fn parse_tlv(");
    compile_and_run_l06_std_snippet(
        "live_extra_l66_parse_tlv",
        &b_tlv,
        r#"
        assert!(parse_tlv(&[0x01, 0x00, 0x00], 16).is_err());
        assert!(parse_tlv(&[0x01, 0x00, 0x00, 0x05, b'a', b'b'], 16).is_err());
        let ok = parse_tlv(&[0x07, 0x01, 0x00, 0x03, b'a', b'b', b'c'], 16).unwrap();
        assert_eq!(ok, TlvRecord { tag: 0x07, flags: 0x01, value: b"abc" });
        "#,
    );
}
