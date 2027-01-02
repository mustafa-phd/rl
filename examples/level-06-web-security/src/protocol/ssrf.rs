//! حارس SSRF لمنع الطلبات الصادرة إلى الشبكات الخاصة وعناوين السحابة (`169.254.169.254`) وIPv4-mapped IPv6.

pub use authority_primitives::is_safe_ssrf_ip;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;

/// أخطاء التحقق من عناوين SSRF الصادرة وتثبيت عناوين IP.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SsrfError {
    #[error("SSRF target IP address is blocked (private, loopback, link-local, or reserved)")]
    BlockedIp,
    #[error("SSRF webhook URL is malformed or uses a disallowed scheme/host/port")]
    InvalidUrl,
    #[error("SSRF numeric IP literal in URL does not match pinned socket address")]
    PinnedIpMismatch,
}

/// يتحقق من أن `SocketAddr` المثبَّت بعد حل DNS يشير إلى عنوان عام آمن.
pub fn validate_ssrf_socket_addr(addr: SocketAddr) -> Result<SocketAddr, SsrfError> {
    if is_safe_ssrf_ip(addr.ip()) {
        Ok(addr)
    } else {
        Err(SsrfError::BlockedIp)
    }
}

/// هدف `Webhook` مثبَّت ومحقَّق ضد `SSRF` وتجاوز تثبيت عناوين `IP` الرقمية (بحقول خاصة لمنع التزوير).
///
/// محاولة بناء الحقول مباشرةً من خارج الوحدة تفشل وقت الترجمة (`E0451`):
/// ```compile_fail,E0451
/// use level_06_web_security::protocol::PinnedWebhookTarget;
/// use std::net::{IpAddr, Ipv4Addr, SocketAddr};
///
/// let _forged = PinnedWebhookTarget {
///     url: "http://127.0.0.1/admin".to_string(),
///     host: "127.0.0.1".to_string(),
///     pinned_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedWebhookTarget {
    url: String,
    host: String,
    pinned_addr: SocketAddr,
}

impl PinnedWebhookTarget {
    /// يعيد الرابط المُتحقَّق منه للقراءة فقط.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// يعيد اسم المضيف المستخرَج للقراءة فقط.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// يعيد عنوان `SocketAddr` المثبَّت والعام للقراءة فقط.
    pub const fn pinned_addr(&self) -> SocketAddr {
        self.pinned_addr
    }
}

fn parse_canonical_port(raw: &str) -> Result<u16, SsrfError> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SsrfError::InvalidUrl);
    }
    let port: u16 = raw.parse().map_err(|_| SsrfError::InvalidUrl)?;
    if port == 0 {
        return Err(SsrfError::InvalidUrl);
    }
    Ok(port)
}

/// يتحقق بصفر تخصيص ما إذا كان اسم المضيف يمثّل صيغة `IPv4` رقمية قديمة
/// (عشرية، ست عشرية `0x...`، ثمانية بادئة بصفر، أو مختصرة من 1–4 مقاطع).
pub fn looks_like_legacy_numeric_ipv4(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    let mut parts = 0usize;
    for part in trimmed.split('.') {
        parts += 1;
        if parts > 4 || part.is_empty() {
            return false;
        }
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return false;
            }
        } else if !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    parts > 0
}

fn is_localhost_name(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    const SUFFIX: &[u8] = b".localhost";
    let bytes = trimmed.as_bytes();
    bytes
        .len()
        .checked_sub(SUFFIX.len())
        .and_then(|start| bytes.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(SUFFIX))
}

/// يتحقق من رابط `Webhook` ومقبس `pinned` المثبَّت بحيث:
/// - يقبل مخطط `http://` أو `https://` فقط بلا بيانات اعتماد (`@`) ولا أحرف تحكم أو مسافات.
/// - يتحقق دائمًا من أن `pinned.ip()` عنوان عام آمن (`is_safe_ssrf_ip`) ومن أن المنفذ مطابق وغير صفري.
/// - يرفض `localhost` و `*.localhost` حتى لو مُرِّر `pinned` عام.
/// - إذا كان مضيف الرابط عنوان `IP` رقميًا (`127.0.0.1`، `169.254.169.254`، `[::1]`، `[::ffff:127.0.0.1]`،
///   أو صيغ IPv4 الرقمية البديلة مثل `2130706433` و`0x7f000001` و`0177.0.0.1`):
///   يفحصه دائمًا عبر [`is_safe_ssrf_ip`] ويرفض أي عنوان غير عام **ويشترط مطابقته التامة** مع `pinned.ip()`
///   بحيث لا يمكن أبدًا تجاوز التثبيت للاتصال بـ `127.0.0.1` أو `IMDS`.
pub fn validate_pinned_webhook_target(
    raw_url: &str,
    pinned: SocketAddr,
) -> Result<PinnedWebhookTarget, SsrfError> {
    if raw_url.is_empty() || raw_url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SsrfError::InvalidUrl);
    }

    let (default_port, rest) = if let Some(r) = raw_url.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        (80u16, r)
    } else {
        return Err(SsrfError::InvalidUrl);
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(SsrfError::InvalidUrl);
    }

    let (host, url_port, literal_ip): (&str, u16, Option<IpAddr>) =
        if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open.find(']').ok_or(SsrfError::InvalidUrl)?;
            let inner = &after_open[..close];
            let v6: Ipv6Addr = inner.parse().map_err(|_| SsrfError::InvalidUrl)?;
            let tail = &after_open[close + 1..];
            let port = if tail.is_empty() {
                default_port
            } else if let Some(port_str) = tail.strip_prefix(':') {
                parse_canonical_port(port_str)?
            } else {
                return Err(SsrfError::InvalidUrl);
            };
            (&authority[..close + 2], port, Some(IpAddr::V6(v6)))
        } else {
            let (raw_host, port) = match authority.split_once(':') {
                Some((h, port_str)) => (h, parse_canonical_port(port_str)?),
                None => (authority, default_port),
            };
            if raw_host.is_empty() || raw_host.contains(['[', ']', ':']) {
                return Err(SsrfError::InvalidUrl);
            }
            if let Ok(v4) = raw_host.parse::<Ipv4Addr>() {
                (raw_host, port, Some(IpAddr::V4(v4)))
            } else if looks_like_legacy_numeric_ipv4(raw_host) || is_localhost_name(raw_host) {
                return Err(SsrfError::BlockedIp);
            } else if !authority_primitives::is_valid_dns_name(raw_host) {
                return Err(SsrfError::InvalidUrl);
            } else {
                (raw_host, port, None)
            }
        };

    // التحقق من عنوان IP الرقمي الحرفي أولًا حتى لا يتجاوز أبدًا الفحص عند تمرير pinned عام
    if let Some(ip_lit) = literal_ip {
        if !is_safe_ssrf_ip(ip_lit) {
            return Err(SsrfError::BlockedIp);
        }
        if !is_safe_ssrf_ip(pinned.ip()) {
            return Err(SsrfError::BlockedIp);
        }
        if pinned.port() == 0 || pinned.port() != url_port {
            return Err(SsrfError::InvalidUrl);
        }
        if ip_lit != pinned.ip() {
            return Err(SsrfError::PinnedIpMismatch);
        }
    } else {
        if !is_safe_ssrf_ip(pinned.ip()) {
            return Err(SsrfError::BlockedIp);
        }
        if pinned.port() == 0 || pinned.port() != url_port {
            return Err(SsrfError::InvalidUrl);
        }
    }

    Ok(PinnedWebhookTarget {
        url: raw_url.to_string(),
        host: host.to_string(),
        pinned_addr: pinned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn pinned_webhook_rejects_numeric_ip_literals_even_with_public_pinned_ip() {
        let public_pin_80 = SocketAddr::from_str("93.184.216.34:80").unwrap();
        let public_pin_443 = SocketAddr::from_str("93.184.216.34:443").unwrap();

        for blocked_url in [
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/admin",
            "http://[::ffff:127.0.0.1]/admin",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://172.16.0.1/internal",
            "http://192.168.1.1/router",
            "http://100.64.0.1/cgnat",
            "http://0.0.0.0/",
            "http://[fc00::1]/ula",
            "http://[fe80::1]/link-local",
            "http://[::]/unspecified",
            "http://2130706433/int-loopback",
            "http://0x7f000001/hex-loopback",
            "http://0177.0.0.1/octal-loopback",
            "http://127.1/short-loopback",
            "http://localhost/admin",
            "http://api.localhost/admin",
        ] {
            assert_eq!(
                validate_pinned_webhook_target(blocked_url, public_pin_80),
                Err(SsrfError::BlockedIp),
                "expected numeric/local URL to be blocked even with public pin: {blocked_url}"
            );
        }

        // Different public IP literal than the pinned IP must fail closed with PinnedIpMismatch
        assert_eq!(
            validate_pinned_webhook_target("https://1.1.1.1/hook", public_pin_443),
            Err(SsrfError::PinnedIpMismatch)
        );

        // Matching public IP literal or domain with matching port succeeds
        let ok_ip =
            validate_pinned_webhook_target("https://93.184.216.34/hook", public_pin_443).unwrap();
        assert_eq!(ok_ip.host(), "93.184.216.34");
        assert_eq!(ok_ip.pinned_addr(), public_pin_443);

        let ok_domain =
            validate_pinned_webhook_target("https://hooks.example.com/events", public_pin_443)
                .unwrap();
        assert_eq!(ok_domain.host(), "hooks.example.com");
        assert_eq!(ok_domain.url(), "https://hooks.example.com/events");
    }

    #[test]
    fn pinned_webhook_rejects_private_pinned_ip_and_port_or_scheme_mismatch() {
        let private_pin = SocketAddr::from_str("127.0.0.1:443").unwrap();
        assert_eq!(
            validate_pinned_webhook_target("https://hooks.example.com/events", private_pin),
            Err(SsrfError::BlockedIp)
        );

        let public_pin_443 = SocketAddr::from_str("93.184.216.34:443").unwrap();
        assert_eq!(
            validate_pinned_webhook_target("http://hooks.example.com/events", public_pin_443),
            Err(SsrfError::InvalidUrl)
        );
        assert_eq!(
            validate_pinned_webhook_target("ftp://hooks.example.com/events", public_pin_443),
            Err(SsrfError::InvalidUrl)
        );
        assert_eq!(
            validate_pinned_webhook_target("https://user@hooks.example.com/events", public_pin_443),
            Err(SsrfError::InvalidUrl)
        );
    }

    #[test]
    fn pinned_webhook_rejects_percent_encoded_and_unicode_host_bypasses() {
        let public_pin_80 = SocketAddr::from_str("93.184.216.34:80").unwrap();
        for bypass_url in [
            "http://%31%32%37.0.0.1/admin",
            "http://169.254.169.%32%35%34/latest/meta-data/",
            "http://localh%6fst/admin",
            "http://user%40127.0.0.1/admin",
            "http://hooks.example.com%23/admin",
            "http://127\u{3002}0\u{3002}0\u{3002}1/admin",
            "http://\u{FF11}\u{FF12}\u{FF17}.\u{FF10}.\u{FF10}.\u{FF11}/admin",
            "http://localhost\u{3002}/admin",
        ] {
            assert_eq!(
                validate_pinned_webhook_target(bypass_url, public_pin_80),
                Err(SsrfError::InvalidUrl),
                "expected percent-encoded/Unicode bypass host to be rejected: {bypass_url}"
            );
        }
    }

    #[test]
    fn ssrf_guard_blocks_rfc7526_6to4_relay_anycast_range() {
        for blocked in [
            IpAddr::V4(Ipv4Addr::new(192, 88, 99, 0)),
            IpAddr::V4(Ipv4Addr::new(192, 88, 99, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 88, 99, 255)),
            IpAddr::V6(Ipv6Addr::from_str("::ffff:192.88.99.1").unwrap()),
        ] {
            assert!(
                !is_safe_ssrf_ip(blocked),
                "expected RFC 7526 6to4 relay address {blocked} to be blocked"
            );
        }

        // Adjacent public addresses outside 192.88.99.0/24 remain allowed.
        assert!(is_safe_ssrf_ip(IpAddr::V4(Ipv4Addr::new(192, 88, 98, 1))));
        assert!(is_safe_ssrf_ip(IpAddr::V4(Ipv4Addr::new(192, 88, 100, 1))));

        let relay_pin = SocketAddr::from_str("192.88.99.1:443").unwrap();
        assert_eq!(
            validate_pinned_webhook_target("https://hooks.example.com/events", relay_pin),
            Err(SsrfError::BlockedIp)
        );
        let public_pin = SocketAddr::from_str("93.184.216.34:443").unwrap();
        assert_eq!(
            validate_pinned_webhook_target("https://192.88.99.1/events", public_pin),
            Err(SsrfError::BlockedIp)
        );
    }

    #[test]
    fn ssrf_guard_blocks_all_reserved_ipv4_and_ipv6_ranges() {
        let public_pin = SocketAddr::from_str("93.184.216.34:443").unwrap();
        for blocked in [
            "0.0.0.1",
            "192.0.0.1",
            "192.88.99.1",
            "198.18.0.1",
            "240.0.0.1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "3fff::1",
            "::ffff:0.0.0.1",
            "::ffff:198.18.0.1",
            "::ffff:240.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_safe_ssrf_ip(ip), "expected {blocked} to be blocked");
            let pin = SocketAddr::new(ip, 443);
            assert_eq!(
                validate_pinned_webhook_target("https://hooks.example.com/events", pin),
                Err(SsrfError::BlockedIp),
                "expected pinned socket {pin} to be blocked"
            );
            let url = match ip {
                IpAddr::V4(v4) => format!("https://{v4}/events"),
                IpAddr::V6(v6) => format!("https://[{v6}]/events"),
            };
            assert_eq!(
                validate_pinned_webhook_target(&url, public_pin),
                Err(SsrfError::BlockedIp),
                "expected literal URL {url} to be blocked"
            );
        }
    }
}
