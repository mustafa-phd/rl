//! دفاعات البروتوكولات: SSRF، تهريب HTTP، تسميم وخداع الكاش، Open Redirect، أمن GraphQL، والتزامن (الدروس 6.5 و 6.5ب و 6.5ج و 6.6).
//!
//! يضمّ هذا النموذج:
//! - [`is_safe_ssrf_ip`] و [`validate_ssrf_socket_addr`]: منع SSRF عبر رفض الشبكات الخاصة،
//!   العنوان الحلقي، بيانات السحابة (`169.254.169.254`)، نطاقات IPv6 المحلية، وعناوين IPv4-mapped IPv6.
//! - [`parse_http1_framing`] و [`validate_chunked_body`] و [`validate_h2_downgrade_headers`]:
//!   إنفاذ ثوابت RFC 9112/9113 ضد تهريب طلبات HTTP (`CL.TE`، `TE.CL`، `TE.TE`، و`H2.CL`/`H2.TE`).
//! - [`canonicalize_cache_key`] و [`validate_cache_response_headers`]: مقاومة تسميم وخداع الكاش
//!   (الترويسات غير المفهرَسة، Fat GET، إخفاء المعاملات، وخلط المسارات).
//! - [`validate_safe_redirect`]: منع Open Redirect بما فيها `//evil.com` و `/\evil.com` و `/%5cevil.com` و الترميز المزدوج.
//! - [`WebhookVerifier`]: التحقق الإنتاجي من توقيعات `Webhooks` بـ `HMAC-SHA256` المسبوق بالطول
//!   على `(timestamp, nonce, raw_body)` بزمن ثابت مع نافذة حداثة ومخزن `nonce` محدود السعة ضد إعادة التشغيل.
//! - [`check_graphql_budget`] و [`validate_graphql_document`] و [`FieldAuthzPolicy`]:
//!   سقف العمق والأسماء المستعارة والتكلفة، كشف المقاطع الدائرية، تعطيل Introspection، وتفويض الحقول لكل محلّل.
//! - [`IdempotentReservationGuard`] و [`AtomicQuotaGuard`]: حراسة ذرّية بمفتاح تكافؤ وCAS ضد سباقات التزامن.

use hmac::{KeyInit, Mac};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use thiserror::Error;
use token_primitives::{HmacSha256, hex_decode_fixed, hex_encode, parse_strict_port};
use ttl_store::{BoundedTtlStore, OverflowPolicy};
use zeroize::{Zeroize, ZeroizeOnDrop};

const DEFAULT_MAX_SEEN_KEYS: usize = 10_000;
const MIN_WEBHOOK_SECRET_LEN: usize = 32;
const DEFAULT_WEBHOOK_MAX_SKEW_SECS: u64 = 300;
const MAX_PERCENT_DECODE_LAYERS: usize = 4;
const MAX_FRAGMENT_CHAIN_DEPTH: usize = 64;
const MAX_FRAGMENT_EXPANSION_STEPS: usize = 4_096;

/// أخطاء أمن البروتوكولات والذاكرة المخبأة و GraphQL والتزامن.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("SSRF target IP address is blocked (private, loopback, link-local, or reserved)")]
    SsrfBlockedIp,
    #[error("unsafe redirect target rejected")]
    UnsafeRedirect,
    #[error("HTTP request smuggling or RFC 9112/9113 framing violation detected")]
    HttpSmugglingRejected,
    #[error("malformed HTTP chunked transfer body or trailing smuggled data")]
    MalformedChunkedBody,
    #[error("web cache poisoning or cache deception vector rejected")]
    CachePolicyViolation,
    #[error("GraphQL query exceeds maximum nesting depth ({max_depth})")]
    GraphQlDepthExceeded { max_depth: usize },
    #[error("GraphQL query exceeds maximum alias count ({max_aliases})")]
    GraphQlAliasLimitExceeded { max_aliases: usize },
    #[error("GraphQL query exceeds maximum cost budget ({max_cost})")]
    GraphQlCostExceeded { max_cost: usize },
    #[error("GraphQL batch exceeds maximum operations ({max_batch_size})")]
    GraphQlBatchLimitExceeded { max_batch_size: usize },
    #[error("GraphQL introspection is disabled in production")]
    GraphQlIntrospectionDisabled,
    #[error("GraphQL cyclic fragment spread detected")]
    GraphQlCyclicFragment,
    #[error("GraphQL resolver field authorization denied")]
    GraphQlFieldUnauthorized,
    #[error("GraphQL query has unbalanced braces")]
    GraphQlMalformed,
    #[error("insufficient balance or quota for reservation")]
    LimitOverrun,
    #[error("reservation requires a non-empty idempotency key and amount > 0")]
    InvalidReservation,
    #[error("idempotency key reused with a different amount")]
    IdempotencyConflict,
    #[error("reservation state lock poisoned")]
    StatePoisoned,
    #[error("webhook HMAC secret must be at least 32 bytes")]
    WebhookWeakSecret,
    #[error("webhook nonce must not be empty")]
    WebhookEmptyNonce,
    #[error("webhook timestamp outside allowed freshness window")]
    WebhookStaleTimestamp,
    #[error("webhook signature must be a 64-character hex-encoded SHA-256 tag")]
    WebhookMalformedSignature,
    #[error("webhook HMAC-SHA256 verification failed")]
    WebhookInvalidSignature,
    #[error("webhook nonce replay rejected")]
    WebhookReplayedNonce,
}

/// يعيد `true` فقط إذا كان عنوان IP عامًا وآمنًا لطلبات الخادم الصادرة (حماية ضد SSRF).
///
/// يرفض:
/// - IPv4: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` (IMDS),
///   `0.0.0.0/8`, `100.64.0.0/10` (CGNAT), multicast, broadcast, documentation, والمدى المحجوز.
/// - IPv6: `::1`, `::`, `fc00::/7` (ULA), `fe80::/10` (link-local), `ff00::/8` (multicast),
///   `2001:db8::/32` (documentation)، و **IPv4-mapped IPv6** مثل `::ffff:169.254.169.254`.
pub fn is_safe_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_safe_ipv4(v4),
        IpAddr::V6(v6) => is_safe_ipv6(v6),
    }
}

fn is_safe_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    let is_this_network = a == 0;
    let is_benchmark = a == 198 && (b == 18 || b == 19);
    let is_ietf_protocol = a == 192 && b == 0 && c == 0;
    let is_reserved = a >= 240;

    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || v4.is_unspecified()
        || is_cgnat
        || is_this_network
        || is_benchmark
        || is_ietf_protocol
        || is_reserved)
}

fn is_safe_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_safe_ipv4(mapped_v4);
    }

    let segs = v6.segments();
    // Global Unicast allowlist: require 2000::/3 so non-global space (loopback, unspecified,
    // ULA, link-local, site-local, multicast, NAT64, discard, IPv4-compatible, and SIIT
    // ::ffff:0:0/96) fails closed.
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }

    // Exclude reserved/special-purpose sub-ranges inside 2000::/3:
    // - 2001::/32 (Teredo)
    // - 2001:2::/48 (benchmarking)
    // - 2001:10::/28 & 2001:20::/28 (ORCHID / ORCHIDv2)
    // - 2001:db8::/32 & 3fff::/20 (documentation)
    // - 2002::/16 (6to4)
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
    let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000;
    let is_orchid =
        segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020);
    let is_documentation = (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000);
    let is_6to4 = segs[0] == 0x2002;

    !(is_teredo || is_benchmarking || is_orchid || is_documentation || is_6to4)
}

/// يتحقق من أن `SocketAddr` المثبَّت بعد حل DNS يشير إلى عنوان عام آمن.
pub fn validate_ssrf_socket_addr(addr: SocketAddr) -> Result<SocketAddr, ProtocolError> {
    if is_safe_ssrf_ip(addr.ip()) {
        Ok(addr)
    } else {
        Err(ProtocolError::SsrfBlockedIp)
    }
}

fn hex_digit_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// فك ترميز `%XX` صارم لجولة واحدة: يرفض أي تسلسل `%` مشوّه (أقل من خانتين أو غير ست عشري).
fn strict_percent_decode_once(input: &str) -> Result<(Cow<'_, str>, bool), ProtocolError> {
    let bytes = input.as_bytes();
    let Some(first_pct) = bytes.iter().position(|&b| b == b'%') else {
        return Ok((Cow::Borrowed(input), false));
    };

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..first_pct]);
    let mut i = first_pct;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProtocolError::UnsafeRedirect);
            }
            let hi = hex_digit_value(bytes[i + 1]).ok_or(ProtocolError::UnsafeRedirect)?;
            let lo = hex_digit_value(bytes[i + 2]).ok_or(ProtocolError::UnsafeRedirect)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    let decoded = String::from_utf8(out).map_err(|_| ProtocolError::UnsafeRedirect)?;
    Ok((Cow::Owned(decoded), true))
}

fn contains_forbidden_control_or_backslash(s: &str) -> bool {
    s.bytes().any(|b| b == b'\\' || b < 0x20 || b == 0x7f)
}

/// يتحقق من أن هدف إعادة التوجيه مسار نسبي آمن أو مضيف `https://` ضمن قائمة السماح
/// وبمنفذ مسموح افتراضيًا (`443` فقط لـ HTTPS؛ لتخصيص المنافذ استخدم [`validate_safe_redirect_with_ports`]).
///
/// يرفض:
/// - `//evil.com` و `/\evil.com` (حيث تطبّع المتصفحات `\` إلى `/` وفق WHATWG URL Standard).
/// - تجاوزات الترميز النسبي والمزدوج: `/%5cevil.com`، `/%5Cevil.com`، `/%2f%2fevil.com`،
///   `/%2fevil.com`، `/%2f%5cevil.com`، `/%255cevil.com`، و`/%252f%252fevil.com`.
/// - أحرف التحكم الخام والمشفّرة (`%00`..`%1f`, `%7f`, `%0d%0a`) و`javascript:` وخدع `@`.
/// - أي منفذ صريح خارج قائمة السماح (مثل `:80` أو `:8080` أو `:8443` عند استخدام القائمة الافتراضية).
pub fn validate_safe_redirect<'a>(
    target: &'a str,
    allowed_hosts: &[&str],
) -> Result<&'a str, ProtocolError> {
    validate_safe_redirect_with_ports(target, allowed_hosts, &[443])
}

/// يتحقق من أن هدف إعادة التوجيه مسار نسبي آمن أو مضيف `https://` ضمن قائمة السماح
/// ومنفذ ضمن `allowed_ports` (المنفذ الضمني `443` يُفحص أيضًا مقابل `allowed_ports`).
pub fn validate_safe_redirect_with_ports<'a>(
    target: &'a str,
    allowed_hosts: &[&str],
    allowed_ports: &[u16],
) -> Result<&'a str, ProtocolError> {
    if target.is_empty()
        || target.chars().any(|c| c.is_control() || c.is_whitespace())
        || contains_forbidden_control_or_backslash(target)
    {
        return Err(ProtocolError::UnsafeRedirect);
    }

    if target.starts_with('/') {
        if target.starts_with("//") {
            return Err(ProtocolError::UnsafeRedirect);
        }

        // فحص تكراري للطبقات المفكّكة (حتى 4 جولات) لصدّ /%5cevil.com و /%2f%2fevil.com والترميز المزدوج
        let mut current = Cow::Borrowed(target);
        for _ in 0..MAX_PERCENT_DECODE_LAYERS {
            let (next, changed) = strict_percent_decode_once(&current)?;
            if !changed {
                return Ok(target);
            }
            if !next.starts_with('/')
                || next.starts_with("//")
                || contains_forbidden_control_or_backslash(&next)
                || next
                    .chars()
                    .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
                || next
                    .chars()
                    .nth(1)
                    .is_some_and(|c| c == '/' || c == '\\' || c.is_control() || c.is_whitespace())
            {
                return Err(ProtocolError::UnsafeRedirect);
            }
            current = Cow::Owned(next.into_owned());
        }
        // إذا بقي `%` قابل للفك بعد 4 طبقات، نرفضه كترميز متعدد مشبوه
        let (_, still_changing) = strict_percent_decode_once(&current)?;
        if still_changing {
            return Err(ProtocolError::UnsafeRedirect);
        }
        return Ok(target);
    }

    let Some(rest) = target.strip_prefix("https://") else {
        return Err(ProtocolError::UnsafeRedirect);
    };
    if rest.is_empty() || rest.contains('@') {
        return Err(ProtocolError::UnsafeRedirect);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let Some((host, explicit_port)) = parse_authority_host_port(authority) else {
        return Err(ProtocolError::UnsafeRedirect);
    };
    let effective_port = explicit_port.unwrap_or(443);
    if !allowed_ports.contains(&effective_port) {
        return Err(ProtocolError::UnsafeRedirect);
    }
    if !allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host))
    {
        return Err(ProtocolError::UnsafeRedirect);
    }

    // التحقق من عدم إخفاء `\` أو أحرف تحكم مشفّرة داخل المسار/الاستعلام بعد المضيف المسموح
    let mut current = Cow::Borrowed(rest);
    for _ in 0..MAX_PERCENT_DECODE_LAYERS {
        let (next, changed) = strict_percent_decode_once(&current)?;
        if !changed {
            return Ok(target);
        }
        if contains_forbidden_control_or_backslash(&next)
            || next
                .chars()
                .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
        {
            return Err(ProtocolError::UnsafeRedirect);
        }
        let decoded_authority = next.split(['/', '?', '#']).next().unwrap_or("");
        if decoded_authority.contains('@') {
            return Err(ProtocolError::UnsafeRedirect);
        }
        current = Cow::Owned(next.into_owned());
    }
    let (_, still_changing) = strict_percent_decode_once(&current)?;
    if still_changing {
        return Err(ProtocolError::UnsafeRedirect);
    }
    Ok(target)
}

fn parse_authority_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let ipv6_str = &authority[1..close];
        ipv6_str.parse::<Ipv6Addr>().ok()?;
        let host = &authority[..=close];
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port_str = rest.strip_prefix(':')?;
        let port = parse_strict_port(port_str)?;
        return Some((host, Some(port)));
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = parse_strict_port(port_str)?;
        Some((host, Some(port)))
    } else {
        Some((authority, None))
    }
}

// ============================================================================
// HTTP Request Smuggling (RFC 9112 / RFC 9113) — CL.TE, TE.CL, TE.TE, H2.CL/H2.TE
// ============================================================================

/// نتيجة تحديد تأطير جسم طلب HTTP/1.1 وفق قواعد RFC 9112 الصارمة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http1Framing {
    NoBody,
    ContentLength(usize),
    Chunked,
}

fn is_valid_http_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'
    )
}

/// يتحقق من أن قيمة ترويسة `Host` مطابقة لصيغة RFC 9110 `uri-host [ ":" port ]`
/// (يرفض المسافات، و`@` userinfo، والشرطات المائلة، والمنافذ غير الصالحة).
fn is_valid_http_host_header(val: &str) -> bool {
    if val.is_empty()
        || !val.is_ascii()
        || val.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
        })
    {
        return false;
    }

    if val.starts_with('[') {
        let Some(close) = val.find(']') else {
            return false;
        };
        let ipv6_str = &val[1..close];
        if ipv6_str.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        let rest = &val[close + 1..];
        if rest.is_empty() {
            return true;
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return false;
        };
        return is_valid_http_port(port_str);
    }

    let host = if let Some((h, port_str)) = val.split_once(':') {
        if !is_valid_http_port(port_str) {
            return false;
        }
        h
    } else {
        val
    };

    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }

    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_valid_http_port(port_str: &str) -> bool {
    parse_strict_port(port_str).is_some()
}

/// يتحقق بصرامة RFC 9112 من كتلة ترويسات HTTP/1.1 الخام لصدّ هجمات تهريب الطلبات:
/// - يرفض `CL.TE` / `TE.CL` (وجود `Content-Length` و `Transfer-Encoding` معًا).
/// - يرفض `TE.TE` (تكرار `Transfer-Encoding`، أو قيم مموّهة مثل `xchunked` أو `chunked, identity`،
///   أو مسافة قبل النقطتين `Transfer-Encoding : chunked`).
/// - يرفض تكرار `Content-Length` أو قيمها غير الرقمية (`+5`, `-1`, `5, 5`).
/// - يرفض أسطر الاستمرار المهملة (`obs-fold`) والـ LF العاري بلا `\r\n`.
pub fn parse_http1_framing(raw_head: &str) -> Result<Http1Framing, ProtocolError> {
    if raw_head.is_empty() || raw_head.contains('\0') {
        return Err(ProtocolError::HttpSmugglingRejected);
    }

    // رفض أي \n بلا \r سابقة أو \r بلا \n لاحقة (Bare LF / CR smuggling)
    let bytes = raw_head.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' && (idx == 0 || bytes[idx - 1] != b'\r') {
            return Err(ProtocolError::HttpSmugglingRejected);
        }
        if b == b'\r' && bytes.get(idx + 1) != Some(&b'\n') {
            return Err(ProtocolError::HttpSmugglingRejected);
        }
    }

    // RFC 9112 §2.1: يجب أن تنتهي كتلة الترويسات بفاصل `\r\n\r\n` صريح دون كتل مدمجة لاحقة
    let Some(header_block) = raw_head.strip_suffix("\r\n\r\n") else {
        return Err(ProtocolError::HttpSmugglingRejected);
    };
    if header_block.contains("\r\n\r\n") {
        return Err(ProtocolError::HttpSmugglingRejected);
    }

    let mut lines = header_block.split("\r\n");
    let request_line = lines.next().ok_or(ProtocolError::HttpSmugglingRejected)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(is_valid_http_token_byte)
        || target.is_empty()
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err(ProtocolError::HttpSmugglingRejected);
    }

    let mut content_length: Option<usize> = None;
    let mut transfer_encoding_seen = false;
    let mut host_count: usize = 0;

    for line in lines {
        if line.is_empty() {
            return Err(ProtocolError::HttpSmugglingRejected);
        }
        // RFC 9112 §5.2: رفض obs-fold (سطر يبدأ بمسافة أو Tab)
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ProtocolError::HttpSmugglingRejected);
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(ProtocolError::HttpSmugglingRejected);
        };
        // RFC 9112 §5.1: لا يُسمح بأي مسافة بين اسم الترويسة والنقطتين (`Header : val`)
        if name.is_empty() || !name.bytes().all(is_valid_http_token_byte) {
            return Err(ProtocolError::HttpSmugglingRejected);
        }
        if raw_val.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return Err(ProtocolError::HttpSmugglingRejected);
        }
        let val = raw_val.trim_matches([' ', '\t']);

        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 || !is_valid_http_host_header(val) {
                return Err(ProtocolError::HttpSmugglingRejected);
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            // رفض أي Content-Length مكرر (سواء متطابق أو متعارض) لإغلاق تباين الوكلاء
            if content_length.is_some()
                || val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(ProtocolError::HttpSmugglingRejected);
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ProtocolError::HttpSmugglingRejected)?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // RFC 9112 §6.3: Transfer-Encoding غير صالح في HTTP/1.0
            if version == "HTTP/1.0" {
                return Err(ProtocolError::HttpSmugglingRejected);
            }
            // رفض TE.TE: أي تكرار أو قيمة غير `chunked` الحرفية (مثل xchunked أو chunked, identity)
            if transfer_encoding_seen || !val.eq_ignore_ascii_case("chunked") {
                return Err(ProtocolError::HttpSmugglingRejected);
            }
            transfer_encoding_seen = true;
        }
    }

    // RFC 9112 §3.2: يتطلب HTTP/1.1 ترويسة Host واحدة بالضبط
    if version == "HTTP/1.1" && host_count != 1 {
        return Err(ProtocolError::HttpSmugglingRejected);
    }

    match (content_length, transfer_encoding_seen) {
        // RFC 9112 §6.3: وجود CL و TE معًا = هجوم CL.TE أو TE.CL -> رفض فوري!
        (Some(_), true) => Err(ProtocolError::HttpSmugglingRejected),
        (None, true) => Ok(Http1Framing::Chunked),
        (Some(len), false) => Ok(Http1Framing::ContentLength(len)),
        (None, false) => Ok(Http1Framing::NoBody),
    }
}

/// يحلّل جسم `Transfer-Encoding: chunked` بصرامة RFC 9112:
/// - يرفض امتدادات القطع (`;ext=val`) التي تستغل تباين المحلّلات.
/// - يرفض أحجام القطع المشوّهة أو الفواصل غير `\r\n`.
/// - يرفض أي بايتات لاحقة بعد `0\r\n\r\n` (منع تهريب طلب ثانٍ في ذيل الجسم).
pub fn validate_chunked_body(raw_body: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut pos = 0usize;
    let mut out = Vec::new();

    loop {
        let rem = raw_body
            .get(pos..)
            .ok_or(ProtocolError::MalformedChunkedBody)?;
        let crlf_rel = rem
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(ProtocolError::MalformedChunkedBody)?;
        let size_line = &rem[..crlf_rel];

        // رفض امتدادات القطع `;` أو المسافات أو السطر الفارغ
        if size_line.is_empty()
            || size_line.contains(&b';')
            || !size_line.iter().all(u8::is_ascii_hexdigit)
        {
            return Err(ProtocolError::MalformedChunkedBody);
        }
        let size_str =
            std::str::from_utf8(size_line).map_err(|_| ProtocolError::MalformedChunkedBody)?;
        let chunk_size =
            usize::from_str_radix(size_str, 16).map_err(|_| ProtocolError::MalformedChunkedBody)?;

        pos = pos
            .checked_add(crlf_rel + 2)
            .ok_or(ProtocolError::MalformedChunkedBody)?;

        if chunk_size == 0 {
            // يجب أن ينتهي الجسم بـ `\r\n` ولا يتبقى أي بايت مهرَّب بعده
            if raw_body.get(pos..) != Some(b"\r\n".as_slice()) {
                return Err(ProtocolError::MalformedChunkedBody);
            }
            return Ok(out);
        }

        let chunk_end = pos
            .checked_add(chunk_size)
            .ok_or(ProtocolError::MalformedChunkedBody)?;
        let chunk_data = raw_body
            .get(pos..chunk_end)
            .ok_or(ProtocolError::MalformedChunkedBody)?;
        out.extend_from_slice(chunk_data);

        let after_chunk = chunk_end
            .checked_add(2)
            .ok_or(ProtocolError::MalformedChunkedBody)?;
        if raw_body.get(chunk_end..after_chunk) != Some(b"\r\n".as_slice()) {
            return Err(ProtocolError::MalformedChunkedBody);
        }
        pos = after_chunk;
    }
}

/// يتحقق من ترويسات `HTTP/2` قبل أي خفض (`Downgrade`) إلى `HTTP/1.1` لمنع `H2.CL` و `H2.TE`:
/// - يرفض الترويسات المحظورة في RFC 9113 (`transfer-encoding`, `connection`, `keep-alive`, `upgrade`).
/// - يرفض أحرف `\r` أو `\n` أو `\0` داخل الأسماء أو القيم (حقن CRLF عبر HTTP/2).
/// - يرفض الأسماء المحتوية على أحرف كبيرة (RFC 9113 §8.2.1).
/// - يفرض تطابق `content-length` المصرَّح به مع الطول الفعلي للجسم `actual_body_len`.
pub fn validate_h2_downgrade_headers(
    headers: &[(&str, &str)],
    actual_body_len: usize,
) -> Result<(), ProtocolError> {
    let mut declared_cl: Option<usize> = None;
    let mut host_seen = false;

    for &(name, val) in headers {
        if name.is_empty()
            || name.bytes().any(|b| b.is_ascii_uppercase())
            || !name.bytes().all(is_valid_http_token_byte)
        {
            return Err(ProtocolError::HttpSmugglingRejected);
        }
        // RFC 9113 §8.2.1: رفض أحرف التحكم وكذلك المسافات/الجدولة البادئة أو اللاحقة (OWS) في القيم
        if val.starts_with([' ', '\t'])
            || val.ends_with([' ', '\t'])
            || val.bytes().any(|b| {
                b == b'\r' || b == b'\n' || b == b'\0' || (b < 0x20 && b != b'\t') || b == 0x7f
            })
        {
            return Err(ProtocolError::HttpSmugglingRejected);
        }

        match name {
            "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade" => {
                return Err(ProtocolError::HttpSmugglingRejected);
            }
            "te" if !val.eq_ignore_ascii_case("trailers") => {
                return Err(ProtocolError::HttpSmugglingRejected);
            }
            "host" => {
                if host_seen || !is_valid_http_host_header(val) {
                    return Err(ProtocolError::HttpSmugglingRejected);
                }
                host_seen = true;
            }
            "content-length" => {
                if declared_cl.is_some()
                    || val.is_empty()
                    || !val.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(ProtocolError::HttpSmugglingRejected);
                }
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| ProtocolError::HttpSmugglingRejected)?;
                declared_cl = Some(parsed);
            }
            _ => {}
        }
    }

    if let Some(cl) = declared_cl
        && cl != actual_body_len
    {
        return Err(ProtocolError::HttpSmugglingRejected);
    }

    Ok(())
}

// ============================================================================
// Web Cache Poisoning & Web Cache Deception
// ============================================================================

/// وصف طلب HTTP لبناء مفتاح كاش معياري محصَّن.
#[derive(Debug, Clone, Copy)]
pub struct CacheKeyRequest<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub canonical_host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub body_len: usize,
    pub headers: &'a [(&'a str, &'a str)],
}

/// سياسة تطبيع مفتاح الكاش ومنع التسميم والخداع.
#[derive(Debug, Clone, Copy)]
pub struct CacheKeyPolicy<'a> {
    /// أسماء معاملات الاستعلام المسموح بدخولها في مفتاح الكاش فقط.
    pub allowed_query_params: &'a [&'a str],
    /// بادئات المسارات الحساسة/المصادَق عليها التي يُمنع خلطها بامتدادات ثابتة (Cache Deception).
    pub sensitive_prefixes: &'a [&'a str],
    /// هل الطلب قادم عبر وكيل عكسي موثوق؟ إذا `false` تُرفض ترويسات `X-Forwarded-*`/`X-Original-URL`.
    pub trusted_proxy: bool,
}

const UNKEYED_POISON_HEADERS: &[&str] = &[
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-scheme",
    "x-host",
    "x-http-method-override",
    "x-method-override",
];

const STATIC_DECEPTION_EXTENSIONS: &[&str] = &[
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map",
];

fn percent_encoded_query_component_len(input: &str) -> usize {
    input
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                1
            } else {
                3
            }
        })
        .sum()
}

fn push_percent_encoded_query_component(out: &mut String, input: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
}

fn ends_with_ascii_ignore_case(s: &str, suffix: &str) -> bool {
    let sb = s.as_bytes();
    let suf = suffix.as_bytes();
    sb.len() >= suf.len() && sb[sb.len() - suf.len()..].eq_ignore_ascii_case(suf)
}

/// يبني مفتاح كاش معياريًا مسبوقًا بطريقة HTTP (`GET`/`HEAD`) ويصدّ متجهات **Web Cache Poisoning** و **Web Cache Deception**:
/// 1. يقيّد الكاش بالطرق القابلة للتخزين المؤقت (`GET` و `HEAD` فقط) ويرفض الطرق الأخرى و **Fat GET/HEAD**.
/// 2. يرفض الترويسات غير المفهرَسة (`X-Forwarded-Host`, `X-Original-URL`, `X-Forwarded-Scheme`) من عملاء غير موثوقين.
/// 3. يرفض **Path Confusion / Cache Deception** (مثل `/account/settings/nonexistent.css` أو `.css%20` أو `;v=1.js` أو `%2f` على المسارات الحساسة).
/// 4. يرفض **Parameter Cloaking** (`;` داخل الاستعلام مثل `?utm=1;callback=evil`) ويفلتر ويرتّب معاملات السماح فقط.
pub fn canonicalize_cache_key(
    req: &CacheKeyRequest<'_>,
    policy: &CacheKeyPolicy<'_>,
) -> Result<String, ProtocolError> {
    let method_upper = if req.method.eq_ignore_ascii_case("GET") {
        "GET"
    } else if req.method.eq_ignore_ascii_case("HEAD") {
        "HEAD"
    } else {
        return Err(ProtocolError::CachePolicyViolation);
    };
    if req.body_len > 0 {
        // رفض Fat GET/HEAD
        return Err(ProtocolError::CachePolicyViolation);
    }

    if !policy.trusted_proxy {
        for &(hdr, _) in req.headers {
            if UNKEYED_POISON_HEADERS
                .iter()
                .any(|unkeyed| hdr.eq_ignore_ascii_case(unkeyed))
            {
                return Err(ProtocolError::CachePolicyViolation);
            }
        }
    }

    if !req.path.starts_with('/')
        || req.path.contains('\\')
        || req.path.contains('#')
        || req.path.contains('?')
        || req.path.contains(';')
        || req.path.contains("//")
        || req.path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || req
            .path
            .split('/')
            .map(|seg| seg.split(';').next().unwrap_or(""))
            .any(|seg| seg == "." || seg == "..")
    {
        return Err(ProtocolError::CachePolicyViolation);
    }

    let (decoded_path, canonical_path): (Cow<'_, str>, Cow<'_, str>) = if !req.path.contains('%') {
        (Cow::Borrowed(req.path), Cow::Borrowed(req.path))
    } else {
        let mut decoded_buf = String::with_capacity(req.path.len());
        let mut canonical_buf: Option<String> = None;
        for (idx, raw_seg) in req.path.split('/').enumerate() {
            let (decoded_seg, seg_changed) = strict_percent_decode_once(raw_seg)
                .map_err(|_| ProtocolError::CachePolicyViolation)?;
            if seg_changed {
                // رفض الترميز النسبي متعدد الطبقات (مثل %252ecss أو %252F)
                let (_, second_changed) = strict_percent_decode_once(&decoded_seg)
                    .map_err(|_| ProtocolError::CachePolicyViolation)?;
                if second_changed {
                    return Err(ProtocolError::CachePolicyViolation);
                }
            }
            if decoded_seg.contains('\\')
                || decoded_seg.contains('#')
                || decoded_seg.contains('?')
                || decoded_seg.contains(';')
                || decoded_seg.contains("//")
                || decoded_seg.bytes().any(|b| b < 0x20 || b == 0x7f)
                || decoded_seg == "."
                || decoded_seg == ".."
                || decoded_seg
                    .split('/')
                    .map(|sub| sub.split(';').next().unwrap_or(""))
                    .any(|sub| sub == "." || sub == "..")
            {
                return Err(ProtocolError::CachePolicyViolation);
            }

            if idx > 0 {
                decoded_buf.push('/');
                if let Some(canon) = &mut canonical_buf {
                    canon.push('/');
                }
            }

            if decoded_seg.contains('/') {
                let canon = canonical_buf.get_or_insert_with(|| {
                    let mut buf = String::with_capacity(req.path.len() + 4);
                    buf.push_str(&decoded_buf);
                    buf
                });
                for ch in decoded_seg.chars() {
                    if ch == '/' {
                        canon.push_str("%2F");
                    } else {
                        canon.push(ch);
                    }
                }
            } else if let Some(canon) = &mut canonical_buf {
                canon.push_str(&decoded_seg);
            }
            decoded_buf.push_str(&decoded_seg);
        }

        if !decoded_buf.starts_with('/') || decoded_buf.contains("//") {
            return Err(ProtocolError::CachePolicyViolation);
        }
        match canonical_buf {
            Some(canon) => (Cow::Owned(decoded_buf), Cow::Owned(canon)),
            None => (Cow::Owned(decoded_buf), Cow::Borrowed("")),
        }
    };
    let canonical_path_str: &str = if canonical_path.is_empty() {
        &decoded_path
    } else {
        &canonical_path
    };

    let trimmed_path = decoded_path.trim_end_matches(|c: char| c == '/' || c.is_whitespace());

    // منع خداع الكاش (Web Cache Deception): رفض امتدادات ثابتة أو فواصل `;` تحت بادئات حساسة
    for prefix in policy.sensitive_prefixes {
        if prefix.is_empty() {
            continue;
        }
        let prefix_trimmed = prefix.trim_end_matches('/');
        let matches_prefix = if prefix_trimmed.is_empty() {
            decoded_path.starts_with('/')
        } else {
            trimmed_path.eq_ignore_ascii_case(prefix_trimmed)
                || (trimmed_path.len() > prefix_trimmed.len()
                    && trimmed_path.as_bytes()[..prefix_trimmed.len()]
                        .eq_ignore_ascii_case(prefix_trimmed.as_bytes())
                    && matches!(
                        trimmed_path.as_bytes()[prefix_trimmed.len()],
                        b'/' | b'.' | b';'
                    ))
        };
        if matches_prefix
            && (decoded_path.contains(';')
                || STATIC_DECEPTION_EXTENSIONS.iter().any(|ext| {
                    ends_with_ascii_ignore_case(&decoded_path, ext)
                        || ends_with_ascii_ignore_case(trimmed_path, ext)
                }))
        {
            return Err(ProtocolError::CachePolicyViolation);
        }
    }

    let mut canonical_params: BTreeMap<Cow<'_, str>, Cow<'_, str>> = BTreeMap::new();
    if let Some(q) = req.query {
        // منع Parameter Cloaking عبر الفاصلة المنقوطة `;` أو حقن `#` وأحرف التحكم
        if q.contains(';') || q.contains('#') || q.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ProtocolError::CachePolicyViolation);
        }
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let (decoded_k, k_changed) = strict_percent_decode_once(raw_k)
                .map_err(|_| ProtocolError::CachePolicyViolation)?;
            let (decoded_v, v_changed) = strict_percent_decode_once(raw_v)
                .map_err(|_| ProtocolError::CachePolicyViolation)?;
            if k_changed {
                let (_, k_second) = strict_percent_decode_once(&decoded_k)
                    .map_err(|_| ProtocolError::CachePolicyViolation)?;
                if k_second {
                    return Err(ProtocolError::CachePolicyViolation);
                }
            }
            if v_changed {
                let (_, v_second) = strict_percent_decode_once(&decoded_v)
                    .map_err(|_| ProtocolError::CachePolicyViolation)?;
                if v_second {
                    return Err(ProtocolError::CachePolicyViolation);
                }
            }
            if decoded_k.contains(';')
                || decoded_v.contains(';')
                || decoded_k.contains('#')
                || decoded_v.contains('#')
                || decoded_k.bytes().any(|b| b < 0x20 || b == 0x7f)
                || decoded_v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(ProtocolError::CachePolicyViolation);
            }
            if policy.allowed_query_params.contains(&decoded_k.as_ref())
                && canonical_params.insert(decoded_k, decoded_v).is_some()
            {
                // رفض تكرار نفس المعامل بعد فك الترميز (HTTP Parameter Pollution)
                return Err(ProtocolError::CachePolicyViolation);
            }
        }
    }

    let query_len = if canonical_params.is_empty() {
        0
    } else {
        1 + canonical_params
            .iter()
            .enumerate()
            .map(|(idx, (k, v))| {
                usize::from(idx > 0)
                    + percent_encoded_query_component_len(k)
                    + 1
                    + percent_encoded_query_component_len(v)
            })
            .sum::<usize>()
    };
    let total_len = method_upper.len()
        + 1
        + req.scheme.len()
        + 3
        + req.canonical_host.len()
        + canonical_path_str.len()
        + query_len;

    let mut out = String::with_capacity(total_len);
    out.push_str(method_upper);
    out.push(' ');
    for ch in req.scheme.chars() {
        out.push(ch.to_ascii_lowercase());
    }
    out.push_str("://");
    for ch in req.canonical_host.chars() {
        out.push(ch.to_ascii_lowercase());
    }
    out.push_str(canonical_path_str);

    if !canonical_params.is_empty() {
        out.push('?');
        for (idx, (k, v)) in canonical_params.iter().enumerate() {
            if idx > 0 {
                out.push('&');
            }
            push_percent_encoded_query_component(&mut out, k);
            out.push('=');
            push_percent_encoded_query_component(&mut out, v);
        }
    }

    Ok(out)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CacheControlFlags {
    has_any_directive: bool,
    has_unqualified_no_store: bool,
    has_unqualified_private: bool,
    has_qualified_no_store_or_private: bool,
    has_public_or_max_age: bool,
}

fn is_http_ows(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn trim_http_ows(s: &str) -> &str {
    let bytes = s.as_bytes();
    let Some(start) = bytes.iter().position(|&b| !is_http_ows(b)) else {
        return "";
    };
    let end = bytes
        .iter()
        .rposition(|&b| !is_http_ows(b))
        .expect("non-OWS byte exists");
    &s[start..=end]
}

fn is_forbidden_cache_control_ctl(b: u8) -> bool {
    (b <= 0x1F && b != b'\t') || b == 0x7F
}

/// يتحقق بشكل متدفق دون تخصيص من قيمة ترويسة `Cache-Control` وفق قواعد RFC 9111 Section 5.2:
/// `cache-directive = token [ "=" ( token / quoted-string ) ]`
/// مع تتبّع حدود السلاسل المقتبسة (`quoted-string`) وأزواج الهروب (`quoted-pair`)
/// ورفض بايتات التحكم والرموز غير الصالحة.
fn parse_cache_control(raw: &str) -> Result<CacheControlFlags, ProtocolError> {
    let bytes = raw.as_bytes();
    if bytes.iter().any(|&b| is_forbidden_cache_control_ctl(b)) {
        return Err(ProtocolError::CachePolicyViolation);
    }

    let mut flags = CacheControlFlags::default();
    let mut i = 0;

    while i < bytes.len() && is_http_ows(bytes[i]) {
        i += 1;
    }

    if i == bytes.len() {
        return Ok(flags);
    }

    loop {
        let name_start = i;
        while i < bytes.len() && is_valid_http_token_byte(bytes[i]) {
            i += 1;
        }
        if i == name_start {
            return Err(ProtocolError::CachePolicyViolation);
        }
        let name = &raw[name_start..i];

        let has_value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            if i == bytes.len() {
                return Err(ProtocolError::CachePolicyViolation);
            }

            if bytes[i] == b'"' {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => {
                            i += 1;
                            if i >= bytes.len() {
                                return Err(ProtocolError::CachePolicyViolation);
                            }
                            i += 1;
                        }
                        b'"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return Err(ProtocolError::CachePolicyViolation);
                }
            } else {
                let val_start = i;
                while i < bytes.len() && is_valid_http_token_byte(bytes[i]) {
                    i += 1;
                }
                if i == val_start {
                    return Err(ProtocolError::CachePolicyViolation);
                }
            }
            true
        } else {
            false
        };

        flags.has_any_directive = true;
        if name.eq_ignore_ascii_case("no-store") {
            if has_value {
                flags.has_qualified_no_store_or_private = true;
            } else {
                flags.has_unqualified_no_store = true;
            }
        } else if name.eq_ignore_ascii_case("private") {
            if has_value {
                flags.has_qualified_no_store_or_private = true;
            } else {
                flags.has_unqualified_private = true;
            }
        } else if name.eq_ignore_ascii_case("public")
            || name.eq_ignore_ascii_case("s-maxage")
            || name.eq_ignore_ascii_case("max-age")
        {
            flags.has_public_or_max_age = true;
        }

        while i < bytes.len() && is_http_ows(bytes[i]) {
            i += 1;
        }

        if i == bytes.len() {
            break;
        }

        if bytes[i] == b',' {
            i += 1;
            while i < bytes.len() && is_http_ows(bytes[i]) {
                i += 1;
            }
            if i == bytes.len() {
                return Err(ProtocolError::CachePolicyViolation);
            }
        } else {
            return Err(ProtocolError::CachePolicyViolation);
        }
    }

    Ok(flags)
}

/// يتحقق دون تخصيص من صياغة ترويسة `Vary` وفق قواعد RFC 9110 Section 12.5.5:
/// `Vary = #( "*" / field-name )`
/// مع رفض بايتات التحكم والعناصر الفارغة ورموز التوكن غير الصالحة وفق RFC 9110 Section 5.6.2.
/// يعيد `Ok(true)` إذا تضمّنت الترويسة الرمز الشامل `*`.
fn validate_vary_syntax(raw: &str) -> Result<bool, ProtocolError> {
    if raw.bytes().any(is_forbidden_cache_control_ctl) {
        return Err(ProtocolError::CachePolicyViolation);
    }

    let mut has_wildcard = false;
    for segment in raw.split(',') {
        let trimmed = trim_http_ows(segment);
        if trimmed.is_empty() {
            return Err(ProtocolError::CachePolicyViolation);
        }

        if trimmed == "*" {
            has_wildcard = true;
        } else if !trimmed.bytes().all(is_valid_http_token_byte) {
            return Err(ProtocolError::CachePolicyViolation);
        }
    }

    Ok(has_wildcard)
}

/// يتحقق من سياسة ترويسات استجابة الكاش (`Cache-Control` و `Vary`):
/// - للاستجابات المصادَق عليها: يُلزم وجود `no-store` و `private` غير مقيّدين بقيمة معًا ويرفض `public` و `s-maxage` و `max-age`.
/// - للاستجابات القابلة للتخزين المؤقت: يُلزم إدراج كل ترويسة مؤثّرة في الاستجابة داخل `Vary`، أو استخدام `Vary: *` الذي يستوفي جميع الترويسات المؤثّرة وفق RFC 9110 Section 12.5.5 و RFC 9111 Section 4.1.
pub fn validate_cache_response_headers(
    is_authenticated: bool,
    cache_control: Option<&str>,
    vary: Option<&str>,
    influencing_headers: &[&str],
) -> Result<(), ProtocolError> {
    let cc_flags = match cache_control {
        Some(raw) => parse_cache_control(raw)?,
        None => CacheControlFlags::default(),
    };
    let vary_has_wildcard = match vary {
        Some(raw) => validate_vary_syntax(raw)?,
        None => false,
    };

    if is_authenticated {
        if !cc_flags.has_any_directive
            || cc_flags.has_qualified_no_store_or_private
            || cc_flags.has_public_or_max_age
            || !cc_flags.has_unqualified_no_store
            || !cc_flags.has_unqualified_private
        {
            return Err(ProtocolError::CachePolicyViolation);
        }
        return Ok(());
    }

    if !vary_has_wildcard {
        for &hdr in influencing_headers {
            let matched = vary.is_some_and(|raw| {
                raw.split(',')
                    .any(|seg| trim_http_ows(seg).eq_ignore_ascii_case(hdr))
            });
            if !matched {
                return Err(ProtocolError::CachePolicyViolation);
            }
        }
    }

    Ok(())
}

/// حدود ميزانية استعلامات GraphQL ضد هجمات التداخل العميق و Alias Batching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlLimits {
    pub max_depth: usize,
    pub max_aliases: usize,
}

/// ملخص قياسات استعلام GraphQL بعد الفحص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlStats {
    pub max_depth_seen: usize,
    pub aliases_seen: usize,
}

/// يفحص استعلام GraphQL للتحقق من عدم تجاوز عمق التداخل أو عدد الأسماء المستعارة (`alias: field`).
///
/// ملاحظة معمارية: يعمل هذا الحارس كمرشّح معجمي قبل المحلّل (pre-parser lexical guard) ويفرض
/// سقف `limits.max_depth` على كلٍّ من عمق التحديدات (`selection sets`) وعمق كائنات الإدخال
/// (`input objects`) داخل الوسائط؛ وفي الإنتاج يجب إقرانه بالتحقق على مستوى شجرة AST بعد توسعة
/// المقاطع (`fragment expansion`) لمنع التفافات التداخل عبر المقاطع الدائرية أو المتداخلة.
pub fn check_graphql_budget(
    query: &str,
    limits: GraphQlLimits,
) -> Result<GraphQlStats, ProtocolError> {
    let mut depth: usize = 0;
    let mut max_depth_seen: usize = 0;
    let mut aliases_seen: usize = 0;
    let mut paren_depth: usize = 0;
    let mut input_obj_depth: usize = 0;
    let mut in_string = false;
    let mut in_block_string = false;
    let mut escaped = false;
    let mut in_comment = false;

    let bytes = query.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];

        if in_comment {
            if b == b'\n' || b == b'\r' {
                in_comment = false;
            }
            i += 1;
            continue;
        }

        if in_block_string {
            if bytes[i..].starts_with(b"\\\"\"\"") {
                i += 4;
                continue;
            }
            if bytes[i..].starts_with(b"\"\"\"") {
                in_block_string = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }

        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if bytes[i..].starts_with(b"\"\"\"") {
            in_block_string = true;
            i += 3;
            continue;
        }

        match b {
            b'#' => in_comment = true,
            b'"' => in_string = true,
            b'(' => paren_depth = paren_depth.saturating_add(1),
            b')' => {
                if paren_depth == 0 || input_obj_depth != 0 {
                    return Err(ProtocolError::GraphQlMalformed);
                }
                paren_depth -= 1;
            }
            b'{' => {
                if paren_depth > 0 {
                    input_obj_depth = input_obj_depth.saturating_add(1);
                    if input_obj_depth > limits.max_depth {
                        return Err(ProtocolError::GraphQlDepthExceeded {
                            max_depth: limits.max_depth,
                        });
                    }
                } else {
                    depth = depth.saturating_add(1);
                    if depth > max_depth_seen {
                        max_depth_seen = depth;
                    }
                    if depth > limits.max_depth {
                        return Err(ProtocolError::GraphQlDepthExceeded {
                            max_depth: limits.max_depth,
                        });
                    }
                }
            }
            b'}' => {
                if paren_depth > 0 {
                    if input_obj_depth == 0 {
                        return Err(ProtocolError::GraphQlMalformed);
                    }
                    input_obj_depth -= 1;
                } else {
                    if depth == 0 {
                        return Err(ProtocolError::GraphQlMalformed);
                    }
                    depth -= 1;
                }
            }
            b':' if depth > 0 && paren_depth == 0 => {
                aliases_seen = aliases_seen.saturating_add(1);
                if aliases_seen > limits.max_aliases {
                    return Err(ProtocolError::GraphQlAliasLimitExceeded {
                        max_aliases: limits.max_aliases,
                    });
                }
            }
            _ => {}
        }

        i += 1;
    }

    if depth != 0 || paren_depth != 0 || input_obj_depth != 0 || in_string || in_block_string {
        return Err(ProtocolError::GraphQlMalformed);
    }

    Ok(GraphQlStats {
        max_depth_seen,
        aliases_seen,
    })
}

/// سياسة أمنية شاملة لاستعلامات `GraphQL` في الإنتاج.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlPolicy {
    pub max_depth: usize,
    pub max_aliases: usize,
    pub max_cost: usize,
    pub max_batch_size: usize,
    pub allow_introspection: bool,
    pub allow_field_suggestions: bool,
}

/// تقرير التحقق الشامل من وثيقة `GraphQL` بعد توسعة المقاطع (`Fragments`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlDocReport {
    pub max_depth_seen: usize,
    pub aliases_seen: usize,
    pub estimated_cost: usize,
}

/// يفحص حجم مصفوفة التجميع (`GraphQL Batching`) لمنع تضخيم الطلبات في طلب HTTP واحد.
pub fn validate_graphql_batch(
    batch_len: usize,
    policy: &GraphQlPolicy,
) -> Result<(), ProtocolError> {
    if batch_len == 0 || batch_len > policy.max_batch_size {
        return Err(ProtocolError::GraphQlBatchLimitExceeded {
            max_batch_size: policy.max_batch_size,
        });
    }
    Ok(())
}

/// يحذف تلميحات أسماء الحقول (`Did you mean ...`) من رسائل خطأ GraphQL في الإنتاج
/// لمنع تعداد المخطط (Schema Enumeration) حتى بعد تعطيل Introspection.
pub fn sanitize_graphql_error(message: &str, allow_field_suggestions: bool) -> String {
    if allow_field_suggestions {
        return message.to_string();
    }
    if let Some(idx) = message.find("Did you mean") {
        message[..idx].trim_end().to_string()
    } else {
        message.to_string()
    }
}

#[derive(Debug, Clone, Copy)]
enum GqlToken<'a> {
    Ident(&'a str),
    Int(usize),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Colon,
    Equals,
    Spread,
    At,
    Dollar,
}

fn tokenize_graphql<'a>(query: &'a str) -> Result<Vec<GqlToken<'a>>, ProtocolError> {
    let bytes = query.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
            }
            b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                i += 3;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i..].starts_with(b"\\\"\"\"") {
                        i += 4;
                    } else if bytes[i..].starts_with(b"\"\"\"") {
                        i += 3;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err(ProtocolError::GraphQlMalformed);
                }
            }
            b'"' => {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err(ProtocolError::GraphQlMalformed);
                }
            }
            b'{' => {
                tokens.push(GqlToken::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(GqlToken::RBrace);
                i += 1;
            }
            b'(' => {
                tokens.push(GqlToken::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(GqlToken::RParen);
                i += 1;
            }
            b':' => {
                tokens.push(GqlToken::Colon);
                i += 1;
            }
            b'=' => {
                tokens.push(GqlToken::Equals);
                i += 1;
            }
            b'@' => {
                tokens.push(GqlToken::At);
                i += 1;
            }
            b'$' => {
                tokens.push(GqlToken::Dollar);
                i += 1;
            }
            b'.' if bytes[i..].starts_with(b"...") => {
                tokens.push(GqlToken::Spread);
                i += 3;
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = std::str::from_utf8(&bytes[start..i])
                    .map_err(|_| ProtocolError::GraphQlMalformed)?;
                tokens.push(GqlToken::Ident(ident));
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let num_str = std::str::from_utf8(&bytes[start..i])
                    .map_err(|_| ProtocolError::GraphQlMalformed)?;
                let val = num_str.parse::<usize>().unwrap_or(usize::MAX);
                tokens.push(GqlToken::Int(val));
            }
            _ => i += 1,
        }
    }
    Ok(tokens)
}

#[derive(Debug, Default)]
struct SelectionSummary<'a> {
    local_depth: usize,
    field_cost: usize,
    aliases: usize,
    /// `(fragment_name, depth_offset, pagination_multiplier)`
    spreads: Vec<(&'a str, usize, usize)>,
}

fn skip_paren_group(tokens: &[GqlToken<'_>], pos: &mut usize) -> Result<(), ProtocolError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(());
    }
    let mut pdepth = 0usize;
    while *pos < tokens.len() {
        match tokens[*pos] {
            GqlToken::LParen => pdepth += 1,
            GqlToken::RParen => {
                pdepth -= 1;
                *pos += 1;
                if pdepth == 0 {
                    return Ok(());
                }
                continue;
            }
            _ => {}
        }
        *pos += 1;
    }
    Err(ProtocolError::GraphQlMalformed)
}

/// يستخرج القيم الافتراضية الصحيحة لتعريفات متغيرات عملية GraphQL مثل `($n: Int = 10000)`.
fn parse_operation_variable_defaults<'a>(
    tokens: &[GqlToken<'a>],
    pos: &mut usize,
) -> Result<HashMap<&'a str, usize>, ProtocolError> {
    let mut defaults = HashMap::new();
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(defaults);
    }

    let mut pdepth = 0usize;
    let mut brace_depth = 0usize;
    let mut current_var: Option<&'a str> = None;
    let mut expect_default = false;

    while *pos < tokens.len() {
        match tokens[*pos] {
            GqlToken::LParen => {
                pdepth += 1;
                expect_default = false;
                *pos += 1;
            }
            GqlToken::RParen => {
                pdepth -= 1;
                expect_default = false;
                *pos += 1;
                if pdepth == 0 {
                    return Ok(defaults);
                }
            }
            GqlToken::LBrace => {
                brace_depth += 1;
                expect_default = false;
                *pos += 1;
            }
            GqlToken::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                expect_default = false;
                *pos += 1;
            }
            GqlToken::Dollar if pdepth == 1 && brace_depth == 0 => {
                expect_default = false;
                if let Some(GqlToken::Ident(name)) = tokens.get(*pos + 1) {
                    current_var = Some(*name);
                    *pos += 2;
                    continue;
                }
                return Err(ProtocolError::GraphQlMalformed);
            }
            GqlToken::Equals if pdepth == 1 && brace_depth == 0 => {
                expect_default = current_var.is_some();
                *pos += 1;
            }
            GqlToken::Int(n) if pdepth == 1 && brace_depth == 0 && expect_default => {
                if let Some(var_name) = current_var.take() {
                    defaults.insert(var_name, n);
                }
                expect_default = false;
                *pos += 1;
            }
            _ => {
                if pdepth == 1 && brace_depth == 0 && expect_default {
                    expect_default = false;
                }
                *pos += 1;
            }
        }
    }
    Err(ProtocolError::GraphQlMalformed)
}

/// يستخرج معامل مضاعفة القوائم/الترقيم (`first` / `last` / `limit`) من وسائط حقل GraphQL.
///
/// - عند غياب متغيرات وقت التشغيل (`runtime_vars == None`)، يفشل كل متغير `$var` بشكل مغلق عبر
///   `unbounded_var_multiplier` لأن القيم الافتراضية المعلَنة في توقيع العملية لا تقيّد قيم JSON
///   القادمة وقت التشغيل.
/// - عند تمرير `runtime_vars == Some(vars)`، تُحل القيمة من `vars` أولًا ثم القيمة الافتراضية
///   `var_defaults` فقط عند غياب المتغير من `vars`، وإلا يُفشل بشكل مغلق عبر `unbounded_var_multiplier`.
fn parse_field_args_multiplier<'a>(
    tokens: &[GqlToken<'a>],
    pos: &mut usize,
    var_defaults: &HashMap<&'a str, usize>,
    runtime_vars: Option<&HashMap<String, usize>>,
    unbounded_var_multiplier: usize,
) -> Result<usize, ProtocolError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(1);
    }
    let mut pdepth = 0usize;
    let mut brace_depth = 0usize;
    let mut multiplier = 1usize;

    while *pos < tokens.len() {
        match tokens[*pos] {
            GqlToken::LParen => {
                pdepth += 1;
                *pos += 1;
            }
            GqlToken::RParen => {
                pdepth -= 1;
                *pos += 1;
                if pdepth == 0 {
                    return Ok(multiplier);
                }
            }
            GqlToken::LBrace => {
                brace_depth += 1;
                *pos += 1;
            }
            GqlToken::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                *pos += 1;
            }
            GqlToken::Ident(arg_name)
                if pdepth == 1
                    && brace_depth == 0
                    && matches!(arg_name, "first" | "last" | "limit") =>
            {
                if matches!(tokens.get(*pos + 1), Some(GqlToken::Colon)) {
                    match tokens.get(*pos + 2) {
                        Some(GqlToken::Int(n)) => {
                            multiplier = multiplier.max((*n).max(1));
                            *pos += 3;
                            continue;
                        }
                        Some(GqlToken::Dollar) => {
                            if let Some(GqlToken::Ident(var_name)) = tokens.get(*pos + 3) {
                                let resolved = match runtime_vars {
                                    Some(vars) => vars
                                        .get(*var_name)
                                        .or_else(|| var_defaults.get(*var_name))
                                        .copied()
                                        .unwrap_or(unbounded_var_multiplier),
                                    None => unbounded_var_multiplier,
                                };
                                multiplier = multiplier.max(resolved.max(1));
                                *pos += 4;
                                continue;
                            }
                            return Err(ProtocolError::GraphQlMalformed);
                        }
                        _ => {}
                    }
                }
                *pos += 1;
            }
            _ => {
                *pos += 1;
            }
        }
    }
    Err(ProtocolError::GraphQlMalformed)
}

fn skip_directives(tokens: &[GqlToken<'_>], pos: &mut usize) -> Result<(), ProtocolError> {
    while matches!(tokens.get(*pos), Some(GqlToken::At)) {
        *pos += 1;
        if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
            return Err(ProtocolError::GraphQlMalformed);
        }
        *pos += 1;
        if matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
            skip_paren_group(tokens, pos)?;
        }
    }
    Ok(())
}

fn parse_selection_set<'a>(
    tokens: &[GqlToken<'a>],
    pos: &mut usize,
    base_depth: usize,
    var_defaults: &HashMap<&'a str, usize>,
    runtime_vars: Option<&HashMap<String, usize>>,
    unbounded_var_multiplier: usize,
) -> Result<SelectionSummary<'a>, ProtocolError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
        return Err(ProtocolError::GraphQlMalformed);
    }
    *pos += 1;
    let current_depth = base_depth + 1;
    let mut has_selection = false;
    let mut summary = SelectionSummary {
        local_depth: current_depth,
        field_cost: 0,
        aliases: 0,
        spreads: Vec::new(),
    };

    while *pos < tokens.len() {
        match tokens[*pos] {
            GqlToken::RBrace => {
                if !has_selection {
                    return Err(ProtocolError::GraphQlMalformed);
                }
                *pos += 1;
                return Ok(summary);
            }
            GqlToken::Spread => {
                has_selection = true;
                *pos += 1;
                match tokens.get(*pos) {
                    Some(GqlToken::Ident("on")) => {
                        // Typed inline fragment: `... on Type @dir { ... }`
                        *pos += 1;
                        if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
                            return Err(ProtocolError::GraphQlMalformed);
                        }
                        *pos += 1;
                        skip_directives(tokens, pos)?;
                        let sub = parse_selection_set(
                            tokens,
                            pos,
                            base_depth,
                            var_defaults,
                            runtime_vars,
                            unbounded_var_multiplier,
                        )?;
                        summary.local_depth = summary.local_depth.max(sub.local_depth);
                        summary.field_cost = summary.field_cost.saturating_add(sub.field_cost);
                        summary.aliases = summary.aliases.saturating_add(sub.aliases);
                        summary.spreads.extend(sub.spreads);
                    }
                    Some(GqlToken::At) | Some(GqlToken::LBrace) => {
                        // Untyped inline fragment: `... @include(if: $v) { ... }` or `... { ... }`
                        skip_directives(tokens, pos)?;
                        let sub = parse_selection_set(
                            tokens,
                            pos,
                            base_depth,
                            var_defaults,
                            runtime_vars,
                            unbounded_var_multiplier,
                        )?;
                        summary.local_depth = summary.local_depth.max(sub.local_depth);
                        summary.field_cost = summary.field_cost.saturating_add(sub.field_cost);
                        summary.aliases = summary.aliases.saturating_add(sub.aliases);
                        summary.spreads.extend(sub.spreads);
                    }
                    Some(GqlToken::Ident(frag_name)) => {
                        summary.spreads.push((*frag_name, base_depth, 1));
                        *pos += 1;
                        skip_directives(tokens, pos)?;
                    }
                    _ => return Err(ProtocolError::GraphQlMalformed),
                }
            }
            GqlToken::Ident(_) => {
                has_selection = true;
                *pos += 1;
                if matches!(tokens.get(*pos), Some(GqlToken::Colon)) {
                    // alias: field
                    summary.aliases = summary.aliases.saturating_add(1);
                    *pos += 1;
                    if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
                        return Err(ProtocolError::GraphQlMalformed);
                    }
                    *pos += 1;
                }

                // قراءة معامل مضاعفة القوائم (first/last/limit) من وسائط الحقل
                let field_multiplier = if matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
                    parse_field_args_multiplier(
                        tokens,
                        pos,
                        var_defaults,
                        runtime_vars,
                        unbounded_var_multiplier,
                    )?
                } else {
                    1
                };
                skip_directives(tokens, pos)?;

                if matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
                    summary.field_cost = summary.field_cost.saturating_add(1);
                    let sub = parse_selection_set(
                        tokens,
                        pos,
                        current_depth,
                        var_defaults,
                        runtime_vars,
                        unbounded_var_multiplier,
                    )?;
                    summary.local_depth = summary.local_depth.max(sub.local_depth);
                    let scaled_sub_cost = sub.field_cost.saturating_mul(field_multiplier);
                    summary.field_cost = summary.field_cost.saturating_add(scaled_sub_cost);
                    summary.aliases = summary.aliases.saturating_add(sub.aliases);
                    summary.spreads.extend(
                        sub.spreads
                            .into_iter()
                            .map(|(n, d, m)| (n, d, m.saturating_mul(field_multiplier))),
                    );
                } else {
                    summary.field_cost = summary.field_cost.saturating_add(field_multiplier);
                }
            }
            _ => return Err(ProtocolError::GraphQlMalformed),
        }
    }

    Err(ProtocolError::GraphQlMalformed)
}

struct FragmentEvalCtx<'a> {
    tokens: &'a [GqlToken<'a>],
    fragment_starts: &'a HashMap<&'a str, usize>,
    var_defaults: &'a HashMap<&'a str, usize>,
    runtime_vars: Option<&'a HashMap<String, usize>>,
    unbounded_var_multiplier: usize,
    policy: &'a GraphQlPolicy,
}

fn expand_fragment_metrics<'a>(
    name: &'a str,
    depth_offset: usize,
    ctx: &FragmentEvalCtx<'a>,
    visiting: &mut HashSet<&'a str>,
    memo: &mut HashMap<&'a str, (usize, usize, usize, usize)>,
    steps: &mut usize,
) -> Result<(usize, usize, usize, usize), ProtocolError> {
    *steps = steps.saturating_add(1);
    if *steps > MAX_FRAGMENT_EXPANSION_STEPS {
        return Err(ProtocolError::GraphQlCostExceeded {
            max_cost: ctx.policy.max_cost,
        });
    }

    if let Some(&(rel_depth, cost, aliases, expanded_nodes)) = memo.get(name) {
        let total_depth = depth_offset.saturating_add(rel_depth);
        if total_depth > ctx.policy.max_depth {
            return Err(ProtocolError::GraphQlDepthExceeded {
                max_depth: ctx.policy.max_depth,
            });
        }
        if cost > ctx.policy.max_cost || expanded_nodes > MAX_FRAGMENT_EXPANSION_STEPS {
            return Err(ProtocolError::GraphQlCostExceeded {
                max_cost: ctx.policy.max_cost,
            });
        }
        if aliases > ctx.policy.max_aliases {
            return Err(ProtocolError::GraphQlAliasLimitExceeded {
                max_aliases: ctx.policy.max_aliases,
            });
        }
        return Ok((total_depth, cost, aliases, expanded_nodes));
    }

    if visiting.len() >= MAX_FRAGMENT_CHAIN_DEPTH {
        return Err(ProtocolError::GraphQlDepthExceeded {
            max_depth: ctx.policy.max_depth,
        });
    }
    if !visiting.insert(name) {
        return Err(ProtocolError::GraphQlCyclicFragment);
    }
    let Some(&start_pos) = ctx.fragment_starts.get(name) else {
        visiting.remove(name);
        return Err(ProtocolError::GraphQlMalformed);
    };
    let mut frag_pos = start_pos;
    let frag = match parse_selection_set(
        ctx.tokens,
        &mut frag_pos,
        0,
        ctx.var_defaults,
        ctx.runtime_vars,
        ctx.unbounded_var_multiplier,
    ) {
        Ok(summary) => summary,
        Err(err) => {
            visiting.remove(name);
            return Err(err);
        }
    };

    let mut rel_max_depth = frag.local_depth;
    let mut total_cost = frag.field_cost;
    let mut total_aliases = frag.aliases;
    let mut expanded_nodes = 1usize;

    if depth_offset.saturating_add(rel_max_depth) > ctx.policy.max_depth {
        visiting.remove(name);
        return Err(ProtocolError::GraphQlDepthExceeded {
            max_depth: ctx.policy.max_depth,
        });
    }
    if total_cost > ctx.policy.max_cost {
        visiting.remove(name);
        return Err(ProtocolError::GraphQlCostExceeded {
            max_cost: ctx.policy.max_cost,
        });
    }
    if total_aliases > ctx.policy.max_aliases {
        visiting.remove(name);
        return Err(ProtocolError::GraphQlAliasLimitExceeded {
            max_aliases: ctx.policy.max_aliases,
        });
    }

    for &(child, child_offset, child_mult) in &frag.spreads {
        let (child_total_depth, c, a, child_expanded) = expand_fragment_metrics(
            child,
            depth_offset.saturating_add(child_offset),
            ctx,
            visiting,
            memo,
            steps,
        )?;
        let child_rel_depth = child_total_depth.saturating_sub(depth_offset);
        rel_max_depth = rel_max_depth.max(child_rel_depth);
        total_cost = total_cost.saturating_add(c.saturating_mul(child_mult));
        total_aliases = total_aliases.saturating_add(a);
        expanded_nodes = expanded_nodes.saturating_add(child_expanded);
        if depth_offset.saturating_add(rel_max_depth) > ctx.policy.max_depth {
            visiting.remove(name);
            return Err(ProtocolError::GraphQlDepthExceeded {
                max_depth: ctx.policy.max_depth,
            });
        }
        if total_cost > ctx.policy.max_cost || expanded_nodes > MAX_FRAGMENT_EXPANSION_STEPS {
            visiting.remove(name);
            return Err(ProtocolError::GraphQlCostExceeded {
                max_cost: ctx.policy.max_cost,
            });
        }
        if total_aliases > ctx.policy.max_aliases {
            visiting.remove(name);
            return Err(ProtocolError::GraphQlAliasLimitExceeded {
                max_aliases: ctx.policy.max_aliases,
            });
        }
    }

    visiting.remove(name);
    memo.insert(
        name,
        (rel_max_depth, total_cost, total_aliases, expanded_nodes),
    );
    Ok((
        depth_offset.saturating_add(rel_max_depth),
        total_cost,
        total_aliases,
        expanded_nodes,
    ))
}

/// يفحص وثيقة `GraphQL` كاملة وفق سياسة الإنتاج (تحليل ثابت بلا متغيرات وقت تشغيل):
/// - يفرض حدود العمق والأسماء المستعارة وكائنات الإدخال (`check_graphql_budget`).
/// - يرفض استعلامات `Introspection` (`__schema` / `__type`) عند تعطيلها.
/// - يكتشف **المقاطع الدائرية (`Cyclic Fragments`)** مثل `fragment A { ...B } fragment B { ...A }`.
/// - يحسب العمق والتكلفة والأسماء المستعارة **بعد توسعة المقاطع** لمنع التضخيم الأسي.
/// - يفشل بشكل مغلق على كل متغير ترقيم (`first` / `last` / `limit: $var`) حتى لو أُعلنت قيمة
///   افتراضية في توقيع العملية؛ للتحقق مع قيم متغيرات وقت التشغيل استخدم
///   [`validate_graphql_document_with_variables`].
pub fn validate_graphql_document(
    query: &str,
    policy: &GraphQlPolicy,
) -> Result<GraphQlDocReport, ProtocolError> {
    validate_graphql_document_inner(query, None, policy)
}

/// يفحص وثيقة `GraphQL` كاملة مع خريطة متغيرات وقت التشغيل (`variables`) وفق سياسة الإنتاج:
/// - يحل متغيرات الترقيم (`first` / `last` / `limit: $var`) من `variables` أولًا،
///   ولا يرجع إلى القيمة الافتراضية المعلَنة في توقيع العملية إلا عند غياب المتغير من `variables`.
/// - يفشل بشكل مغلق إذا لم تُمرَّر قيمة للمتغير ولم تُعلَن له قيمة افتراضية.
pub fn validate_graphql_document_with_variables(
    query: &str,
    variables: &HashMap<String, usize>,
    policy: &GraphQlPolicy,
) -> Result<GraphQlDocReport, ProtocolError> {
    validate_graphql_document_inner(query, Some(variables), policy)
}

fn validate_graphql_document_inner(
    query: &str,
    runtime_vars: Option<&HashMap<String, usize>>,
    policy: &GraphQlPolicy,
) -> Result<GraphQlDocReport, ProtocolError> {
    let base_stats = check_graphql_budget(
        query,
        GraphQlLimits {
            max_depth: policy.max_depth,
            max_aliases: policy.max_aliases,
        },
    )?;

    let tokens = tokenize_graphql(query)?;
    if !policy.allow_introspection {
        for &tok in &tokens {
            if let GqlToken::Ident(id) = tok
                && (id == "__schema" || id == "__type")
            {
                return Err(ProtocolError::GraphQlIntrospectionDisabled);
            }
        }
    }

    let mut fragment_starts: HashMap<&str, usize> = HashMap::new();
    let mut operations: Vec<(SelectionSummary<'_>, HashMap<&str, usize>)> = Vec::new();
    let empty_var_defaults: HashMap<&str, usize> = HashMap::new();
    let unbounded_var_multiplier = policy.max_cost.saturating_add(1);
    let mut pos = 0usize;

    while pos < tokens.len() {
        match tokens[pos] {
            GqlToken::Ident("fragment") => {
                pos += 1;
                let Some(GqlToken::Ident(frag_name)) = tokens.get(pos).copied() else {
                    return Err(ProtocolError::GraphQlMalformed);
                };
                if frag_name == "on" {
                    return Err(ProtocolError::GraphQlMalformed);
                }
                pos += 1;
                match tokens.get(pos) {
                    Some(GqlToken::Ident("on")) => pos += 1,
                    _ => return Err(ProtocolError::GraphQlMalformed),
                }
                if !matches!(tokens.get(pos), Some(GqlToken::Ident(_))) {
                    return Err(ProtocolError::GraphQlMalformed);
                }
                pos += 1;
                skip_directives(&tokens, &mut pos)?;
                let selection_start = pos;
                let _ = parse_selection_set(
                    &tokens,
                    &mut pos,
                    0,
                    &empty_var_defaults,
                    runtime_vars,
                    unbounded_var_multiplier,
                )?;
                if fragment_starts.insert(frag_name, selection_start).is_some() {
                    return Err(ProtocolError::GraphQlMalformed);
                }
            }
            GqlToken::Ident("query" | "mutation" | "subscription") => {
                pos += 1;
                // اسم العملية الاختياري (يُستهلك هنا حتى لو كان اسمه `fragment`)
                if matches!(tokens.get(pos), Some(GqlToken::Ident(_))) {
                    pos += 1;
                }
                // استخراج القيم الافتراضية الصحيحة لتعريفات المتغيرات `($n: Int = 10000)`
                let var_defaults = if matches!(tokens.get(pos), Some(GqlToken::LParen)) {
                    parse_operation_variable_defaults(&tokens, &mut pos)?
                } else {
                    HashMap::new()
                };
                skip_directives(&tokens, &mut pos)?;
                let summary = parse_selection_set(
                    &tokens,
                    &mut pos,
                    0,
                    &var_defaults,
                    runtime_vars,
                    unbounded_var_multiplier,
                )?;
                operations.push((summary, var_defaults));
            }
            GqlToken::LBrace => {
                let summary = parse_selection_set(
                    &tokens,
                    &mut pos,
                    0,
                    &empty_var_defaults,
                    runtime_vars,
                    unbounded_var_multiplier,
                )?;
                operations.push((summary, HashMap::new()));
            }
            _ => return Err(ProtocolError::GraphQlMalformed),
        }
    }

    if operations.is_empty() {
        return Err(ProtocolError::GraphQlMalformed);
    }

    let mut max_depth_seen = base_stats.max_depth_seen;
    let mut aliases_seen = 0usize;
    let mut estimated_cost = 0usize;
    let mut total_expanded_nodes = 0usize;
    let mut visited_in_ops: HashSet<&str> = HashSet::new();
    let mut steps: usize = 0;

    for (op, var_defaults) in &operations {
        max_depth_seen = max_depth_seen.max(op.local_depth);
        aliases_seen = aliases_seen.saturating_add(op.aliases);
        estimated_cost = estimated_cost.saturating_add(op.field_cost);

        let ctx = FragmentEvalCtx {
            tokens: &tokens,
            fragment_starts: &fragment_starts,
            var_defaults,
            runtime_vars,
            unbounded_var_multiplier,
            policy,
        };
        let mut op_memo: HashMap<&str, (usize, usize, usize, usize)> = HashMap::new();

        for &(frag_name, offset, mult) in &op.spreads {
            let mut visiting = HashSet::new();
            let (d, c, a, expanded) = expand_fragment_metrics(
                frag_name,
                offset,
                &ctx,
                &mut visiting,
                &mut op_memo,
                &mut steps,
            )?;
            max_depth_seen = max_depth_seen.max(d);
            estimated_cost = estimated_cost.saturating_add(c.saturating_mul(mult));
            aliases_seen = aliases_seen.saturating_add(a);
            total_expanded_nodes = total_expanded_nodes.saturating_add(expanded);
            if total_expanded_nodes > MAX_FRAGMENT_EXPANSION_STEPS {
                return Err(ProtocolError::GraphQlCostExceeded {
                    max_cost: policy.max_cost,
                });
            }
        }
        visited_in_ops.extend(op_memo.into_keys());
    }

    // حتى لو لم تُستخدم المقاطع في عملية، نكشف الدورات داخل تعريفات المقاطع نفسها
    let unreferenced_ctx = FragmentEvalCtx {
        tokens: &tokens,
        fragment_starts: &fragment_starts,
        var_defaults: &empty_var_defaults,
        runtime_vars,
        unbounded_var_multiplier,
        policy,
    };
    let mut unreferenced_memo: HashMap<&str, (usize, usize, usize, usize)> = HashMap::new();
    for &frag_name in fragment_starts.keys() {
        if visited_in_ops.contains(frag_name) {
            continue;
        }
        let mut visiting = HashSet::new();
        let _ = expand_fragment_metrics(
            frag_name,
            0,
            &unreferenced_ctx,
            &mut visiting,
            &mut unreferenced_memo,
            &mut steps,
        )?;
    }

    if max_depth_seen > policy.max_depth {
        return Err(ProtocolError::GraphQlDepthExceeded {
            max_depth: policy.max_depth,
        });
    }
    if aliases_seen > policy.max_aliases {
        return Err(ProtocolError::GraphQlAliasLimitExceeded {
            max_aliases: policy.max_aliases,
        });
    }
    if estimated_cost > policy.max_cost {
        return Err(ProtocolError::GraphQlCostExceeded {
            max_cost: policy.max_cost,
        });
    }

    Ok(GraphQlDocReport {
        max_depth_seen,
        aliases_seen,
        estimated_cost,
    })
}

/// قاعدة تفويض على مستوى الحقل الواحد لكل محلّل (`Per-Resolver Field Authorization`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldAuthzRule {
    Public,
    OwnerOrAdmin,
    AdminOnly,
}

/// سياسة تفويض حقول GraphQL (Fail-Closed: الحقل غير المسجّل يُرفض افتراضيًا).
#[derive(Debug, Default)]
pub struct FieldAuthzPolicy {
    rules: HashMap<(&'static str, &'static str), FieldAuthzRule>,
}

impl FieldAuthzPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        type_name: &'static str,
        field_name: &'static str,
        rule: FieldAuthzRule,
    ) {
        self.rules.insert((type_name, field_name), rule);
    }

    /// يتحقق من صلاحية المستعلم لقراءة حقل معين داخل محلّل GraphQL.
    pub fn authorize_field(
        &self,
        type_name: &str,
        field_name: &str,
        actor_is_admin: bool,
        is_owner: bool,
    ) -> Result<(), ProtocolError> {
        let Some(&rule) = self.rules.get(&(type_name, field_name)) else {
            return Err(ProtocolError::GraphQlFieldUnauthorized);
        };
        let allowed = match rule {
            FieldAuthzRule::Public => true,
            FieldAuthzRule::OwnerOrAdmin => is_owner || actor_is_admin,
            FieldAuthzRule::AdminOnly => actor_is_admin,
        };
        if allowed {
            Ok(())
        } else {
            Err(ProtocolError::GraphQlFieldUnauthorized)
        }
    }
}

/// نتيجة حجز رصيد متكافئ (`Idempotent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationOutcome {
    /// تم تنفيذ الحجز لأول مرة، مع الرصيد المتبقي الجديد.
    Reserved { remaining: u64 },
    /// تم إعادة طلب بنفس مفتاح التكافؤ؛ أُعيدت النتيجة دون خصم مزدوج.
    Replayed { remaining: u64 },
}

#[derive(Debug)]
struct GuardState {
    remaining: u64,
    max_keys: usize,
    seen_keys: HashMap<Arc<str>, u64>,
    key_order: VecDeque<Arc<str>>,
}

/// حارس حجز ذرّي بمفتاح تكافؤ يمنع تجاوز الحد (Limit Overrun) وسباقات التزامن (Single-Packet Race).
///
/// # قيد الإخلاء بالترتيب (FIFO Eviction Limitation)
/// عندما يمتلئ جدول `seen_keys` ويصل إلى `max_keys`، يُخلى أقدم مفتاح تكافؤ وفق سياسة **FIFO**.
/// إذا أعاد العميل إرسال مفتاح تكافؤ قديم بعد إخلائه، فسيُعامَل كطلب حجز جديد (مما قد يسبّب
/// خصمًا مزدوجًا). لذلك في **بيئات الإنتاج** يجب حفظ مفاتيح التكافؤ في قاعدة بيانات مع
/// قيد **`UNIQUE`** وفترة احتفاظ (**TTL**) أطول صراحةً من نافذة إعادة المحاولة للعميل
/// (Client Retry Window).
#[derive(Debug)]
pub struct IdempotentReservationGuard {
    state: Mutex<GuardState>,
}

impl IdempotentReservationGuard {
    /// ينشئ حارسًا برصيد أولي محدد وسقف افتراضي لعدد المفاتيح المخزَّنة.
    pub fn new(initial_balance: u64) -> Self {
        Self::with_max_keys(initial_balance, DEFAULT_MAX_SEEN_KEYS)
    }

    /// ينشئ حارسًا برصيد أولي محدد وسقف صريح لعدد مفاتيح التكافؤ المخزَّنة لمنع نمو الذاكرة بلا حد.
    pub fn with_max_keys(initial_balance: u64, max_keys: usize) -> Self {
        Self {
            state: Mutex::new(GuardState {
                remaining: initial_balance,
                max_keys: max_keys.max(1),
                seen_keys: HashMap::new(),
                key_order: VecDeque::new(),
            }),
        }
    }

    /// يحجز مبلغًا بشكل ذرّي؛ إذا تكرّر `idempotency_key` بنفس المبلغ لا يُخصم مجددًا.
    pub fn reserve(
        &self,
        idempotency_key: &str,
        amount: u64,
    ) -> Result<ReservationOutcome, ProtocolError> {
        if idempotency_key.is_empty() || amount == 0 {
            return Err(ProtocolError::InvalidReservation);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ProtocolError::StatePoisoned)?;
        if let Some(&prev_amount) = guard.seen_keys.get(idempotency_key) {
            if prev_amount != amount {
                return Err(ProtocolError::IdempotencyConflict);
            }
            return Ok(ReservationOutcome::Replayed {
                remaining: guard.remaining,
            });
        }

        if amount > guard.remaining {
            return Err(ProtocolError::LimitOverrun);
        }

        while guard.seen_keys.len() >= guard.max_keys {
            if let Some(oldest) = guard.key_order.pop_front() {
                guard.seen_keys.remove(&oldest);
            } else {
                break;
            }
        }

        guard.remaining -= amount;
        let key_shared: Arc<str> = Arc::from(idempotency_key);
        guard.seen_keys.insert(Arc::clone(&key_shared), amount);
        guard.key_order.push_back(key_shared);
        Ok(ReservationOutcome::Reserved {
            remaining: guard.remaining,
        })
    }

    /// يعيد الرصيد المتبقي الحالي.
    pub fn remaining(&self) -> Result<u64, ProtocolError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| ProtocolError::StatePoisoned)?;
        Ok(guard.remaining)
    }

    /// يعيد عدد مفاتيح التكافؤ المخزَّنة حاليًا.
    pub fn tracked_keys_len(&self) -> Result<usize, ProtocolError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| ProtocolError::StatePoisoned)?;
        Ok(guard.seen_keys.len())
    }
}

/// حارس حصة خالٍ من الأقفال (`Lock-Free CAS`) باستخدام `AtomicU64::compare_exchange_weak`
/// لمنع سباق `TOCTOU` / `Limit Overrun` حتى تحت هجوم الحزمة الواحدة (`Single-Packet Attack`).
#[derive(Debug)]
pub struct AtomicQuotaGuard {
    remaining: AtomicU64,
}

impl AtomicQuotaGuard {
    pub fn new(initial_quota: u64) -> Self {
        Self {
            remaining: AtomicU64::new(initial_quota),
        }
    }

    /// يحاول خصم `amount` بشكل ذرّي بحلقة Compare-And-Swap؛ يفشل بـ `LimitOverrun`
    /// دون أي نافذة TOCTOU بين القراءة والكتابة.
    pub fn try_consume(&self, amount: u64) -> Result<u64, ProtocolError> {
        if amount == 0 {
            return Err(ProtocolError::InvalidReservation);
        }
        let mut current = self.remaining.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_sub(amount) else {
                return Err(ProtocolError::LimitOverrun);
            };
            match self.remaining.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(observed) => current = observed,
            }
        }
    }

    pub fn remaining(&self) -> u64 {
        self.remaining.load(Ordering::Acquire)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct WebhookSecret(Vec<u8>);

impl fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebhookSecret([REDACTED])")
    }
}

#[derive(Debug)]
struct WebhookNonceState {
    store: BoundedTtlStore<Arc<str>, ()>,
}

fn i64_to_ordered_u64(ts: i64) -> u64 {
    (ts as u64) ^ (1u64 << 63)
}

/// مدقّق `Webhooks` إنتاجي بـ `HMAC-SHA256` مسبوق بالطول (`Length-Prefixed`) مع نافذة حداثة
/// ومخزن `nonce` محدود السعة لمنع إعادة التشغيل (الدرس 6.5ج).
///
/// يوقّع ويتحقق من المدخل الثنائي التالي بترتيب `Big-Endian`:
/// `timestamp_i64_be || (nonce.len() as u64)_be || nonce || (raw_body.len() as u64)_be || raw_body`
///
/// # ثوابت الأمان
/// - يرفض أي سرّ يقل طوله عن 32 بايت (`256` بت) ويصفّره تلقائيًا عند الإسقاط (`ZeroizeOnDrop`).
/// - يفحص الحداثة عبر `now_unix.abs_diff(timestamp) <= max_skew_secs` بلا خطر فيضان `i64::MIN`.
/// - يقارن وسم `HMAC-SHA256` بزمن ثابت (`subtle::ConstantTimeEq`) **قبل** لمس مخزن `nonce`
///   حتى لا يستطيع المهاجم إخلاء `nonces` صالحة بطلبات مزوَّرة.
/// - يحدّ حجم مخزن `seen_nonces` بسياسة **FIFO**؛ وفي بيئات الإنتاج الموزَّعة يُستبدل بمخزن
///   مشترك مع قيد `UNIQUE` و `TTL > max_skew_secs`.
#[derive(Debug)]
pub struct WebhookVerifier {
    secret: WebhookSecret,
    max_skew_secs: u64,
    state: Mutex<WebhookNonceState>,
}

impl WebhookVerifier {
    /// ينشئ مدقّقًا بنافذة حداثة افتراضية (`300` ثانية) وسقف افتراضي للـ `nonces` (`10_000`).
    pub fn try_new(secret: Vec<u8>) -> Result<Self, ProtocolError> {
        Self::try_with_config(secret, DEFAULT_WEBHOOK_MAX_SKEW_SECS, DEFAULT_MAX_SEEN_KEYS)
    }

    /// ينشئ مدقّقًا بنافذة حداثة مخصّصة وسقف صريح لمخزن الـ `nonces`.
    pub fn try_with_config(
        secret: Vec<u8>,
        max_skew_secs: u64,
        max_nonces: usize,
    ) -> Result<Self, ProtocolError> {
        let secret = WebhookSecret(secret);
        if secret.0.len() < MIN_WEBHOOK_SECRET_LEN {
            return Err(ProtocolError::WebhookWeakSecret);
        }
        Ok(Self {
            secret,
            max_skew_secs,
            state: Mutex::new(WebhookNonceState {
                store: BoundedTtlStore::new(max_nonces.max(1), OverflowPolicy::EvictSoonest),
            }),
        })
    }

    /// يحسب توقيع `HMAC-SHA256` الست عشري (64 حرفًا) للبايتات الخام المربوطة بـ `timestamp` و `nonce`.
    pub fn sign(
        &self,
        timestamp: i64,
        nonce: &str,
        raw_body: &[u8],
    ) -> Result<String, ProtocolError> {
        if nonce.is_empty() {
            return Err(ProtocolError::WebhookEmptyNonce);
        }
        let tag = self.compute_mac(timestamp, nonce, raw_body)?;
        Ok(hex_encode(&tag))
    }

    /// يتحقق من صلاحية توقيع الـ `Webhook` وحداثته وعدم إعادة تشغيل `nonce`.
    pub fn verify(
        &self,
        now_unix: i64,
        timestamp: i64,
        nonce: &str,
        raw_body: &[u8],
        provided_sig_hex: &str,
    ) -> Result<(), ProtocolError> {
        if nonce.is_empty() {
            return Err(ProtocolError::WebhookEmptyNonce);
        }
        if now_unix.abs_diff(timestamp) > self.max_skew_secs {
            return Err(ProtocolError::WebhookStaleTimestamp);
        }
        let provided_tag = hex_decode_fixed::<32>(provided_sig_hex)
            .ok_or(ProtocolError::WebhookMalformedSignature)?;
        let expected_tag = self.compute_mac(timestamp, nonce, raw_body)?;

        let mac_ok: bool = expected_tag.as_slice().ct_eq(&provided_tag).into();
        if !mac_ok {
            return Err(ProtocolError::WebhookInvalidSignature);
        }

        let now_ordered = i64_to_ordered_u64(now_unix);
        let expires_at_ordered = i64_to_ordered_u64(timestamp)
            .saturating_add(self.max_skew_secs)
            .saturating_add(1);

        let mut guard = self
            .state
            .lock()
            .map_err(|_| ProtocolError::StatePoisoned)?;
        guard.store.prune_expired(now_ordered);
        if guard.store.get_live(nonce, now_ordered).is_some() {
            return Err(ProtocolError::WebhookReplayedNonce);
        }

        let _ = guard
            .store
            .insert(Arc::from(nonce), (), expires_at_ordered, now_ordered);
        Ok(())
    }

    /// يعيد عدد الـ `nonces` المخزَّنة حاليًا في الكاش المحدود.
    pub fn tracked_nonces_len(&self) -> Result<usize, ProtocolError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| ProtocolError::StatePoisoned)?;
        Ok(guard.store.len())
    }

    fn compute_mac(
        &self,
        timestamp: i64,
        nonce: &str,
        raw_body: &[u8],
    ) -> Result<[u8; 32], ProtocolError> {
        let mut mac = HmacSha256::new_from_slice(&self.secret.0)
            .map_err(|_| ProtocolError::WebhookWeakSecret)?;
        mac.update(&timestamp.to_be_bytes());
        mac.update(&(nonce.len() as u64).to_be_bytes());
        mac.update(nonce.as_bytes());
        mac.update(&(raw_body.len() as u64).to_be_bytes());
        mac.update(raw_body);
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::thread;

    #[test]
    fn ssrf_guard_blocks_private_imds_and_ipv4_mapped_ipv6() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "100::1",
            "::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::127.0.0.1",
            "2002:7f00:0001::1",
            "2001:0000::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:0:169.254.169.254",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "3fff::1",
        ];
        for raw in blocked {
            let ip = IpAddr::from_str(raw).unwrap();
            assert!(!is_safe_ssrf_ip(ip), "expected SSRF guard to block {raw}");
        }

        let allowed = [
            "93.184.216.34",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
        ];
        for raw in allowed {
            let ip = IpAddr::from_str(raw).unwrap();
            assert!(is_safe_ssrf_ip(ip), "expected SSRF guard to allow {raw}");
        }
    }

    #[test]
    fn open_redirect_validator_blocks_bypasses() {
        let allowed = ["app.example.com", "docs.example.com"];
        assert_eq!(
            validate_safe_redirect("/dashboard?tab=security", &allowed).unwrap(),
            "/dashboard?tab=security"
        );
        assert_eq!(
            validate_safe_redirect("https://docs.example.com/guide", &allowed).unwrap(),
            "https://docs.example.com/guide"
        );
        assert_eq!(
            validate_safe_redirect("https://docs.example.com:443/guide?v=1#top", &allowed).unwrap(),
            "https://docs.example.com:443/guide?v=1#top"
        );
        assert_eq!(
            validate_safe_redirect("https://docs.example.com?next=1", &allowed).unwrap(),
            "https://docs.example.com?next=1"
        );

        for bad in [
            "//evil.com",
            "/\\evil.com",
            "/%5cevil.com",
            "/%5Cevil.com",
            "/%2f%2fevil.com",
            "/%2fevil.com",
            "/%2F%2Fevil.com",
            "/%2f%5cevil.com",
            "/%255cevil.com",
            "/%255Cevil.com",
            "/%252f%252fevil.com",
            "/%09/evil.com",
            "/%0d%0aSet-Cookie:pwn=1",
            "/%20//evil.com",
            "/%5",
            "/%ZZevil.com",
            "javascript:alert(1)",
            "https://evil.com/phish",
            "https://app.example.com@evil.com",
            "https://app.example.com%40evil.com",
            "https://app.example.com/%5cevil.com",
            "https://app.example.com?@evil.com",
            "https://evil.com?app.example.com",
            "https://evil.com#app.example.com",
            "https://app.example.com:notaport/guide",
            "https://app.example.com:99999/guide",
            "https://app.example.com:0/guide",
            "https://app.example.com:/guide",
            "https://app.example.com:443:80/guide",
            "https://app.example.com\r\n/guide",
            "http://app.example.com/downgrade",
        ] {
            assert_eq!(
                validate_safe_redirect(bad, &allowed),
                Err(ProtocolError::UnsafeRedirect),
                "expected redirect to reject {bad}"
            );
        }

        // مسار نسبي شرعي يحوي ترميزًا سليمًا داخل الاستعلام يظل مسموحًا
        assert_eq!(
            validate_safe_redirect("/search?q=rust%20security&next=%2Fhome", &allowed).unwrap(),
            "/search?q=rust%20security&next=%2Fhome"
        );
    }

    #[test]
    fn http1_and_h2_smuggling_guards_enforce_rfc_9112_9113() {
        // طلبات صالحة
        let ok_cl = "POST /api/pay HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 12\r\n\r\n";
        assert_eq!(
            parse_http1_framing(ok_cl),
            Ok(Http1Framing::ContentLength(12))
        );
        let ok_te =
            "POST /api/pay HTTP/1.1\r\nHost: app.example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(parse_http1_framing(ok_te), Ok(Http1Framing::Chunked));
        let ok_get = "GET /health HTTP/1.1\r\nHost: app.example.com\r\n\r\n";
        assert_eq!(parse_http1_framing(ok_get), Ok(Http1Framing::NoBody));

        // هجمات CL.TE / TE.CL / TE.TE / duplicate CL / obs-fold / space before colon / bare LF
        let smuggling_payloads = [
            // CL.TE / TE.CL: وجود CL و TE معًا
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n",
            // TE.TE obfuscation: تكرار أو قيمة مشوّهة
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: xchunked\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n",
            // Duplicate / conflicting / signed Content-Length
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n",
            // obs-fold continuation
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding:\r\n chunked\r\n\r\n",
            // Bare LF smuggling
            "POST / HTTP/1.1\nHost: a\nContent-Length: 5\n\n",
        ];
        for payload in smuggling_payloads {
            assert_eq!(
                parse_http1_framing(payload),
                Err(ProtocolError::HttpSmugglingRejected),
                "expected smuggling guard to reject: {payload:?}"
            );
        }

        // Chunked body validation: سليم مقابل امتداد قطعة أو بايتات مهرّبة بعد 0\r\n\r\n
        assert_eq!(
            validate_chunked_body(b"5\r\nhello\r\n0\r\n\r\n"),
            Ok(b"hello".to_vec())
        );
        assert_eq!(
            validate_chunked_body(b"5;ext=smuggle\r\nhello\r\n0\r\n\r\n"),
            Err(ProtocolError::MalformedChunkedBody)
        );
        assert_eq!(
            validate_chunked_body(b"0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n"),
            Err(ProtocolError::MalformedChunkedBody)
        );

        // H2.CL / H2.TE downgrade validation
        assert!(validate_h2_downgrade_headers(&[("content-length", "5")], 5).is_ok());
        assert_eq!(
            validate_h2_downgrade_headers(&[("content-length", "0")], 25),
            Err(ProtocolError::HttpSmugglingRejected)
        );
        assert_eq!(
            validate_h2_downgrade_headers(&[("transfer-encoding", "chunked")], 5),
            Err(ProtocolError::HttpSmugglingRejected)
        );
        assert_eq!(
            validate_h2_downgrade_headers(&[("x-foo", "bar\r\nTransfer-Encoding: chunked")], 0),
            Err(ProtocolError::HttpSmugglingRejected)
        );
        assert_eq!(
            validate_h2_downgrade_headers(&[("Content-Length", "5")], 5),
            Err(ProtocolError::HttpSmugglingRejected)
        );
    }

    #[test]
    fn cache_key_canonicalizer_and_headers_block_poisoning_and_deception() {
        let policy = CacheKeyPolicy {
            allowed_query_params: &["lang", "page"],
            sensitive_prefixes: &["/account", "/api/private"],
            trusted_proxy: false,
        };

        // طلب سليم: يُرتّب معاملات السماح فقط ويتجاهل utm_source غير المسموح
        let ok_req = CacheKeyRequest {
            method: "GET",
            scheme: "HTTPS",
            canonical_host: "App.Example.com",
            path: "/docs/rust",
            query: Some("page=2&utm_source=ads&lang=ar"),
            body_len: 0,
            headers: &[("accept-encoding", "gzip")],
        };
        assert_eq!(
            canonicalize_cache_key(&ok_req, &policy).unwrap(),
            "GET https://app.example.com/docs/rust?lang=ar&page=2"
        );

        // 1) Unkeyed headers (X-Forwarded-Host / X-Original-URL / X-Forwarded-Scheme)
        for bad_hdr in [
            ("X-Forwarded-Host", "evil.com"),
            ("X-Original-URL", "/admin"),
            ("X-Forwarded-Scheme", "http"),
        ] {
            let poisoned = CacheKeyRequest {
                headers: &[bad_hdr],
                ..ok_req
            };
            assert_eq!(
                canonicalize_cache_key(&poisoned, &policy),
                Err(ProtocolError::CachePolicyViolation)
            );
        }

        // 2) Fat GET
        let fat_get = CacheKeyRequest {
            body_len: 24,
            ..ok_req
        };
        assert_eq!(
            canonicalize_cache_key(&fat_get, &policy),
            Err(ProtocolError::CachePolicyViolation)
        );

        // 3) Parameter Cloaking (`;`)
        let cloaked = CacheKeyRequest {
            query: Some("utm_content=1;callback=alert(1)"),
            ..ok_req
        };
        assert_eq!(
            canonicalize_cache_key(&cloaked, &policy),
            Err(ProtocolError::CachePolicyViolation)
        );

        // 4) Web Cache Deception (path confusion)
        for deception_path in [
            "/account/settings/nonexistent.css",
            "/account/profile%2fstatic.js",
            "/account/settings;v=1.png",
        ] {
            let deception = CacheKeyRequest {
                path: deception_path,
                query: None,
                ..ok_req
            };
            assert_eq!(
                canonicalize_cache_key(&deception, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "expected cache deception block for {deception_path}"
            );
        }

        // Cache-Control & Vary response enforcement
        assert!(
            validate_cache_response_headers(true, Some("no-store, private"), None, &[]).is_ok()
        );
        assert!(
            validate_cache_response_headers(
                true,
                Some(r#"no-store, private, x-note="a\"b, c""#),
                None,
                &[]
            )
            .is_ok()
        );
        assert!(
            validate_cache_response_headers(
                true,
                Some("NO-STORE,\tPRIVATE, x-note=\"a\tb\""),
                None,
                &[]
            )
            .is_ok()
        );
        assert_eq!(
            validate_cache_response_headers(true, None, None, &[]),
            Err(ProtocolError::CachePolicyViolation)
        );
        assert_eq!(
            validate_cache_response_headers(true, Some("public, max-age=300"), None, &[]),
            Err(ProtocolError::CachePolicyViolation)
        );
        for bad_auth_cc in [
            "",
            "   \t  ",
            "no-store, private, s-maxage=3600",
            "no-store, private, s-maxage",
            "no-store, private, max-age=60",
            "no-store, private, S-MaxAge = 60",
            "no-store, private, max-age",
            // RFC 9111 §5.2: quoted-string comma smuggling
            r#"no-cache="X-Foo, no-store, private, X-Bar""#,
            // RFC 9111 §5.2.2.7: field-qualified private (alone & duplicated)
            r#"no-store, private="Set-Cookie""#,
            r#"no-store, private, private="Set-Cookie""#,
            // RFC 9111 §5.2.2.5: parameterized no-store (alone & duplicated)
            "no-store=1, private",
            "no-store, no-store=1, private",
            // Escaped backslash before closing quote exposes forbidden directive
            r#"no-store, private, x-note="a\\", max-age=0"#,
            // Malformed syntax: unclosed quote, dangling backslash, trailing garbage
            r#"no-store, private, x-note="unclosed"#,
            r#"no-store, private, x-note="dangling\"#,
            r#"no-store, private, x-note="ok"garbage"#,
            r#"no-store, private, x-note="ok" garbage"#,
            // Control bytes (0x00..=0x1F except HTAB, plus 0x7F)
            "no-store, private\r\n",
            "no-store, private, x-note=\"a\x00b\"",
            "no-store, private, x-note=\"a\x1fb\"",
            "no-store, private, x-note=\"a\x7fb\"",
            // Whitespace around '=' or bare '=' or empty tokens
            "no-store, private, x-ext =1",
            "no-store, private, x-ext= 1",
            "no-store, private, x-ext=",
            "no-store, private, x-ext=, foo",
            "no-store, , private",
            ", no-store, private",
            "no-store, private,",
        ] {
            assert_eq!(
                validate_cache_response_headers(true, Some(bad_auth_cc), None, &[]),
                Err(ProtocolError::CachePolicyViolation),
                "expected authenticated Cache-Control violation for {bad_auth_cc:?}"
            );
        }
        assert!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                Some("Accept-Encoding, Accept-Language"),
                &["Accept-Language"]
            )
            .is_ok()
        );
        assert!(
            validate_cache_response_headers(
                false,
                None,
                Some("Accept-Encoding, Accept-Language"),
                &["Accept-Language"]
            )
            .is_ok()
        );
        assert_eq!(
            validate_cache_response_headers(
                false,
                Some(r#"public, x-bad="unclosed"#),
                Some("Accept-Encoding"),
                &["Accept-Encoding"]
            ),
            Err(ProtocolError::CachePolicyViolation)
        );
        assert_eq!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                Some("Accept-Encoding"),
                &["X-Custom-Lang"]
            ),
            Err(ProtocolError::CachePolicyViolation)
        );
        // RFC 9110 §12.5.5 Vary strict validation (unauthenticated & authenticated)
        assert!(
            validate_cache_response_headers(false, Some("public, max-age=60"), None, &[]).is_ok()
        );
        assert!(
            validate_cache_response_headers(false, Some("public, max-age=60"), Some("*"), &[])
                .is_ok()
        );
        // RFC 9110 §12.5.5 & RFC 9111 §4.1: Vary: * satisfies all influencing headers
        assert!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                Some("*"),
                &["Accept-Encoding", "Accept-Language"]
            )
            .is_ok()
        );
        assert!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                Some("*, Accept-Encoding"),
                &["Accept-Encoding", "X-Custom-Lang"]
            )
            .is_ok()
        );
        assert!(
            validate_cache_response_headers(
                false,
                Some("public, max-age=60"),
                Some(" \tAccept-Encoding\t , Accept-Language "),
                &["Accept-Encoding", "Accept-Language"]
            )
            .is_ok()
        );
        assert!(
            validate_cache_response_headers(true, Some("no-store, private"), Some("*"), &[])
                .is_ok()
        );
        assert!(
            validate_cache_response_headers(
                true,
                Some("no-store, private"),
                Some("Accept-Encoding, Accept-Language"),
                &[]
            )
            .is_ok()
        );
        assert!(
            validate_cache_response_headers(
                true,
                Some("no-store, private"),
                Some(" \tAccept-Encoding\t , Accept-Language "),
                &[]
            )
            .is_ok()
        );
        for bad_vary in [
            // CRLF injection
            "Accept-Language\r\n",
            "Accept-Language\r\nX-Injected: 1, Accept-Encoding",
            "Cookie\r\nSet-Cookie: evil=1",
            // NUL and control bytes (0x00..=0x1F except HTAB, plus 0x7F)
            "Accept-Language, bad\x00header",
            "\x0bAccept-Language",
            "Accept-Language\x0c",
            "Accept-Language\x7f",
            // Empty, OWS-only, leading, trailing, and consecutive commas
            "",
            " \t ",
            ", Accept-Encoding",
            "Accept-Encoding,",
            "Accept-Encoding, , Accept-Language",
            // Invalid RFC 9110 §5.6.2 token characters & non-OWS whitespace
            "Accept-Encoding Accept-Language",
            "Accept:Encoding",
            "Accept/Encoding",
            "Accept-Encoding;q=1",
            "Accept-Encoding\u{00A0}",
            // Malformed wildcard combinations must still fail closed in parse_vary
            "*, ",
            "*, Bad\r\nHeader",
        ] {
            assert_eq!(
                validate_cache_response_headers(
                    false,
                    Some("public, max-age=60"),
                    Some(bad_vary),
                    &[]
                ),
                Err(ProtocolError::CachePolicyViolation),
                "expected unauthenticated Vary violation for {bad_vary:?}"
            );
            assert_eq!(
                validate_cache_response_headers(
                    false,
                    Some("public, max-age=60"),
                    Some(bad_vary),
                    &["Accept-Encoding"]
                ),
                Err(ProtocolError::CachePolicyViolation),
                "expected unauthenticated Vary violation with influencing headers for {bad_vary:?}"
            );
            assert_eq!(
                validate_cache_response_headers(
                    true,
                    Some("no-store, private"),
                    Some(bad_vary),
                    &[]
                ),
                Err(ProtocolError::CachePolicyViolation),
                "expected authenticated Vary violation for {bad_vary:?}"
            );
        }
    }

    #[test]
    fn graphql_document_policy_blocks_introspection_cycles_cost_batch_and_unauthorized_fields() {
        let policy = GraphQlPolicy {
            max_depth: 4,
            max_aliases: 3,
            max_cost: 6,
            max_batch_size: 5,
            allow_introspection: false,
            allow_field_suggestions: false,
        };

        assert!(validate_graphql_batch(3, &policy).is_ok());
        assert_eq!(
            validate_graphql_batch(20, &policy),
            Err(ProtocolError::GraphQlBatchLimitExceeded { max_batch_size: 5 })
        );

        // استعلام سليم
        let ok = "query { viewer { id name } }";
        let report = validate_graphql_document(ok, &policy).unwrap();
        assert_eq!(report.max_depth_seen, 2);
        assert_eq!(report.estimated_cost, 3);

        // تعطيل Introspection
        let introspect = "query { __schema { types { name } } }";
        assert_eq!(
            validate_graphql_document(introspect, &policy),
            Err(ProtocolError::GraphQlIntrospectionDisabled)
        );

        // كشف المقاطع الدائرية (Cyclic Fragments)
        let cyclic = "query { user { ...A } } fragment A on User { id ...B } fragment B on User { name ...A }";
        assert_eq!(
            validate_graphql_document(cyclic, &policy),
            Err(ProtocolError::GraphQlCyclicFragment)
        );

        // تضخيم التكلفة عبر توسعة المقاطع
        let costly = "query { u1: user { ...F } u2: user { ...F } } fragment F on User { a b c d }";
        assert_eq!(
            validate_graphql_document(costly, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 6 })
        );

        // حجب تلميحات الحقول (Field Suggestions)
        let leaked = r#"Cannot query field "salry" on type "User". Did you mean "salary"?"#;
        assert_eq!(
            sanitize_graphql_error(leaked, false),
            r#"Cannot query field "salry" on type "User"."#
        );

        // تفويض مستوى الحقل لكل محلّل (Per-Resolver Field Authz)
        let mut authz = FieldAuthzPolicy::new();
        authz.register("User", "name", FieldAuthzRule::Public);
        authz.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
        authz.register("Admin", "auditLogs", FieldAuthzRule::AdminOnly);

        assert!(authz.authorize_field("User", "name", false, false).is_ok());
        assert!(authz.authorize_field("User", "salary", false, true).is_ok());
        assert!(authz.authorize_field("User", "salary", true, false).is_ok());
        assert_eq!(
            authz.authorize_field("User", "salary", false, false),
            Err(ProtocolError::GraphQlFieldUnauthorized)
        );
        assert_eq!(
            authz.authorize_field("Admin", "auditLogs", false, true),
            Err(ProtocolError::GraphQlFieldUnauthorized)
        );
        assert_eq!(
            authz.authorize_field("User", "unregisteredSecret", true, true),
            Err(ProtocolError::GraphQlFieldUnauthorized)
        );
    }

    #[test]
    fn atomic_cas_and_barrier_single_packet_burst_never_overruns() {
        use std::sync::Barrier;

        let threads = 12usize;
        let quota = Arc::new(AtomicQuotaGuard::new(100));
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);

        for _ in 0..threads {
            let q = Arc::clone(&quota);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                // مزامنة جميع الخيوط لمحاكاة وصول HTTP/2 Single-Packet Attack في نفس اللحظة
                b.wait();
                q.try_consume(30)
            }));
        }

        let mut winners = 0usize;
        let mut overruns = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(_) => winners += 1,
                Err(ProtocolError::LimitOverrun) => overruns += 1,
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        assert_eq!(winners, 3);
        assert_eq!(overruns, 9);
        assert_eq!(quota.remaining(), 10);
    }

    #[test]
    fn graphql_budget_blocks_deep_nesting_and_alias_batching() {
        let limits = GraphQlLimits {
            max_depth: 3,
            max_aliases: 2,
        };
        let ok = "query { user(id: 1) { name email } }";
        let stats = check_graphql_budget(ok, limits).unwrap();
        assert_eq!(stats.max_depth_seen, 2);
        assert_eq!(stats.aliases_seen, 0);

        let too_deep = "query { a { b { c { d } } } }";
        assert_eq!(
            check_graphql_budget(too_deep, limits),
            Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
        );

        let alias_dos = "mutation { a1: login a2: login a3: login }";
        assert_eq!(
            check_graphql_budget(alias_dos, limits),
            Err(ProtocolError::GraphQlAliasLimitExceeded { max_aliases: 2 })
        );

        // Valid triple-quoted block string with escaped \""" and braces inside
        let block_str_ok =
            r#"query { user(bio: """hello \""" { { { a1: x a2: y a3: z""") { id } }"#;
        let block_stats = check_graphql_budget(block_str_ok, limits).unwrap();
        assert_eq!(block_stats.max_depth_seen, 2);
        assert_eq!(block_stats.aliases_seen, 0);

        // Bounded input object within limits.max_depth does not inflate selection depth
        let input_obj_ok = "query { user(filter: { a: { b: { c: 1 } } }) { name } }";
        let input_stats = check_graphql_budget(input_obj_ok, limits).unwrap();
        assert_eq!(input_stats.max_depth_seen, 2);
        assert_eq!(input_stats.aliases_seen, 0);

        // Over-deep input object exceeding limits.max_depth is rejected
        let input_obj_too_deep = "query { user(filter: { a: { b: { c: { d: 1 } } } }) { name } }";
        assert_eq!(
            check_graphql_budget(input_obj_too_deep, limits),
            Err(ProtocolError::GraphQlDepthExceeded { max_depth: 3 })
        );

        // Unclosed block string rejected
        let unclosed_block = r#"query { user(bio: """unclosed) { id } }"#;
        assert_eq!(
            check_graphql_budget(unclosed_block, limits),
            Err(ProtocolError::GraphQlMalformed)
        );

        // Unclosed '(' attempting to hide alias batching rejected
        let unclosed_paren = "query { user(id: 1 { a1: x a2: x a3: x } }";
        assert_eq!(
            check_graphql_budget(unclosed_paren, limits),
            Err(ProtocolError::GraphQlMalformed)
        );

        // Extra closing ')' rejected
        let extra_paren = "query { user(id: 1)) { id } }";
        assert_eq!(
            check_graphql_budget(extra_paren, limits),
            Err(ProtocolError::GraphQlMalformed)
        );
    }

    #[test]
    fn idempotent_reservation_prevents_concurrent_limit_overrun() {
        let guard = Arc::new(IdempotentReservationGuard::new(100));
        let mut handles = Vec::new();
        for i in 0..8 {
            let g = Arc::clone(&guard);
            let key = format!("req-{i}");
            handles.push(thread::spawn(move || {
                let res = g.reserve(&key, 30);
                (key, res)
            }));
        }

        let mut reserved_count = 0usize;
        let mut overrun_count = 0usize;
        let mut winning_key: Option<String> = None;
        for h in handles {
            let (key, outcome) = h.join().unwrap();
            match outcome {
                Ok(ReservationOutcome::Reserved { .. }) => {
                    reserved_count += 1;
                    if winning_key.is_none() {
                        winning_key = Some(key);
                    }
                }
                Err(ProtocolError::LimitOverrun) => overrun_count += 1,
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        // Only 3 * 30 = 90 fits in 100
        assert_eq!(reserved_count, 3);
        assert_eq!(overrun_count, 5);
        assert_eq!(guard.remaining().unwrap(), 10);

        // Replaying a captured winning key deterministically returns Replayed
        let winner = winning_key.expect("at least one thread must reserve");
        assert_eq!(
            guard.reserve(&winner, 30).unwrap(),
            ReservationOutcome::Replayed { remaining: 10 }
        );
    }

    #[test]
    fn idempotent_reservation_guard_bounds_tracked_keys() {
        let guard = IdempotentReservationGuard::with_max_keys(100, 3);
        for i in 0..5 {
            assert!(guard.reserve(&format!("k-{i}"), 10).is_ok());
        }
        assert_eq!(guard.tracked_keys_len().unwrap(), 3);
        assert_eq!(guard.remaining().unwrap(), 50);
        // Most recent key is still tracked for replay
        assert_eq!(
            guard.reserve("k-4", 10).unwrap(),
            ReservationOutcome::Replayed { remaining: 50 }
        );
    }

    #[test]
    fn idempotent_reservation_rejects_zero_amount_and_empty_key_without_eviction() {
        let guard = IdempotentReservationGuard::with_max_keys(100, 2);
        assert_eq!(
            guard.reserve("k-1", 40).unwrap(),
            ReservationOutcome::Reserved { remaining: 60 }
        );
        assert_eq!(
            guard.reserve("k-2", 60).unwrap(),
            ReservationOutcome::Reserved { remaining: 0 }
        );

        // Zero-amount and empty-key attempts fail without mutating seen_keys/key_order
        assert_eq!(
            guard.reserve("zero-1", 0),
            Err(ProtocolError::InvalidReservation)
        );
        assert_eq!(
            guard.reserve("zero-2", 0),
            Err(ProtocolError::InvalidReservation)
        );
        assert_eq!(
            guard.reserve("", 10),
            Err(ProtocolError::InvalidReservation)
        );
        assert_eq!(guard.reserve("", 0), Err(ProtocolError::InvalidReservation));

        // Earlier keys remain intact and still replay cleanly
        assert_eq!(guard.tracked_keys_len().unwrap(), 2);
        assert_eq!(guard.remaining().unwrap(), 0);
        assert_eq!(
            guard.reserve("k-1", 40).unwrap(),
            ReservationOutcome::Replayed { remaining: 0 }
        );
        assert_eq!(
            guard.reserve("k-2", 60).unwrap(),
            ReservationOutcome::Replayed { remaining: 0 }
        );
    }

    #[test]
    fn graphql_hardening_blocks_dag_bomb_duplicate_fragments_and_handles_directives() {
        let policy = GraphQlPolicy {
            max_depth: 5,
            max_aliases: 4,
            max_cost: 20,
            max_batch_size: 5,
            allow_introspection: false,
            allow_field_suggestions: false,
        };

        // 1) 40-level acyclic fragment DAG bomb finishes immediately and is rejected
        let mut dag_bomb = String::from("query { ...F0 } ");
        for i in 0..40 {
            dag_bomb.push_str(&format!(
                "fragment F{i} on Query {{ ...F{} ...F{} }} ",
                i + 1,
                i + 1
            ));
        }
        dag_bomb.push_str("fragment F40 on Query { id }");
        assert_eq!(
            validate_graphql_document(&dag_bomb, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 20 })
        );

        // 1b) Acyclic 20-level diamond fragment bomb (2^21 - 1 expanded nodes) is rejected
        // by the memoized expanded-node cap even when `max_cost` is very large
        let mut high_cost_policy = policy;
        high_cost_policy.max_cost = 10_000_000;
        let mut diamond_bomb = String::from("query { ...D0 } ");
        for i in 0..20 {
            diamond_bomb.push_str(&format!(
                "fragment D{i} on Query {{ ...D{} ...D{} }} ",
                i + 1,
                i + 1
            ));
        }
        diamond_bomb.push_str("fragment D20 on Query { id }");
        assert_eq!(
            validate_graphql_document(&diamond_bomb, &high_cost_policy),
            Err(ProtocolError::GraphQlCostExceeded {
                max_cost: 10_000_000
            })
        );

        // 2) Deep fragment chain exceeding chain-depth budget is rejected without stack overflow
        let mut deep_chain = String::from("query { ...C0 } ");
        for i in 0..100 {
            deep_chain.push_str(&format!("fragment C{i} on Query {{ ...C{} }} ", i + 1));
        }
        deep_chain.push_str("fragment C100 on Query { id }");
        assert_eq!(
            validate_graphql_document(&deep_chain, &policy),
            Err(ProtocolError::GraphQlDepthExceeded { max_depth: 5 })
        );

        // 3) Empty selection set `{}` rejected
        assert_eq!(
            validate_graphql_document("query { user {} }", &policy),
            Err(ProtocolError::GraphQlMalformed)
        );
        assert_eq!(
            validate_graphql_document("query { ...F } fragment F on Query {}", &policy),
            Err(ProtocolError::GraphQlMalformed)
        );

        // 4) Duplicate fragment definition overwrite rejected
        let dup_frag = "query { ...A } fragment A on Query { a b c d e f g h i j k l m n o p q r s t u } fragment A on Query { id }";
        assert_eq!(
            validate_graphql_document(dup_frag, &policy),
            Err(ProtocolError::GraphQlMalformed)
        );

        // 5) Valid `@include` untyped inline fragment, typed inline fragment, and variable default input object
        let valid_with_directives = r#"
            query GetUser($filter: Filter = { a: 1 }, $show: Boolean = true) @cacheControl(maxAge: 60) {
                user(filter: $filter) @include(if: $show) {
                    ... @include(if: $show) {
                        id
                    }
                    ... on User @skip(if: false) {
                        name
                    }
                }
            }
        "#;
        let report = validate_graphql_document(valid_with_directives, &policy).unwrap();
        assert_eq!(report.max_depth_seen, 3);
        assert_eq!(report.estimated_cost, 3);

        // 6) Operation named `fragment` is not misparsed as a fragment definition
        let op_named_fragment = "query fragment($x: Int = 1) { viewer { id } }";
        let report2 = validate_graphql_document(op_named_fragment, &policy).unwrap();
        assert_eq!(report2.max_depth_seen, 2);
        assert_eq!(report2.estimated_cost, 2);
    }

    #[test]
    fn cache_key_hardening_blocks_dot_segments_double_encoding_cloaking_and_poison_headers() {
        let policy = CacheKeyPolicy {
            allowed_query_params: &["lang", "page"],
            sensitive_prefixes: &["/account", "/api/private"],
            trusted_proxy: false,
        };
        let base_req = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "app.example.com",
            path: "/docs",
            query: None,
            body_len: 0,
            headers: &[],
        };

        // Path normalization & deception bypasses
        for bad_path in [
            "/static/../account/settings/x.css",
            "/static/..;/account/settings/x.css",
            "/static/..%3b/account/settings/x.css",
            "/static/..%3B/account/settings/x.css",
            "/static/style;v=1.css",
            "/static/style%3bv=1.css",
            "/account/./settings/x.css",
            "//account/settings/x.css",
            "/account/settings/x.css/",
            "/account/settings/x.css#frag",
            "/account/settings/nonexistent.css?v=1",
            "/account/settings/nonexistent.css%3fv=1",
            "/docs?lang=ar",
            "/docs%3flang=ar",
            "/docs%3futm=1%3bcallback=evil",
            "/account/settings/x%252ecss",
            "/account/settings%3bv=1.js",
            "/%61ccount/settings/x.css",
            "/docs/foo\x07bar",
        ] {
            let req = CacheKeyRequest {
                path: bad_path,
                ..base_req
            };
            assert_eq!(
                canonicalize_cache_key(&req, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "expected cache key guard to reject path {bad_path:?}"
            );
        }

        // Percent-encoded query key allowlisting (`%6cang=en`) is keyed canonically
        let encoded_key_req = CacheKeyRequest {
            query: Some("%6cang=en&utm=1"),
            ..base_req
        };
        assert_eq!(
            canonicalize_cache_key(&encoded_key_req, &policy).unwrap(),
            "GET https://app.example.com/docs?lang=en"
        );

        // Legitimate single-encoded query value is preserved in RFC 3986 percent-encoded form
        let single_enc_val = CacheKeyRequest {
            query: Some("lang=en%20US"),
            ..base_req
        };
        assert_eq!(
            canonicalize_cache_key(&single_enc_val, &policy).unwrap(),
            "GET https://app.example.com/docs?lang=en%20US"
        );

        // Encoded query delimiters (`%26`, `%3d`) are re-encoded and never collide with real params
        let encoded_delims = CacheKeyRequest {
            query: Some("lang=ar%26page%3d2"),
            ..base_req
        };
        let separate_params = CacheKeyRequest {
            query: Some("lang=ar&page=2"),
            ..base_req
        };
        let encoded_delims_key = canonicalize_cache_key(&encoded_delims, &policy).unwrap();
        let separate_params_key = canonicalize_cache_key(&separate_params, &policy).unwrap();
        assert_eq!(
            encoded_delims_key,
            "GET https://app.example.com/docs?lang=ar%26page%3D2"
        );
        assert_eq!(
            separate_params_key,
            "GET https://app.example.com/docs?lang=ar&page=2"
        );
        assert_ne!(encoded_delims_key, separate_params_key);

        // Duplicate decoded key (`lang=ar&%6cang=en`) and `%3b` cloaking rejected
        for bad_query in [
            "lang=ar&%6cang=en",
            "utm=1%3bcallback=evil",
            "%6cang%3bfoo=bar",
            "lang=en%2520us",
        ] {
            let req = CacheKeyRequest {
                query: Some(bad_query),
                ..base_req
            };
            assert_eq!(
                canonicalize_cache_key(&req, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "expected cache key guard to reject query {bad_query:?}"
            );
        }

        // Additional unkeyed poison headers rejected
        for bad_hdr in [
            ("Forwarded", "host=evil.com"),
            ("X-Forwarded-Proto", "http"),
            ("X-Forwarded-Port", "8080"),
            ("X-HTTP-Method-Override", "DELETE"),
            ("X-Method-Override", "PUT"),
        ] {
            let req = CacheKeyRequest {
                headers: &[bad_hdr],
                ..base_req
            };
            assert_eq!(
                canonicalize_cache_key(&req, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "expected cache key guard to reject header {bad_hdr:?}"
            );
        }
    }

    #[test]
    fn http1_and_h2_hardening_enforces_host_termination_http10_te_and_ows() {
        // Valid HTTP/1.0 without Host
        assert_eq!(
            parse_http1_framing("GET /legacy HTTP/1.0\r\n\r\n"),
            Ok(Http1Framing::NoBody)
        );
        // Valid HTTP/2 `te: trailers` and single `host`
        assert!(
            validate_h2_downgrade_headers(
                &[
                    ("host", "app.example.com"),
                    ("te", "trailers"),
                    ("content-length", "4")
                ],
                4
            )
            .is_ok()
        );

        // HTTP/1.1 missing Host, duplicate Host, unterminated headers, HTTP/1.0 Transfer-Encoding
        for bad_http1 in [
            "GET / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: \r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a.example\r\n",
            "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert_eq!(
                parse_http1_framing(bad_http1),
                Err(ProtocolError::HttpSmugglingRejected),
                "expected HTTP/1 framing guard to reject {bad_http1:?}"
            );
        }

        // H2 leading/trailing SP or HTAB on values and duplicate host headers
        for bad_h2 in [
            vec![("x-foo", " leading")],
            vec![("x-foo", "trailing ")],
            vec![("x-foo", "\tleading-tab")],
            vec![("x-foo", "trailing-tab\t")],
            vec![("host", "a.example"), ("host", "b.example")],
        ] {
            assert_eq!(
                validate_h2_downgrade_headers(&bad_h2, 0),
                Err(ProtocolError::HttpSmugglingRejected),
                "expected H2 downgrade guard to reject {bad_h2:?}"
            );
        }
    }

    #[test]
    fn graphql_pagination_cost_multiplication_rejects_amplified_queries() {
        let policy = GraphQlPolicy {
            max_depth: 5,
            max_aliases: 4,
            max_cost: 500,
            max_batch_size: 5,
            allow_introspection: false,
            allow_field_suggestions: false,
        };

        // Nested pagination explosion: 10,000 * 10,000 = 100,000,000+ cost -> rejected
        let bomb = "query { users(first: 10000) { posts(first: 10000) { id } } }";
        assert_eq!(
            validate_graphql_document(bomb, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );

        // `last` and `limit` pagination multipliers are also accounted for
        let limit_bomb = "query { users(limit: 100) { posts(last: 100) { id title } } }";
        assert_eq!(
            validate_graphql_document(limit_bomb, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );

        // Paginated fragment spread multiplies expanded fragment cost
        let frag_bomb = "query { users(first: 300) { ...UserFields } } fragment UserFields on User { id email }";
        assert_eq!(
            validate_graphql_document(frag_bomb, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );

        // Small bounded pagination passes with exact multiplied cost:
        // users(1) + 5 * (posts(1) + 4 * (id(1) + title(1))) = 1 + 5 * (1 + 8) = 46
        let ok_paginated = "query { users(first: 5) { posts(limit: 4) { id title } } }";
        let report = validate_graphql_document(ok_paginated, &policy).unwrap();
        assert_eq!(report.estimated_cost, 46);

        // Variable pagination with large default integer is rejected
        let var_default_bomb =
            "query($n: Int = 10000) { users(first: $n) { posts(first: $n) { id } } }";
        assert_eq!(
            validate_graphql_document(var_default_bomb, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );

        // Variable pagination without a default fails closed against max_cost
        let var_unbounded = "query($n: Int!) { users(limit: $n) { id } }";
        assert_eq!(
            validate_graphql_document(var_unbounded, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );

        // Static validation fails closed even when small variable defaults are declared,
        // because runtime JSON variables can override declared defaults.
        let var_ok =
            "query($u: Int = 5, $p: Int = 4) { users(first: $u) { posts(last: $p) { id title } } }";
        assert_eq!(
            validate_graphql_document(var_ok, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );

        // Runtime variable validation: omitted variables fall back to small declared defaults:
        // users(1) + 5 * (posts(1) + 4 * (id(1) + title(1))) = 46
        let empty_vars = HashMap::new();
        let default_report =
            validate_graphql_document_with_variables(var_ok, &empty_vars, &policy).unwrap();
        assert_eq!(default_report.estimated_cost, 46);

        // Runtime variable validation: small runtime overrides succeed with exact cost:
        // users(1) + 2 * (posts(1) + 3 * (id(1) + title(1))) = 15
        let small_vars = HashMap::from([("u".to_string(), 2usize), ("p".to_string(), 3usize)]);
        let small_report =
            validate_graphql_document_with_variables(var_ok, &small_vars, &policy).unwrap();
        assert_eq!(small_report.estimated_cost, 15);

        // Runtime variable validation: small runtime value resolves an unbounded variable
        let bounded_runtime = HashMap::from([("n".to_string(), 10usize)]);
        let bounded_report =
            validate_graphql_document_with_variables(var_unbounded, &bounded_runtime, &policy)
                .unwrap();
        assert_eq!(bounded_report.estimated_cost, 11);

        // Runtime variable validation: large runtime overrides reject small-default queries
        let large_vars = HashMap::from([("u".to_string(), 1000usize)]);
        assert_eq!(
            validate_graphql_document_with_variables(var_ok, &large_vars, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );

        let small_default_override =
            "query($n: Int = 1) { users(first: $n) { posts(first: $n) { id } } }";
        let huge_vars = HashMap::from([("n".to_string(), 100_000usize)]);
        assert_eq!(
            validate_graphql_document_with_variables(small_default_override, &huge_vars, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );

        // Malformed variable headers remain rejected as GraphQlMalformed
        let malformed_vars = "query($) { id }";
        assert_eq!(
            validate_graphql_document(malformed_vars, &policy),
            Err(ProtocolError::GraphQlMalformed)
        );
        assert_eq!(
            validate_graphql_document_with_variables(malformed_vars, &empty_vars, &policy),
            Err(ProtocolError::GraphQlMalformed)
        );

        // Empty and operation-less (fragment-only) documents must be rejected as GraphQlMalformed
        for op_less in ["", "   \n\t  ", "fragment OnlyFrag on User { id }"] {
            assert_eq!(
                validate_graphql_document(op_less, &policy),
                Err(ProtocolError::GraphQlMalformed),
                "expected GraphQlMalformed for {op_less:?}"
            );
            assert_eq!(
                validate_graphql_document_with_variables(op_less, &empty_vars, &policy),
                Err(ProtocolError::GraphQlMalformed),
                "expected GraphQlMalformed with variables for {op_less:?}"
            );
        }

        // Fragment variables resolve against the referencing operation's declared defaults
        let frag_default_query = "query($n: Int = 5) { ...UserPage } fragment UserPage on Query { users(first: $n) { id title } }";
        // Static validation without runtime variables still fails closed
        assert_eq!(
            validate_graphql_document(frag_default_query, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );
        // With empty runtime variables, $n falls back to operation default 5:
        // users(1) + 5 * (id(1) + title(1)) = 11
        let frag_default_report =
            validate_graphql_document_with_variables(frag_default_query, &empty_vars, &policy)
                .unwrap();
        assert_eq!(frag_default_report.estimated_cost, 11);

        // Two operations with different defaults for the same variable in a shared fragment
        // must evaluate the fragment separately per operation (per-operation memoization):
        // SmallOp: 1 + 2 * 1 = 3; LargerOp: 1 + 10 * 1 = 11; total = 14
        let multi_op_shared_frag = "query SmallOp($n: Int = 2) { ...Items } query LargerOp($n: Int = 10) { ...Items } fragment Items on Query { items(first: $n) { id } }";
        let multi_op_report =
            validate_graphql_document_with_variables(multi_op_shared_frag, &empty_vars, &policy)
                .unwrap();
        assert_eq!(multi_op_report.estimated_cost, 14);

        // If the second operation has an oversized default for the same variable, it must still fail
        let multi_op_bomb = "query SmallOp($n: Int = 2) { ...Items } query BombOp($n: Int = 1000) { ...Items } fragment Items on Query { items(first: $n) { id } }";
        assert_eq!(
            validate_graphql_document_with_variables(multi_op_bomb, &empty_vars, &policy),
            Err(ProtocolError::GraphQlCostExceeded { max_cost: 500 })
        );
    }

    #[test]
    fn cache_key_preserves_encoded_slash_distinct_from_path_delimiter() {
        let policy = CacheKeyPolicy {
            allowed_query_params: &["lang"],
            sensitive_prefixes: &["/account", "/api/private"],
            trusted_proxy: false,
        };
        let base_req = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "app.example.com",
            path: "/docs/user%2Fprofile",
            query: None,
            body_len: 0,
            headers: &[],
        };

        let encoded_upper = canonicalize_cache_key(&base_req, &policy).unwrap();
        let encoded_lower = canonicalize_cache_key(
            &CacheKeyRequest {
                path: "/docs/user%2fprofile",
                ..base_req
            },
            &policy,
        )
        .unwrap();
        let literal_slash = canonicalize_cache_key(
            &CacheKeyRequest {
                path: "/docs/user/profile",
                ..base_req
            },
            &policy,
        )
        .unwrap();

        assert_eq!(
            encoded_upper,
            "GET https://app.example.com/docs/user%2Fprofile"
        );
        assert_eq!(encoded_lower, encoded_upper);
        assert_eq!(
            literal_slash,
            "GET https://app.example.com/docs/user/profile"
        );
        assert_ne!(encoded_upper, literal_slash);

        // Double-encoded slash, encoded dot-segments, and sensitive-prefix deception remain rejected
        for bad_path in [
            "/docs/user%252Fprofile",
            "/docs/..%2Fsecret",
            "/api%2Fprivate/secret.css",
            "/account/settings/x.css%2f",
        ] {
            assert_eq!(
                canonicalize_cache_key(
                    &CacheKeyRequest {
                        path: bad_path,
                        ..base_req
                    },
                    &policy
                ),
                Err(ProtocolError::CachePolicyViolation),
                "expected cache key guard to reject {bad_path:?}"
            );
        }
    }

    #[test]
    fn open_redirect_enforces_port_allowlist() {
        let allowed = ["app.example.com", "docs.example.com"];

        // Default HTTPS allowlist permits implicit port and explicit :443 only
        assert!(validate_safe_redirect("https://app.example.com/home", &allowed).is_ok());
        assert!(validate_safe_redirect("https://app.example.com:443/home", &allowed).is_ok());

        for disallowed_port in [
            "https://app.example.com:80/home",
            "https://app.example.com:8080/home",
            "https://app.example.com:8443/home",
            "https://docs.example.com:9000/admin",
        ] {
            assert_eq!(
                validate_safe_redirect(disallowed_port, &allowed),
                Err(ProtocolError::UnsafeRedirect),
                "expected disallowed port to be rejected: {disallowed_port}"
            );
        }

        // Custom port allowlist permits explicitly listed ports and rejects others
        assert!(
            validate_safe_redirect_with_ports(
                "https://app.example.com:8443/home",
                &allowed,
                &[443, 8443]
            )
            .is_ok()
        );
        assert_eq!(
            validate_safe_redirect_with_ports(
                "https://app.example.com:8080/home",
                &allowed,
                &[443, 8443]
            ),
            Err(ProtocolError::UnsafeRedirect)
        );

        // Bracketed IPv6 literals with implicit or explicit port
        let ipv6_allowed = ["[::1]", "[2001:db8::1]"];
        assert!(validate_safe_redirect("https://[::1]/home", &ipv6_allowed).is_ok());
        assert!(validate_safe_redirect("https://[2001:db8::1]:443/home", &ipv6_allowed).is_ok());
        assert!(
            validate_safe_redirect_with_ports(
                "https://[2001:db8::1]:8443/home",
                &ipv6_allowed,
                &[443, 8443]
            )
            .is_ok()
        );
        for bad_ipv6 in [
            "https://[::1]:8080/home",
            "https://[::2]/home",
            "https://[not-ipv6]/home",
            "https://[::1/home",
            "https://[::1]extra/home",
            "https://::1/home",
        ] {
            assert_eq!(
                validate_safe_redirect(bad_ipv6, &ipv6_allowed),
                Err(ProtocolError::UnsafeRedirect),
                "expected invalid/disallowed IPv6 redirect to be rejected: {bad_ipv6}"
            );
        }
    }

    #[test]
    fn cache_key_isolates_methods_rejects_non_cacheable_and_blocks_trailing_space_deception() {
        let policy = CacheKeyPolicy {
            allowed_query_params: &["lang"],
            sensitive_prefixes: &["/account"],
            trusted_proxy: false,
        };
        let get_req = CacheKeyRequest {
            method: "get",
            scheme: "https",
            canonical_host: "app.example.com",
            path: "/docs",
            query: None,
            body_len: 0,
            headers: &[],
        };
        let head_req = CacheKeyRequest {
            method: "HEAD",
            ..get_req
        };

        let get_key = canonicalize_cache_key(&get_req, &policy).unwrap();
        let head_key = canonicalize_cache_key(&head_req, &policy).unwrap();
        assert_eq!(get_key, "GET https://app.example.com/docs");
        assert_eq!(head_key, "HEAD https://app.example.com/docs");
        assert_ne!(get_key, head_key);

        // Non-cacheable methods (POST/PUT/DELETE/PATCH) must be rejected even with body_len=0 or >0
        for (method, body_len) in [
            ("POST", 0),
            ("POST", 500),
            ("PUT", 12),
            ("DELETE", 0),
            ("PATCH", 4),
        ] {
            let req = CacheKeyRequest {
                method,
                body_len,
                ..get_req
            };
            assert_eq!(
                canonicalize_cache_key(&req, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "expected non-cacheable method {method} (body_len={body_len}) to be rejected"
            );
        }

        // Trailing percent-encoded space / whitespace after static extension on sensitive paths
        for bad_path in [
            "/account/settings/profile.css%20",
            "/account/settings/profile.css%20/",
            "/account/settings/profile.js%20%20",
            "/account/settings/profile.css%c2%a0",
        ] {
            let req = CacheKeyRequest {
                path: bad_path,
                ..get_req
            };
            assert_eq!(
                canonicalize_cache_key(&req, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "expected trailing-whitespace cache deception path to be rejected: {bad_path:?}"
            );
        }
    }

    #[test]
    fn http1_and_h2_reject_malformed_host_headers_and_redirect_blocks_unicode_controls() {
        // Valid RFC 9110 Host headers (hostname, hostname:port, IPv4, IPv6 literal)
        for valid_host in [
            "app.example.com",
            "app.example.com:8443",
            "127.0.0.1:8080",
            "[::1]",
            "[2001:db8::1]:443",
        ] {
            let raw = format!("GET / HTTP/1.1\r\nHost: {valid_host}\r\n\r\n");
            assert_eq!(
                parse_http1_framing(&raw),
                Ok(Http1Framing::NoBody),
                "expected valid HTTP/1.1 Host to pass: {valid_host:?}"
            );
            assert!(
                validate_h2_downgrade_headers(&[("host", valid_host)], 0).is_ok(),
                "expected valid HTTP/2 Host to pass: {valid_host:?}"
            );
        }

        // Malformed Host headers (userinfo @, spaces, invalid ports, slashes, bad labels)
        for bad_host in [
            "evil.com@trusted.com",
            "app.example.com evil.com",
            "app.example.com:0",
            "app.example.com:99999",
            "app.example.com:abc",
            "app.example.com:",
            "app.example.com:443:80",
            "app.example.com/path",
            "-bad.example.com",
            "bad-.example.com",
            "[not-ipv6]",
            "[::1]:0",
            "[::1]extra",
        ] {
            let raw = format!("GET / HTTP/1.1\r\nHost: {bad_host}\r\n\r\n");
            assert_eq!(
                parse_http1_framing(&raw),
                Err(ProtocolError::HttpSmugglingRejected),
                "expected HTTP/1.1 Host to be rejected: {bad_host:?}"
            );
            assert_eq!(
                validate_h2_downgrade_headers(&[("host", bad_host)], 0),
                Err(ProtocolError::HttpSmugglingRejected),
                "expected HTTP/2 Host to be rejected: {bad_host:?}"
            );
        }

        // Percent-encoded Unicode control/whitespace (e.g. U+0085 NEL = %c2%85, U+00A0 NBSP, U+2028)
        let allowed = ["app.example.com"];
        for bad_redirect in [
            "/%c2%85/",
            "/%C2%85/evil.com",
            "/dashboard/%c2%85/next",
            "/%c2%a0//evil.com",
            "/%e2%80%a8/",
            "https://app.example.com/%c2%85/",
            "https://app.example.com:0443/dashboard",
            "https://app.example.com:00080/dashboard",
            "https://app.example.com:+443/dashboard",
        ] {
            assert_eq!(
                validate_safe_redirect(bad_redirect, &allowed),
                Err(ProtocolError::UnsafeRedirect),
                "expected Unicode control/whitespace or leading-zero port redirect to be rejected: {bad_redirect:?}"
            );
        }
    }

    #[test]
    fn http_host_and_cache_key_enforce_strict_ports_and_segment_boundary_prefixes() {
        // Leading-zero and signed ports must be rejected in HTTP/1.1 & HTTP/2 Host headers
        for bad_host in [
            "app.example.com:0443",
            "app.example.com:00080",
            "app.example.com:+443",
            "[::1]:0443",
            "[::1]:00080",
        ] {
            let raw = format!("GET / HTTP/1.1\r\nHost: {bad_host}\r\n\r\n");
            assert_eq!(
                parse_http1_framing(&raw),
                Err(ProtocolError::HttpSmugglingRejected),
                "expected leading-zero/signed HTTP/1.1 Host to be rejected: {bad_host:?}"
            );
            assert_eq!(
                validate_h2_downgrade_headers(&[("host", bad_host)], 0),
                Err(ProtocolError::HttpSmugglingRejected),
                "expected leading-zero/signed HTTP/2 Host to be rejected: {bad_host:?}"
            );
        }

        // Segment-boundary prefix matching: sibling paths like /accountant/logo.css and /admin-public/app.js
        // must be allowed while /account/logo.css and /admin/panel.js remain blocked.
        let policy = CacheKeyPolicy {
            allowed_query_params: &[],
            sensitive_prefixes: &["/account", "/admin", ""],
            trusted_proxy: false,
        };
        let base = CacheKeyRequest {
            method: "GET",
            scheme: "https",
            canonical_host: "app.example.com",
            path: "/accountant/logo.css",
            query: None,
            headers: &[],
            body_len: 0,
        };
        assert_eq!(
            canonicalize_cache_key(&base, &policy).unwrap(),
            "GET https://app.example.com/accountant/logo.css"
        );
        let sibling_account = CacheKeyRequest {
            path: "/account-public/logo.css",
            ..base
        };
        assert_eq!(
            canonicalize_cache_key(&sibling_account, &policy).unwrap(),
            "GET https://app.example.com/account-public/logo.css"
        );
        let sibling_admin = CacheKeyRequest {
            path: "/admin-public/app.js",
            ..base
        };
        assert_eq!(
            canonicalize_cache_key(&sibling_admin, &policy).unwrap(),
            "GET https://app.example.com/admin-public/app.js"
        );

        for blocked_path in [
            "/account/logo.css",
            "/account/settings/nonexistent.css",
            "/account.css",
            "/account.js",
            "/account;v=1.png",
            "/admin/panel.js",
            "/admin.css",
            "/admin;v=1.js",
        ] {
            let blocked_req = CacheKeyRequest {
                path: blocked_path,
                ..base
            };
            assert_eq!(
                canonicalize_cache_key(&blocked_req, &policy),
                Err(ProtocolError::CachePolicyViolation),
                "expected sensitive path to stay blocked: {blocked_path:?}"
            );
        }

        // Root sensitive prefix "/" must match all rooted paths
        let root_policy = CacheKeyPolicy {
            allowed_query_params: &[],
            sensitive_prefixes: &["/"],
            trusted_proxy: false,
        };
        let public_asset = CacheKeyRequest {
            path: "/public/logo.css",
            ..base
        };
        assert_eq!(
            canonicalize_cache_key(&public_asset, &root_policy),
            Err(ProtocolError::CachePolicyViolation)
        );
    }

    #[test]
    fn webhook_verifier_accepts_valid_and_rejects_replay_forged_and_stale() {
        let secret = vec![0x42u8; 32];
        let verifier = WebhookVerifier::try_new(secret).expect("32-byte secret must succeed");
        let ts = 1_760_000_000i64;
        let body = br#"{"event":"invoice.paid","amount":500}"#;

        let sig = verifier.sign(ts, "evt_1", body).expect("sign must succeed");
        assert_eq!(sig.len(), 64);

        // 1. توقيع صالح ضمن نافذة الحداثة (300s) يُقبل ويسجّل nonce
        assert_eq!(verifier.verify(ts + 20, ts, "evt_1", body, &sig), Ok(()));
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

        // 2. إعادة تشغيل نفس الـ nonce تُرفض
        assert_eq!(
            verifier.verify(ts + 25, ts, "evt_1", body, &sig),
            Err(ProtocolError::WebhookReplayedNonce)
        );

        // 3. استبدال الـ nonce بآخر مزوَّر مع نفس التوقيع يُرفض قبل لمس الكاش
        assert_eq!(
            verifier.verify(ts + 26, ts, "evt_forged", body, &sig),
            Err(ProtocolError::WebhookInvalidSignature)
        );
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

        // 4. طابع زمني خارج نافذة الـ 300 ثانية يُرفض
        let stale_sig = verifier.sign(ts, "evt_2", body).unwrap();
        assert_eq!(
            verifier.verify(ts + 301, ts, "evt_2", body, &stale_sig),
            Err(ProtocolError::WebhookStaleTimestamp)
        );
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

        // 5. حماية من فيضان الطرح عند i64::MIN (abs_diff لا يهلع ولا يلتف)
        let extreme_ts = ts.wrapping_sub(i64::MIN);
        let extreme_sig = verifier.sign(extreme_ts, "evt_3", body).unwrap();
        assert_eq!(
            verifier.verify(ts, extreme_ts, "evt_3", body, &extreme_sig),
            Err(ProtocolError::WebhookStaleTimestamp)
        );
        let min_sig = verifier.sign(i64::MIN, "evt_min", body).unwrap();
        assert_eq!(
            verifier.verify(ts, i64::MIN, "evt_min", body, &min_sig),
            Err(ProtocolError::WebhookStaleTimestamp)
        );

        // 6. nonce فارغ يُرفض
        assert_eq!(
            verifier.sign(ts, "", body),
            Err(ProtocolError::WebhookEmptyNonce)
        );
        assert_eq!(
            verifier.verify(ts, ts, "", body, &sig),
            Err(ProtocolError::WebhookEmptyNonce)
        );
    }

    #[test]
    fn webhook_verifier_prevents_length_prefix_boundary_collision() {
        let verifier = WebhookVerifier::try_new(vec![0xABu8; 32]).unwrap();
        let ts = 1_760_000_000i64;
        let sig_ab_c = verifier.sign(ts, "ab", b"c").unwrap();
        let sig_a_bc = verifier.sign(ts, "a", b"bc").unwrap();
        assert_ne!(sig_ab_c, sig_a_bc);
        assert_eq!(
            verifier.verify(ts, ts, "a", b"bc", &sig_ab_c),
            Err(ProtocolError::WebhookInvalidSignature)
        );
    }

    #[test]
    fn webhook_verifier_rejects_weak_secret_malformed_hex_and_avoids_cache_pollution() {
        assert_eq!(
            WebhookVerifier::try_new(vec![0u8; 31]).unwrap_err(),
            ProtocolError::WebhookWeakSecret
        );
        assert_eq!(
            WebhookVerifier::try_new(Vec::new()).unwrap_err(),
            ProtocolError::WebhookWeakSecret
        );

        let verifier = WebhookVerifier::try_with_config(vec![0xCDu8; 32], 300, 2).unwrap();
        let ts = 1_760_000_000i64;
        let body = b"{}";

        // صيغ توقيع مشوّهة أو غير سداسية عشرية تُرفض بـ WebhookMalformedSignature
        for bad_hex in [
            "",
            "deadbeef",
            &"g".repeat(64),
            &format!("{}00", "a".repeat(64)),
        ] {
            assert_eq!(
                verifier.verify(ts, ts, "evt_bad", body, bad_hex),
                Err(ProtocolError::WebhookMalformedSignature),
                "expected malformed signature rejection for {bad_hex:?}"
            );
        }
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 0);

        // توقيعات خاطئة (بصيغة hex صالحة) لا تلوّث الكاش ولا تُخلي nonces صالحة
        let valid_sig_1 = verifier.sign(ts, "evt_1", body).unwrap();
        assert_eq!(verifier.verify(ts, ts, "evt_1", body, &valid_sig_1), Ok(()));
        let wrong_hex = "0".repeat(64);
        for i in 0..5 {
            assert_eq!(
                verifier.verify(ts, ts, &format!("forged_{i}"), body, &wrong_hex),
                Err(ProtocolError::WebhookInvalidSignature)
            );
        }
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
        assert_eq!(
            verifier.verify(ts + 1, ts, "evt_1", body, &valid_sig_1),
            Err(ProtocolError::WebhookReplayedNonce)
        );

        // الإخلاء المحدود FIFO عند تجاوز السعة (max_nonces = 2)
        let valid_sig_2 = verifier.sign(ts, "evt_2", body).unwrap();
        let valid_sig_3 = verifier.sign(ts, "evt_3", body).unwrap();
        assert_eq!(verifier.verify(ts, ts, "evt_2", body, &valid_sig_2), Ok(()));
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 2);
        assert_eq!(verifier.verify(ts, ts, "evt_3", body, &valid_sig_3), Ok(()));
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 2);
        // evt_2 و evt_3 لا يزالان محميين بينما أُخلي evt_1 الأقدم
        assert_eq!(
            verifier.verify(ts + 2, ts, "evt_2", body, &valid_sig_2),
            Err(ProtocolError::WebhookReplayedNonce)
        );
        assert_eq!(
            verifier.verify(ts + 2, ts, "evt_3", body, &valid_sig_3),
            Err(ProtocolError::WebhookReplayedNonce)
        );
        assert_eq!(
            verifier.verify(ts + 2, ts, "evt_1", body, &valid_sig_1),
            Ok(())
        );
    }

    #[test]
    fn reservation_guard_and_webhook_verifier_share_arc_keys_between_table_and_fifo_queue() {
        let guard = IdempotentReservationGuard::with_max_keys(100, 4);
        assert_eq!(
            guard.reserve("res-key-1", 25),
            Ok(ReservationOutcome::Reserved { remaining: 75 })
        );
        {
            let state = guard.state.lock().unwrap();
            let (map_key, _) = state
                .seen_keys
                .get_key_value("res-key-1")
                .expect("reservation key must exist");
            let queue_key = state.key_order.front().expect("queue key must exist");
            assert!(Arc::ptr_eq(map_key, queue_key));
            assert_eq!(Arc::strong_count(map_key), 2);
        }

        let verifier = WebhookVerifier::try_with_config(vec![0xEFu8; 32], 300, 4).unwrap();
        let ts = 1_760_000_000i64;
        let sig = verifier.sign(ts, "nonce-shared-1", b"payload").unwrap();
        assert_eq!(
            verifier.verify(ts, ts, "nonce-shared-1", b"payload", &sig),
            Ok(())
        );
        {
            let state = verifier.state.lock().unwrap();
            let (map_key, _) = state
                .store
                .get_key_value("nonce-shared-1")
                .expect("nonce must exist");
            let queue_key = state
                .store
                .peek_expiry_key()
                .expect("queue nonce must exist");
            assert!(Arc::ptr_eq(map_key, queue_key));
            assert_eq!(Arc::strong_count(map_key), 2);
        }
    }

    #[test]
    fn webhook_verifier_prunes_expired_nonces_via_bounded_ttl_store() {
        let verifier = WebhookVerifier::try_with_config(vec![0xABu8; 32], 60, 2).unwrap();
        let body = b"{}";
        let sig1 = verifier.sign(1_000, "n1", body).unwrap();
        let sig2 = verifier.sign(1_000, "n2", body).unwrap();
        assert_eq!(verifier.verify(1_000, 1_000, "n1", body, &sig1), Ok(()));
        assert_eq!(verifier.verify(1_000, 1_000, "n2", body, &sig2), Ok(()));
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 2);

        // After timestamp + max_skew_secs (1_060), n1 and n2 are expired and pruned on the next verify.
        let sig3 = verifier.sign(1_100, "n3", body).unwrap();
        assert_eq!(verifier.verify(1_100, 1_100, "n3", body, &sig3), Ok(()));
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
    }
}
