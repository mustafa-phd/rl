//! المرحلة 1 و5: التحقق من رأس الطلب (الطريقة، المخطط، المضيف، الترويسات غير المفهرَسة)
//! وتجميع مفتاح التخزين المؤقت القياسي بتخصيص مسبق دقيق.

use super::query::{
    InlineQueryParams, percent_encoded_query_component_len, push_percent_encoded_query_component,
};
use super::{CacheError, CacheKeyPolicy, CacheKeyRequest, ProxyTrust};
use authority_primitives::{AuthorityHost, HostHeader, ValidatedAuthority};
use std::fmt::Write as _;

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

pub(super) struct ValidatedCacheHead<'a> {
    method_upper: &'static str,
    scheme_lower: &'static str,
    default_port: u16,
    host: ValidatedAuthority<'a, HostHeader>,
}

/// المرحلة 1: التحقق من الطريقة (`GET`/`HEAD` فقط)، رفض Fat GET/HEAD، المخطط، المضيف، والترويسات غير المفهرَسة.
pub(super) fn validate_cache_request_head<'a>(
    req: &'a CacheKeyRequest<'a>,
    policy: &CacheKeyPolicy<'_>,
) -> Result<ValidatedCacheHead<'a>, CacheError> {
    let method_upper = if req.method.eq_ignore_ascii_case("GET") {
        "GET"
    } else if req.method.eq_ignore_ascii_case("HEAD") {
        "HEAD"
    } else {
        return Err(CacheError::CachePolicyViolation);
    };
    if req.body_len > 0 {
        // رفض Fat GET/HEAD
        return Err(CacheError::CachePolicyViolation);
    }

    let (scheme_lower, default_port) = if req.scheme.eq_ignore_ascii_case("https") {
        ("https", 443u16)
    } else if req.scheme.eq_ignore_ascii_case("http") {
        ("http", 80u16)
    } else {
        return Err(CacheError::CachePolicyViolation);
    };
    let Ok(host) = ValidatedAuthority::<HostHeader>::parse(req.canonical_host) else {
        return Err(CacheError::CachePolicyViolation);
    };

    match policy.proxy_trust {
        ProxyTrust::Untrusted => {
            for &(hdr, _) in req.headers {
                if UNKEYED_POISON_HEADERS
                    .iter()
                    .any(|unkeyed| hdr.eq_ignore_ascii_case(unkeyed))
                {
                    return Err(CacheError::CachePolicyViolation);
                }
            }
        }
        ProxyTrust::TrustedReverseProxy => {}
    }

    Ok(ValidatedCacheHead {
        method_upper,
        scheme_lower,
        default_port,
        host,
    })
}

/// المرحلة 5: تطبيع المضيف والمنفذ وتجميع مفتاح التخزين المؤقت القياسي بتخصيص مسبق دقيق.
pub(super) fn format_canonical_cache_key(
    head: &ValidatedCacheHead<'_>,
    canonical_path_str: &str,
    canonical_params: &InlineQueryParams<'_>,
) -> String {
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
    let canonical_port = head
        .host
        .explicit_port()
        .filter(|&port| port != head.default_port);
    let host_capacity = match head.host.host() {
        AuthorityHost::DnsName(name) => name.len(),
        // Canonical dotted-quad IPv4 literal ("255.255.255.255") fits within 15 bytes
        AuthorityHost::Ipv4(_) => 15,
        // RFC 5952 bracketed IPv6 literal fits within 47 bytes (including IPv4-mapped form)
        AuthorityHost::Ipv6(_) => 47,
    };
    let port_capacity = canonical_port.map_or(0, |port| {
        1 + if port >= 10_000 {
            5
        } else if port >= 1_000 {
            4
        } else if port >= 100 {
            3
        } else if port >= 10 {
            2
        } else {
            1
        }
    });
    let total_len = head.method_upper.len()
        + 1
        + head.scheme_lower.len()
        + 3
        + host_capacity
        + port_capacity
        + canonical_path_str.len()
        + query_len;

    let mut out = String::with_capacity(total_len);
    out.push_str(head.method_upper);
    out.push(' ');
    out.push_str(head.scheme_lower);
    out.push_str("://");
    match head.host.host() {
        AuthorityHost::DnsName(name) => {
            for ch in name.chars() {
                out.push(ch.to_ascii_lowercase());
            }
        }
        AuthorityHost::Ipv4(addr) => {
            let _ = write!(out, "{addr}");
        }
        AuthorityHost::Ipv6(addr) => {
            let _ = write!(out, "[{addr}]");
        }
    }
    if let Some(port) = canonical_port {
        let _ = write!(out, ":{port}");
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

    out
}
