//! اختبارات تطبيع مفتاح التخزين المؤقت وسياسة التسميم/الخداع وحدود الاستعلام والمسار.

#![cfg(test)]
use level_06_web_security::protocol::{
    CacheError, CacheKeyPolicy, CacheKeyRequest, DEFAULT_MAX_CACHE_PATH_BYTES,
    DEFAULT_MAX_CACHE_QUERY_BYTES, DEFAULT_MAX_CACHE_QUERY_PAIRS, ProxyTrust,
    canonicalize_cache_key,
};

const INLINE_KEY_SCRATCH_CAP: usize = 256;
const INLINE_VALUE_ARENA_CAP: usize = 512;

#[test]
fn canonicalize_cache_key_validates_scheme_and_host_strictly() {
    let policy = CacheKeyPolicy::untrusted_edge(&[], &[]);
    assert_eq!(policy.proxy_trust(), ProxyTrust::Untrusted);
    assert!(policy.allowed_query_params().is_empty());
    assert!(policy.sensitive_prefixes().is_empty());
    let base = CacheKeyRequest {
        method: "GET",
        scheme: "HTTPS",
        canonical_host: "[::1]:8443",
        path: "/items",
        query: None,
        body_len: 0,
        headers: &[],
    };
    assert_eq!(
        canonicalize_cache_key(&base, &policy).unwrap(),
        "GET https://[::1]:8443/items"
    );
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                scheme: "HTTP",
                canonical_host: "Example.COM:8080",
                ..base
            },
            &policy
        )
        .unwrap(),
        "GET http://example.com:8080/items"
    );

    for bad_scheme in ["", "ftp", "javascript", "https://", "http ", "file"] {
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    scheme: bad_scheme,
                    ..base
                },
                &policy
            ),
            Err(CacheError::CachePolicyViolation),
            "invalid scheme {bad_scheme:?} must be rejected"
        );
    }

    for bad_host in [
        "",
        "example.com/evil",
        "example.com evil.com",
        "example.com\t",
        "user@example.com",
        "example.com:99999",
        "[::1",
    ] {
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    canonical_host: bad_host,
                    ..base
                },
                &policy
            ),
            Err(CacheError::CachePolicyViolation),
            "invalid host {bad_host:?} must be rejected"
        );
    }
}

#[test]
fn canonicalize_cache_key_normalizes_ipv6_and_elides_default_ports() {
    let policy = CacheKeyPolicy::untrusted_edge(&[], &[]);
    let base = CacheKeyRequest {
        method: "GET",
        scheme: "https",
        canonical_host: "example.com",
        path: "/items",
        query: None,
        body_len: 0,
        headers: &[],
    };

    // Equivalent IPv6 representations and default HTTPS port (:443) collapse to one key
    let ipv6_expanded = canonicalize_cache_key(
        &CacheKeyRequest {
            canonical_host: "[2001:0DB8:0000:0000:0000:0000:0000:0001]:443",
            ..base
        },
        &policy,
    )
    .unwrap();
    let ipv6_short = canonicalize_cache_key(
        &CacheKeyRequest {
            canonical_host: "[2001:db8::01]",
            ..base
        },
        &policy,
    )
    .unwrap();
    assert_eq!(ipv6_expanded, "GET https://[2001:db8::1]/items");
    assert_eq!(ipv6_expanded, ipv6_short);

    // Default ports (443 for https, 80 for http) are elided
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                scheme: "HTTPS",
                canonical_host: "API.Example.COM:443",
                ..base
            },
            &policy,
        )
        .unwrap(),
        "GET https://api.example.com/items"
    );
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                scheme: "HTTP",
                canonical_host: "API.Example.COM:80",
                ..base
            },
            &policy,
        )
        .unwrap(),
        "GET http://api.example.com/items"
    );

    // Non-default ports remain explicit
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                scheme: "https",
                canonical_host: "API.Example.COM:8443",
                ..base
            },
            &policy,
        )
        .unwrap(),
        "GET https://api.example.com:8443/items"
    );
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                scheme: "http",
                canonical_host: "API.Example.COM:443",
                ..base
            },
            &policy,
        )
        .unwrap(),
        "GET http://api.example.com:443/items"
    );
}

#[test]
fn canonicalize_cache_key_spills_above_inline_cap_and_rejects_hpp_duplicates() {
    let policy =
        CacheKeyPolicy::untrusted_edge(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"], &[]);
    let base = CacheKeyRequest {
        method: "GET",
        scheme: "https",
        canonical_host: "api.example.com",
        path: "/items",
        query: None,
        body_len: 0,
        headers: &[],
    };

    // 10 allowed params spill past the 8-slot inline buffer and sort deterministically.
    let spilled = canonicalize_cache_key(
        &CacheKeyRequest {
            query: Some("j=10&i=9&h=8&g=7&f=6&e=5&d=4&c=3&b=2&a=1&utm=drop"),
            ..base
        },
        &policy,
    )
    .unwrap();
    assert_eq!(
        spilled,
        "GET https://api.example.com/items?a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9&j=10"
    );

    // Inline duplicate (including percent-encoded alias `%61` == `a`) is rejected.
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some("b=2&a=1&%61=3"),
                ..base
            },
            &policy,
        ),
        Err(CacheError::CachePolicyViolation)
    );

    // Spilled duplicate (>8 params) is rejected eagerly before exceeding max_allowed.
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some("j=10&i=9&h=8&g=7&f=6&e=5&d=4&c=3&b=2&a=1&%6a=99"),
                ..base
            },
            &policy,
        ),
        Err(CacheError::CachePolicyViolation)
    );

    // Flood of repeated allowed params is rejected eagerly on the second occurrence.
    let flood_query = "a=1&".repeat(2_000);
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some(&flood_query),
                ..base
            },
            &policy,
        ),
        Err(CacheError::CachePolicyViolation)
    );
}

#[test]
fn cache_key_policy_proxy_trust_enforces_unkeyed_header_boundary() {
    let untrusted = CacheKeyPolicy::untrusted_edge(&["lang"], &["/account"]);
    let trusted = untrusted.with_proxy_trust(ProxyTrust::TrustedReverseProxy);
    assert_eq!(untrusted.proxy_trust(), ProxyTrust::Untrusted);
    assert_eq!(trusted.proxy_trust(), ProxyTrust::TrustedReverseProxy);
    assert_eq!(trusted.allowed_query_params(), &["lang"]);
    assert_eq!(trusted.sensitive_prefixes(), &["/account"]);

    let proxied_req = CacheKeyRequest {
        method: "GET",
        scheme: "https",
        canonical_host: "api.example.com",
        path: "/docs",
        query: Some("lang=ar"),
        body_len: 0,
        headers: &[("X-Forwarded-Host", "edge.internal")],
    };
    assert_eq!(
        canonicalize_cache_key(&proxied_req, &untrusted),
        Err(CacheError::CachePolicyViolation)
    );
    assert_eq!(
        canonicalize_cache_key(&proxied_req, &trusted),
        Ok("GET https://api.example.com/docs?lang=ar".to_string())
    );
}

#[test]
fn canonicalize_cache_key_enforces_pre_auth_path_query_and_pair_caps() {
    let policy = CacheKeyPolicy::untrusted_edge(&["lang"], &[]);
    let base = CacheKeyRequest {
        method: "GET",
        scheme: "https",
        canonical_host: "api.example.com",
        path: "/docs",
        query: None,
        body_len: 0,
        headers: &[],
    };

    // 1) Exact path boundary succeeds; +1 byte fails closed before percent-decoding.
    let max_path = format!("/{}", "a".repeat(DEFAULT_MAX_CACHE_PATH_BYTES - 1));
    assert_eq!(max_path.len(), DEFAULT_MAX_CACHE_PATH_BYTES);
    assert!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                path: &max_path,
                ..base
            },
            &policy,
        )
        .is_ok()
    );
    let over_path = format!("/{}", "a".repeat(DEFAULT_MAX_CACHE_PATH_BYTES));
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                path: &over_path,
                ..base
            },
            &policy,
        ),
        Err(CacheError::CachePolicyViolation)
    );

    // 2) Exact query byte boundary succeeds; +1 byte fails closed.
    let exact_query = format!("utm={}", "b".repeat(DEFAULT_MAX_CACHE_QUERY_BYTES - 4));
    assert_eq!(exact_query.len(), DEFAULT_MAX_CACHE_QUERY_BYTES);
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some(&exact_query),
                ..base
            },
            &policy,
        ),
        Ok("GET https://api.example.com/docs".to_string())
    );
    let over_query = format!("utm={}", "b".repeat(DEFAULT_MAX_CACHE_QUERY_BYTES - 3));
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some(&over_query),
                ..base
            },
            &policy,
        ),
        Err(CacheError::CachePolicyViolation)
    );

    // 3) Exact query pair boundary succeeds; +1 pair fails closed even when unallowlisted.
    let exact_pairs = vec!["u=1"; DEFAULT_MAX_CACHE_QUERY_PAIRS].join("&");
    assert!(exact_pairs.len() <= DEFAULT_MAX_CACHE_QUERY_BYTES);
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some(&exact_pairs),
                ..base
            },
            &policy,
        ),
        Ok("GET https://api.example.com/docs".to_string())
    );
    let over_pairs = vec!["u=1"; DEFAULT_MAX_CACHE_QUERY_PAIRS + 1].join("&");
    assert!(over_pairs.len() <= DEFAULT_MAX_CACHE_QUERY_BYTES);
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some(&over_pairs),
                ..base
            },
            &policy,
        ),
        Err(CacheError::CachePolicyViolation)
    );
}

#[test]
fn canonicalize_cache_key_validates_disallowed_percent_values_streamingly_and_spills_arena() {
    let policy = CacheKeyPolicy::untrusted_edge(&["lang", "q"], &[]);
    let base = CacheKeyRequest {
        method: "GET",
        scheme: "https",
        canonical_host: "api.example.com",
        path: "/search",
        query: None,
        body_len: 0,
        headers: &[],
    };

    // Valid multi-byte UTF-8 (2-byte, 3-byte Arabic, 4-byte emoji) in disallowed value is accepted & dropped.
    let utf8_disallowed = "utm=%C3%A9%D8%B9%D8%B1%D8%A8%D9%8A%F0%9F%A6%80&%6c%61%6e%67=%61%72";
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some(utf8_disallowed),
                ..base
            },
            &policy,
        ),
        Ok("GET https://api.example.com/search?lang=ar".to_string())
    );

    // Disallowed values with invalid UTF-8, double-encoding, cloaking, or control bytes are rejected.
    for bad_query in [
        "utm=%FF%FE",
        "utm=%C0%AF",
        "utm=%ED%A0%80",
        "utm=%F0%9F%A6",
        "utm=%2561",
        "utm=%3Bcallback=evil",
        "utm=%23frag",
        "utm=%00",
        "utm=%0D%0A",
        "utm=%7F",
        "utm=%2",
    ] {
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    query: Some(bad_query),
                    ..base
                },
                &policy,
            ),
            Err(CacheError::CachePolicyViolation),
            "expected CachePolicyViolation for disallowed query {bad_query}"
        );
    }

    // Allowed percent-encoded value larger than INLINE_VALUE_ARENA_CAP spills cleanly to heap_arena.
    let large_encoded_val = "%61".repeat(INLINE_VALUE_ARENA_CAP + 32);
    let expected_decoded_val = "a".repeat(INLINE_VALUE_ARENA_CAP + 32);
    let spilled_val_query = format!("q={large_encoded_val}&lang=%65%6e");
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some(&spilled_val_query),
                ..base
            },
            &policy,
        ),
        Ok(format!(
            "GET https://api.example.com/search?lang=en&q={expected_decoded_val}"
        ))
    );

    // Oversized disallowed percent-encoded key (> INLINE_KEY_SCRATCH_CAP) uses reusable heap scratch.
    let large_disallowed_key = format!("{}%61=1&lang=ar", "k".repeat(INLINE_KEY_SCRATCH_CAP));
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                query: Some(&large_disallowed_key),
                ..base
            },
            &policy,
        ),
        Ok("GET https://api.example.com/search?lang=ar".to_string())
    );
}

#[test]
fn canonicalize_cache_key_preserves_arabic_utf8_query_without_double_encoding() {
    let policy = CacheKeyPolicy::untrusted_edge(&["q", "lang"], &["/account"]);
    let base = CacheKeyRequest {
        method: "GET",
        scheme: "https",
        canonical_host: "api.example.com",
        path: "/search",
        query: None,
        body_len: 0,
        headers: &[],
    };

    // "بحث" in UTF-8 bytes is D8 A8 D8 AD D8 AB
    let raw_utf8 = canonicalize_cache_key(
        &CacheKeyRequest {
            query: Some("q=بحث&lang=ar"),
            ..base
        },
        &policy,
    )
    .expect("valid Arabic UTF-8 query must succeed");
    let pct_utf8 = canonicalize_cache_key(
        &CacheKeyRequest {
            query: Some("q=%D8%A8%D8%AD%D8%AB&lang=ar"),
            ..base
        },
        &policy,
    )
    .expect("percent-encoded Arabic UTF-8 query must succeed");

    // Must produce canonical single-encoded UTF-8 without double-encoding (%25)
    assert_eq!(
        raw_utf8,
        "GET https://api.example.com/search?lang=ar&q=%D8%A8%D8%AD%D8%AB"
    );
    assert_eq!(raw_utf8, pct_utf8);
    assert!(!raw_utf8.contains("%25"));

    // Multi-word Arabic query ("أمن الويب") with space encoded once as %20
    let phrase = canonicalize_cache_key(
        &CacheKeyRequest {
            query: Some("q=%D8%A3%D9%85%D9%86%20%D8%A7%D9%84%D9%88%D9%8A%D8%A8"),
            ..base
        },
        &policy,
    )
    .expect("percent-encoded Arabic phrase must succeed");
    assert_eq!(
        phrase,
        "GET https://api.example.com/search?q=%D8%A3%D9%85%D9%86%20%D8%A7%D9%84%D9%88%D9%8A%D8%A8"
    );
    assert!(!phrase.contains("%25"));
}
