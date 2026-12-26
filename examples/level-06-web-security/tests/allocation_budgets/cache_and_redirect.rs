use std::time::Instant;

use level_06_web_security::protocol::{
    CacheError, CacheKeyPolicy, CacheKeyRequest, CacheVisibility, RedirectError,
    canonicalize_cache_key, validate_cache_response_headers, validate_safe_redirect,
    validate_safe_redirect_with_ports,
};
use rl_alloc_counter::{AllocDelta, assert_exact_allocs, assert_max_allocs, assert_zero_allocs};

use super::ALLOC;

pub(crate) fn assert_cache_response_headers_zero_allocs() {
    let influencing = ["Accept-Encoding", "Accept-Language", "Origin"];

    let auth_res = assert_zero_allocs(
        &ALLOC,
        "validate_cache_response_headers (authenticated)",
        || {
            validate_cache_response_headers(
                CacheVisibility::Authenticated,
                Some("Private, No-Store, Must-Revalidate"),
                Some("Accept-Encoding, Origin"),
                &influencing,
            )
        },
    );
    assert_eq!(auth_res, Ok(()));

    let wild_res = assert_zero_allocs(&ALLOC, "validate_cache_response_headers (Vary: *)", || {
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, max-age=300"),
            Some("*"),
            &influencing,
        )
    });
    assert_eq!(wild_res, Ok(()));

    let explicit_res = assert_zero_allocs(
        &ALLOC,
        "validate_cache_response_headers (explicit Vary)",
        || {
            validate_cache_response_headers(
                CacheVisibility::Public,
                Some("public, s-maxage=60"),
                Some("accept-encoding, ACCEPT-LANGUAGE, origin"),
                &influencing,
            )
        },
    );
    assert_eq!(explicit_res, Ok(()));
}

pub(crate) fn assert_safe_redirect_unencoded_zero_allocs() {
    let allowed = ["app.example.com"];

    let rel_res = assert_zero_allocs(
        &ALLOC,
        "validate_safe_redirect (unencoded relative path)",
        || validate_safe_redirect("/settings/team", &allowed),
    );
    assert_eq!(rel_res, Ok("/settings/team"));

    let abs_res = assert_zero_allocs(
        &ALLOC,
        "validate_safe_redirect (unencoded https URL)",
        || validate_safe_redirect("https://app.example.com/profile", &allowed),
    );
    assert_eq!(abs_res, Ok("https://app.example.com/profile"));

    let ipv6_allowed = ["[2001:db8::1]"];
    let ipv6_res = assert_zero_allocs(
        &ALLOC,
        "validate_safe_redirect (canonical IPv6 match)",
        || validate_safe_redirect("https://[2001:db8::01]/profile", &ipv6_allowed),
    );
    assert_eq!(ipv6_res, Ok("https://[2001:db8::01]/profile"));

    // 1-layer and 4-layer percent-encoded relative and HTTPS targets must perform zero allocations.
    for encoded_ok in [
        "/settings/hello%20world",
        "/settings/%25252561/profile",
        "https://app.example.com/profile?q=hello%20world",
        "https://app.example.com/docs/%25252561",
    ] {
        let res = assert_zero_allocs(
            &ALLOC,
            "validate_safe_redirect_with_ports (encoded target)",
            || validate_safe_redirect_with_ports(encoded_ok, &allowed, &[443]),
        );
        assert_eq!(res, Ok(encoded_ok));
    }

    // Malicious 1-layer, 4-layer, and 5-layer over-encoded targets must reject with zero allocations.
    for encoded_bad in [
        "/%5cevil.com",
        "/%2525255cevil.com",
        "/%2525252fevil.com",
        "/settings/%2525252561",
        "https://app.example.com/docs/%2525255csub",
        "https://app.example.com/docs/%2525252561",
    ] {
        let res = assert_zero_allocs(
            &ALLOC,
            "validate_safe_redirect_with_ports (rejected target)",
            || validate_safe_redirect_with_ports(encoded_bad, &allowed, &[443]),
        );
        assert_eq!(res, Err(RedirectError::UnsafeRedirect));
    }
}

fn base_cache_key_request() -> CacheKeyRequest<'static> {
    CacheKeyRequest {
        method: "get",
        scheme: "HTTPS",
        canonical_host: "API.Example.COM",
        path: "/catalog/items/rust-book",
        query: None,
        body_len: 0,
        headers: &[("Accept", "application/json")],
    }
}

fn assert_canonicalize_cache_key_basic_and_encoded(policy: &CacheKeyPolicy<'_>) {
    let req_no_query = base_cache_key_request();
    let one_alloc = AllocDelta {
        allocs: 1,
        reallocs: 0,
    };

    let key_no_q = assert_exact_allocs(
        &ALLOC,
        "canonicalize_cache_key without query",
        one_alloc,
        || canonicalize_cache_key(&req_no_query, policy),
    );
    assert_eq!(
        key_no_q.expect("valid cache key"),
        "GET https://api.example.com/catalog/items/rust-book"
    );

    let req_two_params = CacheKeyRequest {
        query: Some("page=2&utm_source=ignored&lang=en"),
        ..req_no_query
    };
    let key_two = assert_exact_allocs(
        &ALLOC,
        "canonicalize_cache_key with 2 unencoded params",
        one_alloc,
        || canonicalize_cache_key(&req_two_params, policy),
    );
    assert_eq!(
        key_two.expect("valid cache key with 2 params"),
        "GET https://api.example.com/catalog/items/rust-book?lang=en&page=2"
    );

    let req_eight_params = CacheKeyRequest {
        query: Some("page=2&f=6&e=5&utm_campaign=drop&d=4&c=3&b=2&a=1&lang=en"),
        ..req_no_query
    };
    let key_eight = assert_exact_allocs(
        &ALLOC,
        "canonicalize_cache_key with 8 unencoded params",
        one_alloc,
        || canonicalize_cache_key(&req_eight_params, policy),
    );
    assert_eq!(
        key_eight.expect("valid cache key with 8 params"),
        "GET https://api.example.com/catalog/items/rust-book?a=1&b=2&c=3&d=4&e=5&f=6&lang=en&page=2"
    );

    // Multi-segment percent-encoded path without %2F: single in-place decode buffer + output String, 0 reallocs.
    let req_encoded_no_slash = CacheKeyRequest {
        path: "/items/%61%62/%63%64/%65%66",
        ..req_no_query
    };
    let key_enc = assert_max_allocs(
        &ALLOC,
        "fused percent-encoded path without %2F",
        AllocDelta {
            allocs: 2,
            reallocs: 0,
        },
        || canonicalize_cache_key(&req_encoded_no_slash, policy),
    );
    assert_eq!(
        key_enc.expect("valid percent-encoded cache key"),
        "GET https://api.example.com/items/ab/cd/ef"
    );

    // Path containing %2F preserves %2F in canonical key and still blocks cache deception under private prefixes.
    let req_encoded_slash = CacheKeyRequest {
        path: "/files/a%2Fb/%63%64",
        ..req_no_query
    };
    let key_slash =
        canonicalize_cache_key(&req_encoded_slash, policy).expect("valid cache key preserving %2F");
    assert_eq!(key_slash, "GET https://api.example.com/files/a%2Fb/cd");

    let req_cache_deception = CacheKeyRequest {
        path: "/account/x%2Fy.css",
        ..req_no_query
    };
    assert_eq!(
        canonicalize_cache_key(&req_cache_deception, policy),
        Err(CacheError::CachePolicyViolation)
    );

    // Malformed percent-encoding, double-encoding, and traversal must be rejected.
    for bad_path in ["/items/%ZZ", "/items/%252f", "/account/%2e%2e/admin"] {
        let req_bad = CacheKeyRequest {
            path: bad_path,
            ..req_no_query
        };
        assert_eq!(
            canonicalize_cache_key(&req_bad, policy),
            Err(CacheError::CachePolicyViolation),
            "expected CachePolicyViolation for malformed/unsafe path {bad_path}"
        );
    }
}

fn assert_canonicalize_cache_key_dos_and_spilled(policy: &CacheKeyPolicy<'_>) {
    let req_no_query = base_cache_key_request();
    let one_alloc = AllocDelta {
        allocs: 1,
        reallocs: 0,
    };

    // Negative DoS test: flood of repeated allowed query params must reject eagerly with zero heap allocations.
    let hpp_flood_query = "lang=en&".repeat(1_000);
    let req_hpp_flood = CacheKeyRequest {
        query: Some(&hpp_flood_query),
        ..req_no_query
    };
    let flood_res =
        assert_zero_allocs(&ALLOC, "canonicalize_cache_key HPP flood rejection", || {
            canonicalize_cache_key(&req_hpp_flood, policy)
        });
    assert_eq!(flood_res, Err(CacheError::CachePolicyViolation));

    // Adversarial percent-encoded HPP flood (1,024 pairs within 16 KiB) must reject eagerly with zero allocations.
    let encoded_hpp_flood = "%61=%31&".repeat(1_024);
    assert!(encoded_hpp_flood.len() <= 16 * 1024);
    let req_encoded_hpp = CacheKeyRequest {
        query: Some(&encoded_hpp_flood),
        ..req_no_query
    };
    let enc_hpp_res = assert_zero_allocs(
        &ALLOC,
        "canonicalize_cache_key percent-encoded HPP flood",
        || canonicalize_cache_key(&req_encoded_hpp, policy),
    );
    assert_eq!(enc_hpp_res, Err(CacheError::CachePolicyViolation));

    // Adversarial 1,024 disallowed percent-encoded query pairs within 16 KiB:
    // 0 per-pair allocations, at most 1 allocation for the final output String.
    let disallowed_1024 = (0..1_024)
        .map(|i| format!("%75{i:03}=%61%62"))
        .collect::<Vec<_>>()
        .join("&");
    assert!(disallowed_1024.len() <= 16 * 1024);
    let req_disallowed_1024 = CacheKeyRequest {
        query: Some(&disallowed_1024),
        ..req_no_query
    };
    let disallowed_res = assert_exact_allocs(
        &ALLOC,
        "canonicalize_cache_key with 1,024 disallowed percent-encoded pairs",
        one_alloc,
        || canonicalize_cache_key(&req_disallowed_1024, policy),
    );
    assert_eq!(
        disallowed_res.expect("valid cache key after dropping 1024 disallowed encoded pairs"),
        "GET https://api.example.com/catalog/items/rust-book"
    );

    // Allowed percent-encoded pairs fit in inline arena with only 1 output String allocation.
    let req_allowed_encoded = CacheKeyRequest {
        query: Some("%70%61%67%65=%32&%6c%61%6e%67=%65%6e&%75%74%6d=%64%72%6f%70"),
        ..req_no_query
    };
    let allowed_enc_res = assert_exact_allocs(
        &ALLOC,
        "canonicalize_cache_key with inline percent-encoded allowed pairs",
        one_alloc,
        || canonicalize_cache_key(&req_allowed_encoded, policy),
    );
    assert_eq!(
        allowed_enc_res.expect("valid cache key with percent-encoded allowed params"),
        "GET https://api.example.com/catalog/items/rust-book?lang=en&page=2"
    );

    // Spilled query-param sub-quadratic O(n log n) scaling & duplicate rejection check.
    let build_spilled_case = |n: usize| -> (Vec<String>, String) {
        let keys: Vec<String> = (0..n).map(|i| format!("k{i:04}")).collect();
        let query = (0..n)
            .rev()
            .map(|i| format!("k{i:04}=v{i}"))
            .collect::<Vec<_>>()
            .join("&");
        (keys, query)
    };
    let (keys_small, query_small) = build_spilled_case(128);
    let (keys_large, query_large) = build_spilled_case(1_024);
    let refs_small: Vec<&str> = keys_small.iter().map(String::as_str).collect();
    let refs_large: Vec<&str> = keys_large.iter().map(String::as_str).collect();
    let policy_small = CacheKeyPolicy::untrusted_edge(&refs_small, &[]);
    let policy_large = CacheKeyPolicy::untrusted_edge(&refs_large, &[]);
    let req_small = CacheKeyRequest {
        query: Some(&query_small),
        ..req_no_query
    };
    let req_large = CacheKeyRequest {
        query: Some(&query_large),
        ..req_no_query
    };

    // Duplicate key in spilled heap path must still be rejected by sort_and_reject_duplicates.
    let dup_spilled_query = format!("{query_small}&k0000=dup");
    let req_dup_spilled = CacheKeyRequest {
        query: Some(&dup_spilled_query),
        ..req_no_query
    };
    assert_eq!(
        canonicalize_cache_key(&req_dup_spilled, &policy_small),
        Err(CacheError::CachePolicyViolation)
    );

    // Compare 8x input growth (128 -> 1024): O(n^2) would grow ~64x; O(n log n) grows ~10-16x.
    let iters_small = 40;
    let iters_large = 10;
    let t0 = Instant::now();
    for _ in 0..iters_small {
        let key = canonicalize_cache_key(&req_small, &policy_small).expect("spilled small key");
        std::hint::black_box(key);
    }
    let small_ns_per_call = t0.elapsed().as_nanos() / iters_small as u128;

    let t1 = Instant::now();
    for _ in 0..iters_large {
        let key = canonicalize_cache_key(&req_large, &policy_large).expect("spilled large key");
        std::hint::black_box(key);
    }
    let large_ns_per_call = t1.elapsed().as_nanos() / iters_large as u128;

    // Guard against O(n^2) regression (64x for 8x N) with generous CI headroom (< 35x).
    assert!(
        large_ns_per_call <= small_ns_per_call.max(1) * 35,
        "canonicalize_cache_key spilled scaling regressed toward O(n^2): n=128 took {small_ns_per_call}ns, n=1024 took {large_ns_per_call}ns"
    );
}

pub(crate) fn assert_canonicalize_cache_key_budget() {
    let policy = CacheKeyPolicy::untrusted_edge(
        &["a", "b", "c", "d", "e", "f", "lang", "page"],
        &["/Account", "/Admin/", "/Billing"],
    );
    assert_canonicalize_cache_key_basic_and_encoded(&policy);
    assert_canonicalize_cache_key_dos_and_spilled(&policy);
}
