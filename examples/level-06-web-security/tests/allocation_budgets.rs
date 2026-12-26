use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::str::FromStr;

use ed25519_dalek::{Signer, SigningKey};
use level_06_web_security::access::{
    Actor, AuthIssuer as AccessAuthIssuer, Role, sanitize_csv_cell,
};
use level_06_web_security::auth::{AccountPresence, CanonicalEmail, LoginRateLimiter};
use level_06_web_security::csrf::{
    AllowedOriginSet, CorsCredentialsMode, CsrfOutboundNonce, CsrfTokenManager, SecurityHeaders,
    validate_cors_policy_with_mode, validate_origin_or_referer, verify_fetch_metadata_or_origin,
};
use level_06_web_security::injection::{
    ImageFormat, InjectionError, OrderByClause, SortColumn, SortDirection, escape_html,
    validate_image_upload,
};
use level_06_web_security::modern_auth::{
    AssertionInput, FLAG_UP, FLAG_UV, OAuthMixUpError, OAuthMixUpGuard, PasskeySyncState,
    RememberMeStore, StoredPasskey, UserVerificationRequirement, WebAuthnVerifier,
    build_authenticator_data, compute_rp_id_hash,
};
use level_06_web_security::protocol::{
    ActorContext, ActorRole, AuthIssuer as GraphQlAuthIssuer, CacheError, CacheKeyPolicy,
    CacheKeyRequest, CacheVisibility, ChunkedBodyIter, ChunkedDecodeLimits, FieldAuthzPolicy,
    FieldAuthzRule, FieldSuggestionPolicy, GraphQlGuardError, GraphQlGuardPolicy, Http1Framing,
    IdempotentReservationGuard, RedirectError, ReservationOutcome, SmugglingError, SsrfError,
    WebhookError, WebhookVerifier, canonicalize_cache_key, check_graphql_budget,
    detect_cyclic_fragments, looks_like_legacy_numeric_ipv4, parse_http1_framing,
    require_field_scope, sanitize_graphql_error, validate_cache_response_headers,
    validate_chunked_body, validate_chunked_body_with_limits, validate_fragment_graph,
    validate_graphql_document, validate_graphql_document_with_variables,
    validate_h2_downgrade_headers, validate_pinned_webhook_target, validate_safe_redirect,
    validate_safe_redirect_with_ports,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};
use sha2::{Digest, Sha256};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

fn assert_cache_response_headers_zero_allocs() {
    let influencing = ["Accept-Encoding", "Accept-Language", "Origin"];

    let (auth_res, auth_delta) = measure_allocs(|| {
        validate_cache_response_headers(
            CacheVisibility::Authenticated,
            Some("Private, No-Store, Must-Revalidate"),
            Some("Accept-Encoding, Origin"),
            &influencing,
        )
    });
    assert_eq!(auth_res, Ok(()));
    assert_eq!(
        auth_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "validate_cache_response_headers (authenticated) allocated: {auth_delta:?}"
    );

    let (wild_res, wild_delta) = measure_allocs(|| {
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, max-age=300"),
            Some("*"),
            &influencing,
        )
    });
    assert_eq!(wild_res, Ok(()));
    assert_eq!(
        wild_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "validate_cache_response_headers (Vary: *) allocated: {wild_delta:?}"
    );

    let (explicit_res, explicit_delta) = measure_allocs(|| {
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, s-maxage=60"),
            Some("accept-encoding, ACCEPT-LANGUAGE, origin"),
            &influencing,
        )
    });
    assert_eq!(explicit_res, Ok(()));
    assert_eq!(
        explicit_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "validate_cache_response_headers (explicit Vary) allocated: {explicit_delta:?}"
    );
}

fn assert_safe_redirect_unencoded_zero_allocs() {
    let allowed = ["app.example.com"];

    let (rel_res, rel_delta) =
        measure_allocs(|| validate_safe_redirect("/settings/team", &allowed));
    assert_eq!(rel_res, Ok("/settings/team"));
    assert_eq!(
        rel_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "validate_safe_redirect allocated on unencoded relative path: {rel_delta:?}"
    );

    let (abs_res, abs_delta) =
        measure_allocs(|| validate_safe_redirect("https://app.example.com/profile", &allowed));
    assert_eq!(abs_res, Ok("https://app.example.com/profile"));
    assert_eq!(
        abs_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "validate_safe_redirect allocated on unencoded https URL: {abs_delta:?}"
    );

    let ipv6_allowed = ["[2001:db8::1]"];
    let (ipv6_res, ipv6_delta) =
        measure_allocs(|| validate_safe_redirect("https://[2001:db8::01]/profile", &ipv6_allowed));
    assert_eq!(ipv6_res, Ok("https://[2001:db8::01]/profile"));
    assert_eq!(
        ipv6_delta,
        AllocDelta::ZERO,
        "validate_safe_redirect allocated on canonical IPv6 match: {ipv6_delta:?}"
    );

    // 1-layer and 4-layer percent-encoded relative and HTTPS targets must perform zero allocations.
    for encoded_ok in [
        "/settings/hello%20world",
        "/settings/%25252561/profile",
        "https://app.example.com/profile?q=hello%20world",
        "https://app.example.com/docs/%25252561",
    ] {
        let (res, delta) =
            measure_allocs(|| validate_safe_redirect_with_ports(encoded_ok, &allowed, &[443]));
        assert_eq!(res, Ok(encoded_ok));
        assert_eq!(
            delta,
            AllocDelta::ZERO,
            "validate_safe_redirect_with_ports allocated on encoded target {encoded_ok:?}: {delta:?}"
        );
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
        let (res, delta) =
            measure_allocs(|| validate_safe_redirect_with_ports(encoded_bad, &allowed, &[443]));
        assert_eq!(res, Err(RedirectError::UnsafeRedirect));
        assert_eq!(
            delta,
            AllocDelta::ZERO,
            "validate_safe_redirect_with_ports allocated on rejected target {encoded_bad:?}: {delta:?}"
        );
    }
}

fn assert_canonicalize_cache_key_budget() {
    let policy = CacheKeyPolicy::untrusted_edge(
        &["a", "b", "c", "d", "e", "f", "lang", "page"],
        &["/Account", "/Admin/", "/Billing"],
    );

    let req_no_query = CacheKeyRequest {
        method: "get",
        scheme: "HTTPS",
        canonical_host: "API.Example.COM",
        path: "/catalog/items/rust-book",
        query: None,
        body_len: 0,
        headers: &[("Accept", "application/json")],
    };
    let (key_no_q, delta_no_q) = measure_allocs(|| canonicalize_cache_key(&req_no_query, &policy));
    assert_eq!(
        key_no_q.expect("valid cache key"),
        "GET https://api.example.com/catalog/items/rust-book"
    );
    assert_eq!(
        delta_no_q,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "canonicalize_cache_key without query should allocate only the output String: {delta_no_q:?}"
    );

    let req_two_params = CacheKeyRequest {
        query: Some("page=2&utm_source=ignored&lang=en"),
        ..req_no_query
    };
    let (key_two, delta_two) = measure_allocs(|| canonicalize_cache_key(&req_two_params, &policy));
    assert_eq!(
        key_two.expect("valid cache key with 2 params"),
        "GET https://api.example.com/catalog/items/rust-book?lang=en&page=2"
    );

    let req_eight_params = CacheKeyRequest {
        query: Some("page=2&f=6&e=5&utm_campaign=drop&d=4&c=3&b=2&a=1&lang=en"),
        ..req_no_query
    };
    let (key_eight, delta_eight) =
        measure_allocs(|| canonicalize_cache_key(&req_eight_params, &policy));
    assert_eq!(
        key_eight.expect("valid cache key with 8 params"),
        "GET https://api.example.com/catalog/items/rust-book?a=1&b=2&c=3&d=4&e=5&f=6&lang=en&page=2"
    );

    assert_eq!(
        delta_two,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "canonicalize_cache_key with 2 unencoded params should allocate only the output String: {delta_two:?}"
    );
    assert_eq!(
        delta_eight,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "canonicalize_cache_key with 8 unencoded params should allocate only the output String: {delta_eight:?}"
    );

    // Multi-segment percent-encoded path without %2F: single in-place decode buffer + output String, 0 reallocs.
    let req_encoded_no_slash = CacheKeyRequest {
        path: "/items/%61%62/%63%64/%65%66",
        ..req_no_query
    };
    let (key_enc, delta_enc) =
        measure_allocs(|| canonicalize_cache_key(&req_encoded_no_slash, &policy));
    assert_eq!(
        key_enc.expect("valid percent-encoded cache key"),
        "GET https://api.example.com/items/ab/cd/ef"
    );
    assert!(
        delta_enc.allocs <= 2 && delta_enc.reallocs == 0,
        "fused percent-encoded path without %2F must use <=2 allocations and 0 reallocs: {delta_enc:?}"
    );

    // Path containing %2F preserves %2F in canonical key and still blocks cache deception under private prefixes.
    let req_encoded_slash = CacheKeyRequest {
        path: "/files/a%2Fb/%63%64",
        ..req_no_query
    };
    let key_slash = canonicalize_cache_key(&req_encoded_slash, &policy)
        .expect("valid cache key preserving %2F");
    assert_eq!(key_slash, "GET https://api.example.com/files/a%2Fb/cd");

    let req_cache_deception = CacheKeyRequest {
        path: "/account/x%2Fy.css",
        ..req_no_query
    };
    assert_eq!(
        canonicalize_cache_key(&req_cache_deception, &policy),
        Err(CacheError::CachePolicyViolation)
    );

    // Malformed percent-encoding, double-encoding, and traversal must be rejected.
    for bad_path in ["/items/%ZZ", "/items/%252f", "/account/%2e%2e/admin"] {
        let req_bad = CacheKeyRequest {
            path: bad_path,
            ..req_no_query
        };
        assert_eq!(
            canonicalize_cache_key(&req_bad, &policy),
            Err(CacheError::CachePolicyViolation),
            "expected CachePolicyViolation for malformed/unsafe path {bad_path}"
        );
    }

    // Negative DoS test: flood of repeated allowed query params must reject eagerly with zero heap allocations.
    let hpp_flood_query = "lang=en&".repeat(1_000);
    let req_hpp_flood = CacheKeyRequest {
        query: Some(&hpp_flood_query),
        ..req_no_query
    };
    let (flood_res, flood_delta) =
        measure_allocs(|| canonicalize_cache_key(&req_hpp_flood, &policy));
    assert_eq!(flood_res, Err(CacheError::CachePolicyViolation));
    assert_eq!(
        flood_delta,
        AllocDelta::ZERO,
        "canonicalize_cache_key HPP flood rejection must perform zero heap allocations: {flood_delta:?}"
    );

    // Adversarial percent-encoded HPP flood (1,024 pairs within 16 KiB) must reject eagerly with zero allocations.
    let encoded_hpp_flood = "%61=%31&".repeat(1_024);
    assert!(encoded_hpp_flood.len() <= 16 * 1024);
    let req_encoded_hpp = CacheKeyRequest {
        query: Some(&encoded_hpp_flood),
        ..req_no_query
    };
    let (enc_hpp_res, enc_hpp_delta) =
        measure_allocs(|| canonicalize_cache_key(&req_encoded_hpp, &policy));
    assert_eq!(enc_hpp_res, Err(CacheError::CachePolicyViolation));
    assert_eq!(
        enc_hpp_delta,
        AllocDelta::ZERO,
        "canonicalize_cache_key percent-encoded HPP flood must perform zero allocations: {enc_hpp_delta:?}"
    );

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
    let (disallowed_res, disallowed_delta) =
        measure_allocs(|| canonicalize_cache_key(&req_disallowed_1024, &policy));
    assert_eq!(
        disallowed_res.expect("valid cache key after dropping 1024 disallowed encoded pairs"),
        "GET https://api.example.com/catalog/items/rust-book"
    );
    assert_eq!(
        disallowed_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "canonicalize_cache_key with 1,024 disallowed percent-encoded pairs must allocate only the output String: {disallowed_delta:?}"
    );

    // Allowed percent-encoded pairs fit in inline arena with only 1 output String allocation.
    let req_allowed_encoded = CacheKeyRequest {
        query: Some("%70%61%67%65=%32&%6c%61%6e%67=%65%6e&%75%74%6d=%64%72%6f%70"),
        ..req_no_query
    };
    let (allowed_enc_res, allowed_enc_delta) =
        measure_allocs(|| canonicalize_cache_key(&req_allowed_encoded, &policy));
    assert_eq!(
        allowed_enc_res.expect("valid cache key with percent-encoded allowed params"),
        "GET https://api.example.com/catalog/items/rust-book?lang=en&page=2"
    );
    assert_eq!(
        allowed_enc_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "canonicalize_cache_key with inline percent-encoded allowed pairs must allocate only the output String: {allowed_enc_delta:?}"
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
    let t0 = std::time::Instant::now();
    for _ in 0..iters_small {
        let key = canonicalize_cache_key(&req_small, &policy_small).expect("spilled small key");
        std::hint::black_box(key);
    }
    let small_ns_per_call = t0.elapsed().as_nanos() / iters_small as u128;

    let t1 = std::time::Instant::now();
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

fn assert_graphql_zero_per_identifier_allocs() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(8)
        .unwrap()
        .try_with_max_aliases(32)
        .unwrap()
        .try_with_max_cost(512)
        .unwrap()
        .try_with_max_batch_size(10)
        .unwrap();

    let small_query = "query GetUser { user { id name } }";
    let large_query = "\
        query GetWorkspaceOverview { \
            user { \
                id name email avatar bio locale timezone role status \
                a1: id a2: name a3: email a4: avatar a5: bio a6: locale \
                a7: timezone a8: role a9: status a10: id a11: name a12: email \
                profile { headline company website github twitter location } \
                settings { theme density language notifications digest alerts } \
            } \
        }";

    let (small_rep, small_delta) =
        measure_allocs(|| validate_graphql_document(small_query, &policy));
    assert!(small_rep.is_ok());

    let (large_rep, large_delta) =
        measure_allocs(|| validate_graphql_document(large_query, &policy));
    assert!(large_rep.is_ok());

    assert_eq!(
        small_delta,
        AllocDelta::ZERO,
        "simple query should validate with zero heap allocations via stack-backed buffers: {small_delta:?}"
    );
    assert_eq!(
        large_delta,
        AllocDelta::ZERO,
        "adding 40+ identifiers and aliases within inline token budget must perform zero heap allocations: small={small_delta:?}, large={large_delta:?}"
    );

    let frag_small = "\
        query ListItems($limit: Int = 5) { \
            items(first: $limit) { ...ItemFields } \
        } \
        fragment ItemFields on Item { id title }";
    let frag_large = "\
        query ListItems($limit: Int = 5) { \
            items(first: $limit) { ...ItemFields } \
        } \
        fragment ItemFields on Item { \
            id title sku price currency stock category brand weight width height depth \
            f1: id f2: title f3: sku f4: price f5: currency f6: stock \
        }";
    let runtime_vars: HashMap<String, usize> = HashMap::from([("limit".to_string(), 4)]);

    let (frag_small_rep, frag_small_delta) = measure_allocs(|| {
        validate_graphql_document_with_variables(frag_small, &runtime_vars, &policy)
    });
    assert!(frag_small_rep.is_ok());

    let (frag_large_rep, frag_large_delta) = measure_allocs(|| {
        validate_graphql_document_with_variables(frag_large, &runtime_vars, &policy)
    });
    assert!(frag_large_rep.is_ok());

    assert_eq!(
        frag_small_delta,
        AllocDelta::ZERO,
        "single-pass fragment & variable validation must perform zero heap allocations: {frag_small_delta:?}"
    );
    assert_eq!(
        frag_large_delta,
        AllocDelta::ZERO,
        "fragment & variable validation must not allocate per identifier: small={frag_small_delta:?}, large={frag_large_delta:?}"
    );

    // check_graphql_budget must scan identifiers and reject introspection with zero heap allocations
    let (budget_ok, budget_ok_delta) =
        measure_allocs(|| check_graphql_budget(large_query, &policy));
    assert!(budget_ok.is_ok());
    assert_eq!(
        budget_ok_delta,
        AllocDelta::ZERO,
        "check_graphql_budget on valid query must perform zero heap allocations: {budget_ok_delta:?}"
    );

    let (budget_introspect, budget_introspect_delta) =
        measure_allocs(|| check_graphql_budget("query { __schema { types { name } } }", &policy));
    assert_eq!(
        budget_introspect,
        Err(GraphQlGuardError::IntrospectionDisabled)
    );
    assert_eq!(
        budget_introspect_delta,
        AllocDelta::ZERO,
        "check_graphql_budget introspection rejection must perform zero heap allocations: {budget_introspect_delta:?}"
    );

    // DoS-resistant zero-alloc error paths on validate_graphql_document:
    let strict_policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(4)
        .unwrap()
        .try_with_max_aliases(3)
        .unwrap()
        .try_with_max_cost(20)
        .unwrap()
        .try_with_max_batch_size(5)
        .unwrap()
        .try_with_max_fragment_expansions(64)
        .unwrap();

    // 1) Deep nesting rejection -> 0 heap allocations
    let (deep_res, deep_delta) = measure_allocs(|| {
        validate_graphql_document("query { a { b { c { d { e } } } } }", &strict_policy)
    });
    assert_eq!(
        deep_res,
        Err(GraphQlGuardError::DepthExceeded { depth: 5, max: 4 })
    );
    assert_eq!(
        deep_delta,
        AllocDelta::ZERO,
        "deep nesting rejection must perform zero heap allocations: {deep_delta:?}"
    );

    // 2) Alias abuse rejection -> 0 heap allocations
    let (alias_res, alias_delta) = measure_allocs(|| {
        validate_graphql_document("query { a1: id a2: id a3: id a4: id }", &strict_policy)
    });
    assert_eq!(
        alias_res,
        Err(GraphQlGuardError::AliasLimitExceeded { aliases: 4, max: 3 })
    );
    assert_eq!(
        alias_delta,
        AllocDelta::ZERO,
        "alias abuse rejection must perform zero heap allocations: {alias_delta:?}"
    );

    // 3) Cost/complexity abuse rejection -> 0 heap allocations
    let (cost_res, cost_delta) = measure_allocs(|| {
        validate_graphql_document(
            "query { orders(first: 25) { id total status } }",
            &strict_policy,
        )
    });
    assert_eq!(
        cost_res,
        Err(GraphQlGuardError::CostExceeded { cost: 76, max: 20 })
    );
    assert_eq!(
        cost_delta,
        AllocDelta::ZERO,
        "complexity/cost abuse rejection must perform zero heap allocations: {cost_delta:?}"
    );

    // 4) Cyclic fragment document rejection (referenced & unreferenced) -> 0 heap allocations
    let cyclic_doc =
        "query { user { ...A } } fragment A on User { id ...B } fragment B on User { name ...A }";
    let (cyclic_res, cyclic_delta) =
        measure_allocs(|| validate_graphql_document(cyclic_doc, &strict_policy));
    assert!(matches!(
        cyclic_res,
        Err(GraphQlGuardError::CyclicFragment(_))
    ));
    assert_eq!(
        cyclic_delta,
        AllocDelta::ZERO,
        "cyclic fragment document rejection must perform zero heap allocations: {cyclic_delta:?}"
    );

    let unref_cyclic_doc =
        "query { viewer { id } } fragment X on User { ...Y } fragment Y on User { ...X }";
    let (unref_res, unref_delta) =
        measure_allocs(|| validate_graphql_document(unref_cyclic_doc, &strict_policy));
    assert!(matches!(
        unref_res,
        Err(GraphQlGuardError::CyclicFragment(_))
    ));
    assert_eq!(
        unref_delta,
        AllocDelta::ZERO,
        "unreferenced cyclic fragment rejection must perform zero heap allocations: {unref_delta:?}"
    );

    // 5) Pre-budget caps (bytes, tokens, parens, operations, fragments) reject with 0 heap allocations
    let cap_policy = GraphQlGuardPolicy::production()
        .try_with_max_query_bytes(64)
        .unwrap()
        .try_with_max_tokens(10)
        .unwrap()
        .try_with_max_paren_depth(3)
        .unwrap()
        .try_with_max_operations(2)
        .unwrap()
        .try_with_max_fragments(2)
        .unwrap();
    let (bytes_res, bytes_delta) = measure_allocs(|| {
        validate_graphql_document(
            "query VeryLongOperationName { viewer { id name email bio locale timezone } }",
            &cap_policy,
        )
    });
    assert!(matches!(
        bytes_res,
        Err(GraphQlGuardError::QueryTooLarge { .. })
    ));
    assert_eq!(bytes_delta, AllocDelta::ZERO);

    let (tok_res, tok_delta) =
        measure_allocs(|| validate_graphql_document("query { a b c d e f g h i j }", &cap_policy));
    assert!(matches!(
        tok_res,
        Err(GraphQlGuardError::TokenLimitExceeded { .. })
    ));
    assert_eq!(tok_delta, AllocDelta::ZERO);

    let (paren_res, paren_delta) =
        measure_allocs(|| validate_graphql_document("query { a((((1)))) }", &cap_policy));
    assert!(matches!(
        paren_res,
        Err(GraphQlGuardError::ParenDepthExceeded { .. })
    ));
    assert_eq!(paren_delta, AllocDelta::ZERO);

    // 6) Flat arenas + borrowed &str variable map: typical query with variable multipliers & multiple spreads -> 0 allocs
    let borrowed_vars: HashMap<&str, usize> = HashMap::from([("n", 3), ("m", 2)]);
    let flat_arena_query = "\
        query Multi($n: Int = 2, $m: Int = 2) { \
            items(first: $n) { ...F1 ...F2 ...F3 } \
        } \
        fragment F1 on Item { id tags(limit: $m) } \
        fragment F2 on Item { title } \
        fragment F3 on Item { price }";
    let (flat_res, flat_delta) = measure_allocs(|| {
        validate_graphql_document_with_variables(flat_arena_query, &borrowed_vars, &policy)
    });
    assert!(flat_res.is_ok());
    assert_eq!(
        flat_delta,
        AllocDelta::ZERO,
        "flat arena validation with variable multipliers, multiple spreads, and borrowed &str vars must perform zero heap allocations: {flat_delta:?}"
    );

    // 7) Standalone fragment graph cycle & diamond-bomb rejection -> 0 heap allocations
    let cyclic_graph: HashMap<&str, &[&str]> =
        HashMap::from([("FragA", &["FragB"][..]), ("FragB", &["FragA"][..])]);
    let (graph_cyc_res, graph_cyc_delta) =
        measure_allocs(|| detect_cyclic_fragments(&cyclic_graph));
    assert!(matches!(
        graph_cyc_res,
        Err(GraphQlGuardError::CyclicFragment(_))
    ));
    assert_eq!(
        graph_cyc_delta,
        AllocDelta::ZERO,
        "detect_cyclic_fragments on small cyclic graph must perform zero heap allocations: {graph_cyc_delta:?}"
    );

    let diamond_names: Vec<String> = (0..=15).map(|i| format!("D{i}")).collect();
    let mut diamond_graph: HashMap<&str, Vec<&str>> = HashMap::with_capacity(16);
    for level in 0..15 {
        let next = diamond_names[level + 1].as_str();
        diamond_graph.insert(diamond_names[level].as_str(), vec![next, next]);
    }
    diamond_graph.insert(diamond_names[15].as_str(), vec![]);
    let (diamond_res, diamond_delta) =
        measure_allocs(|| validate_fragment_graph(&diamond_graph, 1_000));
    assert!(matches!(
        diamond_res,
        Err(GraphQlGuardError::FragmentExpansionExceeded {
            expanded,
            max: 1_000
        }) if expanded > 1_000
    ));
    assert_eq!(
        diamond_delta,
        AllocDelta::ZERO,
        "validate_fragment_graph diamond-bomb rejection must perform zero heap allocations: {diamond_delta:?}"
    );

    // 6) Field-scope authorization denial -> 0 heap allocations (InlineLabel instead of String)
    let mut gql_issuer = GraphQlAuthIssuer::try_new().unwrap();
    gql_issuer
        .register_session("tok-member-no-pii", "user-42", ActorRole::Member)
        .unwrap();
    let member = ActorContext::authenticate("tok-member-no-pii", &gql_issuer).unwrap();
    let mut authz = FieldAuthzPolicy::new();
    authz.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));

    let (authz_res, authz_delta) =
        measure_allocs(|| authz.authorize_field("User", "ssn", &member, Some("user-42")));
    assert_eq!(
        authz_res,
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(
        authz_delta,
        AllocDelta::ZERO,
        "FieldAuthzPolicy::authorize_field scope denial must perform zero heap allocations: {authz_delta:?}"
    );

    let (scope_res, scope_delta) =
        measure_allocs(|| require_field_scope("User.ssn", "pii:read", &member));
    assert_eq!(
        scope_res,
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(
        scope_delta,
        AllocDelta::ZERO,
        "require_field_scope denial must perform zero heap allocations: {scope_delta:?}"
    );
}

fn assert_webhook_verifier_zero_key_allocs() {
    let verifier = WebhookVerifier::try_with_config(vec![0xABu8; 32], 300, 64).unwrap();
    let base_ts = 1_760_000_000i64;
    let payload = br#"{"event":"invoice.paid"}"#;

    // Warm up HashMap and BinaryHeap tables with 16 nonces, then advance clock past expiry.
    for i in 0..16u64 {
        let nonce = format!("warmup-nonce-{i}");
        let sig = verifier.sign(base_ts, &nonce, payload).unwrap();
        verifier
            .verify(base_ts, base_ts, &nonce, payload, &sig)
            .unwrap();
    }

    let steady_ts = base_ts + 1_000;
    let steady_sig = verifier
        .sign(steady_ts, "steady-nonce-zero-alloc", payload)
        .unwrap();

    let (insert_res, insert_delta) = measure_allocs(|| {
        verifier.verify(
            steady_ts,
            steady_ts,
            "steady-nonce-zero-alloc",
            payload,
            &steady_sig,
        )
    });
    assert_eq!(insert_res, Ok(()));
    assert_eq!(
        insert_delta,
        AllocDelta::ZERO,
        "WebhookVerifier::verify insert must perform zero heap key allocations: {insert_delta:?}"
    );

    let (replay_res, lookup_delta) = measure_allocs(|| {
        verifier.verify(
            steady_ts,
            steady_ts,
            "steady-nonce-zero-alloc",
            payload,
            &steady_sig,
        )
    });
    assert_eq!(replay_res, Err(WebhookError::ReplayedNonce));
    assert_eq!(
        lookup_delta,
        AllocDelta::ZERO,
        "WebhookVerifier::verify replay lookup must perform zero heap key allocations: {lookup_delta:?}"
    );
}

fn assert_reservation_guard_zero_key_allocs() {
    let guard = IdempotentReservationGuard::try_with_max_keys(10_000, 16).unwrap();
    for i in 0..16u64 {
        let key = format!("warmup-res-{i}");
        assert!(guard.reserve(&key, 1).is_ok());
    }

    // At full capacity (EvictSoonest), inserting a fresh key evicts oldest without growing tables.
    let (insert_res, insert_delta) = measure_allocs(|| guard.reserve("steady-res-zero-alloc", 5));
    assert_eq!(
        insert_res,
        Ok(ReservationOutcome::Reserved { remaining: 9_979 })
    );
    assert_eq!(
        insert_delta,
        AllocDelta::ZERO,
        "IdempotentReservationGuard::reserve insert must perform zero heap key allocations: {insert_delta:?}"
    );

    let (replay_res, lookup_delta) = measure_allocs(|| guard.reserve("steady-res-zero-alloc", 5));
    assert_eq!(
        replay_res,
        Ok(ReservationOutcome::Replayed { remaining: 9_979 })
    );
    assert_eq!(
        lookup_delta,
        AllocDelta::ZERO,
        "IdempotentReservationGuard::reserve replay lookup must perform zero heap key allocations: {lookup_delta:?}"
    );
}

fn assert_login_rate_limiter_zero_key_allocs() {
    let mut limiter =
        LoginRateLimiter::try_with_ip_and_account_limits(3, 60, 120, 64, 5, 60, 120, 64).unwrap();
    for i in 0..16u64 {
        let ip = format!("198.51.100.{i}");
        let acct = format!("warmup-{i}@example.com");
        limiter
            .record_login_failure(&ip, &acct, AccountPresence::Existing, 1_000)
            .unwrap();
    }
    limiter.prune_expired(2_000);

    let (insert_res, insert_delta) = measure_allocs(|| {
        limiter.record_login_failure(
            "203.0.113.77",
            "steady@example.com",
            AccountPresence::Existing,
            2_000,
        )
    });
    assert_eq!(insert_res, Ok(()));
    assert_eq!(
        insert_delta,
        AllocDelta::ZERO,
        "LoginRateLimiter::record_login_failure insert must perform zero heap key allocations: {insert_delta:?}"
    );

    let (lookup_res, lookup_delta) = measure_allocs(|| {
        limiter.check_login_allowed(
            "203.0.113.77",
            "steady@example.com",
            AccountPresence::Existing,
            2_001,
        )
    });
    assert_eq!(lookup_res, Ok(()));
    assert_eq!(
        lookup_delta,
        AllocDelta::ZERO,
        "LoginRateLimiter::check_login_allowed lookup must perform zero heap key allocations: {lookup_delta:?}"
    );
}

fn assert_sanitize_graphql_error_zero_allocs() {
    let leaked = r#"Cannot query field "salry" on type "User". Did you mean "salary"?"#;
    let clean = r#"Variable "$id" of required type "ID!" was not provided."#;

    // 1) Allowed path (FieldSuggestionPolicy::Allow)
    let (allowed_out, allowed_delta) =
        measure_allocs(|| sanitize_graphql_error(leaked, FieldSuggestionPolicy::Allow));
    assert_eq!(allowed_out, leaked);
    assert_eq!(
        allowed_delta,
        AllocDelta::ZERO,
        "sanitize_graphql_error (allowed) must perform zero heap allocations: {allowed_delta:?}"
    );

    // 2) Unchanged path (no "Did you mean" suffix)
    let (unchanged_out, unchanged_delta) =
        measure_allocs(|| sanitize_graphql_error(clean, FieldSuggestionPolicy::Redact));
    assert_eq!(unchanged_out, clean);
    assert_eq!(
        unchanged_delta,
        AllocDelta::ZERO,
        "sanitize_graphql_error (unchanged) must perform zero heap allocations: {unchanged_delta:?}"
    );

    // 3) Redacted path ("Did you mean ..." stripped)
    let (redacted_out, redacted_delta) =
        measure_allocs(|| sanitize_graphql_error(leaked, FieldSuggestionPolicy::Redact));
    assert_eq!(
        redacted_out,
        r#"Cannot query field "salry" on type "User"."#
    );
    assert_eq!(
        redacted_delta,
        AllocDelta::ZERO,
        "sanitize_graphql_error (redacted) must perform zero heap allocations: {redacted_delta:?}"
    );
}

fn assert_csrf_and_security_headers_allocation_budgets() {
    let allowed =
        AllowedOriginSet::try_new(&["https://app.example.com", "https://admin.example.com:8443"])
            .unwrap();

    let (orig_res, orig_delta) = measure_allocs(|| {
        validate_origin_or_referer(Some("https://app.example.com"), None, &allowed)
    });
    assert_eq!(orig_res, Ok(()));
    assert_eq!(
        orig_delta,
        AllocDelta::ZERO,
        "validate_origin_or_referer (Origin) must perform zero heap allocations: {orig_delta:?}"
    );

    let (ref_res, ref_delta) = measure_allocs(|| {
        validate_origin_or_referer(
            None,
            Some("https://admin.example.com:8443/settings?tab=security#top"),
            &allowed,
        )
    });
    assert_eq!(ref_res, Ok(()));
    assert_eq!(
        ref_delta,
        AllocDelta::ZERO,
        "validate_origin_or_referer (Referer) must perform zero heap allocations: {ref_delta:?}"
    );

    let (fetch_res, fetch_delta) = measure_allocs(|| {
        verify_fetch_metadata_or_origin(
            "POST",
            Some("none"),
            None,
            Some("https://app.example.com"),
            None,
            &allowed,
        )
    });
    assert_eq!(fetch_res, Ok(()));
    assert_eq!(
        fetch_delta,
        AllocDelta::ZERO,
        "verify_fetch_metadata_or_origin must perform zero heap allocations: {fetch_delta:?}"
    );

    let (cors_res, cors_delta) = measure_allocs(|| {
        validate_cors_policy_with_mode(
            "https://app.example.com",
            CorsCredentialsMode::AllowCredentials,
        )
    });
    assert_eq!(cors_res, Ok(()));
    assert_eq!(
        cors_delta,
        AllocDelta::ZERO,
        "validate_cors_policy_with_mode must perform zero heap allocations: {cors_delta:?}"
    );

    const CONST_HEADERS: SecurityHeaders = SecurityHeaders::strict_default();
    let (headers, headers_delta) = measure_allocs(SecurityHeaders::strict_default);
    assert_eq!(headers, CONST_HEADERS);
    assert_eq!(headers.as_slice().len(), 4);
    assert_eq!(
        headers_delta,
        AllocDelta::ZERO,
        "SecurityHeaders::strict_default must perform zero heap allocations: {headers_delta:?}"
    );

    let mgr = CsrfTokenManager::try_new(b"csrf-hmac-master-secret-32-bytes".to_vec()).unwrap();
    let nonce = CsrfOutboundNonce::generate().unwrap();
    let (token, issue_delta) =
        measure_allocs(|| mgr.issue_token_with_nonce("sess-alloc-budget", nonce));
    let token = token.expect("CSRF token issuance should succeed");
    assert_eq!(token.as_str().len(), 97);
    assert_eq!(
        issue_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0
        },
        "CsrfTokenManager::issue_token_with_nonce must perform at most 1 heap allocation: {issue_delta:?}"
    );
}

fn assert_oauth_mixup_verify_callback_zero_allocs() {
    let mut guard = OAuthMixUpGuard::try_with_capacity(16).unwrap();
    guard
        .start_flow_at(
            "state-zero-alloc",
            "sess-zero-alloc",
            "https://idp.example.com",
            1_000,
            600,
        )
        .unwrap();

    let (res, delta) = measure_allocs(|| {
        guard.verify_callback_at(
            "state-zero-alloc",
            "sess-zero-alloc",
            Some("https://idp.example.com"),
            1_005,
        )
    });
    assert_eq!(res.as_deref(), Ok("https://idp.example.com"));
    assert_eq!(
        delta,
        AllocDelta::ZERO,
        "OAuthMixUpGuard::verify_callback_at must perform zero heap allocations on success: {delta:?}"
    );

    // Mismatched `iss` rejection (pure verifier & stateful callback) must perform zero heap allocations.
    let (pure_err, pure_err_delta) = measure_allocs(|| {
        OAuthMixUpGuard::verify_issuer(
            "https://idp.example.com",
            Some("https://idp-evil.example.com"),
        )
    });
    assert_eq!(
        pure_err,
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp.example.com".into(),
            received: "https://idp-evil.example.com".into(),
        })
    );
    assert_eq!(
        pure_err_delta,
        AllocDelta::ZERO,
        "OAuthMixUpGuard::verify_issuer mismatch must perform zero heap allocations: {pure_err_delta:?}"
    );

    guard
        .start_flow_at(
            "state-mismatch-zero-alloc",
            "sess-zero-alloc",
            "https://idp.example.com",
            1_000,
            600,
        )
        .unwrap();
    let (cb_err, cb_err_delta) = measure_allocs(|| {
        guard.verify_callback_at(
            "state-mismatch-zero-alloc",
            "sess-zero-alloc",
            Some("https://idp-evil.example.com"),
            1_005,
        )
    });
    assert_eq!(
        cb_err,
        Err(OAuthMixUpError::IssuerMismatch {
            expected: "https://idp.example.com".into(),
            received: "https://idp-evil.example.com".into(),
        })
    );
    assert_eq!(
        cb_err_delta,
        AllocDelta::ZERO,
        "OAuthMixUpGuard::verify_callback_at issuer mismatch must perform zero heap allocations: {cb_err_delta:?}"
    );
}

fn assert_ssrf_host_checks_zero_allocs() {
    for (host, expected) in [
        ("2130706433", true),
        ("0x7f000001", true),
        ("0X7F.0.0.1", true),
        ("0177.0.0.1", true),
        ("127.1", true),
        ("2130706433.", true),
        ("hooks.example.com", false),
        ("1.2.3.4.5", false),
        ("", false),
    ] {
        let (matched, delta) = measure_allocs(|| looks_like_legacy_numeric_ipv4(host));
        assert_eq!(
            matched, expected,
            "unexpected numeric-IP result for {host:?}"
        );
        assert_eq!(
            delta,
            AllocDelta::ZERO,
            "looks_like_legacy_numeric_ipv4({host:?}) must perform zero heap allocations: {delta:?}"
        );
    }

    let public_pin_80 = SocketAddr::from_str("93.184.216.34:80").unwrap();
    let public_pin_443 = SocketAddr::from_str("93.184.216.34:443").unwrap();
    for blocked_url in [
        "http://LOCALHOST./admin",
        "http://api.LocalHost./admin",
        "http://localhost/admin",
        "http://2130706433/admin",
        "http://0x7f000001/admin",
        "http://0177.0.0.1/admin",
        "http://127.1/admin",
        "http://127.0.0.1/admin",
        "http://[::1]/admin",
    ] {
        let (res, delta) =
            measure_allocs(|| validate_pinned_webhook_target(blocked_url, public_pin_80));
        assert_eq!(
            res,
            Err(SsrfError::BlockedIp),
            "expected {blocked_url:?} to be blocked"
        );
        assert_eq!(
            delta,
            AllocDelta::ZERO,
            "validate_pinned_webhook_target({blocked_url:?}) rejection must perform zero heap allocations: {delta:?}"
        );
    }

    let (mismatch_res, mismatch_delta) =
        measure_allocs(|| validate_pinned_webhook_target("https://1.1.1.1/hook", public_pin_443));
    assert_eq!(mismatch_res, Err(SsrfError::PinnedIpMismatch));
    assert_eq!(
        mismatch_delta,
        AllocDelta::ZERO,
        "validate_pinned_webhook_target pinned IP mismatch must perform zero heap allocations: {mismatch_delta:?}"
    );
}

fn assert_remember_me_store_zero_alloc_hot_paths() {
    let mut store = RememberMeStore::try_with_capacity(64).unwrap();
    for i in 0..16u64 {
        let sel = format!("bg-sel-{i}");
        store
            .issue_at(100 + i, &sel, "val-bg", 1_000, 3_600)
            .unwrap();
    }
    store.issue_at(42, "u42-a", "val-a", 1_000, 3_600).unwrap();
    store.issue_at(42, "u42-b", "val-b", 1_000, 3_600).unwrap();

    let (count, count_delta) = measure_allocs(|| store.active_sessions_for_user(42));
    assert_eq!(count, 2);
    assert_eq!(
        count_delta,
        AllocDelta::ZERO,
        "RememberMeStore::active_sessions_for_user must perform zero heap allocations: {count_delta:?}"
    );

    let (count_at, count_at_delta) =
        measure_allocs(|| store.active_sessions_for_user_at(42, 1_500));
    assert_eq!(count_at, 2);
    assert_eq!(
        count_at_delta,
        AllocDelta::ZERO,
        "RememberMeStore::active_sessions_for_user_at must perform zero heap allocations: {count_at_delta:?}"
    );

    let ((), revoke_delta) = measure_allocs(|| store.revoke_all_for_user(42));
    assert_eq!(
        revoke_delta,
        AllocDelta::ZERO,
        "RememberMeStore::revoke_all_for_user must perform zero heap allocations: {revoke_delta:?}"
    );
    assert_eq!(store.active_sessions_for_user(42), 0);
    assert_eq!(store.len(), 16);

    let ((), absent_revoke_delta) = measure_allocs(|| store.revoke_all_for_user(42));
    assert_eq!(
        absent_revoke_delta,
        AllocDelta::ZERO,
        "RememberMeStore::revoke_all_for_user (absent user) must perform zero heap allocations: {absent_revoke_delta:?}"
    );

    let (pruned, prune_delta) = measure_allocs(|| store.prune_expired(5_000));
    assert_eq!(pruned, 16);
    assert_eq!(
        prune_delta,
        AllocDelta::ZERO,
        "RememberMeStore::prune_expired (HashSet user index removal) must perform zero heap allocations: {prune_delta:?}"
    );
    assert!(store.is_empty());
}

fn assert_injection_and_csv_zero_allocs() {
    const CONST_ORDER: &str = OrderByClause {
        column: SortColumn::CreatedAt,
        direction: SortDirection::Desc,
    }
    .to_sql();
    assert_eq!(CONST_ORDER, "ORDER BY created_at DESC");

    let (parsed_order, order_delta) = measure_allocs(|| {
        let clause = OrderByClause::parse("invoice_total", "asc").unwrap();
        clause.to_sql()
    });
    assert_eq!(parsed_order, "ORDER BY invoice_total ASC");
    assert_eq!(
        order_delta,
        AllocDelta::ZERO,
        "OrderByClause::parse + const fn to_sql must perform zero heap allocations: {order_delta:?}"
    );

    let clean_html = "Hello, Rust 2024 security readers! 12345";
    let (html_out, html_delta) = measure_allocs(|| escape_html(clean_html));
    assert!(matches!(html_out, Cow::Borrowed(s) if s == clean_html));
    assert_eq!(
        html_delta,
        AllocDelta::ZERO,
        "escape_html on clean input must perform zero heap allocations: {html_delta:?}"
    );

    let clean_csv = "regular_cell_value_42";
    let (csv_out, csv_delta) = measure_allocs(|| sanitize_csv_cell(clean_csv));
    assert!(matches!(csv_out, Cow::Borrowed(s) if s == clean_csv));
    assert_eq!(
        csv_delta,
        AllocDelta::ZERO,
        "sanitize_csv_cell on clean input must perform zero heap allocations: {csv_delta:?}"
    );

    let minimal_png = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // PNG magic
        0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', // IHDR length=13
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
        0x08, 0x02, 0x00, 0x00, 0x00, // 8-bit RGB
        0x90, 0x77, 0x53, 0xDE, // IHDR CRC
        0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', // IEND length=0
        0xAE, 0x42, 0x60, 0x82, // IEND CRC
    ];
    let (png_res, png_delta) = measure_allocs(|| validate_image_upload(&minimal_png, 1024));
    assert_eq!(png_res, Ok(ImageFormat::Png));
    assert_eq!(
        png_delta,
        AllocDelta::ZERO,
        "validate_image_upload single-pass scanner must perform zero heap allocations: {png_delta:?}"
    );

    let (non_img_res, non_img_delta) =
        measure_allocs(|| validate_image_upload(b"<svg onload=alert(1)></svg>", 1024));
    assert_eq!(non_img_res, Err(InjectionError::UnsupportedImageFormat));
    assert_eq!(
        non_img_delta,
        AllocDelta::ZERO,
        "validate_image_upload header-first rejection must perform zero heap allocations: {non_img_delta:?}"
    );
}

fn assert_canonical_email_single_allocation_budget() {
    let (email, delta) =
        measure_allocs(|| CanonicalEmail::parse("  Alice.Admin+ops@Sub-1.Company.COM  "));
    let email = email.expect("valid email must parse");
    assert_eq!(email.as_str(), "alice.admin+ops@sub-1.company.com");
    assert!(
        delta.allocs <= 1 && delta.reallocs == 0,
        "CanonicalEmail::parse must perform at most 1 heap allocation with 0 reallocs: {delta:?}"
    );

    let (bad, bad_delta) = measure_allocs(|| CanonicalEmail::parse("alice@-invalid.example.com"));
    assert!(bad.is_err());
    assert_eq!(
        bad_delta,
        AllocDelta::ZERO,
        "CanonicalEmail::parse rejection must perform zero heap allocations: {bad_delta:?}"
    );
}

fn assert_auth_issuers_verify_zero_allocs() {
    let mut access_issuer = AccessAuthIssuer::try_new().unwrap();
    access_issuer
        .register_session("tok-access-hot", 10, 42, Role::Member)
        .unwrap();
    let (actor, access_delta) =
        measure_allocs(|| Actor::authenticate("tok-access-hot", &access_issuer));
    assert_eq!(actor.unwrap().user_id(), 42);
    assert_eq!(
        access_delta,
        AllocDelta::ZERO,
        "access::AuthIssuer verification must perform zero heap allocations: {access_delta:?}"
    );

    let mut gql_issuer = GraphQlAuthIssuer::try_new().unwrap();
    gql_issuer
        .register_session("tok-gql-hot", "user-hot", ActorRole::Admin)
        .unwrap();
    let (actor_ctx, gql_delta) =
        measure_allocs(|| ActorContext::authenticate("tok-gql-hot", &gql_issuer));
    assert_eq!(actor_ctx.unwrap().actor_id(), Some("user-hot"));
    assert_eq!(
        gql_delta,
        AllocDelta::ZERO,
        "graphql AuthIssuer verification must perform zero heap allocations: {gql_delta:?}"
    );
}

fn assert_webauthn_verify_assertion_zero_allocs() {
    let rp_hash = compute_rp_id_hash("auth.example.com");
    let mut verifier = WebAuthnVerifier::try_new("https://auth.example.com", rp_hash).unwrap();
    let signer = SigningKey::from_bytes(&[0x44u8; 32]);
    let passkey = StoredPasskey::try_new(
        42,
        signer.verifying_key().to_bytes(),
        10,
        PasskeySyncState::DeviceBound,
    )
    .unwrap();
    verifier
        .register_credential("cred-zero-alloc", passkey)
        .unwrap();
    verifier
        .issue_challenge_at(
            "ch-zero-alloc-1",
            42,
            UserVerificationRequirement::Required,
            1_000,
            300,
        )
        .unwrap();

    let auth_data = build_authenticator_data(&rp_hash, FLAG_UP | FLAG_UV, 11);
    let client_data_json =
        br#"{"type":"webauthn.get","challenge":"ch-zero-alloc-1","origin":"https://auth.example.com"}"#;
    let client_data_hash: [u8; 32] = Sha256::digest(client_data_json).into();
    let mut signed_msg = [0u8; 69];
    signed_msg[..37].copy_from_slice(&auth_data);
    signed_msg[37..].copy_from_slice(&client_data_hash);
    let sig = signer.sign(&signed_msg).to_bytes();

    let input = AssertionInput {
        claimed_user_id: 42,
        credential_id: "cred-zero-alloc",
        origin: "https://auth.example.com",
        rp_id_hash: rp_hash,
        challenge: "ch-zero-alloc-1",
        flags: FLAG_UP | FLAG_UV,
        sign_count: 11,
        authenticator_data: &auth_data,
        client_data_json,
        signature: &sig,
    };

    let (res, delta) = measure_allocs(|| verifier.verify_assertion_at(&input, 1_005));
    assert_eq!(res, Ok(()));
    assert_eq!(verifier.stored_sign_count("cred-zero-alloc"), Some(11));
    assert_eq!(
        delta,
        AllocDelta::ZERO,
        "WebAuthnVerifier::verify_assertion_at on standard unescaped assertion must perform zero heap allocations: {delta:?}"
    );
}

fn assert_h2_downgrade_zero_allocs() {
    // 1. validate_h2_downgrade_headers: zero allocations on valid and rejected requests
    let valid_h2 = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "API.Example.com:443"),
        (":path", "/v1/orders?limit=10"),
        ("host", "api.example.com:443"),
        ("content-length", "12"),
    ];
    let (h2_ok, h2_ok_delta) = measure_allocs(|| validate_h2_downgrade_headers(&valid_h2, 12));
    assert_eq!(h2_ok, Ok(()));
    assert_eq!(
        h2_ok_delta,
        AllocDelta::ZERO,
        "validate_h2_downgrade_headers (valid) must perform zero allocations: {h2_ok_delta:?}"
    );

    let rejected_h2_cases: &[(&[(&str, &str)], usize)] = &[
        (
            &[
                (":method", "GET"),
                (":scheme", "ftp"),
                (":authority", "api.example.com"),
                (":path", "/file"),
            ],
            0,
        ),
        (
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "/orders#frag"),
            ],
            0,
        ),
        (
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
                ("content-length", "0"),
            ],
            0,
        ),
    ];
    for &(headers, body_len) in rejected_h2_cases {
        let (res, delta) = measure_allocs(|| validate_h2_downgrade_headers(headers, body_len));
        assert_eq!(res, Err(SmugglingError::HttpSmugglingRejected));
        assert_eq!(
            delta,
            AllocDelta::ZERO,
            "validate_h2_downgrade_headers (rejected) must perform zero allocations: {delta:?}"
        );
    }
}

fn assert_chunked_body_budgets() {
    // 2. ChunkedBodyIter: zero allocations on valid multi-chunk and malformed/limit-exceeded inputs
    let valid_chunked = b"5\r\nhello\r\n1\r\n \r\n5\r\nworld\r\n0\r\n\r\n";
    let (iter_total, iter_delta) = measure_allocs(|| {
        let mut total = 0usize;
        for chunk in ChunkedBodyIter::new(valid_chunked, ChunkedDecodeLimits::default()) {
            total += chunk.unwrap().len();
        }
        total
    });
    assert_eq!(iter_total, 11);
    assert_eq!(
        iter_delta,
        AllocDelta::ZERO,
        "ChunkedBodyIter (valid multi-chunk) must perform zero allocations: {iter_delta:?}"
    );

    let tight_limits = ChunkedDecodeLimits::try_new(8, 2, 5).unwrap();
    for bad_chunked in [
        b"5;ext=1\r\nhello\r\n0\r\n\r\n".as_slice(),
        b"0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n".as_slice(),
        b"6\r\n123456\r\n0\r\n\r\n".as_slice(),
        b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n".as_slice(),
    ] {
        let (saw_err, bad_delta) = measure_allocs(|| {
            let mut failed = false;
            for item in ChunkedBodyIter::new(bad_chunked, tight_limits) {
                if item == Err(SmugglingError::MalformedChunkedBody) {
                    failed = true;
                    break;
                }
            }
            failed
        });
        assert!(saw_err);
        assert_eq!(
            bad_delta,
            AllocDelta::ZERO,
            "ChunkedBodyIter (malformed/limit-exceeded) must perform zero allocations: {bad_delta:?}"
        );
    }

    // 3. validate_chunked_body / validate_chunked_body_with_limits: bounded single allocation, zero reallocs
    let (decoded, decoded_delta) = measure_allocs(|| validate_chunked_body(valid_chunked));
    assert_eq!(decoded, Ok(b"hello world".to_vec()));
    assert!(
        decoded_delta.allocs <= 1 && decoded_delta.reallocs == 0,
        "validate_chunked_body must pre-allocate in <=1 allocation with 0 reallocs: {decoded_delta:?}"
    );

    let multi_chunk_limits = ChunkedDecodeLimits::try_new(64, 8, 16).unwrap();
    let (decoded_limits, decoded_limits_delta) =
        measure_allocs(|| validate_chunked_body_with_limits(valid_chunked, multi_chunk_limits));
    assert_eq!(decoded_limits, Ok(b"hello world".to_vec()));
    assert!(
        decoded_limits_delta.allocs <= 1 && decoded_limits_delta.reallocs == 0,
        "validate_chunked_body_with_limits (valid multi-chunk) must use <=1 allocation with 0 reallocs: {decoded_limits_delta:?}"
    );

    let (empty_res, empty_delta) = measure_allocs(|| validate_chunked_body(b"0\r\n\r\n"));
    assert_eq!(empty_res, Ok(Vec::new()));
    assert_eq!(
        empty_delta,
        AllocDelta::ZERO,
        "validate_chunked_body on empty 0\\r\\n\\r\\n body must perform zero allocations: {empty_delta:?}"
    );

    let (rejected_res, rejected_delta) = measure_allocs(|| {
        validate_chunked_body_with_limits(b"6\r\n123456\r\n0\r\n\r\n", tight_limits)
    });
    assert_eq!(rejected_res, Err(SmugglingError::MalformedChunkedBody));
    assert_eq!(
        rejected_delta,
        AllocDelta::ZERO,
        "validate_chunked_body_with_limits rejected on first chunk must perform zero allocations: {rejected_delta:?}"
    );

    let mut valid_first_chunk_malformed_tail = b"1\r\na\r\n".to_vec();
    valid_first_chunk_malformed_tail.extend_from_slice(&[b'Z'; 4096]);
    for bad_after_first_chunk in [
        b"1\r\na\r\nZZZ\r\n".as_slice(),
        b"1\r\na\r\n0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n".as_slice(),
        valid_first_chunk_malformed_tail.as_slice(),
    ] {
        let (late_err, late_delta) = measure_allocs(|| {
            validate_chunked_body_with_limits(bad_after_first_chunk, ChunkedDecodeLimits::default())
        });
        assert_eq!(late_err, Err(SmugglingError::MalformedChunkedBody));
        assert_eq!(
            late_delta,
            AllocDelta::ZERO,
            "validate_chunked_body_with_limits rejected after valid first chunk must perform zero allocations: {late_delta:?}"
        );
    }

    // 4. Constant-bound rejection of 4 MiB CRLF-less bodies with zero allocations.
    let crlf_less_4mib = vec![b'a'; 4 * 1024 * 1024];
    let (crlf_less_res, crlf_less_delta) = measure_allocs(|| {
        let mut iter = ChunkedBodyIter::new(&crlf_less_4mib, ChunkedDecodeLimits::default());
        iter.next()
    });
    assert_eq!(
        crlf_less_res,
        Some(Err(SmugglingError::MalformedChunkedBody))
    );
    assert_eq!(
        crlf_less_delta,
        AllocDelta::ZERO,
        "ChunkedBodyIter on 4 MiB CRLF-less body must reject with zero allocations: {crlf_less_delta:?}"
    );
}

fn assert_http1_framing_zero_allocs() {
    // 5. Single-pass parse_http1_framing: zero allocations on valid and rejected headers.
    let valid_http1 =
        "POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (h1_ok, h1_ok_delta) = measure_allocs(|| parse_http1_framing(valid_http1));
    assert_eq!(h1_ok, Ok(Http1Framing::Chunked));
    assert_eq!(
        h1_ok_delta,
        AllocDelta::ZERO,
        "parse_http1_framing (valid) must perform zero allocations: {h1_ok_delta:?}"
    );

    for bad_http1 in [
        "GET / HTTP/1.1\nHost: api.example.com\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\nGET /admin HTTP/1.1\r\n\r\n",
        "GET /\0 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        "GET /admin/\u{00e9} HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        "GET /admin#frag HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    ] {
        let (h1_err, h1_err_delta) = measure_allocs(|| parse_http1_framing(bad_http1));
        assert_eq!(h1_err, Err(SmugglingError::HttpSmugglingRejected));
        assert_eq!(
            h1_err_delta,
            AllocDelta::ZERO,
            "parse_http1_framing (rejected) must perform zero allocations: {h1_err_delta:?}"
        );
    }
}

fn assert_h2_downgrade_and_chunked_budgets() {
    assert_h2_downgrade_zero_allocs();
    assert_chunked_body_budgets();
    assert_http1_framing_zero_allocs();
}

/// Runs all protocol allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn protocol_allocation_budgets() {
    assert_cache_response_headers_zero_allocs();
    assert_safe_redirect_unencoded_zero_allocs();
    assert_canonicalize_cache_key_budget();
    assert_auth_issuers_verify_zero_allocs();
    assert_graphql_zero_per_identifier_allocs();
    assert_sanitize_graphql_error_zero_allocs();
    assert_webhook_verifier_zero_key_allocs();
    assert_reservation_guard_zero_key_allocs();
    assert_login_rate_limiter_zero_key_allocs();
    assert_canonical_email_single_allocation_budget();
    assert_csrf_and_security_headers_allocation_budgets();
    assert_oauth_mixup_verify_callback_zero_allocs();
    assert_ssrf_host_checks_zero_allocs();
    assert_remember_me_store_zero_alloc_hot_paths();
    assert_injection_and_csv_zero_allocs();
    assert_webauthn_verify_assertion_zero_allocs();
    assert_h2_downgrade_and_chunked_budgets();
}
