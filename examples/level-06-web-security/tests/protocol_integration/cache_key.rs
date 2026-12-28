use super::*;

fn assert_cache_key_request_poisoning_and_deception() {
    let policy = CacheKeyPolicy::untrusted_edge(&["lang", "page"], &["/account", "/api/private"]);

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
            Err(CacheError::CachePolicyViolation)
        );
    }

    // 2) Fat GET
    let fat_get = CacheKeyRequest {
        body_len: 24,
        ..ok_req
    };
    assert_eq!(
        canonicalize_cache_key(&fat_get, &policy),
        Err(CacheError::CachePolicyViolation)
    );

    // 3) Parameter Cloaking (`;`)
    let cloaked = CacheKeyRequest {
        query: Some("utm_content=1;callback=alert(1)"),
        ..ok_req
    };
    assert_eq!(
        canonicalize_cache_key(&cloaked, &policy),
        Err(CacheError::CachePolicyViolation)
    );

    // 4) Web Cache Deception (path confusion & percent-encoded dot/extension bypasses)
    for deception_path in [
        "/account/settings/nonexistent.css",
        "/account/profile%2fstatic.js",
        "/account/settings;v=1.png",
        "/account/x%2ecss",
        "/account/%2e%2e/admin",
        "/account/%2e%2e/admin.css",
    ] {
        let deception = CacheKeyRequest {
            path: deception_path,
            query: None,
            ..ok_req
        };
        assert_eq!(
            canonicalize_cache_key(&deception, &policy),
            Err(CacheError::CachePolicyViolation),
            "expected cache deception block for {deception_path}"
        );
    }
}

fn assert_authenticated_cache_control_headers() {
    // Cache-Control & Vary response enforcement
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Authenticated,
            Some("no-store, private"),
            None,
            &[]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Authenticated,
            Some(r#"no-store, private, x-note="a\"b, c""#),
            None,
            &[]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Authenticated,
            Some("NO-STORE,\tPRIVATE, x-note=\"a\tb\""),
            None,
            &[]
        )
        .is_ok()
    );
    assert_eq!(
        validate_cache_response_headers(CacheVisibility::Authenticated, None, None, &[]),
        Err(CacheError::CachePolicyViolation)
    );
    assert_eq!(
        validate_cache_response_headers(
            CacheVisibility::Authenticated,
            Some("public, max-age=300"),
            None,
            &[]
        ),
        Err(CacheError::CachePolicyViolation)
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
            validate_cache_response_headers(
                CacheVisibility::Authenticated,
                Some(bad_auth_cc),
                None,
                &[]
            ),
            Err(CacheError::CachePolicyViolation),
            "expected authenticated Cache-Control violation for {bad_auth_cc:?}"
        );
    }
}

fn assert_valid_public_and_vary_headers() {
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, max-age=60"),
            Some("Accept-Encoding, Accept-Language"),
            &["Accept-Language"]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Public,
            None,
            Some("Accept-Encoding, Accept-Language"),
            &["Accept-Language"]
        )
        .is_ok()
    );
    assert_eq!(
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some(r#"public, x-bad="unclosed"#),
            Some("Accept-Encoding"),
            &["Accept-Encoding"]
        ),
        Err(CacheError::CachePolicyViolation)
    );
    assert_eq!(
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, max-age=60"),
            Some("Accept-Encoding"),
            &["X-Custom-Lang"]
        ),
        Err(CacheError::CachePolicyViolation)
    );
    // RFC 9110 §12.5.5 Vary strict validation (unauthenticated & authenticated)
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, max-age=60"),
            None,
            &[]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, max-age=60"),
            Some("*"),
            &[]
        )
        .is_ok()
    );
    // RFC 9110 §12.5.5 & RFC 9111 §4.1: Vary: * satisfies all influencing headers
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, max-age=60"),
            Some("*"),
            &["Accept-Encoding", "Accept-Language"]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, max-age=60"),
            Some("*, Accept-Encoding"),
            &["Accept-Encoding", "X-Custom-Lang"]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Public,
            Some("public, max-age=60"),
            Some(" \tAccept-Encoding\t , Accept-Language "),
            &["Accept-Encoding", "Accept-Language"]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Authenticated,
            Some("no-store, private"),
            Some("*"),
            &[]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Authenticated,
            Some("no-store, private"),
            Some("Accept-Encoding, Accept-Language"),
            &[]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            CacheVisibility::Authenticated,
            Some("no-store, private"),
            Some(" \tAccept-Encoding\t , Accept-Language "),
            &[]
        )
        .is_ok()
    );
}

fn assert_invalid_vary_headers() {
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
                CacheVisibility::Public,
                Some("public, max-age=60"),
                Some(bad_vary),
                &[]
            ),
            Err(CacheError::CachePolicyViolation),
            "expected unauthenticated Vary violation for {bad_vary:?}"
        );
        assert_eq!(
            validate_cache_response_headers(
                CacheVisibility::Public,
                Some("public, max-age=60"),
                Some(bad_vary),
                &["Accept-Encoding"]
            ),
            Err(CacheError::CachePolicyViolation),
            "expected unauthenticated Vary violation with influencing headers for {bad_vary:?}"
        );
        assert_eq!(
            validate_cache_response_headers(
                CacheVisibility::Authenticated,
                Some("no-store, private"),
                Some(bad_vary),
                &[]
            ),
            Err(CacheError::CachePolicyViolation),
            "expected authenticated Vary violation for {bad_vary:?}"
        );
    }
}

#[test]
fn cache_key_canonicalizer_and_headers_block_poisoning_and_deception() {
    assert_cache_key_request_poisoning_and_deception();
    assert_authenticated_cache_control_headers();
    assert_valid_public_and_vary_headers();
    assert_invalid_vary_headers();
}

#[test]
fn cache_key_hardening_blocks_dot_segments_double_encoding_cloaking_and_poison_headers() {
    let policy = CacheKeyPolicy::untrusted_edge(&["lang", "page"], &["/account", "/api/private"]);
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
            Err(CacheError::CachePolicyViolation),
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
            Err(CacheError::CachePolicyViolation),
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
            Err(CacheError::CachePolicyViolation),
            "expected cache key guard to reject header {bad_hdr:?}"
        );
    }
}

#[test]
fn cache_key_preserves_encoded_slash_distinct_from_path_delimiter() {
    let policy = CacheKeyPolicy::untrusted_edge(&["lang"], &["/account", "/api/private"]);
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
            Err(CacheError::CachePolicyViolation),
            "expected cache key guard to reject {bad_path:?}"
        );
    }
}
