use super::*;

#[test]
fn test_parse_bounded_header() {
    let frame = [0u8, 7, 0, 2, b'O', b'K'];
    let (kind, payload) = parse_bounded_header(&frame, 64).expect("valid frame");
    assert_eq!((kind, payload), (7, b"OK".as_slice()));
    // التحقق من الاستعارة الصفرية النسخ مباشرة من شريحة المدخل
    let base = frame.as_ptr() as usize;
    let end = base + frame.len();
    assert!((base..=end).contains(&(payload.as_ptr() as usize)));

    assert_eq!(
        parse_bounded_header(&[0, 7, 0, 2, b'O', b'K', b'E', b'X', b'T', b'R', b'A'], 64),
        Ok((7, b"OK".as_slice()))
    );
    assert_eq!(
        parse_bounded_header(&[0, 9, 0, 0], 64),
        Ok((9, b"".as_slice()))
    );
    assert_eq!(
        parse_bounded_header(&[0, 1], 64),
        Err(DosError::TruncatedHeader)
    );
    assert_eq!(
        parse_bounded_header(&[0, 1, 0, 200, 9], 64),
        Err(DosError::PayloadExceedsLimit)
    );
    assert_eq!(
        parse_bounded_header(&[0, 1, 0, 10, b'A', b'B'], 64),
        Err(DosError::DeclaredLengthOutOfBounds)
    );
}

#[test]
fn test_check_decompression_budget() {
    assert_eq!(
        check_decompression_budget(4096, 32 * 1024, 10 * 1024 * 1024, 100),
        Ok(())
    );
    assert_eq!(
        check_decompression_budget(1024, 50 * 1024 * 1024, 10 * 1024 * 1024, 100),
        Err(DosError::OutputExceedsCap)
    );
    assert_eq!(
        check_decompression_budget(100, 20_000, 10 * 1024 * 1024, 100),
        Err(DosError::RatioExceeded)
    );
    // Exact ratio boundary: 100 * 100 == 10_000 passes, 10_001 must fail (catches truncating integer division)
    assert_eq!(
        check_decompression_budget(100, 10_000, 10 * 1024 * 1024, 100),
        Ok(())
    );
    assert_eq!(
        check_decompression_budget(100, 10_001, 10 * 1024 * 1024, 100),
        Err(DosError::RatioExceeded)
    );
    // Zero compressed bytes must not divide by zero (denom = 1)
    assert_eq!(check_decompression_budget(0, 100, 1024, 100), Ok(()));
    assert_eq!(
        check_decompression_budget(0, 101, 1024, 100),
        Err(DosError::RatioExceeded)
    );
    assert_eq!(
        check_decompression_budget(0, 500, 1024, 100),
        Err(DosError::RatioExceeded)
    );
    // Overflow safety on usize::MAX inputs (must not panic or wrap)
    assert_eq!(
        check_decompression_budget(usize::MAX, 100, 1024, 100),
        Ok(())
    );
    assert_eq!(
        check_decompression_budget(usize::MAX, usize::MAX, usize::MAX, 2),
        Ok(())
    );
}

#[test]
fn test_is_admin_path_patch_bypass() {
    for bypass in [
        "/admin",
        "//ADMIN/users",
        "/admin;v=1/panel",
        "/admin?x=1",
        "/admin%3fx=1",
        "/%3f/../admin",
        "/%23/../admin",
        "/admin%00",
        "/%2561dmin",
        "/%252e%252e/admin",
        r"/admin\users",
        r"/public\..\admin",
        "/public/\0/ok",
        "/public/\r\n/ok",
        "/public/\x7f/ok",
        "/public/../admin",
        "/../../../admin",
        "/%61dmin",
        "/public/%2e%2e/admin;v=1",
        "/public/..;/admin",
        "/public/..%3b/admin",
        "/public/..;jsessionid=abc/admin",
        "/public/%2e%2e%3b/ADMIN/settings",
        "/%",
        "/%ZZ/ok",
        "/%FF",
        "/admin%ZZ",
        "/admin%FF",
    ] {
        assert!(is_admin_path(bypass), "must detect admin bypass: {bypass}");
    }

    for safe in [
        "/",
        "/public/admin",
        "/users/profile",
        "/public/%61lpha/ok",
        "/public/../users/profile",
        "/users/profile?next=/admin",
        "/files;v=1/ok",
    ] {
        assert!(!is_admin_path(safe), "must not flag non-admin path: {safe}");
    }
}

#[test]
fn test_detect_dangling_cname() {
    let active = [
        "docs-prod.s3-website.amazonaws.com",
        "app.azurewebsites.net.",
    ];
    assert!(!detect_dangling_cname(
        "DOCS-PROD.s3-website.amazonaws.com.",
        &active
    ));
    assert!(!detect_dangling_cname("  app.azurewebsites.net  ", &active));
    assert!(detect_dangling_cname(
        "old-campaign.s3-website.amazonaws.com.",
        &active
    ));
    assert!(detect_dangling_cname("", &active));
    assert!(detect_dangling_cname("   ", &active));
    assert!(detect_dangling_cname("...", &active));
}

#[test]
fn test_canonicalize_cache_key() {
    let policy = CacheKeyPolicy {
        allowed_query_params: &["lang", "page"],
        sensitive_prefixes: &["/account", "/api/private"],
        proxy_trust: ProxyTrust::UntrustedEdge,
    };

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

    let head_req = CacheKeyRequest {
        method: "head",
        ..ok_req
    };
    assert_eq!(
        canonicalize_cache_key(&head_req, &policy).unwrap(),
        "HEAD https://app.example.com/docs/rust?lang=ar&page=2"
    );

    // Non-cacheable methods and Fat GET/HEAD must be rejected
    for bad_method in ["POST", "PUT", "DELETE", "OPTIONS"] {
        let req = CacheKeyRequest {
            method: bad_method,
            ..ok_req
        };
        assert_eq!(
            canonicalize_cache_key(&req, &policy),
            Err(ProtocolError::CachePolicyViolation)
        );
    }
    assert_eq!(
        canonicalize_cache_key(
            &CacheKeyRequest {
                body_len: 16,
                ..ok_req
            },
            &policy
        ),
        Err(ProtocolError::CachePolicyViolation)
    );

    // All 10 documented unkeyed poison headers (including mixed-case variants) rejected when trusted_proxy == false
    for bad_hdr in [
        ("forwarded", "host=evil.com"),
        ("Forwarded", "host=evil.com"),
        ("x-forwarded-host", "evil.com"),
        ("X-Forwarded-Host", "evil.com"),
        ("x-forwarded-proto", "http"),
        ("X-FoRwArDeD-PrOtO", "http"),
        ("x-forwarded-port", "8080"),
        ("X-Forwarded-Port", "8080"),
        ("x-original-url", "/admin"),
        ("X-Original-URL", "/admin"),
        ("x-rewrite-url", "/admin"),
        ("X-ReWrItE-UrL", "/admin"),
        ("x-forwarded-scheme", "http"),
        ("X-Forwarded-Scheme", "http"),
        ("x-host", "evil.com"),
        ("X-Host", "evil.com"),
        ("x-http-method-override", "POST"),
        ("X-HTTP-Method-Override", "POST"),
        ("x-method-override", "DELETE"),
        ("X-Method-Override", "DELETE"),
    ] {
        let poisoned = CacheKeyRequest {
            headers: &[bad_hdr],
            ..ok_req
        };
        assert_eq!(
            canonicalize_cache_key(&poisoned, &policy),
            Err(ProtocolError::CachePolicyViolation),
            "must reject unkeyed poison header {:?}",
            bad_hdr.0
        );
    }

    // Trusted reverse proxy: proxy headers are allowed without entering the canonical cache key
    let trusted_policy = CacheKeyPolicy {
        proxy_trust: ProxyTrust::TrustedReverseProxy,
        ..policy
    };
    let proxied_req = CacheKeyRequest {
        headers: &[
            ("X-Forwarded-Host", "evil.com"),
            ("X-Original-URL", "/admin"),
            ("Forwarded", "host=evil.com;proto=http"),
        ],
        ..ok_req
    };
    assert_eq!(
        canonicalize_cache_key(&proxied_req, &trusted_policy).unwrap(),
        "GET https://app.example.com/docs/rust?lang=ar&page=2"
    );

    // Parameter Cloaking, HPP duplicates, double-encoding, and delimiter collision prevention
    for bad_query in [
        "utm_content=1;callback=evil",
        "lang=ar%3bcallback=evil",
        "lang=ar&lang=en",
        "lang=ar%2526page=2",
    ] {
        let req = CacheKeyRequest {
            query: Some(bad_query),
            ..ok_req
        };
        assert_eq!(
            canonicalize_cache_key(&req, &policy),
            Err(ProtocolError::CachePolicyViolation),
            "must reject query {bad_query}"
        );
    }
    let encoded_delims = canonicalize_cache_key(
        &CacheKeyRequest {
            query: Some("lang=ar%26page%3d2"),
            ..ok_req
        },
        &policy,
    )
    .unwrap();
    let separate_params = canonicalize_cache_key(
        &CacheKeyRequest {
            query: Some("lang=ar&page=2"),
            ..ok_req
        },
        &policy,
    )
    .unwrap();
    assert_eq!(
        encoded_delims,
        "GET https://app.example.com/docs/rust?lang=ar%26page%3D2"
    );
    assert_ne!(encoded_delims, separate_params);

    // Web Cache Deception & path confusion
    for bad_path in [
        "/account/settings/nonexistent.css",
        "/account/settings/x.css%20",
        "/account%20/x.css",
        "/account%20.css",
        "/account /x.css",
        "/account/profile%2fstatic.js",
        "/account/settings;v=1.png",
        "/account.css",
        "/account.js",
        "/account;v=1.png",
        "/%61ccount/settings/x.css",
        "/static/..;/account/settings/x.css",
        "/docs/%252e%252e/secret",
    ] {
        let req = CacheKeyRequest {
            path: bad_path,
            query: None,
            ..ok_req
        };
        assert_eq!(
            canonicalize_cache_key(&req, &policy),
            Err(ProtocolError::CachePolicyViolation),
            "must reject deception/unsafe path {bad_path}"
        );
    }

    // Segment-boundary prefix check: sibling paths like /accountant/logo.css and /account-public/logo.css are NOT under /account
    for sibling_path in ["/accountant/logo.css", "/account-public/logo.css"] {
        assert_eq!(
            canonicalize_cache_key(
                &CacheKeyRequest {
                    path: sibling_path,
                    query: None,
                    ..ok_req
                },
                &policy
            )
            .unwrap(),
            format!("GET https://app.example.com{sibling_path}")
        );
    }

    // Encoded slash (%2F) must stay distinct from literal '/'
    let enc_slash = canonicalize_cache_key(
        &CacheKeyRequest {
            path: "/files/a%2fb",
            query: None,
            ..ok_req
        },
        &policy,
    )
    .unwrap();
    let lit_slash = canonicalize_cache_key(
        &CacheKeyRequest {
            path: "/files/a/b",
            query: None,
            ..ok_req
        },
        &policy,
    )
    .unwrap();
    assert_eq!(enc_slash, "GET https://app.example.com/files/a%2Fb");
    assert_ne!(enc_slash, lit_slash);

    // Percent-encoded spaces in allowed query parameters remain accepted
    let spaced_query = canonicalize_cache_key(
        &CacheKeyRequest {
            query: Some("lang=en%20US"),
            ..ok_req
        },
        &policy,
    )
    .unwrap();
    assert_eq!(
        spaced_query,
        "GET https://app.example.com/docs/rust?lang=en%20US"
    );
}

#[test]
fn test_validate_cache_response_headers() {
    let authed = ResponseAuthState::Authenticated;
    let unauth = ResponseAuthState::Unauthenticated;

    // Valid authenticated responses
    assert!(validate_cache_response_headers(authed, Some("no-store, private"), None, &[]).is_ok());
    assert!(
        validate_cache_response_headers(
            authed,
            Some(r#"no-store, private, x-note="a\"b, c""#),
            None,
            &[]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            authed,
            Some("NO-STORE,\tPRIVATE, x-note=\"a\tb\""),
            Some("Accept-Encoding, Accept-Language"),
            &[]
        )
        .is_ok()
    );

    // Invalid authenticated Cache-Control (missing, smuggled, field-qualified, conflicting, malformed)
    assert_eq!(
        validate_cache_response_headers(authed, None, None, &[]),
        Err(ProtocolError::CachePolicyViolation)
    );
    for bad_auth_cc in [
        "",
        "   \t  ",
        "no-store",
        "private",
        "public, max-age=300",
        "no-store, private, s-maxage=3600",
        "no-store, private, s-maxage",
        "no-store, private, max-age=60",
        "no-store, private, public",
        // RFC 9111 §5.2 quoted-string smuggling
        r#"no-cache="X-Foo, no-store, private, X-Bar""#,
        // RFC 9111 §5.2.2.7 field-qualified private (alone & duplicated)
        r#"no-store, private="Set-Cookie""#,
        r#"no-store, private, private="Set-Cookie""#,
        // RFC 9111 §5.2.2.5 parameterized no-store
        "no-store=1, private",
        "no-store, no-store=1, private",
        // Escaped backslash before closing quote exposes max-age=0
        r#"no-store, private, x-note="a\\", max-age=0"#,
        // Malformed syntax & control bytes
        r#"no-store, private, x-note="unclosed"#,
        r#"no-store, private, x-note="dangling\"#,
        r#"no-store, private, x-note="ok"garbage"#,
        "no-store, private\r\n",
        "no-store, private, x-note=\"a\x00b\"",
        "no-store, private, x-ext =1",
        "no-store, private, x-ext=",
        "no-store, , private",
        ", no-store, private",
        "no-store, private,",
    ] {
        assert_eq!(
            validate_cache_response_headers(authed, Some(bad_auth_cc), None, &[]),
            Err(ProtocolError::CachePolicyViolation),
            "expected authenticated Cache-Control rejection for {bad_auth_cc:?}"
        );
    }

    // Unauthenticated cacheable responses & Vary enforcement
    assert!(
        validate_cache_response_headers(
            unauth,
            Some("public, max-age=60"),
            Some(" \tAccept-Encoding\t , Accept-Language "),
            &["Accept-Encoding", "Accept-Language"]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(unauth, Some("public, max-age=60"), Some("*"), &[]).is_ok()
    );
    // RFC 9110 §12.5.5 & RFC 9111 §4.1: Vary: * satisfies all influencing headers
    assert!(
        validate_cache_response_headers(
            unauth,
            Some("public, max-age=60"),
            Some("*"),
            &["Accept-Encoding", "Accept-Language"]
        )
        .is_ok()
    );
    assert!(
        validate_cache_response_headers(
            unauth,
            Some("public, max-age=60"),
            Some("*, Accept-Encoding"),
            &["Accept-Encoding", "X-Custom-Lang"]
        )
        .is_ok()
    );
    assert_eq!(
        validate_cache_response_headers(
            unauth,
            Some("public, max-age=60"),
            None,
            &["Accept-Encoding"]
        ),
        Err(ProtocolError::CachePolicyViolation)
    );
    assert_eq!(
        validate_cache_response_headers(
            unauth,
            Some("public, max-age=60"),
            Some("Accept-Encoding"),
            &["X-Custom-Lang"]
        ),
        Err(ProtocolError::CachePolicyViolation)
    );
    assert_eq!(
        validate_cache_response_headers(
            unauth,
            Some(r#"public, x-bad="unclosed"#),
            Some("Accept-Encoding"),
            &["Accept-Encoding"]
        ),
        Err(ProtocolError::CachePolicyViolation)
    );

    // RFC 9110 §12.5.5 Vary validation (rejected for both unauthenticated and authenticated)
    for bad_vary in [
        "Accept-Language\r\n",
        "Accept-Language, bad\x00header",
        "",
        " \t ",
        ", Accept-Encoding",
        "Accept-Encoding,",
        "Accept-Encoding, , Accept-Language",
        "Accept-Encoding Accept-Language",
        "Accept:Encoding",
        "Accept-Encoding;q=1",
        "Accept-Encoding\u{00A0}",
        "*, ",
        "*, Bad\r\nHeader",
    ] {
        assert_eq!(
            validate_cache_response_headers(
                unauth,
                Some("public, max-age=60"),
                Some(bad_vary),
                &[]
            ),
            Err(ProtocolError::CachePolicyViolation),
            "expected unauthenticated Vary rejection for {bad_vary:?}"
        );
        assert_eq!(
            validate_cache_response_headers(
                unauth,
                Some("public, max-age=60"),
                Some(bad_vary),
                &["Accept-Encoding"]
            ),
            Err(ProtocolError::CachePolicyViolation),
            "expected unauthenticated Vary rejection with influencing headers for {bad_vary:?}"
        );
        assert_eq!(
            validate_cache_response_headers(authed, Some("no-store, private"), Some(bad_vary), &[]),
            Err(ProtocolError::CachePolicyViolation),
            "expected authenticated Vary rejection for {bad_vary:?}"
        );
    }
}
