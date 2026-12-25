#![forbid(unsafe_code)]

use level_06_web_security::protocol::*;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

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
        "https://user@app.example.com/home",
        "https://user%40app.example.com/home",
        "https://app.example.com/%5cevil.com",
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
            Err(RedirectError::UnsafeRedirect),
            "expected redirect to reject {bad}"
        );
    }

    // مسار نسبي شرعي يحوي ترميزًا سليمًا داخل الاستعلام يظل مسموحًا
    assert_eq!(
        validate_safe_redirect("/search?q=rust%20security&next=%2Fhome", &allowed).unwrap(),
        "/search?q=rust%20security&next=%2Fhome"
    );
    // `@` الشرعية داخل المسار أو الاستعلام (خارج مكوّن الـ authority) تُقبل بأمان
    assert_eq!(
        validate_safe_redirect("https://app.example.com/@alice", &allowed).unwrap(),
        "https://app.example.com/@alice"
    );
    assert_eq!(
        validate_safe_redirect("https://app.example.com/reset?email=a@b.com", &allowed).unwrap(),
        "https://app.example.com/reset?email=a@b.com"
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
            Err(SmugglingError::HttpSmugglingRejected),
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
        Err(SmugglingError::MalformedChunkedBody)
    );
    assert_eq!(
        validate_chunked_body(b"0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n"),
        Err(SmugglingError::MalformedChunkedBody)
    );

    // H2.CL / H2.TE / H2.0 downgrade validation
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "app.example.com"),
                (":path", "/submit"),
                ("content-length", "5"),
            ],
            5
        )
        .is_ok()
    );
    assert!(
        validate_h2_downgrade_headers(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/"),
                ("host", "app.example.com"),
            ],
            0
        )
        .is_ok()
    );
    assert_eq!(
        validate_h2_downgrade_headers(&[("host", "app.example.com")], 12),
        Err(SmugglingError::HttpSmugglingRejected)
    );
    assert_eq!(
        validate_h2_downgrade_headers(&[("content-length", "0")], 25),
        Err(SmugglingError::HttpSmugglingRejected)
    );
    assert_eq!(
        validate_h2_downgrade_headers(&[("transfer-encoding", "chunked")], 5),
        Err(SmugglingError::HttpSmugglingRejected)
    );
    assert_eq!(
        validate_h2_downgrade_headers(&[("x-foo", "bar\r\nTransfer-Encoding: chunked")], 0),
        Err(SmugglingError::HttpSmugglingRejected)
    );
    assert_eq!(
        validate_h2_downgrade_headers(&[("Content-Length", "5")], 5),
        Err(SmugglingError::HttpSmugglingRejected)
    );
}

#[test]
fn cache_key_canonicalizer_and_headers_block_poisoning_and_deception() {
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
            Err(CacheError::CachePolicyViolation),
            "expected cache deception block for {deception_path}"
        );
    }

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
fn graphql_document_policy_blocks_introspection_cycles_cost_batch_and_unauthorized_fields() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(4)
        .unwrap()
        .try_with_max_aliases(3)
        .unwrap()
        .try_with_max_cost(6)
        .unwrap()
        .try_with_max_batch_size(5)
        .unwrap();

    assert!(validate_graphql_batch(3, &policy).is_ok());
    assert_eq!(
        validate_graphql_batch(20, &policy),
        Err(GraphQlGuardError::BatchLimitExceeded {
            batch_size: 20,
            max: 5,
        })
    );

    // استعلام سليم
    let ok = "query { viewer { id name } }";
    let report = validate_graphql_document(ok, &policy).unwrap();
    assert_eq!(report.max_depth_seen, 2);
    assert_eq!(report.estimated_cost, 3);

    // تعطيل Introspection (حجب __schema و__type وأي حقل محجوز __* مع السماح بـ __typename)
    let introspect = "query { __schema { types { name } } }";
    assert_eq!(
        validate_graphql_document(introspect, &policy),
        Err(GraphQlGuardError::IntrospectionDisabled)
    );
    let reserved_meta = "query { viewer { __reservedMeta } }";
    assert_eq!(
        validate_graphql_document(reserved_meta, &policy),
        Err(GraphQlGuardError::IntrospectionDisabled)
    );
    let typename_ok = "query { viewer { __typename id } }";
    assert!(validate_graphql_document(typename_ok, &policy).is_ok());

    // كشف المقاطع الدائرية (Cyclic Fragments)
    let cyclic =
        "query { user { ...A } } fragment A on User { id ...B } fragment B on User { name ...A }";
    assert!(matches!(
        validate_graphql_document(cyclic, &policy),
        Err(GraphQlGuardError::CyclicFragment(_))
    ));

    // تضخيم التكلفة عبر توسعة المقاطع
    let costly = "query { u1: user { ...F } u2: user { ...F } } fragment F on User { a b c d }";
    assert_eq!(
        validate_graphql_document(costly, &policy),
        Err(GraphQlGuardError::CostExceeded { cost: 10, max: 6 })
    );

    // حجب تلميحات الحقول (Field Suggestions) بصفر تخصيصات (شريحة مستعارة &str)
    let leaked = r#"Cannot query field "salry" on type "User". Did you mean "salary"?"#;
    let redacted: &str = sanitize_graphql_error(leaked, FieldSuggestionPolicy::Redact);
    assert_eq!(redacted, r#"Cannot query field "salry" on type "User"."#);
    assert_eq!(
        sanitize_graphql_error(leaked, FieldSuggestionPolicy::Allow),
        leaked
    );
    let clean = r#"Variable "$id" missing"#;
    assert_eq!(
        sanitize_graphql_error(clean, FieldSuggestionPolicy::Redact),
        clean
    );

    // تفويض مستوى الحقل لكل محلّل (Per-Resolver Field Authz)
    let mut authz = FieldAuthzPolicy::new();
    authz.register("User", "name", FieldAuthzRule::Public);
    authz.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
    authz.register("Admin", "auditLogs", FieldAuthzRule::AdminOnly);
    authz.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));

    let mut gql_issuer = level_06_web_security::protocol::AuthIssuer::try_new().unwrap();
    gql_issuer
        .register_session("tok-user-42", "user-42", ActorRole::Member)
        .unwrap();
    gql_issuer
        .register_session("tok-user-99", "user-99", ActorRole::Member)
        .unwrap();
    gql_issuer
        .register_session("tok-admin-1", "admin-1", ActorRole::Admin)
        .unwrap();
    gql_issuer
        .register_session_with_scopes(
            "tok-pii-reader",
            "user-pii",
            ActorRole::Member,
            ["profile:read", "pii:read"],
        )
        .unwrap();

    let anon = ActorContext::anonymous();
    let owner = ActorContext::authenticate("tok-user-42", &gql_issuer).unwrap();
    let other = ActorContext::authenticate("tok-user-99", &gql_issuer).unwrap();
    let admin = ActorContext::authenticate("tok-admin-1", &gql_issuer).unwrap();
    let pii_reader = ActorContext::authenticate("tok-pii-reader", &gql_issuer).unwrap();

    assert!(
        authz
            .authorize_field("User", "name", &anon, Some("user-42"))
            .is_ok()
    );
    assert!(
        authz
            .authorize_field("User", "salary", &owner, Some("user-42"))
            .is_ok()
    );
    assert!(
        authz
            .authorize_field("User", "salary", &admin, Some("user-42"))
            .is_ok()
    );
    assert_eq!(
        authz.authorize_field("User", "salary", &other, Some("user-42")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        authz.authorize_field("Admin", "auditLogs", &owner, Some("user-42")),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        authz.authorize_field("User", "ssn", &owner, Some("user-42")),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(
        authz.authorize_field("User", "ssn", &pii_reader, None),
        Ok(())
    );
    assert_eq!(
        authz.authorize_field("User", "ssn", &anon, None),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &owner),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "pii:read".into(),
        })
    );
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &pii_reader),
        Ok(())
    );
    assert_eq!(
        require_field_scope("User.ssn", "pii:read", &anon),
        Err(GraphQlGuardError::FieldUnauthorized)
    );
    assert_eq!(
        require_field_scope("User.ssn", "   ", &pii_reader),
        Err(GraphQlGuardError::FieldScopeUnauthorized {
            field: "User.ssn".into(),
            required_scope: "   ".into(),
        })
    );
    assert_eq!(
        authz.authorize_field("User", "unregisteredSecret", &admin, Some("admin-1")),
        Err(GraphQlGuardError::FieldUnauthorized)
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
            Err(ReservationError::LimitOverrun) => overruns += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(winners, 3);
    assert_eq!(overruns, 9);
    assert_eq!(quota.remaining(), 10);
}

#[test]
fn graphql_budget_blocks_deep_nesting_and_alias_batching() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(3)
        .unwrap()
        .try_with_max_aliases(2)
        .unwrap();
    let ok = "query { user(id: 1) { name email } }";
    let stats = check_graphql_budget(ok, &policy).unwrap();
    assert_eq!(stats.max_depth_seen, 2);
    assert_eq!(stats.aliases_seen, 0);

    let too_deep = "query { a { b { c { d } } } }";
    assert_eq!(
        check_graphql_budget(too_deep, &policy),
        Err(GraphQlGuardError::DepthExceeded { depth: 4, max: 3 })
    );

    let alias_dos = "mutation { a1: login a2: login a3: login }";
    assert_eq!(
        check_graphql_budget(alias_dos, &policy),
        Err(GraphQlGuardError::AliasLimitExceeded { aliases: 3, max: 2 })
    );

    // Valid triple-quoted block string with escaped \""" and braces inside
    let block_str_ok = r#"query { user(bio: """hello \""" { { { a1: x a2: y a3: z""") { id } }"#;
    let block_stats = check_graphql_budget(block_str_ok, &policy).unwrap();
    assert_eq!(block_stats.max_depth_seen, 2);
    assert_eq!(block_stats.aliases_seen, 0);

    // Bounded input object within policy.max_depth does not inflate selection depth
    let input_obj_ok = "query { user(filter: { a: { b: { c: 1 } } }) { name } }";
    let input_stats = check_graphql_budget(input_obj_ok, &policy).unwrap();
    assert_eq!(input_stats.max_depth_seen, 2);
    assert_eq!(input_stats.aliases_seen, 0);

    // Over-deep input object exceeding policy.max_depth is rejected
    let input_obj_too_deep = "query { user(filter: { a: { b: { c: { d: 1 } } } }) { name } }";
    assert_eq!(
        check_graphql_budget(input_obj_too_deep, &policy),
        Err(GraphQlGuardError::DepthExceeded { depth: 4, max: 3 })
    );

    // Unclosed block string rejected
    let unclosed_block = r#"query { user(bio: """unclosed) { id } }"#;
    assert_eq!(
        check_graphql_budget(unclosed_block, &policy),
        Err(GraphQlGuardError::Malformed)
    );

    // Unclosed '(' attempting to hide alias batching rejected
    let unclosed_paren = "query { user(id: 1 { a1: x a2: x a3: x } }";
    assert_eq!(
        check_graphql_budget(unclosed_paren, &policy),
        Err(GraphQlGuardError::Malformed)
    );

    // Extra closing ')' rejected
    let extra_paren = "query { user(id: 1)) { id } }";
    assert_eq!(
        check_graphql_budget(extra_paren, &policy),
        Err(GraphQlGuardError::Malformed)
    );
}

#[test]
fn idempotent_reservation_prevents_concurrent_limit_overrun() {
    let guard = Arc::new(IdempotentReservationGuard::try_new(100).unwrap());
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
            Err(ReservationError::LimitOverrun) => overrun_count += 1,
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
    let guard = IdempotentReservationGuard::try_with_max_keys(100, 3).unwrap();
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
    let guard = IdempotentReservationGuard::try_with_max_keys(100, 2).unwrap();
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
        Err(ReservationError::InvalidReservation)
    );
    assert_eq!(
        guard.reserve("zero-2", 0),
        Err(ReservationError::InvalidReservation)
    );
    assert_eq!(
        guard.reserve("", 10),
        Err(ReservationError::InvalidReservation)
    );
    assert_eq!(
        guard.reserve("", 0),
        Err(ReservationError::InvalidReservation)
    );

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
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(5)
        .unwrap()
        .try_with_max_aliases(4)
        .unwrap()
        .try_with_max_cost(20)
        .unwrap()
        .try_with_max_batch_size(5)
        .unwrap();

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
    assert!(matches!(
        validate_graphql_document(&dag_bomb, &policy),
        Err(GraphQlGuardError::FragmentExpansionExceeded {
            expanded,
            max: 4_096
        }) if expanded > 4_096
    ));

    // 1b) Acyclic 20-level diamond fragment bomb (2^21 - 1 expanded nodes) is rejected
    // by the memoized expanded-node cap even when `max_cost` is very large
    let high_cost_policy = policy
        .try_with_max_cost(GraphQlGuardPolicy::MAX_ALLOWED_COST)
        .unwrap();
    let mut diamond_bomb = String::from("query { ...D0 } ");
    for i in 0..20 {
        diamond_bomb.push_str(&format!(
            "fragment D{i} on Query {{ ...D{} ...D{} }} ",
            i + 1,
            i + 1
        ));
    }
    diamond_bomb.push_str("fragment D20 on Query { id }");
    assert!(matches!(
        validate_graphql_document(&diamond_bomb, &high_cost_policy),
        Err(GraphQlGuardError::FragmentExpansionExceeded {
            expanded,
            max: 4_096
        }) if expanded > 4_096
    ));

    // 2) Deep fragment chain exceeding chain-depth budget is rejected without stack overflow
    let mut deep_chain = String::from("query { ...C0 } ");
    for i in 0..100 {
        deep_chain.push_str(&format!("fragment C{i} on Query {{ ...C{} }} ", i + 1));
    }
    deep_chain.push_str("fragment C100 on Query { id }");
    assert!(matches!(
        validate_graphql_document(&deep_chain, &policy),
        Err(GraphQlGuardError::DepthExceeded { max: 5, .. })
    ));

    // 3) Empty selection set `{}` rejected
    assert_eq!(
        validate_graphql_document("query { user {} }", &policy),
        Err(GraphQlGuardError::Malformed)
    );
    assert_eq!(
        validate_graphql_document("query { ...F } fragment F on Query {}", &policy),
        Err(GraphQlGuardError::Malformed)
    );

    // 4) Duplicate fragment definition overwrite rejected
    let dup_frag = "query { ...A } fragment A on Query { a b c d e f g h i j k l m n o p q r s t u } fragment A on Query { id }";
    assert_eq!(
        validate_graphql_document(dup_frag, &policy),
        Err(GraphQlGuardError::Malformed)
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
                (":method", "POST"),
                (":scheme", "https"),
                (":path", "/upload"),
                ("host", "app.example.com"),
                ("te", "trailers"),
                ("content-length", "4"),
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
            Err(SmugglingError::HttpSmugglingRejected),
            "expected HTTP/1 framing guard to reject {bad_http1:?}"
        );
    }

    // H2 leading/trailing SP or HTAB on values and duplicate host headers
    for bad_h2 in [
        vec![("host", "a.example"), ("x-foo", " leading")],
        vec![("host", "a.example"), ("x-foo", "trailing ")],
        vec![("host", "a.example"), ("x-foo", "\tleading-tab")],
        vec![("host", "a.example"), ("x-foo", "trailing-tab\t")],
        vec![("host", "a.example"), ("host", "b.example")],
    ] {
        assert_eq!(
            validate_h2_downgrade_headers(&bad_h2, 0),
            Err(SmugglingError::HttpSmugglingRejected),
            "expected H2 downgrade guard to reject {bad_h2:?}"
        );
    }
}

#[test]
fn h2_downgrade_enforces_rfc9113_pseudo_header_state_machine_and_authority_parity() {
    type HeaderSlice<'a> = &'a [(&'a str, &'a str)];

    // 1. Valid RFC 9113 §8.3.1 & §8.5 request pseudo-header sets
    let valid_cases: &[(HeaderSlice<'_>, usize)] = &[
        (
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "/v1/orders?limit=10"),
            ],
            0,
        ),
        (
            &[
                (":method", "POST"),
                (":scheme", "http"),
                (":authority", "api.example.com:8443"),
                (":path", "/v1/orders"),
                ("content-length", "5"),
            ],
            5,
        ),
        // Valid host-only (without :authority) carrying complete §8.3.1 pseudo-headers
        (
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/health"),
                ("host", "api.example.com"),
            ],
            0,
        ),
        // Valid OPTIONS * under http and https (RFC 9113 §8.3.1)
        (
            &[
                (":method", "OPTIONS"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "*"),
            ],
            0,
        ),
        (
            &[
                (":method", "OPTIONS"),
                (":scheme", "http"),
                (":authority", "api.example.com:8080"),
                (":path", "*"),
            ],
            0,
        ),
        // Valid CONNECT with :authority only and omitted :scheme / :path (RFC 9113 §8.5)
        (
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
            ],
            0,
        ),
        // Valid CONNECT with canonically matching :authority and host
        (
            &[
                (":method", "CONNECT"),
                (":authority", "Proxy.Example.com:443"),
                ("host", "proxy.example.com:443"),
            ],
            0,
        ),
        // Case-insensitive DNS parity between :authority and host
        (
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "API.Example.COM:8443"),
                (":path", "/"),
                ("host", "api.example.com:8443"),
            ],
            0,
        ),
        // Canonical IPv6 parity between :authority and host
        (
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "[2001:0db8::0001]:443"),
                (":path", "/"),
                ("host", "[2001:db8::1]:443"),
            ],
            0,
        ),
    ];
    for &(headers, body_len) in valid_cases {
        assert_eq!(
            validate_h2_downgrade_headers(headers, body_len),
            Ok(()),
            "expected RFC 9113 H2 downgrade guard to accept {headers:?}"
        );
    }

    // 2. Rejected RFC 9113 violations
    let rejected_cases: &[(&str, HeaderSlice<'_>, usize)] = &[
        // Missing both :authority and host
        ("empty headers", &[], 0),
        (
            "content-length only without authority/host",
            &[("content-length", "5")],
            5,
        ),
        (
            "pseudo-headers without :authority or host",
            &[(":method", "GET"), (":scheme", "https"), (":path", "/")],
            0,
        ),
        // Missing mandatory pseudo-headers (RFC 9113 §8.3.1)
        (
            ":authority-only without :method/:scheme/:path",
            &[(":authority", "api.example.com")],
            0,
        ),
        (
            "host-only without :method/:scheme/:path",
            &[("host", "api.example.com")],
            0,
        ),
        (
            "missing :method",
            &[
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "/"),
            ],
            0,
        ),
        (
            "missing :scheme",
            &[
                (":method", "GET"),
                (":authority", "api.example.com"),
                (":path", "/"),
            ],
            0,
        ),
        (
            "missing :path",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
            ],
            0,
        ),
        // RFC 9113 §8.3.1 http/https :path rules
        (
            "http :path without leading slash",
            &[
                (":method", "GET"),
                (":scheme", "http"),
                (":authority", "api.example.com"),
                (":path", "relative/path"),
            ],
            0,
        ),
        (
            "https :path without leading slash",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "api/v1"),
            ],
            0,
        ),
        (
            "GET * under https rejected",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "*"),
            ],
            0,
        ),
        (
            "GET * under http rejected",
            &[
                (":method", "GET"),
                (":scheme", "http"),
                (":authority", "api.example.com"),
                (":path", "*"),
            ],
            0,
        ),
        (
            "POST * under https rejected",
            &[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "*"),
            ],
            0,
        ),
        // RFC 9113 §8.5 CONNECT rules
        (
            "CONNECT missing :authority (even with host)",
            &[(":method", "CONNECT"), ("host", "proxy.example.com:443")],
            0,
        ),
        (
            "CONNECT with :scheme rejected",
            &[
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":authority", "proxy.example.com:443"),
            ],
            0,
        ),
        (
            "CONNECT with :path rejected",
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
                (":path", "/"),
            ],
            0,
        ),
        (
            "CONNECT with both :scheme and :path rejected",
            &[
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":authority", "proxy.example.com:443"),
                (":path", "/"),
            ],
            0,
        ),
        // Pseudo-header after regular header (RFC 9113 §8.3)
        (
            ":authority after host",
            &[
                ("host", "api.example.com"),
                (":authority", "api.example.com"),
            ],
            0,
        ),
        (
            ":method after regular header",
            &[
                ("x-req", "1"),
                (":method", "GET"),
                ("host", "api.example.com"),
            ],
            0,
        ),
        (
            ":path after content-length",
            &[
                (":authority", "api.example.com"),
                ("content-length", "0"),
                (":path", "/"),
            ],
            0,
        ),
        // Duplicate pseudo-headers and duplicate host
        (
            "duplicate :authority",
            &[
                (":authority", "api.example.com"),
                (":authority", "api.example.com"),
            ],
            0,
        ),
        (
            "duplicate :method",
            &[
                (":method", "GET"),
                (":method", "POST"),
                (":authority", "api.example.com"),
            ],
            0,
        ),
        (
            "duplicate :scheme",
            &[
                (":scheme", "https"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
            ],
            0,
        ),
        (
            "duplicate :path",
            &[
                (":path", "/a"),
                (":path", "/b"),
                (":authority", "api.example.com"),
            ],
            0,
        ),
        (
            "duplicate identical host",
            &[("host", "api.example.com"), ("host", "api.example.com")],
            0,
        ),
        // Unknown or response pseudo-headers
        (
            "response pseudo-header :status",
            &[(":status", "200"), (":authority", "api.example.com")],
            0,
        ),
        (
            "unknown pseudo-header :protocol",
            &[
                (":protocol", "websocket"),
                (":authority", "api.example.com"),
            ],
            0,
        ),
        (
            "uppercase pseudo-header :Authority",
            &[(":Authority", "api.example.com")],
            0,
        ),
        (
            "bare colon pseudo-header",
            &[(":", "x"), ("host", "api.example.com")],
            0,
        ),
        // Mismatched :authority vs host
        (
            "mismatched hostnames",
            &[
                (":authority", "api.example.com"),
                ("host", "evil.example.com"),
            ],
            0,
        ),
        (
            "mismatched ports",
            &[
                (":authority", "api.example.com:8443"),
                ("host", "api.example.com:443"),
            ],
            0,
        ),
        (
            "explicit port vs omitted port",
            &[
                (":authority", "api.example.com:443"),
                ("host", "api.example.com"),
            ],
            0,
        ),
        (
            "mismatched IPv6 addresses",
            &[(":authority", "[2001:db8::1]"), ("host", "[2001:db8::2]")],
            0,
        ),
        // Invalid :method, :scheme, :path, :authority
        (
            "empty :method",
            &[(":method", ""), (":authority", "api.example.com")],
            0,
        ),
        (
            "invalid :method token",
            &[(":method", "GET /"), (":authority", "api.example.com")],
            0,
        ),
        (
            "uppercase :scheme",
            &[(":scheme", "HTTPS"), (":authority", "api.example.com")],
            0,
        ),
        (
            "digit-leading :scheme",
            &[(":scheme", "1http"), (":authority", "api.example.com")],
            0,
        ),
        (
            "empty :scheme",
            &[(":scheme", ""), (":authority", "api.example.com")],
            0,
        ),
        (
            "empty :path",
            &[(":path", ""), (":authority", "api.example.com")],
            0,
        ),
        (
            "whitespace in :path",
            &[(":path", "/a b"), (":authority", "api.example.com")],
            0,
        ),
        (
            "tab in :path",
            &[(":path", "/a\tb"), (":authority", "api.example.com")],
            0,
        ),
        (
            "userinfo in :authority",
            &[(":authority", "evil@api.example.com")],
            0,
        ),
        (
            "leading-zero port in :authority",
            &[(":authority", "api.example.com:0443")],
            0,
        ),
        // Fail-closed non-HTTP(S) schemes on downgrade
        (
            "ftp :scheme rejected",
            &[
                (":method", "GET"),
                (":scheme", "ftp"),
                (":authority", "api.example.com"),
                (":path", "/file"),
            ],
            0,
        ),
        (
            "urn :scheme rejected",
            &[
                (":method", "GET"),
                (":scheme", "urn"),
                (":authority", "api.example.com"),
                (":path", "isbn:0451450523"),
            ],
            0,
        ),
        (
            "custom RFC 3986 :scheme rejected on HTTP/1.1 downgrade",
            &[
                (":method", "GET"),
                (":scheme", "custom+v1.0-x"),
                (":authority", "api.example.com"),
                (":path", "*"),
            ],
            0,
        ),
        // Fragment `#` and non-ASCII bytes (>= 0x80) in :path
        (
            "fragment '#' in :path",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "/v1/orders#frag"),
            ],
            0,
        ),
        (
            "non-ASCII UTF-8 bytes in :path",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "/café"),
            ],
            0,
        ),
        (
            "0x80 non-ASCII byte in :path",
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "api.example.com"),
                (":path", "/a\u{0080}b"),
            ],
            0,
        ),
        // CONNECT with content-length (including 0) or non-zero actual_body_len
        (
            "CONNECT with content-length: 0",
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
                ("content-length", "0"),
            ],
            0,
        ),
        (
            "CONNECT with content-length: 5",
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
                ("content-length", "5"),
            ],
            5,
        ),
        (
            "CONNECT with non-zero actual_body_len",
            &[
                (":method", "CONNECT"),
                (":authority", "proxy.example.com:443"),
            ],
            5,
        ),
    ];
    for &(label, headers, body_len) in rejected_cases {
        assert_eq!(
            validate_h2_downgrade_headers(headers, body_len),
            Err(SmugglingError::HttpSmugglingRejected),
            "expected RFC 9113 H2 downgrade guard to reject ({label}): {headers:?}"
        );
    }
}

#[test]
fn chunked_body_iter_and_limits_enforce_zero_copy_bounds_and_smuggling_guards() {
    assert_eq!(
        ChunkedDecodeLimits::try_new(0, 3, 8),
        Err(SmugglingError::InvalidDecodeLimits)
    );
    assert_eq!(
        ChunkedDecodeLimits::try_new(16, 0, 8),
        Err(SmugglingError::InvalidDecodeLimits)
    );
    assert_eq!(
        ChunkedDecodeLimits::try_new(16, 3, 0),
        Err(SmugglingError::InvalidDecodeLimits)
    );
    assert_eq!(
        ChunkedDecodeLimits::try_new(usize::MAX, 3, 8),
        Err(SmugglingError::InvalidDecodeLimits)
    );
    assert_eq!(
        ChunkedDecodeLimits::try_new(16, usize::MAX, 8),
        Err(SmugglingError::InvalidDecodeLimits)
    );
    assert_eq!(
        ChunkedDecodeLimits::try_new(16, 3, usize::MAX),
        Err(SmugglingError::InvalidDecodeLimits)
    );
    assert_eq!(
        ChunkedDecodeLimits::try_new(8, 3, 16),
        Err(SmugglingError::InvalidDecodeLimits)
    );

    let limits = ChunkedDecodeLimits::try_new(16, 3, 8).unwrap();
    assert_eq!(limits.max_total_bytes(), 16);
    assert_eq!(limits.max_chunks(), 3);
    assert_eq!(limits.max_chunk_bytes(), 8);

    // Valid multi-chunk stream (including uppercase hex)
    let raw = b"5\r\nhello\r\n1\r\n \r\n5\r\nworld\r\n0\r\n\r\n";
    let chunks: Vec<&[u8]> = ChunkedBodyIter::new(raw, limits)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        chunks,
        vec![b"hello".as_slice(), b" ".as_slice(), b"world".as_slice()]
    );
    assert_eq!(
        validate_chunked_body_with_limits(raw, limits),
        Ok(b"hello world".to_vec())
    );

    // Valid empty chunked body (`0\r\n\r\n`)
    let mut empty_iter =
        ChunkedBodyIter::new(b"0\r\n\r\n", ChunkedDecodeLimits::try_new(1, 1, 1).unwrap());
    assert_eq!(empty_iter.next(), None);
    assert_eq!(empty_iter.next(), None);
    assert_eq!(validate_chunked_body(b"0\r\n\r\n"), Ok(Vec::new()));

    // Exceeds max_chunk_bytes (9 > 8)
    assert_eq!(
        validate_chunked_body_with_limits(b"9\r\n123456789\r\n0\r\n\r\n", limits),
        Err(SmugglingError::MalformedChunkedBody)
    );

    // Exceeds max_chunks (4 > 3)
    assert_eq!(
        validate_chunked_body_with_limits(
            b"1\r\na\r\n1\r\nb\r\n1\r\nc\r\n1\r\nd\r\n0\r\n\r\n",
            limits
        ),
        Err(SmugglingError::MalformedChunkedBody)
    );

    // Exceeds max_total_bytes (8 + 8 + 1 = 17 > 16)
    assert_eq!(
        validate_chunked_body_with_limits(
            b"8\r\n12345678\r\n8\r\n12345678\r\n1\r\nx\r\n0\r\n\r\n",
            limits
        ),
        Err(SmugglingError::MalformedChunkedBody)
    );

    // Chunk extensions, trailing smuggled bytes, missing terminator, empty input
    for bad in [
        b"".as_slice(),
        b"5;ext=1\r\nhello\r\n0\r\n\r\n".as_slice(),
        b"5\r\nhello\r\n".as_slice(),
        b"0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n".as_slice(),
        b"0\r\nX-Trailer: 1\r\n\r\n".as_slice(),
        b"5\r\nhello\n0\r\n\r\n".as_slice(),
    ] {
        let mut iter = ChunkedBodyIter::new(bad, ChunkedDecodeLimits::default());
        let mut saw_err = false;
        for item in &mut iter {
            if let Err(err) = item {
                assert_eq!(err, SmugglingError::MalformedChunkedBody);
                saw_err = true;
                break;
            }
        }
        assert!(saw_err, "expected ChunkedBodyIter to reject {bad:?}");
        // Fused after error
        assert_eq!(iter.next(), None);
        assert_eq!(
            validate_chunked_body(bad),
            Err(SmugglingError::MalformedChunkedBody)
        );
    }
}

#[test]
fn graphql_pagination_cost_multiplication_rejects_amplified_queries() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(5)
        .unwrap()
        .try_with_max_aliases(4)
        .unwrap()
        .try_with_max_cost(500)
        .unwrap()
        .try_with_max_batch_size(5)
        .unwrap();

    // Nested pagination explosion: 10,000 * 10,000 = 100,000,000+ cost -> rejected
    let bomb = "query { users(first: 10000) { posts(first: 10000) { id } } }";
    assert!(matches!(
        validate_graphql_document(bomb, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // `last` and `limit` pagination multipliers are also accounted for
    let limit_bomb = "query { users(limit: 100) { posts(last: 100) { id title } } }";
    assert!(matches!(
        validate_graphql_document(limit_bomb, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Paginated fragment spread multiplies expanded fragment cost
    let frag_bomb =
        "query { users(first: 300) { ...UserFields } } fragment UserFields on User { id email }";
    assert!(matches!(
        validate_graphql_document(frag_bomb, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Small bounded pagination passes with exact multiplied cost:
    // users(1) + 5 * (posts(1) + 4 * (id(1) + title(1))) = 1 + 5 * (1 + 8) = 46
    let ok_paginated = "query { users(first: 5) { posts(limit: 4) { id title } } }";
    let report = validate_graphql_document(ok_paginated, &policy).unwrap();
    assert_eq!(report.estimated_cost, 46);

    // Variable pagination with large default integer is rejected
    let var_default_bomb =
        "query($n: Int = 10000) { users(first: $n) { posts(first: $n) { id } } }";
    assert!(matches!(
        validate_graphql_document(var_default_bomb, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Variable pagination without a default fails closed against max_cost
    let var_unbounded = "query($n: Int!) { users(limit: $n) { id } }";
    assert!(matches!(
        validate_graphql_document(var_unbounded, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Static validation fails closed even when small variable defaults are declared,
    // because runtime JSON variables can override declared defaults.
    let var_ok =
        "query($u: Int = 5, $p: Int = 4) { users(first: $u) { posts(last: $p) { id title } } }";
    assert!(matches!(
        validate_graphql_document(var_ok, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Runtime variable validation: omitted variables fall back to small declared defaults:
    // users(1) + 5 * (posts(1) + 4 * (id(1) + title(1))) = 46
    let empty_vars: HashMap<&str, usize> = HashMap::new();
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
        validate_graphql_document_with_variables(var_unbounded, &bounded_runtime, &policy).unwrap();
    assert_eq!(bounded_report.estimated_cost, 11);

    // Runtime variable validation: large runtime overrides reject small-default queries
    let large_vars = HashMap::from([("u".to_string(), 1000usize)]);
    assert!(matches!(
        validate_graphql_document_with_variables(var_ok, &large_vars, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    let small_default_override =
        "query($n: Int = 1) { users(first: $n) { posts(first: $n) { id } } }";
    let huge_vars = HashMap::from([("n".to_string(), 100_000usize)]);
    assert!(matches!(
        validate_graphql_document_with_variables(small_default_override, &huge_vars, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));

    // Malformed variable headers remain rejected as Malformed
    let malformed_vars = "query($) { id }";
    assert_eq!(
        validate_graphql_document(malformed_vars, &policy),
        Err(GraphQlGuardError::Malformed)
    );
    assert_eq!(
        validate_graphql_document_with_variables(malformed_vars, &empty_vars, &policy),
        Err(GraphQlGuardError::Malformed)
    );

    // Empty and operation-less (fragment-only) documents must be rejected as Malformed
    for op_less in ["", "   \n\t  ", "fragment OnlyFrag on User { id }"] {
        assert_eq!(
            validate_graphql_document(op_less, &policy),
            Err(GraphQlGuardError::Malformed),
            "expected Malformed for {op_less:?}"
        );
        assert_eq!(
            validate_graphql_document_with_variables(op_less, &empty_vars, &policy),
            Err(GraphQlGuardError::Malformed),
            "expected Malformed with variables for {op_less:?}"
        );
    }

    // Fragment variables resolve against the referencing operation's declared defaults
    let frag_default_query = "query($n: Int = 5) { ...UserPage } fragment UserPage on Query { users(first: $n) { id title } }";
    // Static validation without runtime variables still fails closed
    assert!(matches!(
        validate_graphql_document(frag_default_query, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));
    // With empty runtime variables, $n falls back to operation default 5:
    // users(1) + 5 * (id(1) + title(1)) = 11
    let frag_default_report =
        validate_graphql_document_with_variables(frag_default_query, &empty_vars, &policy).unwrap();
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
    assert!(matches!(
        validate_graphql_document_with_variables(multi_op_bomb, &empty_vars, &policy),
        Err(GraphQlGuardError::CostExceeded { cost, max: 500 }) if cost > 500
    ));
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
            Err(RedirectError::UnsafeRedirect),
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
        Err(RedirectError::UnsafeRedirect)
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
            Err(RedirectError::UnsafeRedirect),
            "expected invalid/disallowed IPv6 redirect to be rejected: {bad_ipv6}"
        );
    }

    // Canonical IPv6 matching ([2001:db8::01] == [2001:db8::1])
    assert!(validate_safe_redirect("https://[2001:db8::01]/home", &ipv6_allowed).is_ok());
    assert!(
        validate_safe_redirect(
            "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443/home",
            &ipv6_allowed
        )
        .is_ok()
    );

    // DNS label and stray bracket rejection even when echoed in allowlist
    let overlong_label = "a".repeat(64);
    for bad_host in [
        "-bad.example.com",
        "bad-.example.com",
        "a..example.com",
        "app[1].example.com",
        "app.example.com]",
        overlong_label.as_str(),
    ] {
        let target = format!("https://{bad_host}/home");
        assert_eq!(
            validate_safe_redirect(&target, &[bad_host]),
            Err(RedirectError::UnsafeRedirect),
            "expected invalid DNS/bracket redirect to be rejected: {target}"
        );
    }
}

#[test]
fn cache_key_isolates_methods_rejects_non_cacheable_and_blocks_trailing_space_deception() {
    let policy = CacheKeyPolicy::untrusted_edge(&["lang"], &["/account"]);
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
            Err(CacheError::CachePolicyViolation),
            "expected non-cacheable method {method} (body_len={body_len}) to be rejected"
        );
    }

    // Trailing percent-encoded space / whitespace and internal space bypasses on sensitive paths
    for bad_path in [
        "/account/settings/profile.css%20",
        "/account/settings/profile.css%20/",
        "/account/settings/profile.js%20%20",
        "/account/settings/profile.css%c2%a0",
        "/account%20/x.css",
        "/account%20.css",
        "/account /x.css",
    ] {
        let req = CacheKeyRequest {
            path: bad_path,
            ..get_req
        };
        assert_eq!(
            canonicalize_cache_key(&req, &policy),
            Err(CacheError::CachePolicyViolation),
            "expected space/whitespace cache deception path to be rejected: {bad_path:?}"
        );
    }

    // Percent-encoded spaces in allowed query parameters remain accepted
    let spaced_query_req = CacheKeyRequest {
        query: Some("lang=en%20US"),
        ..get_req
    };
    assert_eq!(
        canonicalize_cache_key(&spaced_query_req, &policy).unwrap(),
        "GET https://app.example.com/docs?lang=en%20US"
    );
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
            validate_h2_downgrade_headers(
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":path", "/"),
                    ("host", valid_host),
                ],
                0
            )
            .is_ok(),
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
        "a..example.com",
        "app[1].example.com",
        "app.example.com]",
        "[not-ipv6]",
        "[::1]:0",
        "[::1]extra",
        "[::1]]",
        "[[::1]]",
    ] {
        let raw = format!("GET / HTTP/1.1\r\nHost: {bad_host}\r\n\r\n");
        assert_eq!(
            parse_http1_framing(&raw),
            Err(SmugglingError::HttpSmugglingRejected),
            "expected HTTP/1.1 Host to be rejected: {bad_host:?}"
        );
        assert_eq!(
            validate_h2_downgrade_headers(
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":path", "/"),
                    ("host", bad_host),
                ],
                0
            ),
            Err(SmugglingError::HttpSmugglingRejected),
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
            Err(RedirectError::UnsafeRedirect),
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
            Err(SmugglingError::HttpSmugglingRejected),
            "expected leading-zero/signed HTTP/1.1 Host to be rejected: {bad_host:?}"
        );
        assert_eq!(
            validate_h2_downgrade_headers(
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":path", "/"),
                    ("host", bad_host),
                ],
                0
            ),
            Err(SmugglingError::HttpSmugglingRejected),
            "expected leading-zero/signed HTTP/2 Host to be rejected: {bad_host:?}"
        );
    }

    // Segment-boundary prefix matching: sibling paths like /accountant/logo.css and /admin-public/app.js
    // must be allowed while /account/logo.css and /admin/panel.js remain blocked.
    let policy = CacheKeyPolicy::untrusted_edge(&[], &["/account", "/admin", ""]);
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
            Err(CacheError::CachePolicyViolation),
            "expected sensitive path to stay blocked: {blocked_path:?}"
        );
    }

    // Root sensitive prefix "/" must match all rooted paths
    let root_policy = CacheKeyPolicy::untrusted_edge(&[], &["/"]);
    let public_asset = CacheKeyRequest {
        path: "/public/logo.css",
        ..base
    };
    assert_eq!(
        canonicalize_cache_key(&public_asset, &root_policy),
        Err(CacheError::CachePolicyViolation)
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
        Err(WebhookError::ReplayedNonce)
    );

    // 3. استبدال الـ nonce بآخر مزوَّر مع نفس التوقيع يُرفض قبل لمس الكاش
    assert_eq!(
        verifier.verify(ts + 26, ts, "evt_forged", body, &sig),
        Err(WebhookError::InvalidSignature)
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

    // 4. طابع زمني خارج نافذة الـ 300 ثانية يُرفض
    let stale_sig = verifier.sign(ts, "evt_2", body).unwrap();
    assert_eq!(
        verifier.verify(ts + 301, ts, "evt_2", body, &stale_sig),
        Err(WebhookError::StaleTimestamp)
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

    // 5. حماية من فيضان الطرح عند i64::MIN (abs_diff لا يهلع ولا يلتف)
    let extreme_ts = ts.wrapping_sub(i64::MIN);
    let extreme_sig = verifier.sign(extreme_ts, "evt_3", body).unwrap();
    assert_eq!(
        verifier.verify(ts, extreme_ts, "evt_3", body, &extreme_sig),
        Err(WebhookError::StaleTimestamp)
    );
    let min_sig = verifier.sign(i64::MIN, "evt_min", body).unwrap();
    assert_eq!(
        verifier.verify(ts, i64::MIN, "evt_min", body, &min_sig),
        Err(WebhookError::StaleTimestamp)
    );

    // 6. nonce فارغ يُرفض
    assert_eq!(verifier.sign(ts, "", body), Err(WebhookError::EmptyNonce));
    assert_eq!(
        verifier.verify(ts, ts, "", body, &sig),
        Err(WebhookError::EmptyNonce)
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
        Err(WebhookError::InvalidSignature)
    );
}

#[test]
fn webhook_verifier_rejects_weak_secret_malformed_hex_and_avoids_cache_pollution() {
    assert_eq!(
        WebhookVerifier::try_new(vec![0u8; 31]).unwrap_err(),
        WebhookError::WeakSecret
    );
    assert_eq!(
        WebhookVerifier::try_new(Vec::new()).unwrap_err(),
        WebhookError::WeakSecret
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
            Err(WebhookError::MalformedSignature),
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
            Err(WebhookError::InvalidSignature)
        );
    }
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
    assert_eq!(
        verifier.verify(ts + 1, ts, "evt_1", body, &valid_sig_1),
        Err(WebhookError::ReplayedNonce)
    );

    // الرفض المغلق (Fail-Closed) عند تشبّع السعة (max_nonces = 2) لمنع إخلاء nonces حيّة وقبول إعادة التشغيل
    let valid_sig_2 = verifier.sign(ts, "evt_2", body).unwrap();
    let valid_sig_3 = verifier.sign(ts, "evt_3", body).unwrap();
    assert_eq!(verifier.verify(ts, ts, "evt_2", body, &valid_sig_2), Ok(()));
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 2);
    let err = verifier
        .verify(ts, ts, "evt_3", body, &valid_sig_3)
        .unwrap_err();
    assert_eq!(err, WebhookError::NonceCapacityExceeded);
    assert_eq!(
        ProtocolError::from(err),
        ProtocolError::Webhook(WebhookError::NonceCapacityExceeded)
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 2);
    // evt_1 و evt_2 يظلان محميين من إعادة التشغيل دون إخلاء
    assert_eq!(
        verifier.verify(ts + 2, ts, "evt_1", body, &valid_sig_1),
        Err(WebhookError::ReplayedNonce)
    );
    assert_eq!(
        verifier.verify(ts + 2, ts, "evt_2", body, &valid_sig_2),
        Err(WebhookError::ReplayedNonce)
    );

    // بعد انتهاء نافذة الحداثة (ts + 301) يُقلَّم المخزن وتُقبل الطلبات الجديدة مجددًا
    let ts_after = ts + 301;
    let valid_sig_4 = verifier.sign(ts_after, "evt_4", body).unwrap();
    assert_eq!(
        verifier.verify(ts_after, ts_after, "evt_4", body, &valid_sig_4),
        Ok(())
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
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

#[test]
fn protocol_guards_implement_zeroize_on_drop() {
    rl_test_utils::assert_zeroize_on_drop::<WebhookVerifier>();
    rl_test_utils::assert_zeroize_on_drop::<IdempotentReservationGuard>();
}

#[test]
fn ssrf_pinned_webhook_target_blocks_numeric_ip_pinning_bypasses() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let public_pinned = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);

    // Valid domain URL bound to validated public IP
    let domain_ok =
        validate_pinned_webhook_target("https://hooks.example.com/events", public_pinned)
            .expect("public domain with matching pinned public IP must succeed");
    assert_eq!(domain_ok.host(), "hooks.example.com");
    assert_eq!(domain_ok.pinned_addr(), public_pinned);

    // Valid public IP literal matching pinned IP and port
    let ip_ok = validate_pinned_webhook_target("https://93.184.216.34/events", public_pinned)
        .expect("matching public IP literal must succeed");
    assert_eq!(ip_ok.pinned_addr(), public_pinned);

    // Numeric IP literals pointing to loopback/IMDS/private/CGNAT/IPv6/legacy-IPv4 must fail
    // even when caller supplies a safe pinned public SocketAddr (reqwest::ClientBuilder::resolve
    // ignores overrides for numeric IP URLs).
    for bypass_url in [
        "http://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
        "https://100.64.0.1/cgnat",
        "https://[::1]/admin",
        "https://[::ffff:127.0.0.1]/admin",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://2130706433/admin",
        "https://0x7f000001/admin",
        "https://0177.0.0.1/admin",
        "https://localhost/admin",
        "https://1.1.1.1/different-public-ip",
    ] {
        assert!(
            validate_pinned_webhook_target(bypass_url, public_pinned).is_err(),
            "validate_pinned_webhook_target must reject bypass URL {bypass_url}"
        );
    }

    // Unsafe pinned SocketAddr must always be rejected even for a domain URL
    let loopback_pinned = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    assert_eq!(
        validate_pinned_webhook_target("https://hooks.example.com/events", loopback_pinned),
        Err(SsrfError::BlockedIp)
    );
}
