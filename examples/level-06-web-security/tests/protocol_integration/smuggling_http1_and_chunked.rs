use super::*;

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
    // رفض إشارة `+` أو `-` أو أي بادئة غير ست عشرية في حجم القطعة (مثل `+4`)
    for bad_chunk_size in [
        b"+4\r\ntest\r\n0\r\n\r\n".as_slice(),
        b"-4\r\ntest\r\n0\r\n\r\n".as_slice(),
        b" 4\r\ntest\r\n0\r\n\r\n".as_slice(),
        b"0x4\r\ntest\r\n0\r\n\r\n".as_slice(),
    ] {
        assert_eq!(
            validate_chunked_body(bad_chunk_size),
            Err(SmugglingError::MalformedChunkedBody),
            "chunked parser must reject non-hex/signed size prefix: {bad_chunk_size:?}"
        );
    }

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
