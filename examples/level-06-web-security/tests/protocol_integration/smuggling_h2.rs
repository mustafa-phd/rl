use super::*;

type HeaderSlice<'a> = &'a [(&'a str, &'a str)];

// 1. Valid RFC 9113 §8.3.1 & §8.5 request pseudo-header sets
const VALID_H2_CASES: &[(HeaderSlice<'static>, usize)] = &[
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

// 2. Rejected RFC 9113 violations
const REJECTED_H2_CASES: &[(&str, HeaderSlice<'static>, usize)] = &[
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
        "CONNECT portless :authority hostname rejected",
        &[(":method", "CONNECT"), (":authority", "example.com")],
        0,
    ),
    (
        "CONNECT portless :authority IPv6 rejected",
        &[(":method", "CONNECT"), (":authority", "[2001:db8::1]")],
        0,
    ),
    (
        "CONNECT portless :authority with matching host rejected",
        &[
            (":method", "CONNECT"),
            (":authority", "example.com"),
            ("host", "example.com"),
        ],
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

#[test]
fn h2_downgrade_enforces_rfc9113_pseudo_header_state_machine_and_authority_parity() {
    for &(headers, body_len) in VALID_H2_CASES {
        assert_eq!(
            validate_h2_downgrade_headers(headers, body_len),
            Ok(()),
            "expected RFC 9113 H2 downgrade guard to accept {headers:?}"
        );
    }
    for &(label, headers, body_len) in REJECTED_H2_CASES {
        assert_eq!(
            validate_h2_downgrade_headers(headers, body_len),
            Err(SmugglingError::HttpSmugglingRejected),
            "expected RFC 9113 H2 downgrade guard to reject ({label}): {headers:?}"
        );
    }
}
