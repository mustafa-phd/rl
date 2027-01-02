use super::*;

#[test]
fn http1_framing_rejects_cl_te_smuggling_and_duplicate_cl() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("http_edge.rs"))
        .expect("http_edge.rs must parse cleanly");
    ast.assert_non_exhaustive("src/http_edge.rs", &["HttpEdgeError"])
        .expect("حارس #[non_exhaustive] على HttpEdgeError");

    assert_eq!(validate_http1_framing(&[]), Ok(Http1BodyFraming::Empty));
    assert_eq!(
        validate_http1_framing(&[("Host", "edge.example")]),
        Ok(Http1BodyFraming::Empty)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "64")]),
        Ok(Http1BodyFraming::ContentLength(64))
    );
    assert_eq!(
        validate_http1_framing(&[("content-length", "10"), ("Content-Length", "10")]),
        Ok(Http1BodyFraming::ContentLength(10))
    );
    assert_eq!(
        validate_http1_framing(&[("Transfer-Encoding", "chunked")]),
        Ok(Http1BodyFraming::Chunked)
    );
    assert_eq!(
        validate_http1_framing(&[("transfer-encoding", " CHUNKED ")]),
        Ok(Http1BodyFraming::Chunked)
    );
    // CL.TE and TE.CL smuggling orders must both be rejected
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "10"), ("Transfer-Encoding", "chunked")]),
        Err(HttpEdgeError::ConflictingFraming)
    );
    assert_eq!(
        validate_http1_framing(&[("transfer-encoding", "chunked"), ("content-length", "10")]),
        Err(HttpEdgeError::ConflictingFraming)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "10"), ("Content-Length", "12")]),
        Err(HttpEdgeError::InvalidContentLength)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "abc")]),
        Err(HttpEdgeError::InvalidContentLength)
    );
    // RFC 9112 requires 1*DIGIT: signed "+10", empty, comma-separated, or u64::MAX+1 overflow must be rejected
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "+10")]),
        Err(HttpEdgeError::InvalidContentLength)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "")]),
        Err(HttpEdgeError::InvalidContentLength)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "10, 10")]),
        Err(HttpEdgeError::InvalidContentLength)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "18446744073709551616")]),
        Err(HttpEdgeError::InvalidContentLength)
    );
    // Unsupported, comma-separated, or duplicate Transfer-Encoding must be rejected
    assert_eq!(
        validate_http1_framing(&[("Transfer-Encoding", "gzip")]),
        Err(HttpEdgeError::InvalidTransferEncoding)
    );
    assert_eq!(
        validate_http1_framing(&[("Transfer-Encoding", "gzip, chunked")]),
        Err(HttpEdgeError::InvalidTransferEncoding)
    );
    assert_eq!(
        validate_http1_framing(&[("Transfer-Encoding", "chunked, chunked")]),
        Err(HttpEdgeError::InvalidTransferEncoding)
    );
    assert_eq!(
        validate_http1_framing(&[
            ("Transfer-Encoding", "chunked"),
            ("transfer-encoding", "chunked"),
        ]),
        Err(HttpEdgeError::InvalidTransferEncoding)
    );
    // RFC 9110 §5.6.2 invalid tchar header names and RFC 9110 CTL/non-ASCII header values must be rejected; HTAB is allowed
    for bad_name in ["", "Bad Name", "Bad:Name", "Content\tLength"] {
        assert_eq!(
            validate_http1_framing(&[(bad_name, "value")]),
            Err(HttpEdgeError::InvalidHeaderName)
        );
    }
    assert_eq!(
        validate_http1_framing(&[("X-Custom", "ok\tvalue"), ("Content-Length", "\t64\t")]),
        Ok(Http1BodyFraming::ContentLength(64))
    );
    for bad_val in [
        "ok\r\nX-Injected: 1",
        "ok\nfoo",
        "ok\rbar",
        "ok\0baz",
        "ok\u{0080}nonascii",
        "ok\u{00FF}latin1",
        "ok\u{0627}arabic",
    ] {
        assert_eq!(
            validate_http1_framing(&[("X-Custom", bad_val)]),
            Err(HttpEdgeError::InvalidHeaderValue)
        );
    }
    for ctl in (0x00u8..=0x08).chain(0x0Bu8..=0x1F).chain([0x7F]) {
        let bad_val = format!("ok{}val", char::from(ctl));
        assert_eq!(
            validate_http1_framing(&[("X-Custom", &bad_val)]),
            Err(HttpEdgeError::InvalidHeaderValue),
            "CTL byte 0x{ctl:02X} must be rejected in header value"
        );
    }
}

#[test]
fn reverse_proxy_xff_enforces_trusted_peer_boundary() {
    let untrusted = Ipv4Addr::new(203, 0, 113, 9);
    assert_eq!(
        sanitize_forwarded_for(untrusted, false, Some("1.2.3.4")),
        "203.0.113.9"
    );

    let trusted = Ipv4Addr::new(10, 0, 0, 5);
    assert_eq!(
        sanitize_forwarded_for(trusted, true, Some("198.51.100.2")),
        "198.51.100.2, 10.0.0.5"
    );
    assert_eq!(
        sanitize_forwarded_for(trusted, true, Some("  198.51.100.2  ")),
        "198.51.100.2, 10.0.0.5"
    );
    assert_eq!(
        sanitize_forwarded_for(trusted, true, Some("   ")),
        "10.0.0.5"
    );
    assert_eq!(sanitize_forwarded_for(trusted, true, None), "10.0.0.5");
    // HTAB (\t) is valid RFC 9110 field-value whitespace and must be accepted
    assert_eq!(
        sanitize_forwarded_for(trusted, true, Some("\t198.51.100.2\t")),
        "198.51.100.2, 10.0.0.5"
    );
    assert_eq!(
        sanitize_forwarded_for(trusted, true, Some("198.51.100.2,\t198.51.100.3")),
        "198.51.100.2,\t198.51.100.3, 10.0.0.5"
    );
    // RFC 9110 CTL bytes and non-ASCII bytes in X-Forwarded-For from a trusted peer must fail closed to peer_ip
    for injected in [
        "198.51.100.2\r\nX-Admin: true",
        "198.51.100.2\nX-Injected: 1",
        "198.51.100.2\rX-Injected: 1",
        "198.51.100.2\0evil",
        "198.51.100.2\u{0080}evil",
        "198.51.100.2\u{00FF}evil",
        "198.51.100.2\u{0627}evil",
    ] {
        assert_eq!(
            sanitize_forwarded_for(trusted, true, Some(injected)),
            "10.0.0.5"
        );
    }
    for ctl in (0x00u8..=0x08).chain(0x0Bu8..=0x1F).chain([0x7F]) {
        let injected = format!("198.51.100.2{}evil", char::from(ctl));
        assert_eq!(
            sanitize_forwarded_for(trusted, true, Some(&injected)),
            "10.0.0.5",
            "CTL byte 0x{ctl:02X} must fail closed in sanitize_forwarded_for"
        );
    }
}

#[test]
fn p2c_load_balancer_picks_least_loaded_healthy_candidate() {
    let nodes = [
        BackendLoad {
            id: 1,
            healthy: true,
            inflight: 40,
        },
        BackendLoad {
            id: 2,
            healthy: true,
            inflight: 5,
        },
        BackendLoad {
            id: 3,
            healthy: false,
            inflight: 0,
        },
        BackendLoad {
            id: 4,
            healthy: true,
            inflight: 5,
        },
    ];
    assert_eq!(select_p2c_backend(&nodes, 0, 1), Ok(2));
    // a.inflight < b.inflight must pick a (id 2 over id 1)
    assert_eq!(select_p2c_backend(&nodes, 1, 0), Ok(2));
    assert_eq!(select_p2c_backend(&nodes, 0, 2), Ok(1));
    assert_eq!(select_p2c_backend(&nodes, 2, 1), Ok(2));
    // Equal inflight picks idx_a's backend id
    assert_eq!(select_p2c_backend(&nodes, 1, 3), Ok(2));
    assert_eq!(select_p2c_backend(&nodes, 3, 1), Ok(4));
    assert_eq!(
        select_p2c_backend(&nodes, 2, 99),
        Err(HttpEdgeError::NoHealthyBackend)
    );
}
