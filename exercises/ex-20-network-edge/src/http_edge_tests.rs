use super::*;

#[test]
fn http1_framing_rejects_cl_te_smuggling_and_duplicate_cl() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("http_edge.rs"))
        .expect("http_edge.rs must parse cleanly");
    ast.assert_non_exhaustive("src/http_edge.rs", &["HttpEdgeDrillError"])
        .expect("حارس #[non_exhaustive] على HttpEdgeDrillError");

    assert_eq!(validate_http1_framing(&[]), Ok(Http1Framing::Empty));
    assert_eq!(
        validate_http1_framing(&[("Host", "edge.example")]),
        Ok(Http1Framing::Empty)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "64")]),
        Ok(Http1Framing::ContentLength(64))
    );
    assert_eq!(
        validate_http1_framing(&[("content-length", "10"), ("Content-Length", "10")]),
        Ok(Http1Framing::ContentLength(10))
    );
    assert_eq!(
        validate_http1_framing(&[("Transfer-Encoding", "chunked")]),
        Ok(Http1Framing::Chunked)
    );
    assert_eq!(
        validate_http1_framing(&[("transfer-encoding", " CHUNKED ")]),
        Ok(Http1Framing::Chunked)
    );
    // CL.TE and TE.CL smuggling orders must both be rejected
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "10"), ("Transfer-Encoding", "chunked")]),
        Err(HttpEdgeDrillError::ConflictingFraming)
    );
    assert_eq!(
        validate_http1_framing(&[("transfer-encoding", "chunked"), ("content-length", "10")]),
        Err(HttpEdgeDrillError::ConflictingFraming)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "10"), ("Content-Length", "12")]),
        Err(HttpEdgeDrillError::InvalidContentLength)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "abc")]),
        Err(HttpEdgeDrillError::InvalidContentLength)
    );
    // RFC 9112 requires 1*DIGIT: signed "+10", empty, or u64::MAX+1 overflow must be rejected
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "+10")]),
        Err(HttpEdgeDrillError::InvalidContentLength)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "")]),
        Err(HttpEdgeDrillError::InvalidContentLength)
    );
    assert_eq!(
        validate_http1_framing(&[("Content-Length", "18446744073709551616")]),
        Err(HttpEdgeDrillError::InvalidContentLength)
    );
    // Unsupported or duplicate Transfer-Encoding must be rejected
    assert_eq!(
        validate_http1_framing(&[("Transfer-Encoding", "gzip")]),
        Err(HttpEdgeDrillError::InvalidTransferEncoding)
    );
    assert_eq!(
        validate_http1_framing(&[
            ("Transfer-Encoding", "chunked"),
            ("transfer-encoding", "chunked"),
        ]),
        Err(HttpEdgeDrillError::InvalidTransferEncoding)
    );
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
        Err(HttpEdgeDrillError::NoHealthyBackend)
    );
}
