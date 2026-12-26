use super::*;

#[test]
fn chunked_body_iter_rejects_oversized_crlf_less_and_edge_headers() {
    let limits = ChunkedDecodeLimits::default();

    // 4 MiB CRLF-less bodies (all-hex and non-hex) reject immediately on first next().
    let hex_flood = vec![b'a'; 4 * 1024 * 1024];
    let mut iter_hex = ChunkedBodyIter::new(&hex_flood, limits);
    assert_eq!(
        iter_hex.next(),
        Some(Err(SmugglingError::MalformedChunkedBody))
    );
    assert_eq!(iter_hex.next(), None);

    let non_hex_flood = vec![b'x'; 4 * 1024 * 1024];
    let mut iter_non_hex = ChunkedBodyIter::new(&non_hex_flood, limits);
    assert_eq!(
        iter_non_hex.next(),
        Some(Err(SmugglingError::MalformedChunkedBody))
    );
    assert_eq!(iter_non_hex.next(), None);

    // usize::MAX hex, 17-digit hex overflow, extensions, bare LF/CR, empty/truncated headers.
    let max_hex = format!("{:x}\r\n", usize::MAX);
    let overflow_hex = format!("1{:0width$}\r\n", 0, width = (usize::BITS as usize) / 4);
    for bad in [
        max_hex.as_bytes(),
        overflow_hex.as_bytes(),
        b"5;ext=1\r\nhello\r\n0\r\n\r\n".as_slice(),
        b"5\nhello\r\n0\r\n\r\n".as_slice(),
        b"5\rhello\r\n0\r\n\r\n".as_slice(),
        b"\r\n0\r\n\r\n".as_slice(),
        b"5".as_slice(),
        b"5\r".as_slice(),
        b"".as_slice(),
    ] {
        let mut iter = ChunkedBodyIter::new(bad, limits);
        assert_eq!(
            iter.next(),
            Some(Err(SmugglingError::MalformedChunkedBody)),
            "expected MalformedChunkedBody for {bad:?}"
        );
        assert_eq!(iter.next(), None);
    }
}

#[test]
fn parse_http1_framing_single_pass_rejects_smuggling_edge_cases() {
    assert_eq!(
        parse_http1_framing(
            "POST /api HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\n"
        ),
        Ok(Http1Framing::ContentLength(5))
    );
    assert_eq!(
        parse_http1_framing("GET /legacy HTTP/1.0\r\n\r\n"),
        Ok(Http1Framing::NoBody)
    );

    for bad in [
        "",
        "\r\n\r\n",
        "GET / HTTP/1.1\nHost: example.com\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.com\n\r\n",
        "GET / HTTP/1.1\rHost: example.com\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.com\r\n",
        "GET /\0 HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.com\0\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nGET /admin HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\nHost: example.com\r\n\r\n",
    ] {
        assert_eq!(
            parse_http1_framing(bad),
            Err(SmugglingError::HttpSmugglingRejected),
            "expected HttpSmugglingRejected for {bad:?}"
        );
    }
}

#[test]
fn parse_http1_framing_rejects_non_ascii_and_fragment_targets() {
    for bad in [
        "GET /admin/\u{00e9} HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET /admin#frag HTTP/1.1\r\nHost: example.com\r\n\r\n",
    ] {
        assert_eq!(
            parse_http1_framing(bad),
            Err(SmugglingError::HttpSmugglingRejected),
            "expected HttpSmugglingRejected for {bad:?}"
        );
    }
}
