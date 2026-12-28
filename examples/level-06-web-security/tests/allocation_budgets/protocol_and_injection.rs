use std::borrow::Cow;
use std::net::SocketAddr;
use std::str::FromStr;

use level_06_web_security::access::sanitize_csv_cell;
use level_06_web_security::injection::{
    ImageFormat, InjectionError, OrderByClause, SortColumn, SortDirection, escape_html,
    strip_jpeg_exif_metadata, validate_image_upload,
};
use level_06_web_security::protocol::{
    ChunkedBodyIter, ChunkedDecodeLimits, Http1Framing, SmugglingError, SsrfError,
    looks_like_legacy_numeric_ipv4, parse_http1_framing, validate_chunked_body,
    validate_chunked_body_with_limits, validate_h2_downgrade_headers,
    validate_pinned_webhook_target,
};
use rl_alloc_counter::{AllocDelta, assert_max_allocs, assert_zero_allocs};

use super::ALLOC;

pub(crate) fn assert_ssrf_host_checks_zero_allocs() {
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
        let matched = assert_zero_allocs(&ALLOC, "looks_like_legacy_numeric_ipv4", || {
            looks_like_legacy_numeric_ipv4(host)
        });
        assert_eq!(
            matched, expected,
            "unexpected numeric-IP result for {host:?}"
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
        let res = assert_zero_allocs(
            &ALLOC,
            "validate_pinned_webhook_target (blocked IP rejection)",
            || validate_pinned_webhook_target(blocked_url, public_pin_80),
        );
        assert_eq!(
            res,
            Err(SsrfError::BlockedIp),
            "expected {blocked_url:?} to be blocked"
        );
    }

    let mismatch_res = assert_zero_allocs(
        &ALLOC,
        "validate_pinned_webhook_target (pinned IP mismatch)",
        || validate_pinned_webhook_target("https://1.1.1.1/hook", public_pin_443),
    );
    assert_eq!(mismatch_res, Err(SsrfError::PinnedIpMismatch));
}

pub(crate) fn assert_injection_and_csv_zero_allocs() {
    const CONST_ORDER: &str = OrderByClause {
        column: SortColumn::CreatedAt,
        direction: SortDirection::Desc,
    }
    .to_sql();
    assert_eq!(CONST_ORDER, "ORDER BY created_at DESC");

    let parsed_order = assert_zero_allocs(&ALLOC, "OrderByClause::parse + const fn to_sql", || {
        let clause = OrderByClause::parse("invoice_total", "asc").unwrap();
        clause.to_sql()
    });
    assert_eq!(parsed_order, "ORDER BY invoice_total ASC");

    let clean_html = "Hello, Rust 2024 security readers! 12345";
    let html_out = assert_zero_allocs(&ALLOC, "escape_html (clean input)", || {
        escape_html(clean_html)
    });
    assert!(matches!(html_out, Cow::Borrowed(s) if s == clean_html));

    let clean_csv = "regular_cell_value_42";
    let csv_out = assert_zero_allocs(&ALLOC, "sanitize_csv_cell (clean input)", || {
        sanitize_csv_cell(clean_csv)
    });
    assert!(matches!(csv_out, Cow::Borrowed(s) if s == clean_csv));

    let minimal_png = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // PNG magic
        0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', // IHDR length=13
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
        0x08, 0x02, 0x00, 0x00, 0x00, // 8-bit RGB
        0x90, 0x77, 0x53, 0xDE, // IHDR CRC
        0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', // IEND length=0
        0xAE, 0x42, 0x60, 0x82, // IEND CRC
    ];
    let png_res = assert_zero_allocs(&ALLOC, "validate_image_upload (single-pass PNG)", || {
        validate_image_upload(&minimal_png, 1024)
    });
    assert_eq!(png_res, Ok(ImageFormat::Png));

    let non_img_res = assert_zero_allocs(
        &ALLOC,
        "validate_image_upload (header-first rejection)",
        || validate_image_upload(b"<svg onload=alert(1)></svg>", 1024),
    );
    assert_eq!(non_img_res, Err(InjectionError::UnsupportedImageFormat));

    assert_strip_jpeg_exif_alloc_budgets();
}

fn assert_strip_jpeg_exif_alloc_budgets() {
    // JPEG مقطوع بعد SOI وعلامة APP1 غير مكتملة (MalformedJpeg)
    let truncated_jpeg = [0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x20, b'E', b'x'];
    let trunc_res = assert_zero_allocs(
        &ALLOC,
        "strip_jpeg_exif_metadata (truncated malformed JPEG)",
        || strip_jpeg_exif_metadata(&truncated_jpeg),
    );
    assert_eq!(trunc_res, Err(InjectionError::MalformedJpeg));

    // JPEG صالح حتى EOI لكنه يحتوي بايتات ذيلية بعد EOI (MalformedJpeg)
    let trailing_jpeg = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
        0x00, // SOF0 1x1
        0xFF, 0xD9, // EOI
        0x00, 0x01, // trailing garbage
    ];
    let trailing_res = assert_zero_allocs(
        &ALLOC,
        "strip_jpeg_exif_metadata (trailing bytes after EOI)",
        || strip_jpeg_exif_metadata(&trailing_jpeg),
    );
    assert_eq!(trailing_res, Err(InjectionError::MalformedJpeg));

    // قنبلة بكسلات 65535x65535 في مقطع SOF0 (ImageDimensionsExceeded)
    let pixel_bomb_jpeg = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x01, 0x11,
        0x00, // SOF0 65535x65535
        0xFF, 0xD9, // EOI
    ];
    let bomb_res = assert_zero_allocs(
        &ALLOC,
        "strip_jpeg_exif_metadata (oversized 65535x65535 SOF)",
        || strip_jpeg_exif_metadata(&pixel_bomb_jpeg),
    );
    assert_eq!(bomb_res, Err(InjectionError::ImageDimensionsExceeded));

    // JPEG صالح مع مقطع EXIF: حجز واحد بالضبط بسعة الإخراج النهائي دون إعادة حجز
    let valid_exif_jpeg = [
        0xFF, 0xD8, // SOI
        0xFF, 0xE1, 0x00, 0x0A, b'E', b'x', b'i', b'f', 0x00, 0x00, 0x01, 0x02, // APP1 Exif
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
        0x00, // SOF0 1x1
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12, // SOS + scan
        0xFF, 0xD9, // EOI
    ];
    let stripped = assert_max_allocs(
        &ALLOC,
        "strip_jpeg_exif_metadata (valid JPEG with EXIF)",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || strip_jpeg_exif_metadata(&valid_exif_jpeg).unwrap(),
    );
    assert_eq!(stripped.len(), 28);
    assert_eq!(stripped.capacity(), 28);
}

fn assert_h2_downgrade_zero_allocs() {
    let valid_h2 = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "API.Example.com:443"),
        (":path", "/v1/orders?limit=10"),
        ("host", "api.example.com:443"),
        ("content-length", "12"),
    ];
    let h2_ok = assert_zero_allocs(&ALLOC, "validate_h2_downgrade_headers (valid)", || {
        validate_h2_downgrade_headers(&valid_h2, 12)
    });
    assert_eq!(h2_ok, Ok(()));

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
        let res = assert_zero_allocs(&ALLOC, "validate_h2_downgrade_headers (rejected)", || {
            validate_h2_downgrade_headers(headers, body_len)
        });
        assert_eq!(res, Err(SmugglingError::HttpSmugglingRejected));
    }
}

fn assert_chunked_body_budgets() {
    let valid_chunked = b"5\r\nhello\r\n1\r\n \r\n5\r\nworld\r\n0\r\n\r\n";
    let iter_total = assert_zero_allocs(&ALLOC, "ChunkedBodyIter (valid multi-chunk)", || {
        let mut total = 0usize;
        for chunk in ChunkedBodyIter::new(valid_chunked, ChunkedDecodeLimits::default()) {
            total += chunk.unwrap().len();
        }
        total
    });
    assert_eq!(iter_total, 11);

    let tight_limits = ChunkedDecodeLimits::try_new(8, 2, 5).unwrap();
    for bad_chunked in [
        b"5;ext=1\r\nhello\r\n0\r\n\r\n".as_slice(),
        b"0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n".as_slice(),
        b"6\r\n123456\r\n0\r\n\r\n".as_slice(),
        b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n".as_slice(),
    ] {
        let saw_err =
            assert_zero_allocs(&ALLOC, "ChunkedBodyIter (malformed/limit-exceeded)", || {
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
    }

    let one_alloc = AllocDelta {
        allocs: 1,
        reallocs: 0,
    };
    let decoded = assert_max_allocs(&ALLOC, "validate_chunked_body", one_alloc, || {
        validate_chunked_body(valid_chunked)
    });
    assert_eq!(decoded, Ok(b"hello world".to_vec()));

    let multi_chunk_limits = ChunkedDecodeLimits::try_new(64, 8, 16).unwrap();
    let decoded_limits = assert_max_allocs(
        &ALLOC,
        "validate_chunked_body_with_limits (valid multi-chunk)",
        one_alloc,
        || validate_chunked_body_with_limits(valid_chunked, multi_chunk_limits),
    );
    assert_eq!(decoded_limits, Ok(b"hello world".to_vec()));

    let empty_res = assert_zero_allocs(&ALLOC, "validate_chunked_body (empty)", || {
        validate_chunked_body(b"0\r\n\r\n")
    });
    assert_eq!(empty_res, Ok(Vec::new()));

    let rejected_res = assert_zero_allocs(
        &ALLOC,
        "validate_chunked_body_with_limits (rejected on first chunk)",
        || validate_chunked_body_with_limits(b"6\r\n123456\r\n0\r\n\r\n", tight_limits),
    );
    assert_eq!(rejected_res, Err(SmugglingError::MalformedChunkedBody));

    let mut valid_first_chunk_malformed_tail = b"1\r\na\r\n".to_vec();
    valid_first_chunk_malformed_tail.extend_from_slice(&[b'Z'; 4096]);
    for bad_after_first_chunk in [
        b"1\r\na\r\nZZZ\r\n".as_slice(),
        b"1\r\na\r\n0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n".as_slice(),
        valid_first_chunk_malformed_tail.as_slice(),
    ] {
        let late_err = assert_zero_allocs(
            &ALLOC,
            "validate_chunked_body_with_limits (rejected after valid first chunk)",
            || {
                validate_chunked_body_with_limits(
                    bad_after_first_chunk,
                    ChunkedDecodeLimits::default(),
                )
            },
        );
        assert_eq!(late_err, Err(SmugglingError::MalformedChunkedBody));
    }

    // Constant-bound rejection of 4 MiB CRLF-less bodies with zero allocations.
    let crlf_less_4mib = vec![b'a'; 4 * 1024 * 1024];
    let crlf_less_res =
        assert_zero_allocs(&ALLOC, "ChunkedBodyIter (4 MiB CRLF-less body)", || {
            let mut iter = ChunkedBodyIter::new(&crlf_less_4mib, ChunkedDecodeLimits::default());
            iter.next()
        });
    assert_eq!(
        crlf_less_res,
        Some(Err(SmugglingError::MalformedChunkedBody))
    );
}

fn assert_http1_framing_zero_allocs() {
    let valid_http1 =
        "POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
    let h1_ok = assert_zero_allocs(&ALLOC, "parse_http1_framing (valid)", || {
        parse_http1_framing(valid_http1)
    });
    assert_eq!(h1_ok, Ok(Http1Framing::Chunked));

    for bad_http1 in [
        "GET / HTTP/1.1\nHost: api.example.com\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\nGET /admin HTTP/1.1\r\n\r\n",
        "GET /\0 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        "GET /admin/\u{00e9} HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        "GET /admin#frag HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    ] {
        let h1_err = assert_zero_allocs(&ALLOC, "parse_http1_framing (rejected)", || {
            parse_http1_framing(bad_http1)
        });
        assert_eq!(h1_err, Err(SmugglingError::HttpSmugglingRejected));
    }
}

pub(crate) fn assert_h2_downgrade_and_chunked_budgets() {
    assert_h2_downgrade_zero_allocs();
    assert_chunked_body_budgets();
    assert_http1_framing_zero_allocs();
}
