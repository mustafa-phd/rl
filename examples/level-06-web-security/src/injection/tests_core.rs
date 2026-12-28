use super::*;

#[test]
fn order_by_allowlist_blocks_sql_injection() {
    const CONST_DEFAULT_ORDER: &str = OrderByClause {
        column: SortColumn::CreatedAt,
        direction: SortDirection::Desc,
    }
    .to_sql();
    assert_eq!(CONST_DEFAULT_ORDER, "ORDER BY created_at DESC");

    let ok = OrderByClause::parse("created_at", "desc").unwrap();
    let sql: &'static str = ok.to_sql();
    assert_eq!(sql, "ORDER BY created_at DESC");

    let all_pairs = [
        (
            SortColumn::CreatedAt,
            SortDirection::Asc,
            "ORDER BY created_at ASC",
        ),
        (
            SortColumn::CreatedAt,
            SortDirection::Desc,
            "ORDER BY created_at DESC",
        ),
        (
            SortColumn::UpdatedAt,
            SortDirection::Asc,
            "ORDER BY updated_at ASC",
        ),
        (
            SortColumn::UpdatedAt,
            SortDirection::Desc,
            "ORDER BY updated_at DESC",
        ),
        (SortColumn::Email, SortDirection::Asc, "ORDER BY email ASC"),
        (
            SortColumn::Email,
            SortDirection::Desc,
            "ORDER BY email DESC",
        ),
        (
            SortColumn::InvoiceTotal,
            SortDirection::Asc,
            "ORDER BY invoice_total ASC",
        ),
        (
            SortColumn::InvoiceTotal,
            SortDirection::Desc,
            "ORDER BY invoice_total DESC",
        ),
    ];
    for (column, direction, expected) in all_pairs {
        let clause = OrderByClause { column, direction };
        assert_eq!(clause.to_sql(), expected);
    }

    assert_eq!(
        OrderByClause::parse("created_at; DROP TABLE users--", "asc"),
        Err(InjectionError::DisallowedSortColumn)
    );
    assert_eq!(
        OrderByClause::parse("email", "ASC; --"),
        Err(InjectionError::DisallowedSortDirection)
    );
}

#[test]
fn safe_join_blocks_traversal_and_zip_slip() {
    let base = Path::new("/srv/uploads");
    assert_eq!(
        safe_join_relative_path(base, "avatars/u1/pic.png").unwrap(),
        PathBuf::from("/srv/uploads/avatars/u1/pic.png")
    );
    assert_eq!(
        safe_join_relative_path(base, "../../etc/passwd"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "/etc/passwd"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "a\\..\\b"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "file.png\0.txt"),
        Err(InjectionError::UnsafePath)
    );
    for ctrl in [
        "avatars/u1/pic\n.png",
        "avatars/u1/pic\r.png",
        "avatars/u1/\tpic.png",
        "avatars/u1/pic\x1b.png",
        "avatars/u1/pic\x7f.png",
    ] {
        assert_eq!(
            safe_join_relative_path(base, ctrl),
            Err(InjectionError::UnsafePath),
            "expected control character path to be rejected: {ctrl:?}"
        );
    }
}

pub(super) fn minimal_valid_png() -> Vec<u8> {
    vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
        0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', // IHDR length=13
        0x00, 0x00, 0x00, 0x01, // width=1
        0x00, 0x00, 0x00, 0x01, // height=1
        0x08, 0x02, 0x00, 0x00, 0x00, // 8-bit RGB
        0x90, 0x77, 0x53, 0xDE, // IHDR CRC
        0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', // IEND length=0
        0xAE, 0x42, 0x60, 0x82, // IEND CRC
    ]
}

pub(super) fn append_png_chunk(buf: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = buf.len();
    buf.extend_from_slice(chunk_type);
    buf.extend_from_slice(data);
    let crc = crc32_ieee(&buf[crc_start..]);
    buf.extend_from_slice(&crc.to_be_bytes());
}

pub(super) const MINIMAL_IHDR_1X1: [u8; 13] = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];

pub(super) fn build_png_1x1(extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut png = Vec::from(PNG_MAGIC.as_slice());
    append_png_chunk(&mut png, b"IHDR", &MINIMAL_IHDR_1X1);
    for (chunk_type, data) in extra_chunks {
        append_png_chunk(&mut png, chunk_type, data);
    }
    append_png_chunk(&mut png, b"IEND", &[]);
    png
}

pub(super) fn push_jpeg_segment(buf: &mut Vec<u8>, fill_count: usize, marker: u8, payload: &[u8]) {
    buf.extend(std::iter::repeat_n(0xFF, fill_count));
    buf.push(marker);
    let len = (payload.len() + 2) as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
}

pub(super) fn assert_malformed_jpeg_all(bytes: &[u8], check_upload: bool) {
    if check_upload {
        assert_eq!(
            validate_image_upload(bytes, 1024),
            Err(InjectionError::MalformedJpeg)
        );
    }
    assert_eq!(
        has_jpeg_exif_metadata(bytes),
        Err(InjectionError::MalformedJpeg)
    );
    assert_eq!(
        strip_jpeg_exif_metadata(bytes),
        Err(InjectionError::MalformedJpeg)
    );
}

pub(super) const MINIMAL_SOF0: [u8; 13] = [
    0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
];

pub(super) const MINIMAL_SOS: [u8; 11] = [
    0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12,
];

#[test]
fn html_escaping_and_magic_byte_validation() {
    let clean = escape_html("plain safe text 123");
    assert!(matches!(clean, Cow::Borrowed("plain safe text 123")));
    let escaped = escape_html(r#"<script>alert("x")</script>"#);
    assert!(matches!(escaped, Cow::Owned(_)));
    assert_eq!(escaped, "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");

    let png = minimal_valid_png();
    assert_eq!(validate_image_upload(&png, 1024).unwrap(), ImageFormat::Png);

    let mut valid_jpeg = vec![
        0xFF, 0xD8, // SOI
        0xFF, 0xE0, 0x00, 0x04, b'O', b'K', // APP0
    ];
    valid_jpeg.extend_from_slice(&MINIMAL_SOF0);
    valid_jpeg.extend_from_slice(&MINIMAL_SOS);
    valid_jpeg.extend_from_slice(&[0xFF, 0xD9]); // EOI
    assert_eq!(
        validate_image_upload(&valid_jpeg, 1024).unwrap(),
        ImageFormat::Jpeg
    );

    // Non-image HTML/SVG fails immediately on magic-byte check before polyglot scan
    let svg_disguised = b"<svg onload=alert(1)></svg>";
    assert_eq!(
        validate_image_upload(svg_disguised, 1024),
        Err(InjectionError::UnsupportedImageFormat)
    );

    // Malformed PNG header with HTML fails on PNG framing check first
    let bad_png_polyglot = b"\x89PNG\r\n\x1a\n<html><script>alert(1)</script></html>";
    assert_eq!(
        validate_image_upload(bad_png_polyglot, 1024),
        Err(InjectionError::UnsupportedImageFormat)
    );

    // Validly framed PNG containing HTML/script polyglot past byte 512 is rejected as PolyglotRejected
    let mut deep_payload = vec![b'A'; 600];
    deep_payload.extend_from_slice(b"<SCRIPT>alert(1)</SCRIPT>");
    let deep_polyglot = build_png_1x1(&[(b"tEXt", &deep_payload)]);
    assert_eq!(
        validate_image_upload(&deep_polyglot, 2048),
        Err(InjectionError::PolyglotRejected)
    );
}

#[test]
fn image_upload_rejects_html_event_polyglots_truncated_and_trailing_payloads() {
    // Validly framed PNG and JPEG carrying HTML event-handler / javascript: polyglots
    for payload in [
        b"Comment\0<img src=x onerror=alert(1)>".as_slice(),
        b"Comment\0<div onmouseover = alert(1)>".as_slice(),
        b"Comment\0JavaScript:alert(1)".as_slice(),
    ] {
        let polyglot_png = build_png_1x1(&[(b"tEXt", payload)]);
        assert_eq!(
            validate_image_upload(&polyglot_png, 1024),
            Err(InjectionError::PolyglotRejected)
        );
    }

    // Validly framed JPEG with HTML body event-handler inside COM segment
    let mut polyglot_jpeg = vec![0xFF, 0xD8];
    push_jpeg_segment(&mut polyglot_jpeg, 1, 0xFE, b"<body onload=alert(1)>");
    polyglot_jpeg.extend_from_slice(&MINIMAL_SOF0);
    polyglot_jpeg.extend_from_slice(&MINIMAL_SOS);
    polyglot_jpeg.extend_from_slice(&[0xFF, 0xD9]);
    assert_eq!(
        validate_image_upload(&polyglot_jpeg, 1024),
        Err(InjectionError::PolyglotRejected)
    );

    // Truncated/forged JPEG headers with HTML fail on JPEG framing check first
    for forged in [
        b"\xFF\xD8\xFF<body onload=alert(1)>".as_slice(),
        b"\xFF\xD8\xFF<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\x01<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\xE1\x00\x02<script>alert(1)</script>".as_slice(),
    ] {
        assert_eq!(
            validate_image_upload(forged, 1024),
            Err(InjectionError::MalformedJpeg)
        );
    }

    // Truncated PNG (missing IHDR payload and IEND)
    let truncated_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    assert_eq!(
        validate_image_upload(truncated_png, 1024),
        Err(InjectionError::UnsupportedImageFormat)
    );

    // PNG with crafted huge length must fail cleanly without overflow or panic
    let overflow_len_png = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // magic
        0xFF, 0xFF, 0xFF, 0xFF, b'I', b'H', b'D', b'R', // u32::MAX chunk length
    ];
    assert_eq!(
        validate_image_upload(&overflow_len_png, 1024),
        Err(InjectionError::UnsupportedImageFormat)
    );

    // PNG with zero width in IHDR
    let mut zero_dim_png = minimal_valid_png();
    zero_dim_png[19] = 0; // width = 0
    assert_eq!(
        validate_image_upload(&zero_dim_png, 1024),
        Err(InjectionError::UnsupportedImageFormat)
    );

    // PNG with trailing bytes after IEND
    let mut trailing_png = minimal_valid_png();
    trailing_png.extend_from_slice(b"TRAILING_DATA");
    assert_eq!(
        validate_image_upload(&trailing_png, 1024),
        Err(InjectionError::UnsupportedImageFormat)
    );

    // Truncated JPEG missing EOI
    let truncated_jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, b'O', b'K'];
    assert_eq!(
        validate_image_upload(&truncated_jpeg, 1024),
        Err(InjectionError::MalformedJpeg)
    );

    // JPEG with trailing bytes after EOI
    let trailing_jpeg = [
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, b'O', b'K', 0xFF, 0xD9, b'X', b'Y',
    ];
    assert_eq!(
        validate_image_upload(&trailing_jpeg, 1024),
        Err(InjectionError::MalformedJpeg)
    );
}
