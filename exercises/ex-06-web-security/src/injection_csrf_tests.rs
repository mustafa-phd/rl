use super::*;

#[test]
fn test_verify_fetch_metadata() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("injection_csrf.rs"))
        .expect("injection_csrf.rs must parse cleanly");
    ast.assert_non_exhaustive("src/injection_csrf.rs", &["CsrfError", "InjectionError"])
        .expect("حارس #[non_exhaustive] على CsrfError و InjectionError");

    assert_eq!(
        verify_fetch_metadata("POST", Some("same-origin"), Some("cors")),
        Ok(())
    );
    assert_eq!(
        verify_fetch_metadata("GET", Some("none"), Some("navigate")),
        Ok(())
    );
    assert_eq!(verify_fetch_metadata("HEAD", Some("none"), None), Ok(()));
    assert_eq!(verify_fetch_metadata("OPTIONS", Some("none"), None), Ok(()));
    assert_eq!(
        verify_fetch_metadata("POST", Some("none"), None),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("PUT", Some("none"), None),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("PATCH", Some("none"), None),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("DELETE", Some("none"), None),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("GET", Some("same-site"), Some("navigate")),
        Ok(())
    );
    assert_eq!(
        verify_fetch_metadata("HEAD", Some("same-site"), Some("navigate")),
        Ok(())
    );
    assert_eq!(
        verify_fetch_metadata("OPTIONS", Some("same-site"), Some("navigate")),
        Ok(())
    );
    assert_eq!(
        verify_fetch_metadata("GET", Some("cross-site"), Some("navigate")),
        Ok(())
    );
    assert_eq!(
        verify_fetch_metadata("HEAD", Some("cross-site"), Some("navigate")),
        Ok(())
    );
    assert_eq!(
        verify_fetch_metadata("OPTIONS", Some("cross-site"), Some("navigate")),
        Ok(())
    );
    assert_eq!(
        verify_fetch_metadata("POST", Some("cross-site"), Some("no-cors")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("DELETE", Some("same-site"), Some("cors")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("POST", Some("same-site"), Some("no-cors")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("GET", Some("same-site"), Some("no-cors")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("POST", Some("same-site"), Some("navigate")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("GET", Some("same-site"), Some("cors")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("GET", Some("cross-site"), Some("no-cors")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("POST", Some("cross-site"), Some("navigate")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("GET", Some("bogus"), Some("navigate")),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(
        verify_fetch_metadata("POST", None, None),
        Err(CsrfError::FetchMetadataBlocked)
    );
    assert_eq!(verify_fetch_metadata("GET", None, None), Ok(()));
    assert_eq!(verify_fetch_metadata("HEAD", None, None), Ok(()));
    assert_eq!(verify_fetch_metadata("OPTIONS", None, None), Ok(()));
}

#[test]
fn test_validate_cors_policy() {
    let allow = CorsCredentialsMode::AllowCredentials;
    let disallow = CorsCredentialsMode::DisallowCredentials;

    assert!(validate_cors_policy("https://app.example.com", allow));
    assert!(validate_cors_policy("https://app.example.com", disallow));
    assert!(validate_cors_policy("https://app.example.com:8443", allow));
    assert!(validate_cors_policy("http://localhost:3000", disallow));
    assert!(validate_cors_policy("http://[::1]:3000", disallow));
    assert!(validate_cors_policy("https://[2001:db8::1]:8443", allow));
    assert!(validate_cors_policy("https://[::1]", disallow));
    assert!(validate_cors_policy("*", disallow));

    assert!(!validate_cors_policy("*", allow));
    assert!(!validate_cors_policy(" * ", allow));
    assert!(!validate_cors_policy(" * ", disallow));
    assert!(!validate_cors_policy("null", allow));
    assert!(!validate_cors_policy(" NULL ", allow));
    assert!(!validate_cors_policy("null", disallow));
    assert!(!validate_cors_policy(" NULL ", disallow));
    assert!(!validate_cors_policy("", disallow));
    assert!(!validate_cors_policy("   ", allow));
    assert!(!validate_cors_policy(
        "https://app.example.com, https://evil.com",
        disallow
    ));
    assert!(!validate_cors_policy(
        "https://app.example.com, https://evil.com",
        allow
    ));
    assert!(!validate_cors_policy(
        "https://app.example.com/path",
        disallow
    ));
    assert!(!validate_cors_policy("https://app.example.com/path", allow));
    assert!(!validate_cors_policy("javascript:alert(1)", disallow));
    assert!(!validate_cors_policy("javascript:alert(1)", allow));
    assert!(!validate_cors_policy(
        "https://app.example.com\r\nX-Injected: 1",
        disallow
    ));
    assert!(!validate_cors_policy(
        "https://app.example.com\r\n",
        disallow
    ));
    assert!(!validate_cors_policy("https://app.example.com\r\n", allow));
    assert!(!validate_cors_policy("\nhttps://app.example.com", disallow));
    assert!(!validate_cors_policy("https://app.example.com\t", disallow));

    for bad_origin in [
        " https://app.example.com",
        "https://app.example.com ",
        "https://",
        "http://",
        "https://:443",
        "https://evil.com@app.example.com",
        "https://app.example.com?x=1",
        "https://app.example.com#section",
        "https://app.example.com\\evil.com",
        "https://app.example.com/",
        "https://app.example.com:0",
        "https://app.example.com:0443",
        "https://app.example.com:00080",
        "https://app.example.com:+443",
        "https://app.example.com:65536",
        "https://app.example.com:notaport",
        "https://app.example.com:",
        "https://-bad.example.com",
        "https://bad-.example.com",
        "https://bad..example.com",
        "https://.example.com",
        "https://example.com.",
        "https://bad_host.example.com",
        "https://bad!host.example.com",
        "https://[not-ipv6]:443",
        "https://[::1",
        "https://[::1]extra",
        "https://[::1]:0",
    ] {
        for credentials in [disallow, allow] {
            assert!(
                !validate_cors_policy(bad_origin, credentials),
                "must reject invalid CORS origin {bad_origin:?} (credentials={credentials:?})"
            );
        }
    }

    // حدود RFC 1035: طول المقطع (63 مقابل 64 بايتًا) وطول اسم المضيف الإجمالي (253 مقابل 254 بايتًا)
    let max_label_origin = format!("https://{}.example.com", "a".repeat(63));
    let over_label_origin = format!("https://{}.example.com", "a".repeat(64));
    let max_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(max_host.len(), 253);
    let over_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert_eq!(over_host.len(), 254);
    let max_host_origin = format!("https://{max_host}");
    let over_host_origin = format!("https://{over_host}");

    for credentials in [disallow, allow] {
        assert!(
            validate_cors_policy(&max_label_origin, credentials),
            "63-byte RFC 1035 label must be accepted (credentials={credentials:?})"
        );
        assert!(
            !validate_cors_policy(&over_label_origin, credentials),
            "64-byte RFC 1035 label must be rejected (credentials={credentials:?})"
        );
        assert!(
            validate_cors_policy(&max_host_origin, credentials),
            "253-byte RFC 1035 host must be accepted (credentials={credentials:?})"
        );
        assert!(
            !validate_cors_policy(&over_host_origin, credentials),
            "254-byte RFC 1035 host must be rejected (credentials={credentials:?})"
        );
    }
}

#[test]
fn test_safe_join_relative_path() {
    let base = Path::new("/srv/uploads");
    assert_eq!(
        safe_join_relative_path(base, "avatars/u1/photo.png"),
        Ok(PathBuf::from("/srv/uploads/avatars/u1/photo.png"))
    );
    assert_eq!(
        safe_join_relative_path(base, "./avatars/u1/photo.png"),
        Ok(PathBuf::from("/srv/uploads/avatars/u1/photo.png"))
    );
    assert_eq!(
        safe_join_relative_path(base, "."),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "./."),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "C:evil.txt"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "../../etc/passwd"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "avatars/../../etc/passwd"),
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
        safe_join_relative_path(base, "pic.png\0.txt"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "avatars/u1/photo\r.png"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "avatars/u1/photo\n.png"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "avatars/u1/\x1bphoto.png"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, "avatars/u1/photo\x7f.png"),
        Err(InjectionError::UnsafePath)
    );
    assert_eq!(
        safe_join_relative_path(base, ""),
        Err(InjectionError::UnsafePath)
    );
}

#[test]
fn test_order_by_allowlist() {
    // اختبار مباشر لطريقتي SortColumn::as_sql_identifier و SortDirection::as_sql لكل المتغيرات
    assert_eq!(SortColumn::CreatedAt.as_sql_identifier(), "created_at");
    assert_eq!(SortColumn::UpdatedAt.as_sql_identifier(), "updated_at");
    assert_eq!(SortColumn::Email.as_sql_identifier(), "email");
    assert_eq!(
        SortColumn::InvoiceTotal.as_sql_identifier(),
        "invoice_total"
    );
    assert_eq!(SortDirection::Asc.as_sql(), "ASC");
    assert_eq!(SortDirection::Desc.as_sql(), "DESC");

    assert_eq!(SortColumn::parse("created_at"), Ok(SortColumn::CreatedAt));
    assert_eq!(SortColumn::parse("updated_at"), Ok(SortColumn::UpdatedAt));
    assert_eq!(SortColumn::parse("email"), Ok(SortColumn::Email));
    assert_eq!(
        SortColumn::parse("invoice_total"),
        Ok(SortColumn::InvoiceTotal)
    );
    assert_eq!(
        SortColumn::parse("CREATED_AT"),
        Err(InjectionError::DisallowedSortColumn)
    );
    assert_eq!(
        SortColumn::parse("email; DROP TABLE users"),
        Err(InjectionError::DisallowedSortColumn)
    );
    assert_eq!(SortDirection::parse("asc"), Ok(SortDirection::Asc));
    assert_eq!(SortDirection::parse("DESC"), Ok(SortDirection::Desc));
    assert_eq!(
        SortDirection::parse("sideways"),
        Err(InjectionError::DisallowedSortDirection)
    );

    let ok = OrderByClause::parse("created_at", "desc").expect("valid order by");
    assert_eq!(ok.to_sql(), "ORDER BY created_at DESC");

    let ok2 = OrderByClause::parse("invoice_total", "ASC").expect("valid order by");
    assert_eq!(ok2.to_sql(), "ORDER BY invoice_total ASC");

    let ok3 = OrderByClause::parse("updated_at", "asc").expect("valid order by");
    assert_eq!(ok3.to_sql(), "ORDER BY updated_at ASC");

    let ok4 = OrderByClause::parse("email", "DESC").expect("valid order by");
    assert_eq!(ok4.to_sql(), "ORDER BY email DESC");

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
fn test_escape_html() {
    assert_eq!(
        escape_html(r#"<script>alert("x" & 'y')</script>"#),
        "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
    );
    assert_eq!(escape_html("safe text 123"), "safe text 123");
    assert_eq!(escape_html("مرحبا & أهلًا"), "مرحبا &amp; أهلًا");
    assert_eq!(escape_html(""), "");
}

#[test]
fn test_validate_image_magic_bytes() {
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    assert_eq!(validate_image_magic_bytes(png, 1024), Ok(ImageFormat::Png));

    let mut png_benign_lt = Vec::from(png.as_slice());
    png_benign_lt.extend_from_slice(b"note: a < b on Monday; version=1");
    assert_eq!(
        validate_image_magic_bytes(&png_benign_lt, 1024),
        Ok(ImageFormat::Png),
        "valid PNG containing benign '<' and non-handler 'on' text must be accepted"
    );

    let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    assert_eq!(
        validate_image_magic_bytes(&jpeg, 1024),
        Ok(ImageFormat::Jpeg)
    );

    let mut jpeg_benign_lt = Vec::from(jpeg.as_slice());
    jpeg_benign_lt.extend_from_slice(b"version=1; note: a < b on Monday");
    assert_eq!(
        validate_image_magic_bytes(&jpeg_benign_lt, 1024),
        Ok(ImageFormat::Jpeg),
        "valid JPEG containing benign '<' and non-handler 'on' text must be accepted"
    );

    assert_eq!(
        validate_image_magic_bytes(&[], 1024),
        Err(InjectionError::InvalidUploadSize)
    );
    assert_eq!(
        validate_image_magic_bytes(png, 4),
        Err(InjectionError::InvalidUploadSize)
    );

    let svg_disguised = b"<svg onload=alert(1)></svg>";
    assert_eq!(
        validate_image_magic_bytes(svg_disguised, 1024),
        Err(InjectionError::PolyglotRejected)
    );

    let mut deep_polyglot = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
    deep_polyglot.resize(600, b'A');
    deep_polyglot.extend_from_slice(b"<SCRIPT>alert(1)</SCRIPT>");
    assert_eq!(
        validate_image_magic_bytes(&deep_polyglot, 2048),
        Err(InjectionError::PolyglotRejected)
    );

    let mut html_polyglot = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
    html_polyglot.extend_from_slice(b"<html><body>polyglot</body></html>");
    assert_eq!(
        validate_image_magic_bytes(&html_polyglot, 1024),
        Err(InjectionError::PolyglotRejected)
    );

    let mut xml_polyglot = Vec::from([0xFF, 0xD8, 0xFF, 0xE0].as_slice());
    xml_polyglot.extend_from_slice(b"<?xml version=\"1.0\"?>");
    assert_eq!(
        validate_image_magic_bytes(&xml_polyglot, 1024),
        Err(InjectionError::PolyglotRejected)
    );

    let mut img_tag_polyglot = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
    img_tag_polyglot.extend_from_slice(b"<img src=x onerror=alert(1)>");
    assert_eq!(
        validate_image_magic_bytes(&img_tag_polyglot, 1024),
        Err(InjectionError::PolyglotRejected)
    );

    let mut event_handler_polyglot = Vec::from([0xFF, 0xD8, 0xFF, 0xE0].as_slice());
    event_handler_polyglot.extend_from_slice(b"<details open onerror=alert(1)>");
    assert_eq!(
        validate_image_magic_bytes(&event_handler_polyglot, 1024),
        Err(InjectionError::PolyglotRejected)
    );

    for event_payload in [
        b"<x/onload=alert(1)>".as_slice(),
        b"<x\"onfocus=alert(1)>".as_slice(),
        b"<x'onmouseover=alert(1)>".as_slice(),
        b"<x onclick =alert(1)>".as_slice(),
    ] {
        let mut png_event = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
        png_event.extend_from_slice(event_payload);
        assert_eq!(
            validate_image_magic_bytes(&png_event, 1024),
            Err(InjectionError::PolyglotRejected),
            "must reject PNG event-handler polyglot {:?}",
            String::from_utf8_lossy(event_payload)
        );
    }

    assert_eq!(
        validate_image_magic_bytes(b"GIF89a...", 1024),
        Err(InjectionError::UnsupportedImageFormat)
    );
}
