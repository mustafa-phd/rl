use super::*;

fn minimal_png(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(45);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&[8, 2, 0, 0, 0]);
    out.extend_from_slice(&[0u8; 4]); // placeholder CRC
    out.extend_from_slice(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]);
    out
}

fn minimal_jpeg_with_sof(sof_marker: u8, width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xFF, 0xD8, 0xFF, sof_marker, 0x00, 0x0B, 0x08]);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9]);
    out
}

fn minimal_jpeg(width: u16, height: u16) -> Vec<u8> {
    minimal_jpeg_with_sof(0xC0, width, height)
}

fn minimal_webp() -> Vec<u8> {
    let vp8l_payload = [0x2F, 0x00, 0x00, 0x00, 0x00, 0x00];
    let riff_size = (4 + 8 + vp8l_payload.len()) as u32;
    let mut out = Vec::with_capacity(8 + riff_size as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8L");
    out.extend_from_slice(&(vp8l_payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&vp8l_payload);
    out
}

#[test]
fn html_escaping_neutralizes_xss_vectors_in_text_and_attributes() {
    assert_eq!(
        escape_html_text(r#"<script>alert("x" & 'y')</script>"#),
        "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
    );
    assert_eq!(escape_html_text("مرحبا Rust 2024"), "مرحبا Rust 2024");

    let safe = HtmlSafeText::from_raw(r#"<img src="x" onerror='boom'> & أمين"#);
    assert_eq!(
        safe.as_str(),
        "&lt;img src=&quot;x&quot; onerror=&#x27;boom&#x27;&gt; &amp; أمين"
    );
    assert_eq!(format!("{safe}"), safe.as_str());

    let badge = render_profile_badge(r#"Ali" onclick="evil()"#, "<b>Rust</b>");
    assert_eq!(
        badge,
        "<div class=\"profile\" data-name=\"Ali&quot; onclick=&quot;evil()\"><h2>Ali&quot; onclick=&quot;evil()</h2><p>&lt;b&gt;Rust&lt;/b&gt;</p></div>"
    );
}

#[test]
fn upload_validation_enforces_size_magic_bytes_mime_and_filename() {
    assert_eq!(
        MagicMime::sniff(b"\x89PNG\r\n\x1a\nIHDR"),
        Some(MagicMime::Png)
    );
    assert_eq!(
        MagicMime::sniff(&[0xFF, 0xD8, 0xFF, 0xE0]),
        Some(MagicMime::Jpeg)
    );
    assert_eq!(MagicMime::sniff(b"%PDF-1.7\n"), Some(MagicMime::Pdf));
    assert_eq!(
        MagicMime::sniff(b"RIFF\x24\x00\x00\x00WEBP"),
        Some(MagicMime::Webp)
    );
    assert_eq!(MagicMime::sniff(b"RIFF\x24\x00\x00\x00WAVE"), None);
    assert_eq!(MagicMime::sniff(b"RIFF\x00\x00WEB"), None);
    assert_eq!(MagicMime::sniff(b"<html>not an image</html>"), None);

    let policy = UploadGuardPolicy::new(128, &[MagicMime::Png, MagicMime::Pdf]);
    let png = minimal_png(64, 64);
    let ok = validate_upload_payload(
        "avatar_01.png",
        Some("IMAGE/PNG; charset=binary"),
        &png,
        &policy,
    )
    .unwrap();
    assert_eq!(ok.mime(), MagicMime::Png);
    assert_eq!(ok.filename(), "avatar_01.png");
    assert_eq!(ok.bytes(), png.as_slice());

    let pdf = b"%PDF-1.7\n%%EOF\n";
    let ok_no_header = validate_upload_payload("doc-1.pdf", None, pdf, &policy).unwrap();
    assert_eq!(ok_no_header.mime(), MagicMime::Pdf);

    assert_eq!(
        validate_upload_payload("empty.png", Some("image/png"), b"", &policy),
        Err(UploadError::EmptyPayload)
    );
    assert_eq!(
        validate_upload_payload("huge.png", Some("image/png"), &[0u8; 129], &policy),
        Err(UploadError::PayloadTooLarge {
            actual: 129,
            max: 128
        })
    );
    for bad_name in [
        "",
        ".hidden.png",
        "../evil.png",
        "dir/evil.png",
        r"dir\evil.png",
        "bad name.png",
        "ملف.png",
        &"a".repeat(MAX_UPLOAD_FILENAME_LEN + 1),
    ] {
        assert_eq!(
            validate_upload_payload(bad_name, Some("image/png"), &png, &policy),
            Err(UploadError::InvalidFilename),
            "filename {bad_name:?} must be rejected"
        );
    }
    assert_eq!(
        validate_upload_payload("script.png", Some("image/png"), b"<svg/>", &policy),
        Err(UploadError::UnsupportedMagicBytes)
    );
    assert_eq!(
        validate_upload_payload(
            "photo.jpg",
            Some("image/jpeg"),
            &minimal_jpeg(32, 32),
            &policy,
        ),
        Err(UploadError::DisallowedMime {
            detected: "image/jpeg"
        })
    );
    assert_eq!(
        validate_upload_payload("doc.pdf", Some("image/png"), pdf, &policy),
        Err(UploadError::ContentTypeMismatch {
            detected: "application/pdf"
        })
    );
}

#[test]
fn upload_validation_enforces_container_framing_dimensions_and_polyglot_rejection() {
    assert_validate_image_container_and_dimensions();

    let policy = UploadGuardPolicy::new(
        256,
        &[
            MagicMime::Png,
            MagicMime::Jpeg,
            MagicMime::Webp,
            MagicMime::Pdf,
        ],
    )
    .with_max_dimension(512)
    .with_max_pixels(100_000);

    // Truncated PNG (magic bytes only, missing IHDR/IEND) must be rejected
    assert_eq!(
        validate_upload_payload(
            "trunc.png",
            Some("image/png"),
            b"\x89PNG\r\n\x1a\nIHDR",
            &policy
        ),
        Err(UploadError::MalformedContainer {
            detected: "image/png"
        })
    );
    // Pixel-flood PNG exceeding max_dimension must be rejected
    let huge_dim_png = minimal_png(1024, 64);
    assert_eq!(
        validate_upload_payload("bomb.png", Some("image/png"), &huge_dim_png, &policy),
        Err(UploadError::ImageDimensionsExceeded {
            width: 1024,
            height: 64
        })
    );
    // Pixel-flood PNG exceeding max_pixels (400 * 400 = 160_000 > 100_000) must be rejected
    let huge_px_png = minimal_png(400, 400);
    assert_eq!(
        validate_upload_payload("pixels.png", Some("image/png"), &huge_px_png, &policy),
        Err(UploadError::ImageDimensionsExceeded {
            width: 400,
            height: 400
        })
    );
    // Valid JPEG (SOF0 and SOF2) pass; truncated JPEG without EOI fails
    let valid_jpg = minimal_jpeg(128, 128);
    assert!(validate_upload_payload("ok.jpg", Some("image/jpeg"), &valid_jpg, &policy).is_ok());
    let valid_prog_jpg = minimal_jpeg_with_sof(0xC2, 128, 128);
    assert!(
        validate_upload_payload("prog.jpg", Some("image/jpeg"), &valid_prog_jpg, &policy).is_ok()
    );
    assert_eq!(
        validate_upload_payload(
            "trunc.jpg",
            Some("image/jpeg"),
            &[0xFF, 0xD8, 0xFF, 0xE0],
            &policy
        ),
        Err(UploadError::MalformedContainer {
            detected: "image/jpeg"
        })
    );
    // Negative JPEG SOF0 and SOF2 dimension and pixel-flood payloads must be rejected
    for (sof, name) in [(0xC0, "sof0"), (0xC2, "sof2")] {
        let huge_dim_jpg = minimal_jpeg_with_sof(sof, 1024, 64);
        assert_eq!(
            validate_upload_payload(
                &format!("{name}_dim.jpg"),
                Some("image/jpeg"),
                &huge_dim_jpg,
                &policy
            ),
            Err(UploadError::ImageDimensionsExceeded {
                width: 1024,
                height: 64
            })
        );
        let huge_px_jpg = minimal_jpeg_with_sof(sof, 400, 400);
        assert_eq!(
            validate_upload_payload(
                &format!("{name}_px.jpg"),
                Some("image/jpeg"),
                &huge_px_jpg,
                &policy
            ),
            Err(UploadError::ImageDimensionsExceeded {
                width: 400,
                height: 400
            })
        );
    }
    // Valid WebP passes; malformed WebP with RIFF size mismatch fails
    let valid_webp = minimal_webp();
    assert!(validate_upload_payload("ok.webp", Some("image/webp"), &valid_webp, &policy).is_ok());
    let mut bad_riff_webp = minimal_webp();
    bad_riff_webp[4..8].copy_from_slice(&999u32.to_le_bytes());
    assert_eq!(
        validate_upload_payload("bad.webp", Some("image/webp"), &bad_riff_webp, &policy),
        Err(UploadError::MalformedContainer {
            detected: "image/webp"
        })
    );
    // PDF without %%EOF fails
    assert_eq!(
        validate_upload_payload("trunc.pdf", Some("application/pdf"), b"%PDF-1.7\n", &policy),
        Err(UploadError::MalformedContainer {
            detected: "application/pdf"
        })
    );
    // Polyglot PNG carrying any of the 7 documented HTML/SVG/XSS markers must be rejected
    assert_all_polyglot_markers_rejected(&policy);
}

fn assert_all_polyglot_markers_rejected(policy: &UploadGuardPolicy) {
    assert!(!contains_html_svg_polyglot(&minimal_png(32, 32)));
    for marker in [
        b"<ScRiPt>alert(1)</script>".as_slice(),
        b"<SvG onload=1>".as_slice(),
        b"<HtMl><body>x</body></html>".as_slice(),
        b"<!DoCtYpE hTmL>".as_slice(),
        b"JaVaScRiPt:alert(1)".as_slice(),
        b"OnErRoR=alert(1)".as_slice(),
        b"OnLoAd=alert(1)".as_slice(),
    ] {
        let mut polyglot_png = minimal_png(32, 32);
        let iend_pos = polyglot_png.len() - 12;
        polyglot_png.splice(iend_pos..iend_pos, marker.iter().copied());
        assert!(
            contains_html_svg_polyglot(&polyglot_png),
            "polyglot marker {marker:?} must be detected"
        );
        assert_eq!(
            validate_upload_payload("poly.png", Some("image/png"), &polyglot_png, policy),
            Err(UploadError::PolyglotPayloadDetected),
            "polyglot marker {marker:?} must fail upload validation"
        );
    }
}

fn assert_validate_image_container_and_dimensions() {
    let max_dim = 512;
    let max_pixels = 100_000;

    // PNG framing and bounds
    assert_eq!(
        validate_image_container_and_dimensions(
            MagicMime::Png,
            &minimal_png(64, 64),
            max_dim,
            max_pixels,
        ),
        Ok(())
    );
    assert_eq!(
        validate_image_container_and_dimensions(
            MagicMime::Png,
            b"\x89PNG\r\n\x1a\nIHDR",
            max_dim,
            max_pixels,
        ),
        Err(UploadError::MalformedContainer {
            detected: "image/png"
        })
    );
    assert_eq!(
        validate_image_container_and_dimensions(
            MagicMime::Png,
            &minimal_png(600, 10),
            max_dim,
            max_pixels,
        ),
        Err(UploadError::ImageDimensionsExceeded {
            width: 600,
            height: 10
        })
    );

    // JPEG SOF0 and SOF2 framing and bounds
    for sof in [0xC0u8, 0xC2u8] {
        assert_eq!(
            validate_image_container_and_dimensions(
                MagicMime::Jpeg,
                &minimal_jpeg_with_sof(sof, 128, 128),
                max_dim,
                max_pixels,
            ),
            Ok(())
        );
        assert_eq!(
            validate_image_container_and_dimensions(
                MagicMime::Jpeg,
                &minimal_jpeg_with_sof(sof, 1024, 32),
                max_dim,
                max_pixels,
            ),
            Err(UploadError::ImageDimensionsExceeded {
                width: 1024,
                height: 32
            })
        );
        assert_eq!(
            validate_image_container_and_dimensions(
                MagicMime::Jpeg,
                &minimal_jpeg_with_sof(sof, 400, 400),
                max_dim,
                max_pixels,
            ),
            Err(UploadError::ImageDimensionsExceeded {
                width: 400,
                height: 400
            })
        );
    }
    assert_eq!(
        validate_image_container_and_dimensions(
            MagicMime::Jpeg,
            &[0xFF, 0xD8, 0xFF, 0xD9],
            max_dim,
            max_pixels,
        ),
        Err(UploadError::MalformedContainer {
            detected: "image/jpeg"
        })
    );

    // WebP RIFF framing and size consistency
    let valid_webp = minimal_webp();
    assert_eq!(
        validate_image_container_and_dimensions(MagicMime::Webp, &valid_webp, max_dim, max_pixels),
        Ok(())
    );
    assert_eq!(
        validate_image_container_and_dimensions(
            MagicMime::Webp,
            b"RIFF\x04\x00\x00\x00WEB",
            max_dim,
            max_pixels,
        ),
        Err(UploadError::MalformedContainer {
            detected: "image/webp"
        })
    );
    let mut bad_size_webp = minimal_webp();
    bad_size_webp[4..8].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(
        validate_image_container_and_dimensions(
            MagicMime::Webp,
            &bad_size_webp,
            max_dim,
            max_pixels,
        ),
        Err(UploadError::MalformedContainer {
            detected: "image/webp"
        })
    );

    // PDF %%EOF framing
    assert_eq!(
        validate_image_container_and_dimensions(
            MagicMime::Pdf,
            b"%PDF-1.7\n%%EOF\n",
            max_dim,
            max_pixels,
        ),
        Ok(())
    );
    assert_eq!(
        validate_image_container_and_dimensions(MagicMime::Pdf, b"%PDF-1.7\n", max_dim, max_pixels),
        Err(UploadError::MalformedContainer {
            detected: "application/pdf"
        })
    );
}

#[test]
fn session_cookie_policy_enforces_host_prefix_and_security_flags() {
    for bad_name in ["", "bad name", "sid;evil", "sid=1", "جلسة"] {
        assert_eq!(
            SessionCookiePolicy::try_new(bad_name, CookieSameSite::Lax, true, 600),
            Err(SessionStoreError::InvalidCookiePolicy),
            "cookie name {bad_name:?} must be rejected"
        );
    }
    for prefix_name in [
        "__Host-sid",
        "__host-sid",
        "__HOST-sid",
        "__Secure-sid",
        "__secure-sid",
    ] {
        assert_eq!(
            SessionCookiePolicy::try_new(prefix_name, CookieSameSite::Lax, false, 600),
            Err(SessionStoreError::InvalidCookiePolicy),
            "cookie prefix {prefix_name:?} must require Secure=true"
        );
        let accepted =
            SessionCookiePolicy::try_new(prefix_name, CookieSameSite::Lax, true, 600).unwrap();
        assert_eq!(accepted.name(), prefix_name);
    }
    assert_eq!(
        SessionCookiePolicy::try_new("sid", CookieSameSite::Strict, true, 0),
        Err(SessionStoreError::InvalidCookiePolicy)
    );

    let host_policy =
        SessionCookiePolicy::try_new("__Host-sid", CookieSameSite::Lax, true, 1800).unwrap();
    let host_header = host_policy
        .format_set_cookie("opaque_token_123456")
        .unwrap();
    assert!(
        host_header
            .as_str()
            .starts_with("__Host-sid=opaque_token_123456;")
    );
    assert!(host_header.as_str().contains("Path=/"));
    assert!(host_header.as_str().contains("HttpOnly"));
    assert!(host_header.as_str().contains("Secure"));
    assert!(host_header.as_str().contains("SameSite=Lax"));
    assert!(host_header.as_str().contains("Max-Age=1800"));
    let host_dbg = format!("{host_header:?}");
    assert!(host_dbg.contains("[REDACTED]"));
    assert!(!host_dbg.contains("opaque_token_123456"));

    for bad_val in [
        "",
        "tok\r\nSet-Cookie: evil=1",
        "tok\nX-Injected: 1",
        "tok\0null",
        "tok; Domain=evil.com",
        "tok with space",
        "tok\"quote",
        "tok\\backslash",
        "tok,comma",
    ] {
        assert_eq!(
            host_policy.format_set_cookie(bad_val).unwrap_err(),
            SessionStoreError::InvalidSessionId,
            "format_set_cookie must reject injection vector {bad_val:?}"
        );
    }

    let dev_policy =
        SessionCookiePolicy::try_new("dev_sid", CookieSameSite::Strict, false, 900).unwrap();
    let dev_header = dev_policy.format_set_cookie("opaque_token_dev_01").unwrap();
    assert!(
        dev_header
            .as_str()
            .starts_with("dev_sid=opaque_token_dev_01;")
    );
    assert!(dev_header.as_str().contains("Path=/"));
    assert!(dev_header.as_str().contains("HttpOnly"));
    assert!(!dev_header.as_str().contains("Secure"));
    assert!(dev_header.as_str().contains("SameSite=Strict"));
    assert!(dev_header.as_str().contains("Max-Age=900"));
}

#[test]
fn server_session_store_rotates_revokes_and_enforces_error_paths() {
    let mut store = ServerSessionStore::new(300);
    let old_id = "sid_before_login_0001";
    let new_id = "sid_after_login_0002";
    let other_id = "sid_other_user_0003";

    assert_eq!(
        store.create_session(old_id, "", 1_000),
        Err(SessionStoreError::EmptySubject)
    );
    assert_eq!(
        store.create_session(old_id, "   ", 1_000),
        Err(SessionStoreError::EmptySubject)
    );
    assert_eq!(
        store.create_session("short_id_15byte", "ali", 1_000),
        Err(SessionStoreError::InvalidSessionId)
    );
    assert_eq!(
        store.create_session("sid_non_ascii_مفتاح", "ali", 1_000),
        Err(SessionStoreError::InvalidSessionId)
    );
    assert_eq!(
        store.create_session("sid with spaces 001", "ali", 1_000),
        Err(SessionStoreError::InvalidSessionId)
    );

    store.create_session(old_id, "ali", 1_000).unwrap();
    store.create_session(other_id, "sara", 1_000).unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(store.verify_session(old_id, 1_100), Ok("ali"));

    assert_eq!(
        store.rotate_session("sid_missing_unknown1", new_id, 1_100),
        Err(SessionStoreError::UnknownSession)
    );
    assert_eq!(
        store.rotate_session(old_id, old_id, 1_100),
        Err(SessionStoreError::InvalidSessionId)
    );
    assert_eq!(
        store.rotate_session(old_id, "too_short", 1_100),
        Err(SessionStoreError::InvalidSessionId)
    );
    assert_eq!(
        store.rotate_session(old_id, other_id, 1_100),
        Err(SessionStoreError::InvalidSessionId)
    );
    assert_eq!(
        store.rotate_session(old_id, new_id, 1_300),
        Err(SessionStoreError::Expired)
    );

    store.rotate_session(old_id, new_id, 1_100).unwrap();
    assert_eq!(
        store.verify_session(old_id, 1_100),
        Err(SessionStoreError::UnknownSession)
    );
    assert_eq!(store.verify_session(new_id, 1_200), Ok("ali"));
    assert_eq!(
        store.verify_session(new_id, 1_400),
        Err(SessionStoreError::Expired)
    );

    assert_eq!(store.revoke_session(new_id), Ok(()));
    assert_eq!(store.len(), 1);
    assert_eq!(
        store.verify_session(new_id, 1_200),
        Err(SessionStoreError::UnknownSession)
    );
    assert_eq!(
        store.revoke_session(new_id),
        Err(SessionStoreError::UnknownSession)
    );
    assert_eq!(
        store.revoke_session("sid_never_existed_99"),
        Err(SessionStoreError::UnknownSession)
    );

    // التحقق من ZeroizeOnDrop، السقف المحدود، تقليم TTL، وفيض الساعة (ClockOverflow)
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ServerSessionStore>();
    let mut bounded = ServerSessionStore::try_with_capacity(60, 2).unwrap();
    bounded.create_session("sid_bounded_slot_001", "ali", 2_000).unwrap();
    bounded.create_session("sid_bounded_slot_002", "sara", 2_000).unwrap();
    assert_eq!(bounded.create_session("sid_bounded_slot_003", "omar", 2_010), Err(SessionStoreError::CapacityExceeded));
    assert_eq!(bounded.create_session("sid_overflow_test_01", "ali", u64::MAX - 10), Err(SessionStoreError::ClockOverflow));
    assert_eq!(bounded.rotate_session("sid_bounded_slot_001", "sid_rotated_ovf_001", u64::MAX - 10), Err(SessionStoreError::ClockOverflow));
    assert_eq!(bounded.prune_expired(2_060), 2);
    assert!(bounded.is_empty());
}
