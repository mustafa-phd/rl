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

fn minimal_jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08]);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9]);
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
    // Valid JPEG passes; truncated JPEG without EOI fails
    let valid_jpg = minimal_jpeg(128, 128);
    assert!(validate_upload_payload("ok.jpg", Some("image/jpeg"), &valid_jpg, &policy).is_ok());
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
    // PDF without %%EOF fails
    assert_eq!(
        validate_upload_payload("trunc.pdf", Some("application/pdf"), b"%PDF-1.7\n", &policy),
        Err(UploadError::MalformedContainer {
            detected: "application/pdf"
        })
    );
    // Polyglot PNG carrying embedded <script> or <svg> payload must be rejected
    let mut polyglot_png = minimal_png(32, 32);
    let iend_pos = polyglot_png.len() - 12;
    polyglot_png.splice(
        iend_pos..iend_pos,
        b"<ScRiPt>alert(1)</script>".iter().copied(),
    );
    assert!(contains_html_svg_polyglot(&polyglot_png));
    assert_eq!(
        validate_upload_payload("poly.png", Some("image/png"), &polyglot_png, &policy),
        Err(UploadError::PolyglotPayloadDetected)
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
    assert_eq!(
        SessionCookiePolicy::try_new("__Host-sid", CookieSameSite::Lax, false, 600),
        Err(SessionStoreError::InvalidCookiePolicy)
    );
    assert_eq!(
        SessionCookiePolicy::try_new("sid", CookieSameSite::Strict, true, 0),
        Err(SessionStoreError::InvalidCookiePolicy)
    );

    let host_policy =
        SessionCookiePolicy::try_new("__Host-sid", CookieSameSite::Lax, true, 1800).unwrap();
    let host_header = host_policy.format_set_cookie("opaque_token_123456");
    assert!(host_header.starts_with("__Host-sid=opaque_token_123456;"));
    assert!(host_header.contains("Path=/"));
    assert!(host_header.contains("HttpOnly"));
    assert!(host_header.contains("Secure"));
    assert!(host_header.contains("SameSite=Lax"));
    assert!(host_header.contains("Max-Age=1800"));

    let dev_policy =
        SessionCookiePolicy::try_new("dev_sid", CookieSameSite::Strict, false, 900).unwrap();
    let dev_header = dev_policy.format_set_cookie("opaque_token_dev_01");
    assert!(dev_header.starts_with("dev_sid=opaque_token_dev_01;"));
    assert!(dev_header.contains("Path=/"));
    assert!(dev_header.contains("HttpOnly"));
    assert!(!dev_header.contains("Secure"));
    assert!(dev_header.contains("SameSite=Strict"));
    assert!(dev_header.contains("Max-Age=900"));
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
}
