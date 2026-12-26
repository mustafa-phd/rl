use super::*;

#[test]
fn valid_png_upload_passes_size_magic_mime_and_filename_checks() {
    let policy = UploadPolicy::new(1024, &[AllowedMime::Png, AllowedMime::Jpeg]);
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&[0u8; 32]);

    let validated = validate_upload(
        "avatar_01.png",
        Some("image/png; charset=binary"),
        &png,
        &policy,
    )
    .unwrap();
    assert_eq!(validated.filename(), "avatar_01.png");
    assert_eq!(validated.mime(), AllowedMime::Png);
    assert_eq!(validated.bytes().len(), 40);
}

#[test]
fn upload_rejects_oversized_empty_spoofed_magic_and_path_traversal() {
    let policy = UploadPolicy::new(64, &[AllowedMime::Png, AllowedMime::Jpeg]);

    // 1. Empty payload rejected
    assert_eq!(
        validate_upload("a.png", Some("image/png"), b"", &policy),
        Err(UploadError::EmptyPayload)
    );

    // 2. Oversized payload rejected before further processing
    let big_png = [b"\x89PNG\r\n\x1a\n".as_slice(), &[0u8; 64]].concat();
    assert_eq!(
        validate_upload("big.png", Some("image/png"), &big_png, &policy),
        Err(UploadError::PayloadTooLarge {
            actual: 72,
            max: 64
        })
    );

    // 3. HTML/JS disguised as image/png rejected by magic-byte sniffing
    let fake_png = b"<script>alert(1)</script>";
    assert_eq!(
        validate_upload("evil.png", Some("image/png"), fake_png, &policy),
        Err(UploadError::UnsupportedMagicBytes)
    );

    // 4. Valid PDF rejected by image-only policy
    let pdf = b"%PDF-1.7\n1 0 obj\n";
    assert_eq!(
        validate_upload("doc.pdf", Some("application/pdf"), pdf, &policy),
        Err(UploadError::DisallowedMimeType {
            detected: "application/pdf",
        })
    );

    // 5. Declared Content-Type mismatch against actual PNG magic bytes
    let small_png = b"\x89PNG\r\n\x1a\n0000";
    assert_eq!(
        validate_upload("img.jpg", Some("image/jpeg"), small_png, &policy),
        Err(UploadError::ContentTypeMismatch {
            detected: "image/png",
        })
    );

    // 6. Path traversal and control characters in filename rejected
    for bad_name in [
        "../etc/passwd",
        "dir/avatar.png",
        "dir\\avatar.png",
        ".hidden.png",
        "bad name.png",
        "bad\0.png",
    ] {
        assert_eq!(
            validate_upload(bad_name, Some("image/png"), small_png, &policy),
            Err(UploadError::InvalidFilename),
            "filename {bad_name:?} must be rejected"
        );
    }
}
