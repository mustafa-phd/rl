use super::*;
use media_primitives::crc32_ieee;

fn minimal_valid_png(width: u32, height: u32) -> Vec<u8> {
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    for (tag, data) in [(b"IHDR", ihdr.as_slice()), (b"IEND", b"".as_slice())] {
        png.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let crc_start = png.len();
        png.extend_from_slice(tag);
        png.extend_from_slice(data);
        png.extend_from_slice(&crc32_ieee(&png[crc_start..]).to_be_bytes());
    }
    png
}

fn minimal_valid_jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut jpg = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 8];
    jpg.extend_from_slice(&height.to_be_bytes());
    jpg.extend_from_slice(&width.to_be_bytes());
    jpg.extend_from_slice(&[1, 1, 0x11, 0x00]);
    jpg.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12,
    ]);
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    jpg
}

fn minimal_valid_webp(width: u16, height: u16) -> Vec<u8> {
    let mut body = b"WEBP".to_vec();
    body.extend_from_slice(b"VP8 ");
    body.extend_from_slice(&10u32.to_le_bytes());
    body.extend_from_slice(&[0x30, 0x01, 0x00, 0x9D, 0x01, 0x2A]);
    body.extend_from_slice(&(width & 0x3FFF).to_le_bytes());
    body.extend_from_slice(&(height & 0x3FFF).to_le_bytes());
    let mut riff = b"RIFF".to_vec();
    riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
    riff.extend_from_slice(&body);
    riff
}

#[test]
fn valid_png_jpeg_and_webp_uploads_pass_framing_and_filename_checks() {
    let policy = UploadPolicy::images_default();

    let png = minimal_valid_png(1, 1);
    let validated = validate_upload(
        "avatar_01.png",
        Some("image/png; charset=binary"),
        &png,
        &policy,
    )
    .unwrap();
    assert_eq!(validated.filename(), "avatar_01.png");
    assert_eq!(validated.mime(), AllowedMime::Png);
    assert_eq!(validated.bytes().len(), png.len());

    let jpg = minimal_valid_jpeg(8, 8);
    let validated_jpg = validate_upload("photo.jpg", Some("image/jpeg"), &jpg, &policy).unwrap();
    assert_eq!(validated_jpg.mime(), AllowedMime::Jpeg);

    let webp = minimal_valid_webp(8, 8);
    let validated_webp = validate_upload("icon.webp", Some("image/webp"), &webp, &policy).unwrap();
    assert_eq!(validated_webp.mime(), AllowedMime::Webp);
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
    let small_png = minimal_valid_png(1, 1);
    assert_eq!(
        validate_upload("img.jpg", Some("image/jpeg"), &small_png, &policy),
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
            validate_upload(bad_name, Some("image/png"), &small_png, &policy),
            Err(UploadError::InvalidFilename),
            "filename {bad_name:?} must be rejected"
        );
    }
}

#[test]
fn upload_rejects_forged_jpeg_polyglots_trailing_eoi_and_pixel_flood() {
    let policy = UploadPolicy::images_default();

    for forged in [
        b"\xFF\xD8\xFF<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\x01<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\xE1\x00\x02<script>alert(1)</script>".as_slice(),
    ] {
        assert_eq!(
            validate_upload("evil.jpg", Some("image/jpeg"), forged, &policy),
            Err(UploadError::MalformedContainer)
        );
    }

    let mut trailing_eoi = minimal_valid_jpeg(4, 4);
    trailing_eoi.extend_from_slice(b"<script>alert(1)</script>");
    assert_eq!(
        validate_upload("tail.jpg", Some("image/jpeg"), &trailing_eoi, &policy),
        Err(UploadError::MalformedContainer)
    );

    let flood_png = minimal_valid_png(10_000, 10_000);
    assert_eq!(
        validate_upload("flood.png", Some("image/png"), &flood_png, &policy),
        Err(UploadError::ImageDimensionsExceeded)
    );

    let flood_jpg = minimal_valid_jpeg(10_000, 10_000);
    assert_eq!(
        validate_upload("flood.jpg", Some("image/jpeg"), &flood_jpg, &policy),
        Err(UploadError::ImageDimensionsExceeded)
    );

    let flood_webp = minimal_valid_webp(10_000, 10_000);
    assert_eq!(
        validate_upload("flood.webp", Some("image/webp"), &flood_webp, &policy),
        Err(UploadError::ImageDimensionsExceeded)
    );
}

#[test]
fn upload_validates_pdf_framing_rejects_truncated_and_polyglot_pdfs_and_exposes_strippers() {
    let pdf_policy = UploadPolicy::new(4096, &[AllowedMime::Pdf]);
    let valid_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\nstartxref\n0\n%%EOF\n";
    let validated = validate_upload(
        "report.pdf",
        Some("application/pdf"),
        valid_pdf,
        &pdf_policy,
    )
    .unwrap();
    assert_eq!(validated.mime(), AllowedMime::Pdf);

    // Truncated %PDF- stub must be rejected as MalformedContainer
    assert_eq!(
        validate_upload(
            "stub.pdf",
            Some("application/pdf"),
            b"%PDF-1.7\n",
            &pdf_policy
        ),
        Err(UploadError::MalformedContainer)
    );

    // PDF with embedded HTML/script polyglot must be rejected
    let polyglot_pdf =
        b"%PDF-1.7\n1 0 obj\n(<script>alert(1)</script>)\nendobj\nstartxref\n0\n%%EOF\n";
    assert_eq!(
        validate_upload(
            "polyglot.pdf",
            Some("application/pdf"),
            polyglot_pdf,
            &pdf_policy,
        ),
        Err(UploadError::PolyglotRejected)
    );

    // Re-exported metadata stripping facade works directly from level_05_web_db::uploads
    let png = minimal_valid_png(4, 4);
    let stripped = strip_image_metadata(MediaFormat::Png, &png).unwrap();
    assert_eq!(stripped, png);
}
