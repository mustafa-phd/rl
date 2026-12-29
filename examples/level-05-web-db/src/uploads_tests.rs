use super::*;
use rl_test_utils::media_fixtures::{build_jpeg, build_png, build_webp_vp8};

fn minimal_valid_png(width: u32, height: u32) -> Vec<u8> {
    build_png(width, height, &[])
}

fn minimal_valid_jpeg(width: u16, height: u16) -> Vec<u8> {
    build_jpeg(width, height, &[])
}

fn minimal_valid_webp(width: u16, height: u16) -> Vec<u8> {
    build_webp_vp8(width, height, &[])
}

#[test]
fn valid_png_jpeg_and_webp_uploads_pass_framing_and_filename_checks() {
    let policy = images_upload_policy().unwrap();

    let png = minimal_valid_png(1, 1);
    let validated = validate_upload(
        "avatar_01.png",
        Some("image/png; charset=binary"),
        &png,
        &policy,
    )
    .unwrap();
    assert_eq!(validated.filename().as_str(), "avatar_01.png");
    assert_eq!(validated.format(), MediaFormat::Png);
    assert_eq!(validated.bytes().len(), png.len());

    let jpg = minimal_valid_jpeg(8, 8);
    let validated_jpg = validate_upload("photo.jpg", Some("image/jpeg"), &jpg, &policy).unwrap();
    assert_eq!(validated_jpg.format(), MediaFormat::Jpeg);

    let webp = minimal_valid_webp(8, 8);
    let validated_webp = validate_upload("icon.webp", Some("image/webp"), &webp, &policy).unwrap();
    assert_eq!(validated_webp.format(), MediaFormat::Webp);
}

#[test]
fn upload_rejects_oversized_empty_spoofed_magic_and_path_traversal() {
    let policy = MediaPolicy::try_new(64, [MediaFormat::Png, MediaFormat::Jpeg]).unwrap();

    // 1. Empty payload rejected
    assert_eq!(
        validate_upload("a.png", Some("image/png"), b"", &policy),
        Err(MediaValidationError::EmptyPayload)
    );

    // 2. Oversized payload rejected before further processing
    let big_png = [b"\x89PNG\r\n\x1a\n".as_slice(), &[0u8; 64]].concat();
    assert_eq!(
        validate_upload("big.png", Some("image/png"), &big_png, &policy),
        Err(MediaValidationError::PayloadTooLarge {
            actual: 72,
            max: 64
        })
    );

    // 3. HTML/JS disguised as image/png rejected by magic-byte sniffing
    let fake_png = b"<script>alert(1)</script>";
    assert_eq!(
        validate_upload("evil.png", Some("image/png"), fake_png, &policy),
        Err(MediaValidationError::UnsupportedFormat)
    );

    // 4. Valid PDF rejected by image-only policy
    let pdf = b"%PDF-1.7\n1 0 obj\n";
    assert_eq!(
        validate_upload("doc.pdf", Some("application/pdf"), pdf, &policy),
        Err(MediaValidationError::DisallowedFormat {
            detected: MediaFormat::Pdf,
        })
    );

    // 5. Declared Content-Type mismatch against actual PNG magic bytes
    let small_png = minimal_valid_png(1, 1);
    assert_eq!(
        validate_upload("img.jpg", Some("image/jpeg"), &small_png, &policy),
        Err(MediaValidationError::ContentTypeMismatch {
            detected: MediaFormat::Png,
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
            Err(MediaValidationError::InvalidFilename),
            "filename {bad_name:?} must be rejected"
        );
    }
}

#[test]
fn upload_rejects_forged_jpeg_polyglots_trailing_eoi_and_pixel_flood() {
    let policy = images_upload_policy().unwrap();

    for forged in [
        b"\xFF\xD8\xFF<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\x01<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\xE1\x00\x02<script>alert(1)</script>".as_slice(),
    ] {
        assert_eq!(
            validate_upload("evil.jpg", Some("image/jpeg"), forged, &policy),
            Err(MediaValidationError::MalformedJpeg)
        );
    }

    let mut trailing_eoi = minimal_valid_jpeg(4, 4);
    trailing_eoi.extend_from_slice(b"<script>alert(1)</script>");
    assert_eq!(
        validate_upload("tail.jpg", Some("image/jpeg"), &trailing_eoi, &policy),
        Err(MediaValidationError::MalformedJpeg)
    );

    let flood_png = minimal_valid_png(10_000, 10_000);
    assert_eq!(
        validate_upload("flood.png", Some("image/png"), &flood_png, &policy),
        Err(MediaValidationError::ImageDimensionsExceeded)
    );

    let flood_jpg = minimal_valid_jpeg(10_000, 10_000);
    assert_eq!(
        validate_upload("flood.jpg", Some("image/jpeg"), &flood_jpg, &policy),
        Err(MediaValidationError::ImageDimensionsExceeded)
    );

    let flood_webp = minimal_valid_webp(10_000, 10_000);
    assert_eq!(
        validate_upload("flood.webp", Some("image/webp"), &flood_webp, &policy),
        Err(MediaValidationError::ImageDimensionsExceeded)
    );
}

#[test]
fn upload_validates_pdf_framing_rejects_truncated_and_polyglot_pdfs_and_exposes_strippers() {
    let pdf_policy = MediaPolicy::try_new(4096, [MediaFormat::Pdf]).unwrap();
    let valid_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\nstartxref\n0\n%%EOF\n";
    let validated = validate_upload(
        "report.pdf",
        Some("application/pdf"),
        valid_pdf,
        &pdf_policy,
    )
    .unwrap();
    assert_eq!(validated.format(), MediaFormat::Pdf);

    // Truncated %PDF- stub must be rejected as MalformedPdf
    assert_eq!(
        validate_upload(
            "stub.pdf",
            Some("application/pdf"),
            b"%PDF-1.7\n",
            &pdf_policy
        ),
        Err(MediaValidationError::MalformedPdf)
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
        Err(MediaValidationError::PolyglotRejected)
    );

    // Re-exported metadata stripping works directly from level_05_web_db::uploads
    let png = minimal_valid_png(4, 4);
    let stripped = strip_image_metadata(MediaFormat::Png, &png).unwrap();
    assert_eq!(stripped, png);
}
