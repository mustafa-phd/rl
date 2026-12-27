#![forbid(unsafe_code)]

//! Stage 4 Tests: Safe media upload pipeline — size limits, magic-bytes sniffing,
//! SVG/HTML rejection, Path Traversal prevention, EXIF/metadata stripping, and isolated storage.

use mini_cms::error::CmsError;
use mini_cms::media::{
    AllowedImageMime, MediaPolicy, MediaStorage, validate_and_prepare_media, validate_filename,
};
use tempfile::tempdir;

fn sample_png_with_text_chunk() -> Vec<u8> {
    let mut png = Vec::new();
    // PNG signature
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    // Minimal IHDR chunk (13 bytes payload + 4 len + 4 type + 4 crc)
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&[0u8; 13]);
    png.extend_from_slice(&[0u8; 4]);
    // tEXt metadata chunk containing sensitive GPS/author string
    let secret_meta = b"GPS\x0037.7749,-122.4194";
    png.extend_from_slice(&(secret_meta.len() as u32).to_be_bytes());
    png.extend_from_slice(b"tEXt");
    png.extend_from_slice(secret_meta);
    png.extend_from_slice(&[0u8; 4]);
    // IEND chunk
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&[0u8; 4]);
    png
}

fn sample_jpeg_with_exif_and_comment() -> Vec<u8> {
    let mut jpg = Vec::new();
    // SOI
    jpg.extend_from_slice(&[0xFF, 0xD8]);
    // APP1 EXIF segment containing GPS marker
    let exif_payload = b"Exif\0\0GPS_SECRET_COORD";
    let app1_len = (exif_payload.len() + 2) as u16;
    jpg.extend_from_slice(&[0xFF, 0xE1]);
    jpg.extend_from_slice(&app1_len.to_be_bytes());
    jpg.extend_from_slice(exif_payload);
    // COM segment
    let comment = b"CameraSerial=99999";
    let com_len = (comment.len() + 2) as u16;
    jpg.extend_from_slice(&[0xFF, 0xFE]);
    jpg.extend_from_slice(&com_len.to_be_bytes());
    jpg.extend_from_slice(comment);
    // APP0 JFIF segment (non-EXIF, preserved)
    let jfif = b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0";
    let app0_len = (jfif.len() + 2) as u16;
    jpg.extend_from_slice(&[0xFF, 0xE0]);
    jpg.extend_from_slice(&app0_len.to_be_bytes());
    jpg.extend_from_slice(jfif);
    // EOI
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    jpg
}

#[test]
fn valid_png_and_jpeg_strip_metadata_and_use_random_storage_keys() {
    let policy = MediaPolicy::default();

    let png_bytes = sample_png_with_text_chunk();
    let prepared_png =
        validate_and_prepare_media("banner.png", Some("image/png"), &png_bytes, &policy).unwrap();
    assert_eq!(prepared_png.mime, AllowedImageMime::Png);
    assert!(prepared_png.storage_key.ends_with(".png"));
    assert_ne!(prepared_png.storage_key, "banner.png");
    assert!(
        !prepared_png
            .cleaned_bytes
            .windows(b"37.7749".len())
            .any(|w| w == b"37.7749"),
        "PNG tEXt metadata must be stripped"
    );

    let jpg_bytes = sample_jpeg_with_exif_and_comment();
    let prepared_jpg =
        validate_and_prepare_media("photo.jpg", Some("image/jpeg"), &jpg_bytes, &policy).unwrap();
    assert_eq!(prepared_jpg.mime, AllowedImageMime::Jpeg);
    assert!(prepared_jpg.storage_key.ends_with(".jpg"));
    assert!(
        !prepared_jpg
            .cleaned_bytes
            .windows(b"GPS_SECRET_COORD".len())
            .any(|w| w == b"GPS_SECRET_COORD"),
        "JPEG APP1 EXIF metadata must be stripped"
    );
    assert!(
        !prepared_jpg
            .cleaned_bytes
            .windows(b"CameraSerial".len())
            .any(|w| w == b"CameraSerial"),
        "JPEG COM comment must be stripped"
    );
    assert!(
        prepared_jpg
            .cleaned_bytes
            .starts_with(&[0xFF, 0xD8, 0xFF, 0xE0])
    );
}

#[test]
fn rejects_html_and_svg_disguised_as_png_and_content_type_mismatch() {
    let policy = MediaPolicy::default();

    // HTML disguised with .png extension and image/png header.
    let fake_html = b"<html><body><script>alert(1)</script></body></html>";
    assert!(matches!(
        validate_and_prepare_media("innocent.png", Some("image/png"), fake_html, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));

    // SVG (Stored XSS risk) must be rejected.
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"/>";
    assert!(matches!(
        validate_and_prepare_media("logo.svg", Some("image/svg+xml"), svg, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));

    // Real PNG bytes with mismatched declared Content-Type must be rejected.
    let png = sample_png_with_text_chunk();
    assert!(matches!(
        validate_and_prepare_media("banner.png", Some("image/jpeg"), &png, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));
}

#[test]
fn rejects_oversized_payloads_and_path_traversal_filenames() {
    let small_policy = MediaPolicy {
        max_bytes: 32,
        ..MediaPolicy::default()
    };
    let png = sample_png_with_text_chunk();
    assert!(matches!(
        validate_and_prepare_media("big.png", Some("image/png"), &png, &small_policy),
        Err(CmsError::PayloadTooLarge { .. })
    ));

    for bad_name in [
        "../../etc/passwd",
        "../secret.png",
        "subdir/file.png",
        "subdir\\file.png",
        ".htaccess",
        "bad name with spaces.png",
        "",
    ] {
        assert!(
            matches!(validate_filename(bad_name), Err(CmsError::BadRequest(_))),
            "expected BadRequest for filename '{bad_name}'"
        );
    }
}

#[tokio::test]
async fn isolated_media_storage_persists_safe_keys_and_blocks_traversal() {
    let dir = tempdir().unwrap();
    let storage = MediaStorage::new(dir.path()).unwrap();

    let policy = MediaPolicy::default();
    let png = sample_png_with_text_chunk();
    let prepared =
        validate_and_prepare_media("avatar.png", Some("image/png"), &png, &policy).unwrap();

    let saved_path = storage
        .save(&prepared.storage_key, &prepared.cleaned_bytes)
        .await
        .unwrap();
    assert_eq!(saved_path.parent(), Some(storage.root_dir()));

    let loaded = storage.read(&prepared.storage_key).await.unwrap();
    assert_eq!(loaded, prepared.cleaned_bytes);

    // Traversal keys must be rejected by storage too.
    assert!(matches!(
        storage.resolve_safe_path("../escape.png"),
        Err(CmsError::BadRequest(_))
    ));
}
