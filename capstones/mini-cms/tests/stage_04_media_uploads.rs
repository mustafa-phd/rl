#![forbid(unsafe_code)]

//! Stage 4 Tests: Safe media upload pipeline — validated `MediaPolicy`/`PreparedMedia`,
//! size limits, magic-bytes sniffing, SVG/HTML rejection, Path Traversal prevention,
//! JPEG/PNG/WebP EXIF/XMP/ICCP stripping, and isolated storage.

use media_primitives::{
    MAX_ALLOWED_IMAGE_DIMENSION, MAX_ALLOWED_IMAGE_PIXELS, MAX_ALLOWED_MEDIA_BYTES, MediaLimits,
    MediaValidationError, crc32_ieee,
};
use mini_cms::error::CmsError;
use mini_cms::media::{
    AllowedImageMime, MediaPolicy, MediaStorage, strip_image_metadata, strip_webp_metadata,
    validate_and_prepare_media, validate_filename,
};
use tempfile::tempdir;

fn append_png_chunk(buf: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = buf.len();
    buf.extend_from_slice(chunk_type);
    buf.extend_from_slice(data);
    buf.extend_from_slice(&crc32_ieee(&buf[crc_start..]).to_be_bytes());
}

fn build_png(width: u32, height: u32, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    append_png_chunk(&mut png, b"IHDR", &ihdr);
    for (tag, data) in extra_chunks {
        append_png_chunk(&mut png, tag, data);
    }
    append_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn sample_png_with_text_chunk() -> Vec<u8> {
    build_png(1, 1, &[(b"tEXt", b"GPS\x0037.7749,-122.4194")])
}

fn sample_jpeg_with_exif_and_comment() -> Vec<u8> {
    let mut jpg = Vec::new();
    jpg.extend_from_slice(&[0xFF, 0xD8]);
    let exif_payload = b"Exif\0\0GPS_SECRET_COORD";
    let app1_len = (exif_payload.len() + 2) as u16;
    jpg.extend_from_slice(&[0xFF, 0xE1]);
    jpg.extend_from_slice(&app1_len.to_be_bytes());
    jpg.extend_from_slice(exif_payload);
    let comment = b"CameraSerial=99999";
    let com_len = (comment.len() + 2) as u16;
    jpg.extend_from_slice(&[0xFF, 0xFE]);
    jpg.extend_from_slice(&com_len.to_be_bytes());
    jpg.extend_from_slice(comment);
    let jfif = b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0";
    let app0_len = (jfif.len() + 2) as u16;
    jpg.extend_from_slice(&[0xFF, 0xE0]);
    jpg.extend_from_slice(&app0_len.to_be_bytes());
    jpg.extend_from_slice(jfif);
    // Valid 1x1 SOF0 + minimal SOS + EOI
    jpg.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ]);
    jpg.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12,
    ]);
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    jpg
}

fn append_riff_chunk(buf: &mut Vec<u8>, fourcc: &[u8; 4], payload: &[u8]) {
    buf.extend_from_slice(fourcc);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        buf.push(0);
    }
}

fn sample_webp_with_vp8x_exif_xmp_iccp() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"WEBP");
    // VP8X: flags = ICCP(0x20) | ALPHA(0x10) | EXIF(0x08) | XMP(0x04) = 0x3C
    let mut vp8x_payload = [0u8; 10];
    vp8x_payload[0] = 0x3C;
    append_riff_chunk(&mut body, b"VP8X", &vp8x_payload);
    append_riff_chunk(&mut body, b"ICCP", b"ICC_PROFILE_SECRET");
    append_riff_chunk(
        &mut body,
        b"VP8 ",
        b"\x30\x01\x00\x9d\x01\x2a\x01\x00\x01\x00",
    );
    append_riff_chunk(&mut body, b"EXIF", b"Exif\0\0GPS_WEBP_SECRET");
    append_riff_chunk(&mut body, b"XMP ", b"<x:xmpmeta>CREATOR_SECRET</x:xmpmeta>");

    let mut riff = Vec::with_capacity(8 + body.len());
    riff.extend_from_slice(b"RIFF");
    riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
    riff.extend_from_slice(&body);
    riff
}

#[test]
fn valid_png_and_jpeg_strip_metadata_and_use_random_storage_keys() {
    let policy = MediaPolicy::default();

    let png_bytes = sample_png_with_text_chunk();
    let prepared_png =
        validate_and_prepare_media("banner.png", Some("image/png"), &png_bytes, &policy).unwrap();
    assert_eq!(prepared_png.mime(), AllowedImageMime::Png);
    assert!(prepared_png.storage_key().ends_with(".png"));
    assert_ne!(prepared_png.storage_key(), "banner.png");
    assert!(
        !prepared_png
            .cleaned_bytes()
            .windows(b"37.7749".len())
            .any(|w| w == b"37.7749"),
        "PNG tEXt metadata must be stripped"
    );

    let jpg_bytes = sample_jpeg_with_exif_and_comment();
    let prepared_jpg =
        validate_and_prepare_media("photo.jpg", Some("image/jpeg"), &jpg_bytes, &policy).unwrap();
    assert_eq!(prepared_jpg.mime(), AllowedImageMime::Jpeg);
    assert!(prepared_jpg.storage_key().ends_with(".jpg"));
    assert!(
        !prepared_jpg
            .cleaned_bytes()
            .windows(b"GPS_SECRET_COORD".len())
            .any(|w| w == b"GPS_SECRET_COORD"),
        "JPEG APP1 EXIF metadata must be stripped"
    );
    assert!(
        !prepared_jpg
            .cleaned_bytes()
            .windows(b"CameraSerial".len())
            .any(|w| w == b"CameraSerial"),
        "JPEG COM comment must be stripped"
    );
    assert!(
        prepared_jpg
            .cleaned_bytes()
            .starts_with(&[0xFF, 0xD8, 0xFF, 0xE0])
    );
}

#[test]
fn webp_stripping_removes_exif_xmp_iccp_clears_vp8x_bits_and_rejects_malformed() {
    let policy = MediaPolicy::default();
    let webp_bytes = sample_webp_with_vp8x_exif_xmp_iccp();
    let prepared =
        validate_and_prepare_media("photo.webp", Some("image/webp"), &webp_bytes, &policy).unwrap();
    assert_eq!(prepared.mime(), AllowedImageMime::Webp);
    let cleaned = prepared.cleaned_bytes();

    // RIFF header & updated size match output length.
    assert_eq!(&cleaned[0..4], b"RIFF");
    assert_eq!(&cleaned[8..12], b"WEBP");
    let new_riff_size =
        u32::from_le_bytes([cleaned[4], cleaned[5], cleaned[6], cleaned[7]]) as usize;
    assert_eq!(new_riff_size + 8, cleaned.len());

    // VP8X metadata bits (ICCP=0x20, EXIF=0x08, XMP=0x04) cleared while ALPHA(0x10) is preserved.
    assert_eq!(&cleaned[12..16], b"VP8X");
    assert_eq!(cleaned[20], 0x10);

    // Metadata payloads are completely gone.
    for secret in [
        b"ICC_PROFILE_SECRET".as_slice(),
        b"GPS_WEBP_SECRET".as_slice(),
        b"CREATOR_SECRET".as_slice(),
    ] {
        assert!(!cleaned.windows(secret.len()).any(|w| w == secret));
    }

    // Malformed / truncated WebP containers must be rejected with UnsupportedMediaType.
    assert!(matches!(
        strip_webp_metadata(b"RIFF\x04\x00\x00\x00WEBP"),
        Err(CmsError::UnsupportedMediaType(_))
    ));
    assert!(matches!(
        strip_webp_metadata(b"RIFF\xFF\x00\x00\x00WEBPVP8 "),
        Err(CmsError::UnsupportedMediaType(_))
    ));
}

#[test]
fn rejects_html_and_svg_disguised_as_png_and_content_type_mismatch() {
    let policy = MediaPolicy::default();

    let fake_html = b"<html><body><script>alert(1)</script></body></html>";
    assert!(matches!(
        validate_and_prepare_media("innocent.png", Some("image/png"), fake_html, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));

    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"/>";
    assert!(matches!(
        validate_and_prepare_media("logo.svg", Some("image/svg+xml"), svg, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));

    let png = sample_png_with_text_chunk();
    assert!(matches!(
        validate_and_prepare_media("banner.png", Some("image/jpeg"), &png, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));
}

#[test]
fn media_policy_validation_oversized_payloads_and_path_traversal() {
    assert!(matches!(
        MediaPolicy::try_new(0, vec![AllowedImageMime::Png]),
        Err(CmsError::BadRequest(_))
    ));
    assert!(matches!(
        MediaPolicy::try_new(MAX_ALLOWED_MEDIA_BYTES + 1, vec![AllowedImageMime::Png]),
        Err(CmsError::BadRequest(_))
    ));
    assert!(MediaPolicy::try_new(MAX_ALLOWED_MEDIA_BYTES, vec![AllowedImageMime::Png]).is_ok());
    assert!(matches!(
        MediaPolicy::try_new(1024, vec![]),
        Err(CmsError::BadRequest(_))
    ));

    // Verify fallible `MediaLimits` constructors reject out-of-range budgets.
    assert!(matches!(
        MediaLimits::try_new(0),
        Err(MediaValidationError::InvalidLimits)
    ));
    assert!(matches!(
        MediaLimits::try_new(MAX_ALLOWED_MEDIA_BYTES + 1),
        Err(MediaValidationError::InvalidLimits)
    ));
    let valid_limits = MediaLimits::try_new(1024)
        .and_then(|limits| limits.try_with_max_dimension(MAX_ALLOWED_IMAGE_DIMENSION))
        .and_then(|limits| limits.try_with_max_pixels(MAX_ALLOWED_IMAGE_PIXELS))
        .unwrap();
    assert_eq!(valid_limits.max_bytes(), 1024);
    assert!(matches!(
        valid_limits.try_with_max_dimension(0),
        Err(MediaValidationError::InvalidLimits)
    ));
    assert!(matches!(
        valid_limits.try_with_max_pixels(0),
        Err(MediaValidationError::InvalidLimits)
    ));

    let small_policy = MediaPolicy::try_new(32, vec![AllowedImageMime::Png]).unwrap();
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

    let saved_path = storage.save(&prepared).await.unwrap();
    assert_eq!(saved_path.parent(), Some(storage.root_dir()));

    let mut entries = Vec::new();
    let mut rd = tokio::fs::read_dir(storage.root_dir()).await.unwrap();
    while let Some(entry) = rd.next_entry().await.unwrap() {
        entries.push(entry.path());
    }
    assert_eq!(
        entries,
        vec![saved_path],
        "atomic save must leave only the final media file and no stray temp files"
    );

    let loaded = storage.read(prepared.storage_key()).await.unwrap();
    assert_eq!(loaded, prepared.cleaned_bytes());

    assert!(matches!(
        storage.resolve_safe_path("../escape.png"),
        Err(CmsError::BadRequest(_))
    ));
}

#[test]
fn png_strips_iccp_and_rejects_headerless_or_truncated_containers() {
    let policy = MediaPolicy::default();

    // Build a valid PNG carrying an iCCP chunk and verify iCCP is stripped.
    let iccp_payload = b"ICC_PROFILE_SECRET_DATA";
    let png_with_iccp = build_png(1, 1, &[(b"iCCP", iccp_payload)]);

    let prepared =
        validate_and_prepare_media("icc.png", Some("image/png"), &png_with_iccp, &policy).unwrap();
    assert!(
        !prepared
            .cleaned_bytes()
            .windows(iccp_payload.len())
            .any(|w| w == iccp_payload),
        "PNG iCCP chunk must be stripped"
    );

    // Bare 8-byte PNG signature must be rejected.
    assert!(matches!(
        validate_and_prepare_media("bare.png", Some("image/png"), b"\x89PNG\r\n\x1a\n", &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));

    // PNG starting with IEND instead of 13-byte IHDR must be rejected.
    let mut no_ihdr = Vec::new();
    no_ihdr.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    no_ihdr.extend_from_slice(&0u32.to_be_bytes());
    no_ihdr.extend_from_slice(b"IEND");
    no_ihdr.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        validate_and_prepare_media("no_ihdr.png", Some("image/png"), &no_ihdr, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));

    // PNG with IHDR of invalid length (12 != 13) must be rejected.
    let mut bad_ihdr = Vec::new();
    bad_ihdr.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    bad_ihdr.extend_from_slice(&12u32.to_be_bytes());
    bad_ihdr.extend_from_slice(b"IHDR");
    bad_ihdr.extend_from_slice(&[0u8; 12]);
    bad_ihdr.extend_from_slice(&[0u8; 4]);
    bad_ihdr.extend_from_slice(&0u32.to_be_bytes());
    bad_ihdr.extend_from_slice(b"IEND");
    bad_ihdr.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        validate_and_prepare_media("bad_ihdr.png", Some("image/png"), &bad_ihdr, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));

    // PNG missing IEND before EOF must be rejected.
    let mut no_iend = Vec::new();
    no_iend.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    no_iend.extend_from_slice(&13u32.to_be_bytes());
    no_iend.extend_from_slice(b"IHDR");
    no_iend.extend_from_slice(&[0u8; 13]);
    no_iend.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        validate_and_prepare_media("no_iend.png", Some("image/png"), &no_iend, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));
}

#[tokio::test]
async fn media_storage_save_cleans_up_temp_files_on_cancellation() {
    let dir = tempdir().unwrap();
    let storage = MediaStorage::new(dir.path()).unwrap();
    let policy = MediaPolicy::default();

    // Build a valid 256 KiB PNG so async file writes yield across multiple polls.
    let idat = vec![0xABu8; 256 * 1024];
    let large_png = build_png(1, 1, &[(b"IDAT", &idat)]);

    let prepared =
        validate_and_prepare_media("large.png", Some("image/png"), &large_png, &policy).unwrap();

    for _ in 0..5 {
        let save_fut = storage.save(&prepared);
        tokio::pin!(save_fut);
        tokio::select! {
            biased;
            _ = &mut save_fut => {}
            () = tokio::task::yield_now() => {}
        }
    }

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let stray_tmps = loop {
        let mut found = Vec::new();
        let mut rd = tokio::fs::read_dir(storage.root_dir()).await.unwrap();
        while let Some(entry) = rd.next_entry().await.unwrap() {
            if entry.file_name().to_string_lossy().ends_with(".tmp") {
                found.push(entry.path());
            }
        }
        if found.is_empty() || tokio::time::Instant::now() >= deadline {
            break found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };
    assert!(
        stray_tmps.is_empty(),
        "RAII TempFileGuard must leave zero stray .tmp files after cancellation: {stray_tmps:?}"
    );
}

#[test]
fn rejects_forged_jpeg_polyglots_trailing_eoi_and_pixel_flood_headers() {
    let policy = MediaPolicy::default();

    for forged in [
        b"\xFF\xD8\xFF<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\x01<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\xE1\x00\x02<script>alert(1)</script>".as_slice(),
    ] {
        assert!(matches!(
            validate_and_prepare_media("evil.jpg", Some("image/jpeg"), forged, &policy),
            Err(CmsError::UnsupportedMediaType(_))
        ));
        assert!(matches!(
            strip_image_metadata(AllowedImageMime::Jpeg, forged),
            Err(CmsError::UnsupportedMediaType(_))
        ));
    }

    let mut trailing_eoi = sample_jpeg_with_exif_and_comment();
    trailing_eoi.extend_from_slice(b"<script>alert(1)</script>");
    assert!(matches!(
        validate_and_prepare_media("tail.jpg", Some("image/jpeg"), &trailing_eoi, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));
    assert!(matches!(
        strip_image_metadata(AllowedImageMime::Jpeg, &trailing_eoi),
        Err(CmsError::UnsupportedMediaType(_))
    ));

    let flood_png = build_png(10_000, 10_000, &[]);
    assert!(matches!(
        validate_and_prepare_media("flood.png", Some("image/png"), &flood_png, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));

    let flood_jpeg = [
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x27, 0x10, 0x27, 0x10, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12, 0xFF, 0xD9,
    ];
    assert!(matches!(
        validate_and_prepare_media("flood.jpg", Some("image/jpeg"), &flood_jpeg, &policy),
        Err(CmsError::UnsupportedMediaType(_))
    ));
}
