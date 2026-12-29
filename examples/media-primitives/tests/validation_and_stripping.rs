#![forbid(unsafe_code)]

use media_primitives::{
    DEFAULT_MAX_IMAGE_DIMENSION, DEFAULT_MAX_IMAGE_PIXELS, JpegFramingMode,
    MAX_ALLOWED_IMAGE_DIMENSION, MAX_ALLOWED_IMAGE_PIXELS, MAX_ALLOWED_MEDIA_BYTES,
    MAX_FILENAME_LEN, MediaFormat, MediaLimits, MediaValidationError, SafeFilename, crc32_ieee,
    has_jpeg_exif_metadata, has_jpeg_exif_metadata_with_limits, strip_image_metadata,
    strip_image_metadata_with_limits, strip_jpeg_exif_metadata,
    strip_jpeg_exif_metadata_with_limits, strip_webp_metadata, strip_webp_metadata_with_limits,
    validate_media, validate_payload,
};

const MINIMAL_SOS: &[u8] = &[
    0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12,
];

fn append_png_chunk(buf: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = buf.len();
    buf.extend_from_slice(chunk_type);
    buf.extend_from_slice(data);
    let crc = crc32_ieee(&buf[crc_start..]);
    buf.extend_from_slice(&crc.to_be_bytes());
}

fn build_png(width: u32, height: u32, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    append_png_chunk(&mut png, b"IHDR", &ihdr);
    for (chunk_type, data) in extra_chunks {
        append_png_chunk(&mut png, chunk_type, data);
    }
    append_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn push_jpeg_segment(buf: &mut Vec<u8>, marker: u8, payload: &[u8]) {
    buf.push(0xFF);
    buf.push(marker);
    let len = (payload.len() + 2) as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
}

fn build_jpeg(width: u16, height: u16, extra_segments: &[(u8, &[u8])]) -> Vec<u8> {
    let mut jpg = vec![0xFF, 0xD8];
    for (marker, payload) in extra_segments {
        push_jpeg_segment(&mut jpg, *marker, payload);
    }
    let mut sof = Vec::with_capacity(9);
    sof.push(8);
    sof.extend_from_slice(&height.to_be_bytes());
    sof.extend_from_slice(&width.to_be_bytes());
    sof.extend_from_slice(&[1, 1, 0x11, 0x00]);
    push_jpeg_segment(&mut jpg, 0xC0, &sof);
    jpg.extend_from_slice(MINIMAL_SOS);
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

fn build_webp_vp8(width: u16, height: u16, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut body = b"WEBP".to_vec();
    let mut vp8 = vec![0x30, 0x01, 0x00, 0x9D, 0x01, 0x2A];
    vp8.extend_from_slice(&(width & 0x3FFF).to_le_bytes());
    vp8.extend_from_slice(&(height & 0x3FFF).to_le_bytes());
    append_riff_chunk(&mut body, b"VP8 ", &vp8);
    for (fourcc, payload) in extra_chunks {
        append_riff_chunk(&mut body, fourcc, payload);
    }
    let mut riff = Vec::with_capacity(8 + body.len());
    riff.extend_from_slice(b"RIFF");
    riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
    riff.extend_from_slice(&body);
    riff
}

fn build_webp_vp8l(width: u32, height: u32) -> Vec<u8> {
    let bits: u32 = ((width - 1) & 0x3FFF) | (((height - 1) & 0x3FFF) << 14);
    let mut payload = vec![0x2F];
    payload.extend_from_slice(&bits.to_le_bytes());
    let mut body = b"WEBP".to_vec();
    append_riff_chunk(&mut body, b"VP8L", &payload);
    let mut riff = Vec::with_capacity(8 + body.len());
    riff.extend_from_slice(b"RIFF");
    riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
    riff.extend_from_slice(&body);
    riff
}

fn build_webp_vp8x(canvas_w: u32, canvas_h: u32, flags: u8) -> Vec<u8> {
    let w_m1 = canvas_w - 1;
    let h_m1 = canvas_h - 1;
    let vp8x = [
        flags,
        0,
        0,
        0,
        (w_m1 & 0xFF) as u8,
        ((w_m1 >> 8) & 0xFF) as u8,
        ((w_m1 >> 16) & 0xFF) as u8,
        (h_m1 & 0xFF) as u8,
        ((h_m1 >> 8) & 0xFF) as u8,
        ((h_m1 >> 16) & 0xFF) as u8,
    ];
    let mut body = b"WEBP".to_vec();
    append_riff_chunk(&mut body, b"VP8X", &vp8x);
    append_riff_chunk(&mut body, b"ICCP", b"ICC_SECRET");
    append_riff_chunk(
        &mut body,
        b"VP8 ",
        b"\x30\x01\x00\x9d\x01\x2a\x01\x00\x01\x00",
    );
    append_riff_chunk(&mut body, b"EXIF", b"Exif\0\0GPS_SECRET");
    append_riff_chunk(&mut body, b"XMP ", b"<x:xmpmeta>SECRET</x:xmpmeta>");
    let mut riff = Vec::with_capacity(8 + body.len());
    riff.extend_from_slice(b"RIFF");
    riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
    riff.extend_from_slice(&body);
    riff
}

#[test]
fn valid_minimal_png_jpeg_webp_and_pdf_pass_validation_and_stripping() {
    let all = [
        MediaFormat::Png,
        MediaFormat::Jpeg,
        MediaFormat::Webp,
        MediaFormat::Pdf,
    ];
    let limits = MediaLimits::try_new(4096).unwrap();

    let png = build_png(16, 8, &[(b"tEXt", b"Author\0alice")]);
    let validated_png =
        validate_media("avatar.png", Some("image/png"), &png, &all, limits).unwrap();
    assert_eq!(validated_png.format(), MediaFormat::Png);
    assert_eq!(validated_png.dimensions(), Some((16, 8)));
    let cleaned_png = strip_image_metadata(MediaFormat::Png, &png).unwrap();
    assert!(!cleaned_png.windows(5).any(|w| w == b"alice"));

    let jpeg = build_jpeg(
        32,
        24,
        &[
            (0xE1, b"Exif\0\0GPS:secret"),
            (0xFE, b"CameraComment"),
            (0xE0, b"JFIF\0\x01\x01"),
        ],
    );
    let validated_jpg =
        validate_media("photo.jpg", Some("image/jpeg"), &jpeg, &all, limits).unwrap();
    assert_eq!(validated_jpg.format(), MediaFormat::Jpeg);
    assert_eq!(validated_jpg.dimensions(), Some((32, 24)));
    assert!(has_jpeg_exif_metadata(&jpeg).unwrap());
    let cleaned_jpg = strip_image_metadata(MediaFormat::Jpeg, &jpeg).unwrap();
    assert!(!has_jpeg_exif_metadata(&cleaned_jpg).unwrap());
    assert!(!cleaned_jpg.windows(6).any(|w| w == b"secret"));

    let webp = build_webp_vp8x(10, 10, 0x3C);
    let validated_webp =
        validate_media("banner.webp", Some("image/webp"), &webp, &all, limits).unwrap();
    assert_eq!(validated_webp.format(), MediaFormat::Webp);
    assert_eq!(validated_webp.dimensions(), Some((10, 10)));
    let cleaned_webp = strip_webp_metadata(&webp).unwrap();
    assert_eq!(cleaned_webp[20], 0x10);
    assert!(!cleaned_webp.windows(6).any(|w| w == b"SECRET"));

    let webp_lossless = build_webp_vp8l(64, 32);
    let validated_vp8l = validate_media(
        "icon.webp",
        Some("image/webp"),
        &webp_lossless,
        &all,
        limits,
    )
    .unwrap();
    assert_eq!(validated_vp8l.dimensions(), Some((64, 32)));

    let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Size 1 >>\nstartxref\n40\n%%EOF\n";
    let validated_pdf =
        validate_media("doc.pdf", Some("application/pdf"), pdf, &all, limits).unwrap();
    assert_eq!(validated_pdf.format(), MediaFormat::Pdf);
    assert_eq!(validated_pdf.dimensions(), None);
    assert_eq!(
        validated_pdf.strip_metadata(),
        Err(MediaValidationError::UnsupportedFormat)
    );
}

#[test]
fn strippers_and_exif_helpers_enforce_empty_exact_and_oversized_limits() {
    let png = build_png(8, 8, &[(b"tEXt", b"Author\0alice")]);
    let jpeg = build_jpeg(8, 8, &[(0xE1, b"Exif\0\0GPS:secret")]);
    let webp = build_webp_vp8x(8, 8, 0x3C);

    // Empty payloads must fail closed with EmptyPayload across all entrypoints.
    for format in [
        MediaFormat::Png,
        MediaFormat::Jpeg,
        MediaFormat::Webp,
        MediaFormat::Pdf,
    ] {
        assert_eq!(
            strip_image_metadata(format, &[]),
            Err(MediaValidationError::EmptyPayload)
        );
        assert_eq!(
            strip_image_metadata_with_limits(format, &[], MediaLimits::try_new(1024).unwrap()),
            Err(MediaValidationError::EmptyPayload)
        );
    }
    assert_eq!(
        has_jpeg_exif_metadata(&[]),
        Err(MediaValidationError::EmptyPayload)
    );
    assert_eq!(
        has_jpeg_exif_metadata_with_limits(&[], MediaLimits::try_new(1024).unwrap()),
        Err(MediaValidationError::EmptyPayload)
    );
    assert_eq!(
        strip_jpeg_exif_metadata(&[]),
        Err(MediaValidationError::EmptyPayload)
    );
    assert_eq!(
        strip_jpeg_exif_metadata_with_limits(&[], MediaLimits::try_new(1024).unwrap()),
        Err(MediaValidationError::EmptyPayload)
    );
    assert_eq!(
        strip_webp_metadata(&[]),
        Err(MediaValidationError::EmptyPayload)
    );
    assert_eq!(
        strip_webp_metadata_with_limits(&[], MediaLimits::try_new(1024).unwrap()),
        Err(MediaValidationError::EmptyPayload)
    );

    // Exact max_bytes passes; max_bytes - 1 fails with PayloadTooLarge.
    let exact_png = MediaLimits::try_new(png.len()).unwrap();
    let tight_png = MediaLimits::try_new(png.len() - 1).unwrap();
    assert!(strip_image_metadata_with_limits(MediaFormat::Png, &png, exact_png).is_ok());
    assert_eq!(
        strip_image_metadata_with_limits(MediaFormat::Png, &png, tight_png),
        Err(MediaValidationError::PayloadTooLarge {
            actual: png.len(),
            max: png.len() - 1,
        })
    );

    let exact_jpeg = MediaLimits::try_new(jpeg.len()).unwrap();
    let tight_jpeg = MediaLimits::try_new(jpeg.len() - 1).unwrap();
    assert!(has_jpeg_exif_metadata_with_limits(&jpeg, exact_jpeg).unwrap());
    assert_eq!(
        has_jpeg_exif_metadata_with_limits(&jpeg, tight_jpeg),
        Err(MediaValidationError::PayloadTooLarge {
            actual: jpeg.len(),
            max: jpeg.len() - 1,
        })
    );
    assert!(strip_jpeg_exif_metadata_with_limits(&jpeg, exact_jpeg).is_ok());
    assert_eq!(
        strip_jpeg_exif_metadata_with_limits(&jpeg, tight_jpeg),
        Err(MediaValidationError::PayloadTooLarge {
            actual: jpeg.len(),
            max: jpeg.len() - 1,
        })
    );
    assert_eq!(
        strip_image_metadata_with_limits(MediaFormat::Jpeg, &jpeg, tight_jpeg),
        Err(MediaValidationError::PayloadTooLarge {
            actual: jpeg.len(),
            max: jpeg.len() - 1,
        })
    );

    let exact_webp = MediaLimits::try_new(webp.len()).unwrap();
    let tight_webp = MediaLimits::try_new(webp.len() - 1).unwrap();
    assert!(strip_webp_metadata_with_limits(&webp, exact_webp).is_ok());
    assert_eq!(
        strip_webp_metadata_with_limits(&webp, tight_webp),
        Err(MediaValidationError::PayloadTooLarge {
            actual: webp.len(),
            max: webp.len() - 1,
        })
    );
    assert_eq!(
        strip_image_metadata_with_limits(MediaFormat::Webp, &webp, tight_webp),
        Err(MediaValidationError::PayloadTooLarge {
            actual: webp.len(),
            max: webp.len() - 1,
        })
    );

    // Witness-bound ValidatedMedia::strip_metadata preserves custom limits (even > 5 MiB or custom).
    let custom_limits = MediaLimits::try_new(png.len()).unwrap();
    let witness = validate_media(
        "exact.png",
        Some("image/png"),
        &png,
        &[MediaFormat::Png],
        custom_limits,
    )
    .unwrap();
    assert_eq!(witness.limits(), custom_limits);
    let stripped = witness.strip_metadata().unwrap();
    assert!(!stripped.windows(5).any(|w| w == b"alice"));
}

#[test]
fn pdf_validation_rejects_truncated_malformed_and_polyglot_payloads() {
    let allowed = [MediaFormat::Pdf];
    let limits = MediaLimits::try_new(4096).unwrap();

    for malformed in [
        b"%PDF-".as_slice(),
        b"%PDF-9.9\n1 0 obj\n<<>>\nendobj\nstartxref\n0\n%%EOF\n".as_slice(),
        b"%PDF-1.7\n1 0 obj\n".as_slice(),
        b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n".as_slice(),
        b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\nstartxref\n0\n%%EOF\nTRAILING".as_slice(),
        b"%PDF-1.7\nstartxref\n0\n%%EOF\n".as_slice(),
        b"%PDF-1.4\nendobj\nstartxref\n0\n%%EOF".as_slice(),
        b"%PDF-1.4\nendobj\n1 0 obj\nstartxref\n0\n%%EOF".as_slice(),
        b"%PDF-1.4\n1 obj\nendobj\nstartxref\n0\n%%EOF".as_slice(),
        b"%PDF-1.4\n1 0 objx\nendobj\nstartxref\n0\n%%EOF".as_slice(),
    ] {
        assert_eq!(
            validate_payload(malformed, &allowed, limits),
            Err(MediaValidationError::MalformedPdf),
            "expected MalformedPdf for {:?}",
            String::from_utf8_lossy(malformed)
        );
        assert_eq!(
            validate_media(
                "doc.pdf",
                Some("application/pdf"),
                malformed,
                &allowed,
                limits
            ),
            Err(MediaValidationError::MalformedPdf)
        );
    }

    let polyglot_pdf =
        b"%PDF-1.7\n1 0 obj\n(<script>alert(1)</script>)\nendobj\nstartxref\n0\n%%EOF\n";
    assert_eq!(
        validate_payload(polyglot_pdf, &allowed, limits),
        Err(MediaValidationError::PolyglotRejected)
    );
    assert_eq!(
        validate_media(
            "polyglot.pdf",
            Some("application/pdf"),
            polyglot_pdf,
            &allowed,
            limits,
        ),
        Err(MediaValidationError::PolyglotRejected)
    );
}

#[test]
fn rejects_forged_jpeg_polyglots_missing_sos_and_trailing_eoi_payloads() {
    let images = [MediaFormat::Png, MediaFormat::Jpeg, MediaFormat::Webp];
    let limits = MediaLimits::try_new(4096).unwrap();

    for forged in [
        b"\xFF\xD8\xFF<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\x01<script>alert(1)</script>".as_slice(),
        b"\xFF\xD8\xFF\xE1\x00\x02<script>alert(1)</script>".as_slice(),
    ] {
        assert_eq!(
            validate_media("evil.jpg", Some("image/jpeg"), forged, &images, limits),
            Err(MediaValidationError::MalformedJpeg)
        );
        assert_eq!(
            strip_image_metadata(MediaFormat::Jpeg, forged),
            Err(MediaValidationError::MalformedJpeg)
        );
        assert_eq!(
            strip_jpeg_exif_metadata(forged),
            Err(MediaValidationError::MalformedJpeg)
        );
    }

    // JPEG with SOF0 but missing SOS must be rejected.
    let no_sos = [
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xD9,
    ];
    assert_eq!(
        validate_payload(&no_sos, &images, limits),
        Err(MediaValidationError::MalformedJpeg)
    );
    assert_eq!(
        strip_image_metadata(MediaFormat::Jpeg, &no_sos),
        Err(MediaValidationError::MalformedJpeg)
    );

    // Valid JPEG with trailing garbage after EOI must be rejected.
    let mut trailing = build_jpeg(2, 2, &[]);
    trailing.extend_from_slice(b"<script>alert(1)</script>");
    assert_eq!(
        validate_payload(&trailing, &images, limits),
        Err(MediaValidationError::MalformedJpeg)
    );
    assert_eq!(
        strip_image_metadata(MediaFormat::Jpeg, &trailing),
        Err(MediaValidationError::MalformedJpeg)
    );
}

#[test]
fn rejects_pixel_flood_headers_across_png_jpeg_and_webp() {
    let images = [MediaFormat::Png, MediaFormat::Jpeg, MediaFormat::Webp];
    let limits = MediaLimits::try_new(4096).unwrap();
    assert_eq!(limits.max_dimension(), DEFAULT_MAX_IMAGE_DIMENSION);
    assert_eq!(limits.max_pixels(), DEFAULT_MAX_IMAGE_PIXELS);

    let flood_png = build_png(10_000, 10_000, &[]);
    assert_eq!(
        validate_payload(&flood_png, &images, limits),
        Err(MediaValidationError::ImageDimensionsExceeded)
    );

    let flood_jpg = build_jpeg(10_000, 10_000, &[]);
    assert_eq!(
        validate_payload(&flood_jpg, &images, limits),
        Err(MediaValidationError::ImageDimensionsExceeded)
    );

    let flood_vp8 = build_webp_vp8(10_000, 10_000, &[]);
    assert_eq!(
        validate_payload(&flood_vp8, &images, limits),
        Err(MediaValidationError::ImageDimensionsExceeded)
    );

    let flood_vp8l = build_webp_vp8l(10_000, 10_000);
    assert_eq!(
        validate_payload(&flood_vp8l, &images, limits),
        Err(MediaValidationError::ImageDimensionsExceeded)
    );

    let flood_vp8x = build_webp_vp8x(20_000, 1, 0x00);
    assert_eq!(
        validate_payload(&flood_vp8x, &images, limits),
        Err(MediaValidationError::ImageDimensionsExceeded)
    );
}

#[test]
fn safe_filename_rejects_invalid_inputs() {
    let overlong = "a".repeat(MAX_FILENAME_LEN + 1);
    for bad in [
        "",
        ".env",
        "../secret.png",
        "a/b.png",
        "a\\b.png",
        "bad name.png",
        "bad\0.png",
        overlong.as_str(),
    ] {
        assert_eq!(
            SafeFilename::parse(bad),
            Err(MediaValidationError::InvalidFilename)
        );
    }
}

#[test]
fn media_limits_rejects_zero_and_above_ceiling_values_and_uses_typed_jpeg_mode() {
    assert_eq!(
        MediaLimits::try_new(0),
        Err(MediaValidationError::InvalidLimits)
    );
    assert_eq!(
        MediaLimits::try_new(MAX_ALLOWED_MEDIA_BYTES + 1),
        Err(MediaValidationError::InvalidLimits)
    );
    assert_eq!(
        MediaLimits::try_new(usize::MAX),
        Err(MediaValidationError::InvalidLimits)
    );

    let base = MediaLimits::try_new(4096).unwrap();
    assert_eq!(base.jpeg_framing_mode(), JpegFramingMode::RequireSos);
    assert!(base.require_jpeg_sos());

    assert_eq!(
        base.try_with_max_dimension(0),
        Err(MediaValidationError::InvalidLimits)
    );
    assert_eq!(
        base.try_with_max_dimension(MAX_ALLOWED_IMAGE_DIMENSION + 1),
        Err(MediaValidationError::InvalidLimits)
    );
    assert_eq!(
        base.try_with_max_dimension(u32::MAX),
        Err(MediaValidationError::InvalidLimits)
    );

    assert_eq!(
        base.try_with_max_pixels(0),
        Err(MediaValidationError::InvalidLimits)
    );
    assert_eq!(
        base.try_with_max_pixels(MAX_ALLOWED_IMAGE_PIXELS + 1),
        Err(MediaValidationError::InvalidLimits)
    );
    assert_eq!(
        base.try_with_max_pixels(u64::MAX),
        Err(MediaValidationError::InvalidLimits)
    );

    let header_only = base.with_jpeg_framing_mode(JpegFramingMode::AllowHeaderOnly);
    assert_eq!(
        header_only.jpeg_framing_mode(),
        JpegFramingMode::AllowHeaderOnly
    );
    assert!(!header_only.require_jpeg_sos());
    let no_sos = [
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xD9,
    ];
    assert!(validate_payload(&no_sos, &[MediaFormat::Jpeg], header_only).is_ok());
}
