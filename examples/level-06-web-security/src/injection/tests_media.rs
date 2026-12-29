use super::tests_core::{
    MINIMAL_IHDR_1X1, MINIMAL_SOF0, MINIMAL_SOS, append_png_chunk, assert_malformed_jpeg_all,
    build_png_1x1, minimal_valid_png, push_jpeg_segment,
};
use super::*;

#[test]
fn jpeg_exif_metadata_is_detected_and_stripped() {
    // Minimal synthetic JPEG: SOI + APP1(Exif\0\0GPS) + SOF0(1x1) + SOS + EOI
    let mut jpeg = vec![0xFF, 0xD8];
    push_jpeg_segment(&mut jpeg, 1, 0xE1, b"Exif\0\0GPS:24.7136,46.6753");
    jpeg.extend_from_slice(&MINIMAL_SOF0);
    jpeg.extend_from_slice(&MINIMAL_SOS);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);

    assert!(has_jpeg_exif_metadata(&jpeg).unwrap());
    let stripped = strip_jpeg_exif_metadata(&jpeg).unwrap();
    assert!(!has_jpeg_exif_metadata(&stripped).unwrap());
    let mut expected = vec![0xFF, 0xD8];
    expected.extend_from_slice(&MINIMAL_SOF0);
    expected.extend_from_slice(&MINIMAL_SOS);
    expected.extend_from_slice(&[0xFF, 0xD9]);
    assert_eq!(stripped, expected);
}

#[test]
fn jpeg_handles_fill_bytes_standalone_markers_and_strips_xmp_iptc_com() {
    let mut jpeg = vec![0xFF, 0xD8];
    // Standalone TEM (0x01) and RST0 (0xD0) with 0xFF fill bytes
    jpeg.extend_from_slice(&[0xFF, 0xFF, 0x01, 0xFF, 0xD0]);
    // Non-metadata APP0 (JFIF) should be preserved
    push_jpeg_segment(&mut jpeg, 2, 0xE0, b"JFIF\0\x01\x01");
    // XMP in APP1, IPTC in APP13, COM comment
    push_jpeg_segment(&mut jpeg, 2, 0xE1, b"http://ns.adobe.com/xap/1.0/\0<xmp/>");
    push_jpeg_segment(&mut jpeg, 1, 0xED, b"Photoshop 3.0\08BIM");
    push_jpeg_segment(&mut jpeg, 1, 0xFE, b"secret-camera-comment");
    jpeg.extend_from_slice(&MINIMAL_SOF0);
    jpeg.extend_from_slice(&MINIMAL_SOS);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);

    assert!(has_jpeg_exif_metadata(&jpeg).unwrap());
    let stripped = strip_jpeg_exif_metadata(&jpeg).unwrap();
    assert!(!has_jpeg_exif_metadata(&stripped).unwrap());

    let mut expected = vec![0xFF, 0xD8, 0xFF, 0xFF, 0x01, 0xFF, 0xD0];
    push_jpeg_segment(&mut expected, 2, 0xE0, b"JFIF\0\x01\x01");
    expected.extend_from_slice(&MINIMAL_SOF0);
    expected.extend_from_slice(&MINIMAL_SOS);
    expected.extend_from_slice(&[0xFF, 0xD9]);
    assert_eq!(stripped, expected);
}

#[test]
fn jpeg_scans_past_sos_handles_byte_stuffing_and_rejects_frameless_or_trailing() {
    // Progressive / multi-scan JPEG with valid SOF0, stuffed 0xFF 0x00, RST0..RST1,
    // and post-SOS metadata segments.
    let sos_header = [0x01, 0x01, 0x00, 0x00, 0x3F, 0x00];
    let entropy_scan_1 = [
        0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xFF, 0xD1, 0x78,
    ];
    let entropy_scan_2 = [0xAB, 0xFF, 0x00, 0xCD];

    let mut jpeg = vec![0xFF, 0xD8];
    jpeg.extend_from_slice(&MINIMAL_SOF0);
    push_jpeg_segment(&mut jpeg, 1, 0xDA, &sos_header);
    jpeg.extend_from_slice(&entropy_scan_1);
    // Post-SOS EXIF, XMP, IPTC, and COM segments
    push_jpeg_segment(&mut jpeg, 2, 0xE1, b"Exif\0\0GPS:secret");
    push_jpeg_segment(&mut jpeg, 1, 0xE1, b"http://ns.adobe.com/xap/1.0/\0<xmp/>");
    push_jpeg_segment(&mut jpeg, 1, 0xED, b"Photoshop 3.0\08BIM");
    push_jpeg_segment(&mut jpeg, 1, 0xFE, b"hidden-after-sos");
    // Second scan
    push_jpeg_segment(&mut jpeg, 1, 0xDA, &sos_header);
    jpeg.extend_from_slice(&entropy_scan_2);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);

    assert!(has_jpeg_exif_metadata(&jpeg).unwrap());
    let stripped = strip_jpeg_exif_metadata(&jpeg).unwrap();
    assert!(!has_jpeg_exif_metadata(&stripped).unwrap());

    let mut expected = vec![0xFF, 0xD8];
    expected.extend_from_slice(&MINIMAL_SOF0);
    push_jpeg_segment(&mut expected, 1, 0xDA, &sos_header);
    expected.extend_from_slice(&entropy_scan_1);
    push_jpeg_segment(&mut expected, 1, 0xDA, &sos_header);
    expected.extend_from_slice(&entropy_scan_2);
    expected.extend_from_slice(&[0xFF, 0xD9]);
    assert_eq!(stripped, expected);

    // Trailing post-EOI EXIF payload must fail closed with MalformedJpeg
    let mut trailing_exif_jpeg = vec![0xFF, 0xD8];
    trailing_exif_jpeg.extend_from_slice(&MINIMAL_SOF0);
    trailing_exif_jpeg.extend_from_slice(&[0xFF, 0xD9]);
    push_jpeg_segment(&mut trailing_exif_jpeg, 1, 0xE1, b"Exif\0\0GPS:post-eoi");
    assert_malformed_jpeg_all(&trailing_exif_jpeg, true);

    // Frameless JPEGs (missing SOF0) must fail closed with MalformedJpeg
    let mut frameless_exif = vec![0xFF, 0xD8];
    push_jpeg_segment(&mut frameless_exif, 1, 0xE1, b"Exif\0\0GPS:no-sof");
    frameless_exif.extend_from_slice(&[0xFF, 0xD9]);
    assert_malformed_jpeg_all(&frameless_exif, true);

    let mut frameless_sos = vec![0xFF, 0xD8];
    push_jpeg_segment(&mut frameless_sos, 1, 0xDA, &sos_header);
    frameless_sos.extend_from_slice(&entropy_scan_2);
    frameless_sos.extend_from_slice(&[0xFF, 0xD9]);
    assert_malformed_jpeg_all(&frameless_sos, false);

    // Truncated streams missing EOI must fail with MalformedJpeg in both functions
    assert_malformed_jpeg_all(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x01, 0x02], false);

    for tail in [[0x12, 0xFF, 0x00, 0x34].as_slice(), &[0x12, 0xFF, 0xFF]] {
        let mut truncated = vec![0xFF, 0xD8];
        truncated.extend_from_slice(&MINIMAL_SOF0);
        push_jpeg_segment(&mut truncated, 1, 0xDA, &sos_header);
        truncated.extend_from_slice(tail);
        assert_malformed_jpeg_all(&truncated, false);
    }
}

fn build_png_with_dimensions(width: u32, height: u32) -> Vec<u8> {
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    let mut png = Vec::from(PNG_MAGIC.as_slice());
    append_png_chunk(&mut png, b"IHDR", &ihdr);
    append_png_chunk(&mut png, b"IEND", &[]);
    png
}

#[test]
fn png_framing_rejects_zero_dimensions_pixel_flood_and_bad_ihdr_crc() {
    for (w, h, expected) in [
        (0, 100, Err(InjectionError::UnsupportedImageFormat)),
        (100, 0, Err(InjectionError::UnsupportedImageFormat)),
        // Pixel Flood: 65535 x 65535 (~4.29B pixels = ~16 GiB RGBA OOM) with valid CRC-32
        (65_535, 65_535, Err(InjectionError::ImageDimensionsExceeded)),
        // Exceeds total pixel ceiling even though each side <= MAX_IMAGE_DIMENSION
        (10_000, 10_000, Err(InjectionError::ImageDimensionsExceeded)),
        (1920, 1080, Ok(ImageFormat::Png)),
    ] {
        assert_eq!(
            validate_image_upload(&build_png_with_dimensions(w, h), 1024),
            expected
        );
    }

    // Corrupted IHDR CRC-32 is rejected
    let mut bad_crc = build_png_with_dimensions(100, 100);
    bad_crc[29] ^= 0xFF;
    assert_eq!(
        validate_image_upload(&bad_crc, 1024),
        Err(InjectionError::UnsupportedImageFormat)
    );
}

fn build_jpeg_with_dimensions(sof_marker: u8, width: u16, height: u16) -> Vec<u8> {
    let mut jpeg = vec![0xFF, 0xD8]; // SOI
    jpeg.extend_from_slice(&[0xFF, sof_marker]);
    jpeg.extend_from_slice(&11u16.to_be_bytes()); // Lf = 11 (8-byte header + 1 component)
    jpeg.push(8); // 8-bit sample precision
    jpeg.extend_from_slice(&height.to_be_bytes()); // Y (height)
    jpeg.extend_from_slice(&width.to_be_bytes()); // X (width)
    jpeg.extend_from_slice(&[1, 1, 0x11, 0x00]); // Nf = 1 + component spec
    jpeg.extend_from_slice(&MINIMAL_SOS); // SOS + entropy byte
    jpeg.extend_from_slice(&[0xFF, 0xD9]); // EOI
    jpeg
}

#[test]
fn jpeg_framing_enforces_sof_dimensions_pixel_flood_and_required_sof() {
    for (marker, w, h, expected) in [
        (0xC0, 1920, 1080, Ok(ImageFormat::Jpeg)),
        (
            0xC0,
            65_535,
            65_535,
            Err(InjectionError::ImageDimensionsExceeded),
        ),
        (
            0xC2,
            65_535,
            65_535,
            Err(InjectionError::ImageDimensionsExceeded),
        ),
        (
            0xC0,
            10_000,
            10_000,
            Err(InjectionError::ImageDimensionsExceeded),
        ),
        (
            0xC0,
            20_000,
            1,
            Err(InjectionError::ImageDimensionsExceeded),
        ),
        (0xC0, 0, 100, Err(InjectionError::MalformedJpeg)),
        (0xC0, 100, 0, Err(InjectionError::MalformedJpeg)),
    ] {
        assert_eq!(
            validate_image_upload(&build_jpeg_with_dimensions(marker, w, h), 1024),
            expected
        );
    }

    // Truncated SOF segment, missing SOF before EOI, and SOS appearing before any SOF
    for malformed in [
        [
            0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x06, 0x08, 0x00, 0x01, 0x00, 0xFF, 0xD9,
        ]
        .as_slice(),
        &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, b'O', b'K', 0xFF, 0xD9],
        &[
            0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12, 0x34,
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF,
            0xD9,
        ],
    ] {
        assert_eq!(
            validate_image_upload(malformed, 1024),
            Err(InjectionError::MalformedJpeg)
        );
    }
}

#[test]
fn jpeg_rejects_nested_soi_exif_smuggling_while_preserving_fill_and_restart_markers() {
    // Nested SOI (0xFF 0xD8) crafted to smuggle an APP1 Exif segment inside the fake length
    let mut smuggled_app1 = Vec::new();
    push_jpeg_segment(&mut smuggled_app1, 1, 0xE1, b"Exif\0\0GPS:24.7136,46.6753");

    let mut nested_soi_jpeg = vec![0xFF, 0xD8]; // Initial SOI
    push_jpeg_segment(&mut nested_soi_jpeg, 1, 0xD8, &smuggled_app1);
    nested_soi_jpeg.extend_from_slice(&MINIMAL_SOF0);
    nested_soi_jpeg.extend_from_slice(&[0xFF, 0xD9]);
    assert_malformed_jpeg_all(&nested_soi_jpeg, true);

    // Nested SOI preceded by 0xFF fill bytes is also rejected
    let nested_soi_filled = [
        0xFF, 0xD8, 0xFF, 0xFF, 0xD8, 0x00, 0x02, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00,
        0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
    ];
    assert_malformed_jpeg_all(&nested_soi_filled, true);

    // Valid 0xFF fill bytes + restart markers (0xD0..=0xD7) remain accepted
    let valid_with_fill_and_rst = [
        0xFF, 0xD8, 0xFF, 0xFF, 0xD0, 0xFF, 0xD7, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00,
        0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00,
        0x12, 0xFF, 0xD9,
    ];
    assert_eq!(
        validate_image_upload(&valid_with_fill_and_rst, 1024).unwrap(),
        ImageFormat::Jpeg
    );
    assert!(!has_jpeg_exif_metadata(&valid_with_fill_and_rst).unwrap());
    assert_eq!(
        strip_jpeg_exif_metadata(&valid_with_fill_and_rst).unwrap(),
        valid_with_fill_and_rst
    );
}

#[test]
fn png_framing_verifies_crc32_on_all_chunks_and_blocks_extended_html_polyglots() {
    // Valid PNG with IHDR + IDAT + tEXt + IEND passes
    let valid_png = build_png_1x1(&[
        (b"IDAT", b"\x78\x9c\x63\x00\x00\x00\x02\x00\x01"),
        (b"tEXt", b"Comment\0safe"),
    ]);
    assert_eq!(
        validate_image_upload(&valid_png, 1024).unwrap(),
        ImageFormat::Png
    );

    // Corrupted IEND CRC-32 must be rejected
    let mut bad_iend_crc = minimal_valid_png();
    *bad_iend_crc.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        validate_image_upload(&bad_iend_crc, 1024),
        Err(InjectionError::UnsupportedImageFormat)
    );

    // Corrupted IDAT / tEXt CRC-32 must be rejected
    for (chunk_type, data) in [
        (b"IDAT", b"pixeldata".as_slice()),
        (b"tEXt", b"Author\0alice".as_slice()),
    ] {
        let mut bad_chunk = Vec::from(PNG_MAGIC.as_slice());
        append_png_chunk(&mut bad_chunk, b"IHDR", &MINIMAL_IHDR_1X1);
        append_png_chunk(&mut bad_chunk, chunk_type, data);
        *bad_chunk.last_mut().unwrap() ^= 0xFF;
        append_png_chunk(&mut bad_chunk, b"IEND", &[]);
        assert_eq!(
            validate_image_upload(&bad_chunk, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );
    }

    // Extended HTML polyglot tags (<meta, <base, <form, <link) inside valid PNG tEXt chunks
    for payload in [
        b"Comment\0<meta http-equiv=\"refresh\" content=\"0;url=https://evil.example\">".as_slice(),
        b"Comment\0<BASE href=\"https://evil.example/\">".as_slice(),
        b"Comment\0<form action=\"https://evil.example/steal\"></form>".as_slice(),
        b"Comment\0<link rel=\"stylesheet\" href=\"https://evil.example/x.css\">".as_slice(),
    ] {
        let polyglot_png = build_png_1x1(&[(b"tEXt", payload)]);
        assert_eq!(
            validate_image_upload(&polyglot_png, 2048),
            Err(InjectionError::PolyglotRejected),
            "expected polyglot rejection for payload {:?}",
            String::from_utf8_lossy(payload)
        );
    }
}

#[test]
fn strip_jpeg_exif_metadata_rejects_short_and_non_soi_before_allocating() {
    assert_eq!(
        strip_jpeg_exif_metadata(&[]),
        Err(InjectionError::InvalidUploadSize)
    );
    assert_eq!(
        has_jpeg_exif_metadata(&[]),
        Err(InjectionError::InvalidUploadSize)
    );
    for invalid in [
        &[0xFF][..],
        &[0xFF, 0xD8][..],
        &[0xFF, 0xD8, 0xFF][..],
        b"NOT_A_JPEG_PAYLOAD",
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A][..],
    ] {
        assert_eq!(
            strip_jpeg_exif_metadata(invalid),
            Err(InjectionError::MalformedJpeg)
        );
    }
    let big_non_jpeg = vec![b'A'; 1_048_576];
    assert_eq!(
        strip_jpeg_exif_metadata(&big_non_jpeg),
        Err(InjectionError::MalformedJpeg)
    );
}

#[test]
fn validate_image_upload_with_limits_enforces_custom_max_pixels() {
    // 10x10 PNG = 100 pixels
    let png_10x10 = build_png_with_dimensions(10, 10);
    assert_eq!(
        validate_image_upload_with_limits(&png_10x10, 1024, 100),
        Ok(ImageFormat::Png)
    );
    assert_eq!(
        validate_image_upload_with_limits(&png_10x10, 1024, 99),
        Err(InjectionError::ImageDimensionsExceeded)
    );

    // 6x4 JPEG = 24 pixels
    let jpeg_6x4 = [
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x04,
        0x00, 0x06, 0x01, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12, 0xFF,
        0xD9,
    ];
    assert_eq!(
        validate_image_upload_with_limits(&jpeg_6x4, 1024, 24),
        Ok(ImageFormat::Jpeg)
    );
    assert_eq!(
        validate_image_upload_with_limits(&jpeg_6x4, 1024, 23),
        Err(InjectionError::ImageDimensionsExceeded)
    );
}

#[test]
fn validate_image_upload_rejects_overflow_inducing_png_dimensions() {
    // 65_536 * 65_536 = 2^32 (wraps to 0 if multiplied as u32)
    let png_wrap_u32 = build_png_with_dimensions(65_536, 65_536);
    assert_eq!(
        validate_image_upload(&png_wrap_u32, 1024),
        Err(InjectionError::ImageDimensionsExceeded)
    );

    // u32::MAX * u32::MAX must never overflow or bypass the 25M pixel cap
    let png_u32_max = build_png_with_dimensions(u32::MAX, u32::MAX);
    assert_eq!(
        validate_image_upload(&png_u32_max, 1024),
        Err(InjectionError::ImageDimensionsExceeded)
    );
}

#[test]
fn jpeg_upload_and_exif_helpers_reject_sos_less_streams_and_enforce_byte_limits() {
    // SOI + SOF0(1x1) + EOI without SOS must be rejected identically across all three APIs.
    let mut sos_less = vec![0xFF, 0xD8];
    sos_less.extend_from_slice(&MINIMAL_SOF0);
    sos_less.extend_from_slice(&[0xFF, 0xD9]);
    assert_eq!(
        validate_image_upload(&sos_less, 1024),
        Err(InjectionError::MalformedJpeg)
    );
    assert_eq!(
        has_jpeg_exif_metadata(&sos_less),
        Err(InjectionError::MalformedJpeg)
    );
    assert_eq!(
        strip_jpeg_exif_metadata(&sos_less),
        Err(InjectionError::MalformedJpeg)
    );

    // Custom byte limit enforced by limit-aware EXIF helpers with InvalidUploadSize.
    let mut valid_with_exif = vec![0xFF, 0xD8];
    push_jpeg_segment(&mut valid_with_exif, 1, 0xE1, b"Exif\0\0GPS:secret");
    valid_with_exif.extend_from_slice(&MINIMAL_SOF0);
    valid_with_exif.extend_from_slice(&MINIMAL_SOS);
    valid_with_exif.extend_from_slice(&[0xFF, 0xD9]);

    let exact_limits = MediaLimits::try_new(valid_with_exif.len()).unwrap();
    let tight_limits = MediaLimits::try_new(valid_with_exif.len() - 1).unwrap();
    assert!(has_jpeg_exif_metadata_with_limits(&valid_with_exif, exact_limits).unwrap());
    assert!(strip_jpeg_exif_metadata_with_limits(&valid_with_exif, exact_limits).is_ok());
    assert_eq!(
        has_jpeg_exif_metadata_with_limits(&valid_with_exif, tight_limits),
        Err(InjectionError::InvalidUploadSize)
    );
    assert_eq!(
        strip_jpeg_exif_metadata_with_limits(&valid_with_exif, tight_limits),
        Err(InjectionError::InvalidUploadSize)
    );
}
