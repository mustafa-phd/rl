#![forbid(unsafe_code)]

use media_primitives::{
    MediaFormat, MediaLimits, MediaValidationError, SafeFilename, contains_html_polyglot,
    crc32_ieee, has_jpeg_exif_metadata_with_limits, strip_image_metadata_with_limits,
    strip_jpeg_exif_metadata_with_limits, strip_webp_metadata_with_limits, validate_media,
    validate_payload,
};
use rl_alloc_counter::CountingAllocator;
use std::hint::black_box;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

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

fn build_jpeg() -> Vec<u8> {
    vec![
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12, 0xFF, 0xD9,
    ]
}

fn build_webp() -> Vec<u8> {
    let mut body = b"WEBP".to_vec();
    body.extend_from_slice(b"VP8 ");
    body.extend_from_slice(&10u32.to_le_bytes());
    body.extend_from_slice(&[0x30, 0x01, 0x00, 0x9D, 0x01, 0x2A, 0x04, 0x00, 0x04, 0x00]);
    let mut riff = b"RIFF".to_vec();
    riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
    riff.extend_from_slice(&body);
    riff
}

/// Runs all media-primitives allocation-budget assertions sequentially in a single test
/// binary so `CountingAllocator` cannot race under parallel `cargo test`.
#[test]
fn media_primitives_zero_allocation_budgets() {
    let valid_png = build_png(4, 4, &[]);
    let polyglot_png = build_png(4, 4, &[(b"tEXt", b"Comment\0<script>alert(1)</script>")]);
    let valid_jpeg = build_jpeg();
    let valid_webp = build_webp();
    let valid_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\nstartxref\n0\n%%EOF\n";
    let malformed_pdf = b"%PDF-1.7\n1 0 obj\n";
    let lone_endobj_pdf = b"%PDF-1.4\nendobj\nstartxref\n0\n%%EOF";
    let polyglot_pdf =
        b"%PDF-1.7\n1 0 obj\n(<script>alert(1)</script>)\nendobj\nstartxref\n0\n%%EOF\n";
    let all = [
        MediaFormat::Png,
        MediaFormat::Jpeg,
        MediaFormat::Webp,
        MediaFormat::Pdf,
    ];
    let limits = MediaLimits::try_new(4096).unwrap();
    let tight = MediaLimits::try_new(16).unwrap();

    ALLOC.assert_zero_allocs(
        "media-primitives validation, PDF framing, and oversized stripper rejections",
        || {
            let name = SafeFilename::parse("avatar_01-ok.png").unwrap();
            assert_eq!(black_box(name.as_str()), "avatar_01-ok.png");
            assert!(!black_box(contains_html_polyglot(&valid_png)));
            assert!(black_box(contains_html_polyglot(&polyglot_png)));
            let validated =
                validate_media("avatar.png", Some("image/png"), &valid_png, &all, limits).unwrap();
            assert_eq!(black_box(validated.format()), MediaFormat::Png);
            let rejected = validate_payload(&polyglot_png, &all, limits);
            assert_eq!(
                black_box(rejected),
                Err(MediaValidationError::PolyglotRejected)
            );

            // Valid, malformed, and polyglot PDF validation paths must allocate zero bytes.
            let pdf_ok =
                validate_media("doc.pdf", Some("application/pdf"), valid_pdf, &all, limits)
                    .unwrap();
            assert_eq!(black_box(pdf_ok.format()), MediaFormat::Pdf);
            assert_eq!(
                black_box(validate_payload(malformed_pdf, &all, limits)),
                Err(MediaValidationError::MalformedPdf)
            );
            assert_eq!(
                black_box(validate_payload(lone_endobj_pdf, &all, limits)),
                Err(MediaValidationError::MalformedPdf)
            );
            assert_eq!(
                black_box(validate_payload(polyglot_pdf, &all, limits)),
                Err(MediaValidationError::PolyglotRejected)
            );

            // Empty and oversized stripper/inspect rejections must allocate zero bytes.
            assert_eq!(
                black_box(strip_image_metadata_with_limits(
                    MediaFormat::Png,
                    &[],
                    limits
                )),
                Err(MediaValidationError::EmptyPayload)
            );
            assert_eq!(
                black_box(strip_image_metadata_with_limits(
                    MediaFormat::Png,
                    &valid_png,
                    tight
                )),
                Err(MediaValidationError::PayloadTooLarge {
                    actual: valid_png.len(),
                    max: 16,
                })
            );
            assert_eq!(
                black_box(has_jpeg_exif_metadata_with_limits(&valid_jpeg, tight)),
                Err(MediaValidationError::PayloadTooLarge {
                    actual: valid_jpeg.len(),
                    max: 16,
                })
            );
            assert_eq!(
                black_box(strip_jpeg_exif_metadata_with_limits(&valid_jpeg, tight)),
                Err(MediaValidationError::PayloadTooLarge {
                    actual: valid_jpeg.len(),
                    max: 16,
                })
            );
            assert_eq!(
                black_box(strip_webp_metadata_with_limits(&valid_webp, tight)),
                Err(MediaValidationError::PayloadTooLarge {
                    actual: valid_webp.len(),
                    max: 16,
                })
            );
        },
    );
}
