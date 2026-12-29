#![forbid(unsafe_code)]

use media_primitives::{
    MediaFormat, MediaLimits, MediaValidationError, SafeFilename, contains_html_polyglot,
    has_jpeg_exif_metadata_with_limits, strip_image_metadata_with_limits,
    strip_jpeg_exif_metadata_with_limits, strip_webp_metadata_with_limits, validate_media,
    validate_payload,
};
use rl_alloc_counter::CountingAllocator;
use rl_test_utils::media_fixtures::{build_jpeg, build_png, build_webp_vp8};
use std::hint::black_box;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

/// Runs all media-primitives allocation-budget assertions sequentially in a single test
/// binary so `CountingAllocator` cannot race under parallel `cargo test`.
#[test]
fn media_primitives_zero_allocation_budgets() {
    let valid_png = build_png(4, 4, &[]);
    let polyglot_png = build_png(4, 4, &[(b"tEXt", b"Comment\0<script>alert(1)</script>")]);
    let valid_jpeg = build_jpeg(1, 1, &[]);
    let valid_webp = build_webp_vp8(4, 4, &[]);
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
