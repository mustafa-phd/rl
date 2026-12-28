#![forbid(unsafe_code)]

use media_primitives::{
    MediaFormat, MediaLimits, MediaValidationError, SafeFilename, contains_html_polyglot,
    crc32_ieee, validate_media, validate_payload,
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

/// Runs all media-primitives allocation-budget assertions sequentially in a single test
/// binary so `CountingAllocator` cannot race under parallel `cargo test`.
#[test]
fn media_primitives_zero_allocation_budgets() {
    let valid_png = build_png(4, 4, &[]);
    let polyglot_png = build_png(4, 4, &[(b"tEXt", b"Comment\0<script>alert(1)</script>")]);
    let images = [MediaFormat::Png, MediaFormat::Jpeg, MediaFormat::Webp];
    let limits = MediaLimits::new(4096);

    ALLOC.assert_zero_allocs("media-primitives validation and polyglot scan", || {
        let name = SafeFilename::parse("avatar_01-ok.png").unwrap();
        assert_eq!(black_box(name.as_str()), "avatar_01-ok.png");
        assert!(!black_box(contains_html_polyglot(&valid_png)));
        assert!(black_box(contains_html_polyglot(&polyglot_png)));
        let validated =
            validate_media("avatar.png", Some("image/png"), &valid_png, &images, limits).unwrap();
        assert_eq!(black_box(validated.format()), MediaFormat::Png);
        let rejected = validate_payload(&polyglot_png, &images, limits);
        assert_eq!(
            black_box(rejected),
            Err(MediaValidationError::PolyglotRejected)
        );
    });
}
