use super::*;
use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DummyError;

impl fmt::Display for DummyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dummy")
    }
}

impl Error for DummyError {}

#[test]
fn trait_assertions_and_splitmix64_work_deterministically() {
    assert_copy::<SplitMix64>();
    assert_send::<SplitMix64>();
    assert_send_sync::<SplitMix64>();
    assert_send_sync_static::<SplitMix64>();
    assert_copy_error::<DummyError>();
    let _fut = assert_send_future(core::future::ready(42u8));

    let mut a = SplitMix64::new(2026);
    let mut b = SplitMix64::new(2026);
    for _ in 0..16 {
        assert_eq!(a.next_u64(), b.next_u64());
    }

    let mut raw_a = SplitMix64::from_state(0xDEAD_BEEF);
    let mut raw_b = SplitMix64::from_state(0xDEAD_BEEF);
    assert_eq!(raw_a.next_u64(), raw_b.next_u64());
    assert_eq!(raw_a.next_byte(), raw_b.next_byte());
}

#[cfg(feature = "media-fixtures")]
#[test]
fn media_fixtures_build_valid_png_jpeg_and_webp_containers() {
    use crate::media_fixtures::{
        PNG_SIGNATURE, build_jpeg, build_jpeg_with_sof, build_png, build_webp_vp8, build_webp_vp8l,
        build_webp_vp8x, minimal_png,
    };

    let png = minimal_png();
    assert!(png.starts_with(PNG_SIGNATURE));
    assert_eq!(&png[12..16], b"IHDR");
    assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
    assert_eq!(&png[png.len() - 4..], &[0xAE, 0x42, 0x60, 0x82]);

    let png_text = build_png(16, 8, &[(b"tEXt", b"Author\0alice")]);
    assert!(png_text.windows(5).any(|w| w == b"alice"));
    assert_eq!(&png_text[16..20], &16u32.to_be_bytes());
    assert_eq!(&png_text[20..24], &8u32.to_be_bytes());

    let jpg = build_jpeg(32, 24, &[(0xE1, b"Exif\0\0GPS")]);
    assert!(jpg.starts_with(&[0xFF, 0xD8, 0xFF, 0xE1]));
    assert!(jpg.ends_with(&[0xFF, 0xD9]));

    let progressive = build_jpeg_with_sof(0xC2, 64, 32, &[]);
    assert_eq!(&progressive[0..4], &[0xFF, 0xD8, 0xFF, 0xC2]);

    let vp8 = build_webp_vp8(16, 8, &[(b"EXIF", b"abc")]);
    assert_eq!(&vp8[0..4], b"RIFF");
    assert_eq!(&vp8[8..16], b"WEBPVP8 ");
    assert_eq!(
        u32::from_le_bytes([vp8[4], vp8[5], vp8[6], vp8[7]]) as usize + 8,
        vp8.len()
    );

    let vp8l = build_webp_vp8l(64, 32);
    assert_eq!(&vp8l[8..16], b"WEBPVP8L");

    let vp8x = build_webp_vp8x(
        10,
        10,
        0x3C,
        &[(b"VP8 ", b"\x30\x01\x00\x9d\x01\x2a\x01\x00\x01\x00")],
    );
    assert_eq!(&vp8x[8..16], b"WEBPVP8X");
    assert_eq!(vp8x[20], 0x3C);
}
