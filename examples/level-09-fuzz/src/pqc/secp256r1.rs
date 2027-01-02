//! ثوابت ومتغيّرات حدودية لمنحنى `NIST P-256` (`SEC1`) لمولّد الطفرات العشوائية.

use arbitrary::Unstructured;
use level_09_crypto_pqc::pqc;

/// العدد الأولي لحقل `NIST P-256` (`p = 2^256 - 2^224 + 2^192 + 2^96 - 1`) بترتيب Big-Endian.
const P256_PRIME_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];
/// `p - 1` بترتيب Big-Endian.
const P256_PRIME_MINUS_1: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
];
/// `p + 1` بترتيب Big-Endian.
const P256_PRIME_PLUS_1: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
/// إحداثي `x` لنقطة المولّد القياسية `G` على منحنى `NIST P-256` (FIPS 186-4).
pub(super) const P256_GX: [u8; 32] = [
    0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
    0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
];
/// إحداثي `y` لنقطة المولّد القياسية `G` على منحنى `NIST P-256` (FIPS 186-4).
pub(super) const P256_GY: [u8; 32] = [
    0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
    0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
];
/// إحداثي `x` لنقطة `2G` على منحنى `NIST P-256`.
pub(super) const P256_2GX: [u8; 32] = [
    0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E, 0x8A, 0x52, 0x38, 0x03, 0x04, 0xB5, 0x1A, 0xC3,
    0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35, 0xA6, 0x0B, 0x48, 0xFC, 0x47, 0x66, 0x99, 0x78,
];
/// إحداثي `y` لنقطة `2G` على منحنى `NIST P-256`.
pub(super) const P256_2GY: [u8; 32] = [
    0x07, 0x77, 0x55, 0x10, 0xDB, 0x8E, 0xD0, 0x40, 0x29, 0x3D, 0x9A, 0xC6, 0x9F, 0x74, 0x30, 0xDB,
    0xBA, 0x7D, 0xAD, 0xE6, 0x3C, 0xE9, 0x82, 0x29, 0x9E, 0x04, 0xB7, 0x9D, 0x22, 0x78, 0x73, 0xD1,
];

pub(super) fn assert_sec1_invariant(candidate: &[u8]) {
    match pqc::SecP256r1PublicKey::try_from_sec1_bytes(candidate) {
        Ok(pk) => {
            let bytes = pk.as_bytes();
            assert!(
                (bytes.len() == 33 && matches!(bytes.first().copied(), Some(0x02 | 0x03)))
                    || (bytes.len() == 65 && bytes.first().copied() == Some(0x04))
            );
        }
        Err(err) => {
            assert_eq!(err, pqc::PqcError::InvalidSecP256r1PublicKey);
        }
    }
}

/// مولّد طفرات واعي بالبنية حول حدود حقل ومنحنى `NIST P-256` (`p`، `p - 1`، `p + 1`، `x = 0`،
/// نقطة اللانهاية، وإحداثيات المولّد `G` الصالحة والمعدَّلة) لضمان الوصول الحتمي لحسابات الحقل
/// بدل انتظار تصادم عشوائي باحتمال `2^-256`.
pub(super) fn fuzz_secp256r1_boundary_mutator(unstructured: &mut Unstructured<'_>) {
    let selector = unstructured.arbitrary::<u8>().unwrap_or(0) % 8;
    let prefix_bit = unstructured.arbitrary::<bool>().unwrap_or(false);
    let prefix = if prefix_bit { 0x03u8 } else { 0x02u8 };
    let flip_idx = usize::from(unstructured.arbitrary::<u8>().unwrap_or(31)) % 32;
    let flip_mask = unstructured.arbitrary::<u8>().unwrap_or(1) | 1;

    let mut compressed = [0u8; 33];
    compressed[0] = prefix;
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;

    match selector {
        0 => {
            // x = p (>= p) مرفوض دائمًا سواء مضغوطًا أو غير مضغوط
            compressed[1..].copy_from_slice(&P256_PRIME_P);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&compressed).err(),
                Some(pqc::PqcError::InvalidSecP256r1PublicKey)
            );
            uncompressed[1..33].copy_from_slice(&P256_PRIME_P);
            uncompressed[33..].copy_from_slice(&P256_GY);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed).err(),
                Some(pqc::PqcError::InvalidSecP256r1PublicKey)
            );
            // طفرة قريبة من p
            if let Some(byte) = compressed.get_mut(1 + flip_idx) {
                *byte ^= flip_mask;
            }
            assert_sec1_invariant(&compressed);
        }
        1 => {
            // x = p - 1 (أكبر عنصر صالح في F_p) وطفرة حوله
            compressed[1..].copy_from_slice(&P256_PRIME_MINUS_1);
            assert_sec1_invariant(&compressed);
            uncompressed[1..33].copy_from_slice(&P256_PRIME_MINUS_1);
            uncompressed[33..].copy_from_slice(&P256_PRIME_MINUS_1);
            assert_sec1_invariant(&uncompressed);
            if let Some(byte) = compressed.get_mut(1 + flip_idx) {
                *byte ^= flip_mask;
            }
            assert_sec1_invariant(&compressed);
        }
        2 => {
            // x = p + 1 (> p) مرفوض دائمًا، وكذلك y = p + 1 مع x = GX
            compressed[1..].copy_from_slice(&P256_PRIME_PLUS_1);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&compressed).err(),
                Some(pqc::PqcError::InvalidSecP256r1PublicKey)
            );
            uncompressed[1..33].copy_from_slice(&P256_GX);
            uncompressed[33..].copy_from_slice(&P256_PRIME_PLUS_1);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed).err(),
                Some(pqc::PqcError::InvalidSecP256r1PublicKey)
            );
            if let Some(byte) = uncompressed.get_mut(1 + flip_idx) {
                *byte ^= flip_mask;
            }
            assert_sec1_invariant(&uncompressed);
        }
        3 => {
            // x = 0: النقطة (0, 0) ليست على المنحنى (0 != b mod p)، وفحص المضغوط عند x = 0
            assert_sec1_invariant(&compressed);
            assert_eq!(
                pqc::SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed).err(),
                Some(pqc::PqcError::InvalidSecP256r1PublicKey)
            );
        }
        4 => {
            // نقطة اللانهاية SEC1 (0x00) بأطوال مختلفة مرفوضة دائمًا
            for inf in [&[0x00u8][..], &[0x00u8; 33][..], &[0x00u8; 65][..]] {
                assert_eq!(
                    pqc::SecP256r1PublicKey::try_from_sec1_bytes(inf).err(),
                    Some(pqc::PqcError::InvalidSecP256r1PublicKey)
                );
            }
        }
        5 => {
            // إحداثيات المولّد G الصالحة (مضغوطة وغير مضغوطة) مقبولة دائمًا
            compressed[1..].copy_from_slice(&P256_GX);
            assert!(pqc::SecP256r1PublicKey::try_from_sec1_bytes(&compressed).is_ok());
            uncompressed[1..33].copy_from_slice(&P256_GX);
            uncompressed[33..].copy_from_slice(&P256_GY);
            assert!(pqc::SecP256r1PublicKey::try_from_sec1_bytes(&uncompressed).is_ok());
        }
        6 => {
            // طفرة على إحداثي y للمولّد G (غير مضغوط) يجب أن تكسر معادلة المنحنى
            uncompressed[1..33].copy_from_slice(&P256_GX);
            uncompressed[33..].copy_from_slice(&P256_GY);
            if let Some(byte) = uncompressed.get_mut(33 + flip_idx) {
                *byte ^= flip_mask;
            }
            assert_sec1_invariant(&uncompressed);
        }
        _ => {
            // طفرة على إحداثي x للمولّد G (مضغوط) وعلى البادئة
            compressed[1..].copy_from_slice(&P256_GX);
            if let Some(byte) = compressed.get_mut(1 + flip_idx) {
                *byte ^= flip_mask;
            }
            assert_sec1_invariant(&compressed);
            compressed[0] = unstructured.arbitrary::<u8>().unwrap_or(0x05);
            assert_sec1_invariant(&compressed);
        }
    }
}
