//! ثوابت ومتغيّرات حدودية لنقاط `X25519` منخفضة الرتبة (RFC 7748) لمولّد الطفرات العشوائية.

use crate::take_bounded_bytes;
use arbitrary::Unstructured;
use level_09_crypto_pqc::pqc;

/// جميع نقاط الرتبة المنخفضة السبعة في `X25519` وفق RFC 7748 (قبل ضبط البت 255).
pub(super) const X25519_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    // 0 (order 1/2)
    [0x00; 32],
    // 1 (order 4 on Curve25519)
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1 = 2^255 - 20 (order 4 on twist)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p = 2^255 - 19 (non-canonical 0)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 = 2^255 - 18 (non-canonical 1)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// يتحقق من تطابق [`pqc::X25519PublicKey::try_from_array`] و[`pqc::X25519PublicKey::try_from_bytes`]
/// على أي مصفوفة بطول 32 بايت ويعيد النتيجة الموحّدة.
pub(super) fn assert_x25519_32_parity(
    raw: &[u8; 32],
) -> Result<pqc::X25519PublicKey<'_>, pqc::PqcError> {
    let from_array = pqc::X25519PublicKey::try_from_array(raw);
    let from_bytes = pqc::X25519PublicKey::try_from_bytes(raw.as_slice());
    assert_eq!(from_array, from_bytes);
    if let Err(ref err) = from_array {
        assert_eq!(*err, pqc::PqcError::InvalidX25519PublicKey);
    }
    from_array
}

/// مولّد طفرات واعي بالبنية لـ `X25519` يغطّي جميع نقاط الرتبة المنخفضة السبعة في RFC 7748
/// مع بتّ 255 صفري ومضبوط (14 تمثيلًا)، وطفرات قلب بت واحد حولها، وشرائح بأطوال خاطئة،
/// مع التحقق التفاضلي بين `try_from_array` و`try_from_bytes`.
pub(super) fn fuzz_x25519_boundary_mutator(unstructured: &mut Unstructured<'_>) {
    let selector = unstructured.arbitrary::<u8>().unwrap_or(0) % 4;
    let point_idx =
        usize::from(unstructured.arbitrary::<u8>().unwrap_or(0)) % X25519_LOW_ORDER_POINTS.len();
    let bit_pos = usize::from(unstructured.arbitrary::<u8>().unwrap_or(0)) % 256;

    match selector {
        0 => {
            // نقطة منخفضة الرتبة مع البت 255 صفريًا (مرفوضة دائمًا في كلتا الدالتين)
            let mut pt = X25519_LOW_ORDER_POINTS[point_idx];
            pt[31] &= 0x7F;
            assert_eq!(
                assert_x25519_32_parity(&pt).unwrap_err(),
                pqc::PqcError::InvalidX25519PublicKey
            );
        }
        1 => {
            // نقطة منخفضة الرتبة مع ضبط البت 255 (u[31] |= 0x80) مرفوضة دائمًا في كلتا الدالتين
            let mut pt = X25519_LOW_ORDER_POINTS[point_idx];
            pt[31] |= 0x80;
            assert_eq!(
                assert_x25519_32_parity(&pt).unwrap_err(),
                pqc::PqcError::InvalidX25519PublicKey
            );
        }
        2 => {
            // قلب بت واحد قرب نقطة منخفضة الرتبة (بت 255 صفري ومضبوط) والتحقق من التطابق
            let mut pt = X25519_LOW_ORDER_POINTS[point_idx];
            if unstructured.arbitrary::<bool>().unwrap_or(false) {
                pt[31] |= 0x80;
            }
            pt[bit_pos / 8] ^= 1u8 << (bit_pos % 8);
            let _ = assert_x25519_32_parity(&pt);
        }
        _ => {
            // شرائح بأطوال خاطئة (!= 32) مرفوضة دائمًا عبر try_from_bytes
            for bad_slice in [
                &[][..],
                &[0x09u8][..],
                &[0x42u8; 31][..],
                &[0x42u8; 33][..],
                &[0x42u8; 64][..],
            ] {
                assert_eq!(
                    pqc::X25519PublicKey::try_from_bytes(bad_slice).unwrap_err(),
                    pqc::PqcError::InvalidX25519PublicKey
                );
            }
            if let Ok(raw_slice) = take_bounded_bytes(unstructured, 64) {
                if let Ok(arr) = <&[u8; 32]>::try_from(raw_slice) {
                    let _ = assert_x25519_32_parity(arr);
                } else {
                    assert_eq!(
                        pqc::X25519PublicKey::try_from_bytes(raw_slice).unwrap_err(),
                        pqc::PqcError::InvalidX25519PublicKey
                    );
                }
            }
        }
    }
}
