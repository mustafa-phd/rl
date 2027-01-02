//! ثوابت ومتغيّرات حدودية لنقاط `X25519` منخفضة الرتبة (RFC 7748) لمولّد الطفرات العشوائية.

use crate::{assert_some, take_bounded_bytes};
use arbitrary::Unstructured;
use level_09_crypto_pqc::pqc;
pub(super) use level_09_crypto_pqc::pqc::X25519_LOW_ORDER_POINTS;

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
            let mut pt = *assert_some(
                X25519_LOW_ORDER_POINTS.get(point_idx),
                "point index in bounds",
            );
            pt[31] &= 0x7F;
            assert_eq!(
                assert_x25519_32_parity(&pt).err(),
                Some(pqc::PqcError::InvalidX25519PublicKey)
            );
        }
        1 => {
            // نقطة منخفضة الرتبة مع ضبط البت 255 (u[31] |= 0x80) مرفوضة دائمًا في كلتا الدالتين
            let mut pt = *assert_some(
                X25519_LOW_ORDER_POINTS.get(point_idx),
                "point index in bounds",
            );
            pt[31] |= 0x80;
            assert_eq!(
                assert_x25519_32_parity(&pt).err(),
                Some(pqc::PqcError::InvalidX25519PublicKey)
            );
        }
        2 => {
            // قلب بت واحد قرب نقطة منخفضة الرتبة (بت 255 صفري ومضبوط) والتحقق من التطابق
            let mut pt = *assert_some(
                X25519_LOW_ORDER_POINTS.get(point_idx),
                "point index in bounds",
            );
            if unstructured.arbitrary::<bool>().unwrap_or(false) {
                pt[31] |= 0x80;
            }
            if let Some(byte) = pt.get_mut(bit_pos / 8) {
                *byte ^= 1u8 << (bit_pos % 8);
            }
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
                    pqc::X25519PublicKey::try_from_bytes(bad_slice).err(),
                    Some(pqc::PqcError::InvalidX25519PublicKey)
                );
            }
            if let Ok(raw_slice) = take_bounded_bytes(unstructured, 64) {
                if let Ok(arr) = <&[u8; 32]>::try_from(raw_slice) {
                    let _ = assert_x25519_32_parity(arr);
                } else {
                    assert_eq!(
                        pqc::X25519PublicKey::try_from_bytes(raw_slice).err(),
                        Some(pqc::PqcError::InvalidX25519PublicKey)
                    );
                }
            }
        }
    }
}
