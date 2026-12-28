#![forbid(unsafe_code)]

//! ترميز وفك ترميز `QUIC Varint` (RFC 9000 §16) بترتيب Big-Endian دون تخصيص كومة.

use std::borrow::Borrow;
use std::ops::Deref;

/// أقصى قيمة صالحة في ترميز `QUIC Varint` ذي 62 بتًا وفق RFC 9000 القسم 16 (`2^62 - 1`).
pub const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;

/// أخطاء ترميز وفك ترميز `QUIC Varint` (صيغة RFC 9000 §16) دون أي `panic!`.
///
/// ملاحظة معيارية: يسمح **RFC 9000 القسم 16** صراحةً بالترميزات غير الدنيا في العموم
/// (مثل ترميز القيمة `37` في بايتين كـ `0x4025` بدل `0x25`)؛ بينما يشترط استثناءً صريحًا
/// لـ **حقل نوع الإطار (`Frame Type`)** أن يكون بأقصر تمثيل ممكن، وهو ما يفرضه
/// [`decode_quic_frame_type`] بإرجاع [`QuicVarintError::NonCanonical`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum QuicVarintError {
    #[error("truncated QUIC varint")]
    Truncated,
    #[error(
        "non-minimal (non-canonical) QUIC varint encoding where RFC 9000 requires minimal form"
    )]
    NonCanonical,
    #[error("QUIC varint value exceeds maximum ({QUIC_VARINT_MAX})")]
    ValueOutOfRange,
}

/// تمثيل مكدسي ثابت السعة (`Copy`) لعدد `QUIC Varint` مُرمَّز (1 أو 2 أو 4 أو 8 بايتات) دون أي تخصيص كومة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncodedQuicVarint {
    buf: [u8; 8],
    len: u8,
}

impl EncodedQuicVarint {
    /// يعيد شريحة البايتات الفعالة (بطول 1 أو 2 أو 4 أو 8 بايتات).
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }

    /// يعيد طول الترميز بالبايتات (1 أو 2 أو 4 أو 8).
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// يعيد `false` دائمًا لأن أي `QUIC Varint` صالح يشغل بايتًا واحدًا على الأقل.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Deref for EncodedQuicVarint {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for EncodedQuicVarint {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Borrow<[u8]> for EncodedQuicVarint {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

/// يرمّز عددًا صحيحًا (`0..=2^62 - 1`) بأقصر تمثيل قياسي لـ `QUIC Varint` (1 أو 2 أو 4 أو 8 بايتات)
/// بترتيب **Big-Endian** (RFC 9000 §16) داخل قيمة مكدسية [`EncodedQuicVarint`] دون أي تخصيص كومة.
///
/// **تحذير بروتوكولي:** لا تخلط بين ترميز `QUIC Varint` (Big-Endian) وبين ترميز `LEB128`/Protobuf
/// (Little-Endian) داخل نفس الصيغة السلكية دون تحديد صريح؛ لأن خلط ترتيب البايتات يسبب سوء تفسير
/// صامتًا للأطوال وتباينًا بين المحلّلات (Parser Differentials).
pub fn encode_quic_varint(value: u64) -> Result<EncodedQuicVarint, QuicVarintError> {
    let mut buf = [0u8; 8];
    if value <= 0x3F {
        buf[0] = value as u8;
        Ok(EncodedQuicVarint { buf, len: 1 })
    } else if value <= 0x3FFF {
        let encoded = (value as u16) | 0x4000;
        buf[..2].copy_from_slice(&encoded.to_be_bytes());
        Ok(EncodedQuicVarint { buf, len: 2 })
    } else if value <= 0x3FFF_FFFF {
        let encoded = (value as u32) | 0x8000_0000;
        buf[..4].copy_from_slice(&encoded.to_be_bytes());
        Ok(EncodedQuicVarint { buf, len: 4 })
    } else if value <= QUIC_VARINT_MAX {
        let encoded = value | 0xC000_0000_0000_0000;
        buf.copy_from_slice(&encoded.to_be_bytes());
        Ok(EncodedQuicVarint { buf, len: 8 })
    } else {
        Err(QuicVarintError::ValueOutOfRange)
    }
}

/// يفك ترميز `QUIC Varint` صفري النسخ وفق **RFC 9000 §16** (`Big-Endian`)، ويقبل الترميزات
/// غير الدنيا للأعداد العامة (مثل `[0x40, 0x25]` للقيمة `37`). لنوع الإطار استخدم [`decode_quic_frame_type`].
pub fn decode_quic_varint(input: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> {
    let &first = input.first().ok_or(QuicVarintError::Truncated)?;
    let width = 1usize << (first >> 6);
    let (raw, rest) = input
        .split_at_checked(width)
        .ok_or(QuicVarintError::Truncated)?;
    let mut value = u64::from(raw[0] & 0x3F);
    for &b in &raw[1..] {
        value = (value << 8) | u64::from(b);
    }
    Ok((value, rest))
}

/// يفك ترميز حقل نوع الإطار في QUIC (`RFC 9000 §12.4`) ويرفض الترميزات غير الدنيا بـ [`QuicVarintError::NonCanonical`].
pub fn decode_quic_frame_type(input: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> {
    let &first = input.first().ok_or(QuicVarintError::Truncated)?;
    let min_for_width = [0u64, 0x40, 0x4000, 0x4000_0000][usize::from(first >> 6)];
    let (value, rest) = decode_quic_varint(input)?;
    if value < min_for_width {
        return Err(QuicVarintError::NonCanonical);
    }
    Ok((value, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9000_section_16_test_vectors_roundtrip() {
        let vectors: &[(u64, &[u8])] = &[
            (37, &[0x25]),
            (15_293, &[0x7B, 0xBD]),
            (494_878_333, &[0x9D, 0x7F, 0x3E, 0x7D]),
            (
                151_288_809_941_952_652,
                &[0xC2, 0x19, 0x7C, 0x5E, 0xFF, 0x14, 0xE8, 0x8C],
            ),
            (QUIC_VARINT_MAX, &[0xFF; 8]),
        ];

        for &(expected_val, expected_bytes) in vectors {
            let encoded = encode_quic_varint(expected_val).unwrap();
            assert_eq!(encoded.as_slice(), expected_bytes);
            assert_eq!(encoded.len(), expected_bytes.len());
            assert!(!encoded.is_empty());
            let (decoded, rest) = decode_quic_varint(expected_bytes).unwrap();
            assert_eq!(decoded, expected_val);
            assert!(rest.is_empty());
            let (frame_ty, frame_rest) = decode_quic_frame_type(expected_bytes).unwrap();
            assert_eq!(frame_ty, expected_val);
            assert!(frame_rest.is_empty());
        }
    }

    #[test]
    fn rejects_out_of_range_truncated_and_non_canonical_frame_types() {
        assert_eq!(
            encode_quic_varint(QUIC_VARINT_MAX + 1),
            Err(QuicVarintError::ValueOutOfRange)
        );
        assert_eq!(decode_quic_varint(&[]), Err(QuicVarintError::Truncated));
        assert_eq!(decode_quic_varint(&[0x40]), Err(QuicVarintError::Truncated));

        // Non-minimal encoding of 37 is allowed for general varints, rejected for frame types.
        assert_eq!(decode_quic_varint(&[0x40, 0x25]), Ok((37, [].as_slice())));
        assert_eq!(
            decode_quic_frame_type(&[0x40, 0x25]),
            Err(QuicVarintError::NonCanonical)
        );
    }
}
