#![cfg(test)]
#![forbid(unsafe_code)]

use quic_varint_primitives::{
    QUIC_VARINT_MAX, QuicVarintError, decode_quic_frame_type, decode_quic_varint,
    encode_quic_varint,
};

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
