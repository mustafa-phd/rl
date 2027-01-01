use super::*;

#[test]
fn l91_extracted_parse_frame_enforces_version_flags_and_bounds() {
    use l91_parse_frame::ParseError;

    l91_parse_frame::run();
    assert_eq!(
        l91_parse_frame::parse_frame(&[0x01, 0x00]),
        Err(ParseError::HeaderShort)
    );
    assert_eq!(
        l91_parse_frame::parse_frame(&[0x02, 0x00, 0x00, 0x00]),
        Err(ParseError::BadVersion)
    );
    assert_eq!(
        l91_parse_frame::parse_frame(&[0x01, 0x10, 0x00, 0x00]),
        Err(ParseError::ReservedFlags)
    );
    assert_eq!(
        l91_parse_frame::parse_frame(&[0x01, 0x00, 0x04, 0x01]),
        Err(ParseError::PayloadOverLimit)
    );
    assert_eq!(
        l91_parse_frame::parse_frame(&[0x01, 0x00, 0x00, 0x05, 1, 2]),
        Err(ParseError::PayloadShort)
    );
}

#[test]
fn l91_extracted_find_tlv_skips_unknown_tags_and_rejects_truncated_records() {
    l91_find_tlv::run();
    let stream = [0x10, 2, b'a', b'b', 0x20, 3, b'x', b'y', b'z'];
    assert_eq!(l91_find_tlv::find_tlv(&stream, 0x20), Some(&b"xyz"[..]));
    assert_eq!(l91_find_tlv::find_tlv(&stream, 0x99), None);
    assert_eq!(l91_find_tlv::find_tlv(&[0x10, 5, b'a'], 0x10), None);
    assert_eq!(l91_find_tlv::find_tlv(&[0x10], 0x10), None);
}

#[test]
fn l91_extracted_read_bounded_frame_rejects_bad_version_oversized_and_eof() {
    use std::io::ErrorKind;

    l91_read_bounded_frame::run();
    let mut buf = Vec::new();
    let bad_ver =
        l91_read_bounded_frame::read_bounded_frame(&mut &[2u8, 0, 0, 0][..], &mut buf).unwrap_err();
    assert_eq!(bad_ver.kind(), ErrorKind::InvalidData);

    let oversized =
        l91_read_bounded_frame::read_bounded_frame(&mut &[1u8, 0, 2, 1][..], &mut buf).unwrap_err();
    assert_eq!(oversized.kind(), ErrorKind::InvalidData);

    let eof = l91_read_bounded_frame::read_bounded_frame(&mut &[1u8, 0, 0, 4, 0xAA][..], &mut buf)
        .unwrap_err();
    assert_eq!(eof.kind(), ErrorKind::UnexpectedEof);
}

#[test]
fn l91_extracted_parse_tlv_splits_header_value_and_tail_safely() {
    l91_parse_tlv::run();
    assert_eq!(
        l91_parse_tlv::parse_tlv(&[0x05, 0, 0xAA]),
        Some((0x05, &[][..], &[0xAA][..]))
    );
    assert_eq!(l91_parse_tlv::parse_tlv(&[0x05]), None);
    assert_eq!(l91_parse_tlv::parse_tlv(&[0x05, 3, 1, 2]), None);
}

#[test]
fn l91_extracted_decode_quic_varint_decodes_all_widths_and_rejects_truncated() {
    l91_decode_quic_varint::run();
    assert_eq!(l91_decode_quic_varint::decode_quic_varint(&[]), None);
    assert_eq!(
        l91_decode_quic_varint::decode_quic_varint(&[0x7B, 0xBD, 0x01]),
        Some((15_293, &[0x01][..]))
    );
    assert_eq!(
        l91_decode_quic_varint::decode_quic_varint(&[0x9D, 0x7F, 0x3E, 0x7D]),
        Some((494_878_333, &[][..]))
    );
    assert_eq!(l91_decode_quic_varint::decode_quic_varint(&[0x40]), None);
    assert_eq!(
        l91_decode_quic_varint::decode_quic_varint(&[0xC0, 1, 2, 3]),
        None
    );
}

#[test]
fn l91_extracted_decode_quic_frame_type_enforces_minimal_canonical_encoding() {
    l91_decode_quic_frame_type::run();
    assert_eq!(
        l91_decode_quic_frame_type::decode_quic_frame_type(&[0x40, 0x40]),
        Some((0x40, &[][..]))
    );
    assert_eq!(
        l91_decode_quic_frame_type::decode_quic_frame_type(&[0x40, 0x3F]),
        None
    );
    assert_eq!(
        l91_decode_quic_frame_type::decode_quic_frame_type(&[0x80, 0x00, 0x3F, 0xFF]),
        None
    );
    assert_eq!(
        l91_decode_quic_frame_type::decode_quic_frame_type(&[0x80, 0x00, 0x40, 0x00]),
        Some((0x4000, &[][..]))
    );
}

#[test]
fn l91_extracted_mini_decoder_enforces_poisoning_and_empty_frame_flood_cap() {
    use l91_mini_decoder::{MiniDecoder, MiniError};

    let mut dec = MiniDecoder::new();
    for _ in 0..8 {
        assert_eq!(dec.validate_header([1, 0, 0, 0]), Ok(0));
    }
    assert_eq!(
        dec.validate_header([1, 0, 0, 0]),
        Err(MiniError::EmptyFrameFlood)
    );
    assert_eq!(dec.validate_header([1, 0, 0, 2]), Err(MiniError::Poisoned));

    let mut bad_ver = MiniDecoder::new();
    assert_eq!(
        bad_ver.validate_header([2, 0, 0, 0]),
        Err(MiniError::BadVersion)
    );
    assert_eq!(
        bad_ver.validate_header([1, 0, 0, 0]),
        Err(MiniError::Poisoned)
    );

    let mut bad_flags = MiniDecoder::new();
    assert_eq!(
        bad_flags.validate_header([1, 0x80, 0, 0]),
        Err(MiniError::ReservedFlagsSet)
    );

    let mut too_large = MiniDecoder::new();
    assert_eq!(
        too_large.validate_header([1, 0, 0x04, 0x01]),
        Err(MiniError::BodyTooLarge)
    );
}
