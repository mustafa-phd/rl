use super::*;

#[test]
fn parse_frame_header_validates_bounds_magic_version_and_max_payload() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("frame.rs"))
        .expect("frame.rs must parse cleanly");
    ast.assert_non_exhaustive("src/frame.rs", &["FrameError"])
        .expect("حارس #[non_exhaustive] على FrameError");
    assert!(
        ast.struct_all_fields_private("FrameHeader", &["version", "kind", "seq", "payload_len"]),
        "حارس خصوصية حقول FrameHeader (version, kind, seq, payload_len)"
    );

    assert_eq!(
        FrameHeader::new(2, 1, 7, 4),
        Err(FrameError::UnsupportedVersion(2))
    );
    assert_eq!(
        FrameHeader::new(1, 1, 7, 1025),
        Err(FrameError::PayloadTooLarge(1025))
    );
    let constructed = FrameHeader::new(1, 2, 258, 1024).expect("ترويسة صالحة");
    assert_eq!(constructed.version(), 1);
    assert_eq!(constructed.kind(), 2);
    assert_eq!(constructed.seq(), 258);
    assert_eq!(constructed.payload_len(), 1024);

    assert_eq!(parse_frame_header(&[]), Err(FrameError::Truncated));
    assert_eq!(parse_frame_header(&[0u8; 9]), Err(FrameError::Truncated));

    let bad_magic = [b'X', b'L', 1, 2, 0, 0, 0, 7, 0, 4];
    assert_eq!(
        parse_frame_header(&bad_magic),
        Err(FrameError::InvalidMagic)
    );

    let bad_ver = [b'R', b'L', 2, 2, 0, 0, 0, 7, 0, 4];
    assert_eq!(
        parse_frame_header(&bad_ver),
        Err(FrameError::UnsupportedVersion(2))
    );

    let too_large = [b'R', b'L', 1, 1, 0, 0, 0, 1, 0x04, 0x01]; // 1025 > 1024
    assert_eq!(
        parse_frame_header(&too_large),
        Err(FrameError::PayloadTooLarge(1025))
    );

    let valid = [b'R', b'L', 1, 2, 0x00, 0x00, 0x01, 0x02, 0x04, 0x00]; // seq=258, len=1024
    let parsed_valid = parse_frame_header(&valid).expect("يجب قبول الترويسة الصالحة");
    assert_eq!(parsed_valid, constructed);
    assert_eq!(parsed_valid.version(), 1);
    assert_eq!(parsed_valid.kind(), 2);
    assert_eq!(parsed_valid.seq(), 258);
    assert_eq!(parsed_valid.payload_len(), 1024);

    // شريحة أطول من الترويسة (ترويسة + بايتات حمولة) وطول حمولة صفري وأولوية الأخطاء
    let with_trailing = [b'R', b'L', 1, 9, 0, 0, 0, 1, 0, 0, 0xDE, 0xAD];
    let parsed_trailing = parse_frame_header(&with_trailing).expect("ترويسة صالحة مع حمولة لاحقة");
    assert_eq!(
        parsed_trailing,
        FrameHeader::new(1, 9, 1, 0).expect("ترويسة صالحة بطول صفري")
    );
    assert_eq!(parsed_trailing.version(), 1);
    assert_eq!(parsed_trailing.kind(), 9);
    assert_eq!(parsed_trailing.seq(), 1);
    assert_eq!(parsed_trailing.payload_len(), 0);
    assert_eq!(
        parse_frame_header(&[b'X', b'X', 9, 0, 0]),
        Err(FrameError::Truncated)
    );
    assert_eq!(
        parse_frame_header(&[b'X', b'X', 9, 0, 0, 0, 0, 0, 0xFF, 0xFF]),
        Err(FrameError::InvalidMagic)
    );
    assert_eq!(
        parse_frame_header(&[b'R', b'L', 9, 0, 0, 0, 0, 0, 0xFF, 0xFF]),
        Err(FrameError::UnsupportedVersion(9))
    );
}
