use super::*;

#[test]
fn parse_bounded_frame_decodes_valid_frame_and_trailing_bytes() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("framing.rs"))
        .expect("framing.rs must parse cleanly");
    ast.assert_non_exhaustive("src/framing.rs", &["FrameError"])
        .expect("حارس #[non_exhaustive] على FrameError");
    assert!(
        ast.struct_all_fields_private("BoundedFrame", &["header", "payload"]),
        "حارس خصوصية حقول BoundedFrame (header, payload)"
    );

    // التحقّق من المُنشئ المُصادَق BoundedFrame::new ورفض القيم المزوَّرة
    let valid_hdr = FrameHeader {
        version: PROTOCOL_VERSION,
        flags: 0x0A,
        len: 3,
    };
    let constructed = BoundedFrame::new(valid_hdr, b"ok!").expect("valid frame must construct");
    assert_eq!(constructed.header(), valid_hdr);
    assert_eq!(constructed.payload(), b"ok!");
    assert_eq!(
        BoundedFrame::new(
            FrameHeader {
                version: 99,
                flags: 0,
                len: 0,
            },
            b""
        ),
        Err(FrameError::UnsupportedVersion(99))
    );
    assert_eq!(
        BoundedFrame::new(
            FrameHeader {
                version: PROTOCOL_VERSION,
                flags: 0,
                len: MAX_PAYLOAD + 1,
            },
            b""
        ),
        Err(FrameError::PayloadTooLarge(MAX_PAYLOAD + 1))
    );
    assert_eq!(
        BoundedFrame::new(valid_hdr, b"short"),
        Err(FrameError::Truncated)
    );

    // [version=1, flags=0x0A, len=3 (BE), payload="ok!", trailing=0xFE, 0xED]
    let raw = [0x01, 0x0A, 0x00, 0x03, b'o', b'k', b'!', 0xFE, 0xED];
    let (frame, remaining) = parse_bounded_frame(&raw).expect("valid frame should parse");

    assert_eq!(
        frame.header(),
        FrameHeader {
            version: 1,
            flags: 0x0A,
            len: 3,
        }
    );
    assert_eq!(frame.payload(), b"ok!");
    assert_eq!(remaining, &[0xFE, 0xED]);
}

#[test]
fn parse_bounded_frame_handles_empty_payload_and_big_endian_len() {
    // حمولة فارغة (len = 0)
    let empty_payload = [0x01, 0x00, 0x00, 0x00];
    let (frame, rem) = parse_bounded_frame(&empty_payload).expect("zero-length frame valid");
    assert_eq!(frame.header().len, 0);
    assert_eq!(frame.payload(), b"");
    assert_eq!(rem, b"");

    // التحقق الصريح من Big-Endian: [0x01, 0x00] = 256 (وليس 1 كما في Little-Endian)
    let mut raw = vec![0x01, 0x02, 0x01, 0x00];
    raw.extend(std::iter::repeat_n(0xAB, 256));
    let (frame, rem) = parse_bounded_frame(&raw).expect("256-byte BE frame should parse");
    assert_eq!(frame.header().len, 256);
    assert_eq!(frame.payload().len(), 256);
    assert!(rem.is_empty());
}

#[test]
fn parse_bounded_frame_rejects_bad_version_after_header_split() {
    // أي مدخل أقصر من ترويسة 4 بايتات يعيد Truncated قبل فحص الإصدار (تطابقًا مع المرجع)
    assert_eq!(parse_bounded_frame(&[0x02]), Err(FrameError::Truncated));
    assert_eq!(
        parse_bounded_frame(&[0x02, 0x00, 0x00]),
        Err(FrameError::Truncated)
    );
    // بعد اكتمال الترويسة (4 بايتات)، يُرفض الإصدار غير المدعوم قبل فحص الطول أو الحمولة
    assert_eq!(
        parse_bounded_frame(&[0x99, 0x00, 0xFF, 0xFF]),
        Err(FrameError::UnsupportedVersion(0x99))
    );
}

#[test]
fn parse_bounded_frame_rejects_oversized_payload_before_slicing() {
    // الحد الدقيق المسموح: len == MAX_PAYLOAD (1024 بايت حمولة => 1028 بايت إجمالًا)
    let mut max_frame = Vec::with_capacity(4 + usize::from(MAX_PAYLOAD));
    max_frame.extend_from_slice(&[0x01, 0x05]);
    max_frame.extend_from_slice(&MAX_PAYLOAD.to_be_bytes());
    max_frame.extend(std::iter::repeat_n(0xCD, usize::from(MAX_PAYLOAD)));
    assert_eq!(max_frame.len(), 1028);
    let (frame, rem) = parse_bounded_frame(&max_frame).expect("exact MAX_PAYLOAD frame must parse");
    assert_eq!(frame.header().len, MAX_PAYLOAD);
    assert_eq!(frame.payload().len(), usize::from(MAX_PAYLOAD));
    assert!(rem.is_empty());

    // len = 1025 > MAX_PAYLOAD (1024)، بلا أي بايتات حمولة
    let oversized_hdr = [0x01, 0x00, 0x04, 0x01];
    assert_eq!(
        parse_bounded_frame(&oversized_hdr),
        Err(FrameError::PayloadTooLarge(1025))
    );
}

#[test]
fn parse_bounded_frame_handles_incremental_truncation() {
    let valid = [0x01, 0x03, 0x00, 0x04, 0x10, 0x20, 0x30, 0x40];
    // كل بادئة ناقصة من 0 حتى 7 بايتات يجب أن تعيد Truncated دون panic!
    for cut in 0..valid.len() {
        assert_eq!(
            parse_bounded_frame(&valid[..cut]),
            Err(FrameError::Truncated),
            "prefix of length {cut} must return Truncated"
        );
    }
    assert!(parse_bounded_frame(&valid).is_ok());
}

#[test]
fn parse_bounded_frame_and_constructor_reject_reserved_flags_in_priority_order() {
    assert_eq!(ALLOWED_FLAGS_MASK, 0x0F);

    // 1. جميع الأعلام المسموح بها (0x00..=0x0F) مقبولة
    for flags in 0x00u8..=ALLOWED_FLAGS_MASK {
        let hdr = FrameHeader {
            version: PROTOCOL_VERSION,
            flags,
            len: 0,
        };
        assert!(BoundedFrame::new(hdr, b"").is_ok());
        assert!(parse_bounded_frame(&[PROTOCOL_VERSION, flags, 0x00, 0x00]).is_ok());
    }

    // 2. البتات العليا المحجوزة (0x10، 0x80، 0xFF) تُرفض بـ InvalidFlags في المُنشئ والمحلّل
    for bad_flags in [0x10u8, 0x80, 0xF0, 0xFF] {
        assert_eq!(
            BoundedFrame::new(
                FrameHeader {
                    version: PROTOCOL_VERSION,
                    flags: bad_flags,
                    len: MAX_PAYLOAD + 1,
                },
                b""
            ),
            Err(FrameError::InvalidFlags(bad_flags))
        );
        // الأولوية: InvalidFlags تسبق PayloadTooLarge و Truncated للحمولة
        assert_eq!(
            parse_bounded_frame(&[PROTOCOL_VERSION, bad_flags, 0xFF, 0xFF]),
            Err(FrameError::InvalidFlags(bad_flags))
        );
        // الأولوية: UnsupportedVersion تسبق InvalidFlags
        assert_eq!(
            parse_bounded_frame(&[0x99, bad_flags, 0xFF, 0xFF]),
            Err(FrameError::UnsupportedVersion(0x99))
        );
    }
}
