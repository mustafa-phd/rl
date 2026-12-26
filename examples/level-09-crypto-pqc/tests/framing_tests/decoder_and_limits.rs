use level_09_crypto_pqc::framing::*;
use std::io::{self, ErrorKind, Read};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn frame_decoder_decodes_many_coalesced_small_frames_in_large_buffer() {
    const FRAME_COUNT: usize = 4_096;
    let mut wire = Vec::with_capacity(FRAME_COUNT * (HEADER_LEN + 2));
    for i in 0..FRAME_COUNT {
        let flags = (i as u8) & ALLOWED_FLAGS_MASK;
        let payload = (i as u16).to_be_bytes();
        wire.extend_from_slice(&encode_frame(PROTOCOL_VERSION, flags, &payload).unwrap());
    }

    let mut dec = FrameDecoder::try_with_capacity(wire.len() + MAX_FRAME_LEN).unwrap();
    dec.push(&wire).unwrap();
    assert_eq!(dec.buffered_len(), wire.len());

    for i in 0..FRAME_COUNT {
        let frame = dec.next_frame().unwrap().expect("coalesced frame");
        assert_eq!(frame.version, PROTOCOL_VERSION);
        assert_eq!(frame.flags, (i as u8) & ALLOWED_FLAGS_MASK);
        assert_eq!(frame.payload, (i as u16).to_be_bytes());
    }
    assert!(dec.next_frame().unwrap().is_none());
    assert_eq!(dec.buffered_len(), 0);

    // التأكد من تسميم المحلّل بالكامل عند حدوث خطأ بعد إطارات صالحة ملتصقة
    let mut mixed = encode_frame(PROTOCOL_VERSION, 0x01, b"ok").unwrap();
    mixed.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00, 0xAA, 0xBB]);
    dec.push(&mixed).unwrap();
    assert_eq!(
        dec.next_frame().unwrap(),
        Some(Frame {
            version: PROTOCOL_VERSION,
            flags: 0x01,
            payload: b"ok",
        })
    );
    assert_eq!(dec.next_frame(), Err(DecodeError::UnsupportedVersion(0xFF)));
    assert_eq!(dec.buffered_len(), 0);
    assert!(dec.is_poisoned());
    assert!(!dec.is_idle());
    assert_eq!(dec.next_frame(), Err(DecodeError::Poisoned));

    let mut dec_oversized = FrameDecoder::new();
    let mut oversized_tail = encode_frame(PROTOCOL_VERSION, 0x02, b"ok").unwrap();
    oversized_tail.extend_from_slice(&[PROTOCOL_VERSION, 0x00, 0x04, 0x01, 0xCC]);
    dec_oversized.push(&oversized_tail).unwrap();
    assert_eq!(
        dec_oversized.next_frame().unwrap(),
        Some(Frame {
            version: PROTOCOL_VERSION,
            flags: 0x02,
            payload: b"ok",
        })
    );
    assert_eq!(
        dec_oversized.next_frame(),
        Err(DecodeError::PayloadTooLarge(1025))
    );
    assert_eq!(dec_oversized.buffered_len(), 0);
    assert!(dec_oversized.is_poisoned());
    assert!(!dec_oversized.is_idle());
    assert_eq!(dec_oversized.push(&[0x01]), Err(DecodeError::Poisoned));
}

#[test]
fn frame_decoder_finish_accepts_clean_eof_and_poisons_on_truncation() {
    // 1) نهاية تدفّق نظيفة على محلّل خامل جديد
    let mut dec = FrameDecoder::new();
    assert!(dec.is_idle());
    assert!(!dec.is_poisoned());
    assert_eq!(dec.finish(), Ok(()));
    assert!(dec.is_idle());
    assert_eq!(dec.buffered_len(), 0);

    // 2) نهاية تدفّق نظيفة بعد إطار مكتمل غير فارغ ثم إطار صفري الطول (len == 0)
    let full = encode_frame(PROTOCOL_VERSION, 0x01, b"ok").unwrap();
    let empty = encode_frame(PROTOCOL_VERSION, 0x02, b"").unwrap();
    dec.push(&full).unwrap();
    assert!(!dec.is_idle());
    assert_eq!(
        dec.next_frame().unwrap(),
        Some(Frame {
            version: PROTOCOL_VERSION,
            flags: 0x01,
            payload: b"ok",
        })
    );
    assert!(dec.is_idle());
    assert_eq!(dec.finish(), Ok(()));

    dec.push(&empty).unwrap();
    assert_eq!(
        dec.next_frame().unwrap(),
        Some(Frame {
            version: PROTOCOL_VERSION,
            flags: 0x02,
            payload: b"",
        })
    );
    assert!(dec.is_idle());
    assert_eq!(dec.finish(), Ok(()));

    // 3) نهاية تدفّق وسط الترويسة (بايتان فقط من أصل 4) -> Truncated ثم Poisoned
    let mut mid_hdr = FrameDecoder::new();
    mid_hdr.push(&[PROTOCOL_VERSION, 0x00]).unwrap();
    assert_eq!(mid_hdr.next_frame(), Ok(None));
    assert_eq!(mid_hdr.buffered_len(), 2);
    assert!(!mid_hdr.is_idle());
    assert_eq!(mid_hdr.finish(), Err(DecodeError::Truncated));
    assert!(mid_hdr.is_poisoned());
    assert!(!mid_hdr.is_idle());
    assert_eq!(mid_hdr.buffered_len(), 0);
    assert_eq!(mid_hdr.finish(), Err(DecodeError::Poisoned));
    assert_eq!(mid_hdr.push(&full), Err(DecodeError::Poisoned));
    assert_eq!(mid_hdr.next_frame(), Err(DecodeError::Poisoned));

    // 4) نهاية تدفّق فور سحب الترويسة: buffered_len() == 0 لكن الآلة تنتظر 4 بايتات حمولة
    let mut after_hdr = FrameDecoder::new();
    after_hdr
        .push(&[PROTOCOL_VERSION, 0x05, 0x00, 0x04])
        .unwrap();
    assert_eq!(after_hdr.next_frame(), Ok(None));
    assert_eq!(after_hdr.buffered_len(), 0);
    assert!(!after_hdr.is_idle());
    assert_eq!(after_hdr.finish(), Err(DecodeError::Truncated));
    assert!(after_hdr.is_poisoned());
    assert!(!after_hdr.is_idle());
    assert_eq!(after_hdr.buffered_len(), 0);
    assert_eq!(after_hdr.finish(), Err(DecodeError::Poisoned));

    // 5) نهاية تدفّق وسط الحمولة (ترويسة تطلب 4 بايتات ووصل بايتان فقط)
    let mut mid_payload = FrameDecoder::new();
    mid_payload
        .push(&[PROTOCOL_VERSION, 0x05, 0x00, 0x04, b'a', b'b'])
        .unwrap();
    assert_eq!(mid_payload.next_frame(), Ok(None));
    assert_eq!(mid_payload.buffered_len(), 2);
    assert!(!mid_payload.is_idle());
    assert_eq!(mid_payload.finish(), Err(DecodeError::Truncated));
    assert!(mid_payload.is_poisoned());
    assert!(!mid_payload.is_idle());
    assert_eq!(mid_payload.buffered_len(), 0);
    assert_eq!(mid_payload.next_frame(), Err(DecodeError::Poisoned));

    // 6) تنسيق رسالة العرض Display لأخطاء البتر والتسمّم
    assert_eq!(
        DecodeError::Truncated.to_string(),
        "truncated frame at end of stream"
    );
    assert_eq!(
        DecodeError::Poisoned.to_string(),
        "decoder is poisoned after a fatal stream error"
    );
}

#[test]
fn reserved_flags_are_rejected_across_all_framing_entry_points() {
    for bad_flags in [0x10u8, 0x20, 0x80, 0xF0, 0xFF] {
        assert_eq!(
            encode_frame(PROTOCOL_VERSION, bad_flags, b"hi"),
            Err(ParseError::InvalidFlags(bad_flags))
        );
        let wire = [PROTOCOL_VERSION, bad_flags, 0x00, 0x02, b'h', b'i'];
        assert_eq!(parse_frame(&wire), Err(ParseError::InvalidFlags(bad_flags)));

        let mut buf = Vec::new();
        let err = read_bounded_frame(&mut io::Cursor::new(&wire), &mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(buf.capacity(), 0);

        let mut buf_deadline = Vec::new();
        let err = read_bounded_frame_with_deadline(
            &mut io::Cursor::new(&wire),
            &mut buf_deadline,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(buf_deadline.capacity(), 0);

        let mut dec = FrameDecoder::new();
        dec.push(&wire).unwrap();
        assert_eq!(dec.next_frame(), Err(DecodeError::InvalidFlags(bad_flags)));
        assert!(dec.is_poisoned());
        assert!(!dec.is_idle());
        assert_eq!(dec.buffered_len(), 0);
        assert_eq!(dec.push(&[PROTOCOL_VERSION]), Err(DecodeError::Poisoned));
        assert_eq!(dec.next_frame(), Err(DecodeError::Poisoned));
        assert_eq!(dec.finish(), Err(DecodeError::Poisoned));
    }
}

#[test]
fn frame_decoder_caps_consecutive_empty_frames_and_resets_on_non_empty() {
    let empty = encode_frame(PROTOCOL_VERSION, 0x00, b"").unwrap();
    let non_empty = encode_frame(PROTOCOL_VERSION, 0x01, b"x").unwrap();

    let mut dec = FrameDecoder::new();
    assert_eq!(
        dec.max_consecutive_empty_frames(),
        DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES
    );

    // إرسال الحد الأقصى المسموح به (8) إطارات فارغة متتالية ينجح
    for _ in 0..DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES {
        dec.push(&empty).unwrap();
        let frame = dec.next_frame().unwrap().expect("allowed empty frame");
        assert!(frame.payload.is_empty());
    }
    assert!(!dec.is_poisoned());

    // إطار غير فارغ واحد يعيد ضبط العدّاد إلى الصفر
    dec.push(&non_empty).unwrap();
    let frame = dec.next_frame().unwrap().expect("non-empty resets counter");
    assert_eq!(frame.payload, b"x");

    // بعد إعادة الضبط، يمكن قبول 8 إطارات فارغة جديدة ثم يتسمّم عند التاسع
    for _ in 0..DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES {
        dec.push(&empty).unwrap();
        let frame = dec.next_frame().unwrap().expect("allowed after reset");
        assert!(frame.payload.is_empty());
    }
    dec.push(&empty).unwrap();
    assert_eq!(dec.next_frame(), Err(DecodeError::EmptyFrameFlood));
    assert!(dec.is_poisoned());
    assert!(!dec.is_idle());
    assert_eq!(dec.buffered_len(), 0);
    assert_eq!(dec.push(&non_empty), Err(DecodeError::Poisoned));
    assert_eq!(dec.next_frame(), Err(DecodeError::Poisoned));
    assert_eq!(dec.finish(), Err(DecodeError::Poisoned));

    // حد مخصّص (0 يرفض أول إطار فارغ مباشرة)
    let mut strict = FrameDecoder::new().with_max_consecutive_empty_frames(0);
    strict.push(&empty).unwrap();
    assert_eq!(strict.next_frame(), Err(DecodeError::EmptyFrameFlood));
    assert!(strict.is_poisoned());
}

#[test]
fn read_bounded_frame_with_deadline_accepts_final_read_crossing_deadline() {
    // قارئ يُسلّم الترويسة فورًا ثم ينام قليلاً ليتجاوز deadline قبل إعادة آخر بايتات الحمولة كاملة
    struct BoundaryCompletionReader<'a> {
        data: &'a [u8],
        pos: usize,
        final_delay: Duration,
    }

    impl Read for BoundaryCompletionReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.data.len() - self.pos);
            let completes_stream = self.pos + n == self.data.len();
            if completes_stream {
                thread::sleep(self.final_delay);
            }
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let wire = encode_frame(PROTOCOL_VERSION, 0x03, b"done").unwrap();
    let mut reader = BoundaryCompletionReader {
        data: &wire,
        pos: 0,
        final_delay: Duration::from_millis(25),
    };
    let mut buf = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(10);
    read_bounded_frame_with_deadline(&mut reader, &mut buf, deadline)
        .expect("completed final read must not be dropped when clock crosses deadline");
    let (frame, tail) = parse_frame(&buf).unwrap();
    assert!(tail.is_empty());
    assert_eq!(frame.flags, 0x03);
    assert_eq!(frame.payload, b"done");
}

#[test]
fn frame_header_validates_and_roundtrips_wire_bytes() {
    let hdr = FrameHeader::new(PROTOCOL_VERSION, 0x0A, usize::from(MAX_PAYLOAD)).unwrap();
    assert_eq!(hdr.version(), PROTOCOL_VERSION);
    assert_eq!(hdr.flags(), 0x0A);
    assert_eq!(hdr.payload_len(), MAX_PAYLOAD);

    let wire = hdr.to_bytes();
    assert_eq!(wire, [PROTOCOL_VERSION, 0x0A, 0x04, 0x00]);
    assert_eq!(FrameHeader::parse(wire), Ok(hdr));

    assert_eq!(
        FrameHeader::parse([0x02, 0x00, 0x00, 0x00]),
        Err(ParseError::UnsupportedVersion(2))
    );
    assert_eq!(
        FrameHeader::parse([PROTOCOL_VERSION, 0x10, 0x00, 0x00]),
        Err(ParseError::InvalidFlags(0x10))
    );
    assert_eq!(
        FrameHeader::new(PROTOCOL_VERSION, 0x00, usize::from(MAX_PAYLOAD) + 1),
        Err(ParseError::PayloadTooLarge(usize::from(MAX_PAYLOAD) + 1))
    );
}
