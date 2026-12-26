use level_09_crypto_pqc::framing::*;
use std::io::Write;
use std::io::{self, ErrorKind, Read};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;
use std::time::Instant;

const IO_TIMEOUT: Duration = Duration::from_millis(500);

#[test]
fn parse_and_encode_frame_roundtrip() {
    let encoded = encode_frame(PROTOCOL_VERSION, 0x04, b"ok!").unwrap();
    assert_eq!(encoded, [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!']);

    let mut with_tail = encoded.clone();
    with_tail.push(0xFF);
    let (frame, tail) = parse_frame(&with_tail).unwrap();
    assert_eq!(
        frame,
        Frame {
            version: 1,
            flags: 0x04,
            payload: b"ok!",
        }
    );
    assert_eq!(tail, &[0xFF]);
}

#[test]
fn parse_frame_rejects_truncated_version_and_oversized() {
    assert_eq!(parse_frame(&[]), Err(ParseError::Truncated));
    assert_eq!(parse_frame(&[0x01, 0x00]), Err(ParseError::Truncated));
    assert_eq!(
        parse_frame(&[0x02, 0x00, 0x00, 0x00]),
        Err(ParseError::UnsupportedVersion(2))
    );
    assert_eq!(
        parse_frame(&[0x01, 0x00, 0x04, 0x01]),
        Err(ParseError::PayloadTooLarge(1025))
    );
    assert_eq!(
        parse_frame(&[0x01, 0x00, 0x00, 0x04, b'a', b'b']),
        Err(ParseError::Truncated)
    );
}

#[test]
fn parse_tlv_handles_valid_and_truncated() {
    assert_eq!(
        parse_tlv(&[0x0A, 0x02, 0x11, 0x22, 0xFF]),
        Some((0x0A, &[0x11, 0x22][..], &[0xFF][..]))
    );
    assert_eq!(parse_tlv(&[0x0A, 0x05, 0x11]), None);
    assert_eq!(parse_tlv(&[]), None);
}

#[test]
fn tcp_loopback_framed_io_handles_fragmentation_and_rejects_oversized_without_alloc() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || -> io::Result<()> {
        // اتصال 1: إطار صالح يصل مجزّأً على دفعتين عبر TCP
        let (mut s1, _) = listener.accept()?;
        s1.set_read_timeout(Some(IO_TIMEOUT))?;
        s1.set_write_timeout(Some(IO_TIMEOUT))?;
        let mut buf = Vec::new();
        read_bounded_frame(&mut s1, &mut buf)?;
        let (frame, tail) = parse_frame(&buf).expect("valid framed payload");
        assert!(tail.is_empty());
        assert_eq!(frame.flags, 0x04);
        assert_eq!(frame.payload, b"ok!");
        s1.write_all(b"ACK")?;

        // اتصال 2: ترويسة بطول يتجاوز MAX_PAYLOAD تُرفض قبل أي تخصيص
        let (mut s2, _) = listener.accept()?;
        s2.set_read_timeout(Some(IO_TIMEOUT))?;
        let mut fresh_buf = Vec::new();
        let err = read_bounded_frame(&mut s2, &mut fresh_buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(fresh_buf.capacity(), 0);
        Ok(())
    });

    let mut c1 = TcpStream::connect(addr).unwrap();
    c1.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    c1.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    c1.write_all(&[0x01, 0x04]).unwrap();
    c1.write_all(&[0x00, 0x03, b'o', b'k', b'!']).unwrap();
    let mut ack = [0u8; 3];
    c1.read_exact(&mut ack).unwrap();
    assert_eq!(&ack, b"ACK");

    let mut c2 = TcpStream::connect(addr).unwrap();
    c2.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    c2.write_all(&[0x01, 0x00, 0x08, 0x00]).unwrap();
    drop(c2);

    server.join().expect("server thread panicked").unwrap();
}

#[test]
fn read_bounded_frame_clears_buffer_on_mid_frame_unexpected_eof() {
    // ترويسة صالحة تعلن طول 5 بايت لكن التدفّق ينقطع بعد بايتين فقط
    let mut truncated_stream = io::Cursor::new(&[0x01, 0x02, 0x00, 0x05, b'a', b'b'][..]);
    let mut buf = vec![0xDE, 0xAD];
    let err = read_bounded_frame(&mut truncated_stream, &mut buf).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    assert!(buf.is_empty());
}

#[test]
fn frame_decoder_handles_fragmentation_coalescing_and_bounds() {
    let f1 = encode_frame(PROTOCOL_VERSION, 0x01, b"hi").unwrap();
    let f2 = encode_frame(PROTOCOL_VERSION, 0x02, b"bye").unwrap();
    let mut wire = Vec::new();
    wire.extend_from_slice(&f1);
    wire.extend_from_slice(&f2);

    let mut dec = FrameDecoder::new();
    let mut decoded = Vec::new();

    // تغذية مجزّأة بايتًا تلو الآخر حتى منتصف الإطار الأول
    for &b in &wire[..5] {
        dec.push(&[b]).unwrap();
        if let Some(frame) = dec.next_frame().unwrap() {
            decoded.push(OwnedFrame::from(frame));
        }
    }
    assert!(decoded.is_empty());

    // تغذية الباقي دفعة واحدة (يكمل الإطار الأول ويحمل الإطار الثاني ملتصقًا)
    dec.push(&wire[5..]).unwrap();
    while let Some(frame) = dec.next_frame().unwrap() {
        decoded.push(OwnedFrame::from(frame));
    }
    assert_eq!(dec.buffered_len(), 0);
    assert_eq!(
        decoded,
        vec![
            OwnedFrame {
                version: 1,
                flags: 0x01,
                payload: b"hi".to_vec(),
            },
            OwnedFrame {
                version: 1,
                flags: 0x02,
                payload: b"bye".to_vec(),
            },
        ]
    );

    // رفض تجاوز سقف المخزن الافتراضي (2 * MAX_FRAME_LEN) قبل التخصيص دون تسميم الآلة
    let oversized_chunk = vec![0u8; DEFAULT_DECODER_MAX_BUF + 1];
    assert_eq!(dec.push(&oversized_chunk), Err(DecodeError::BufferOverflow));
    assert_eq!(dec.buffered_len(), 0);
    assert!(!dec.is_poisoned());
    assert!(dec.is_idle());

    // رفض إصدار غير مدعوم وتسميم الآلة لمنع تهريب بايتات الحمولة اللاحقة
    let mut bad_ver = FrameDecoder::new();
    bad_ver.push(&[0x09, 0x00, 0x00, 0x00, 0xAA]).unwrap();
    assert_eq!(
        bad_ver.next_frame(),
        Err(DecodeError::UnsupportedVersion(9))
    );
    assert_eq!(bad_ver.buffered_len(), 0);
    assert!(bad_ver.is_poisoned());
    assert!(!bad_ver.is_idle());
    assert_eq!(bad_ver.push(&f1), Err(DecodeError::Poisoned));
    assert_eq!(bad_ver.next_frame(), Err(DecodeError::Poisoned));
    assert_eq!(bad_ver.finish(), Err(DecodeError::Poisoned));

    let mut too_big = FrameDecoder::new();
    too_big.push(&[0x01, 0x00, 0x04, 0x01, 0xBB]).unwrap();
    assert_eq!(
        too_big.next_frame(),
        Err(DecodeError::PayloadTooLarge(1025))
    );
    assert_eq!(too_big.buffered_len(), 0);
    assert!(too_big.is_poisoned());
    assert!(!too_big.is_idle());
    assert_eq!(too_big.push(&f1), Err(DecodeError::Poisoned));
    assert_eq!(too_big.next_frame(), Err(DecodeError::Poisoned));
    assert_eq!(too_big.finish(), Err(DecodeError::Poisoned));
}

#[test]
fn frame_decoder_accepts_two_coalesced_frames_exceeding_single_max_frame_len() {
    let p1 = vec![0xAAu8; usize::from(MAX_PAYLOAD)];
    let p2 = vec![0xBBu8; usize::from(MAX_PAYLOAD)];
    let f1 = encode_frame(PROTOCOL_VERSION, 0x01, &p1).unwrap();
    let f2 = encode_frame(PROTOCOL_VERSION, 0x02, &p2).unwrap();

    let mut coalesced = Vec::with_capacity(f1.len() + f2.len());
    coalesced.extend_from_slice(&f1);
    coalesced.extend_from_slice(&f2);
    assert!(coalesced.len() > MAX_FRAME_LEN);
    assert_eq!(coalesced.len(), DEFAULT_DECODER_MAX_BUF);

    let mut dec = FrameDecoder::new();
    dec.push(&coalesced).unwrap();
    {
        let first = dec.next_frame().unwrap().expect("first frame");
        assert_eq!(first.payload, p1.as_slice());
    }
    {
        let second = dec.next_frame().unwrap().expect("second frame");
        assert_eq!(second.payload, p2.as_slice());
    }
    assert!(dec.next_frame().unwrap().is_none());
    assert_eq!(dec.buffered_len(), 0);

    // try_with_capacity يرفع أي قيمة أصغر من MAX_FRAME_LEN إلى MAX_FRAME_LEN تلقائيًا
    let clamped = FrameDecoder::try_with_capacity(16).unwrap();
    assert_eq!(clamped.max_buf(), MAX_FRAME_LEN);
}

#[test]
fn quic_varint_canonical_roundtrip_and_non_minimal_rejection() {
    let boundary_values = [
        (0u64, 1usize),
        (63, 1),
        (64, 2),
        (16_383, 2),
        (16_384, 4),
        (1_073_741_823, 4),
        (1_073_741_824, 8),
        (QUIC_VARINT_MAX, 8),
    ];

    for (val, expected_len) in boundary_values {
        let encoded = encode_quic_varint(val).unwrap();
        let copied = encoded;
        assert_eq!(copied.len(), expected_len);
        assert!(!copied.is_empty());
        let mut wire = encoded.to_vec();
        wire.push(0xEE);
        let (decoded, rest) = decode_quic_varint(&wire).unwrap();
        assert_eq!(decoded, val);
        assert_eq!(rest, &[0xEE]);
    }

    // رفض القيم الأكبر من 2^62 - 1
    assert_eq!(
        encode_quic_varint(QUIC_VARINT_MAX + 1),
        Err(QuicVarintError::ValueOutOfRange)
    );

    // RFC 9000 §16 يسمح بالترميزات غير الدنيا للأعداد المتغيرة العامة (مثل 0x4025 -> 37)
    // بينما يفرض decode_quic_frame_type أقصر تمثيل قياسي ويرفضها بـ NonCanonical
    let non_minimal_cases: [(&[u8], u64); 5] = [
        (&[0x40, 0x25], 37),
        (&[0x40, 0x00], 0),
        (&[0x40, 0x3F], 63),
        (&[0x80, 0x00, 0x3F, 0xFF], 16_383),
        (
            &[0xC0, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF],
            1_073_741_823,
        ),
    ];
    for (raw, expected) in non_minimal_cases {
        assert_eq!(decode_quic_varint(raw), Ok((expected, &[][..])));
        assert_eq!(
            decode_quic_frame_type(raw),
            Err(QuicVarintError::NonCanonical)
        );
    }
    assert_eq!(decode_quic_frame_type(&[0x25]), Ok((37, &[][..])));
    assert_eq!(decode_quic_frame_type(&[0x40, 0x40]), Ok((64, &[][..])));

    // رفض المدخلات المقطوعة
    assert_eq!(decode_quic_varint(&[]), Err(QuicVarintError::Truncated));
    assert_eq!(decode_quic_varint(&[0x40]), Err(QuicVarintError::Truncated));
    assert_eq!(
        decode_quic_varint(&[0x80, 0x01, 0x02]),
        Err(QuicVarintError::Truncated)
    );
    assert_eq!(decode_quic_frame_type(&[]), Err(QuicVarintError::Truncated));
    assert_eq!(
        decode_quic_frame_type(&[0x40]),
        Err(QuicVarintError::Truncated)
    );
}

#[test]
fn read_bounded_frame_with_deadline_succeeds_and_enforces_total_deadline() {
    struct SlowTrickleReader<'a> {
        data: &'a [u8],
        pos: usize,
        delay_per_byte: Duration,
    }

    impl Read for SlowTrickleReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            if !self.delay_per_byte.is_zero() {
                thread::sleep(self.delay_per_byte);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    let wire = encode_frame(PROTOCOL_VERSION, 0x07, b"fast").unwrap();

    // 1) ينجح عند القراءة ضمن المهلة الإجمالية
    let mut fast_reader = SlowTrickleReader {
        data: &wire,
        pos: 0,
        delay_per_byte: Duration::ZERO,
    };
    let mut buf = Vec::new();
    read_bounded_frame_with_deadline(
        &mut fast_reader,
        &mut buf,
        Instant::now() + Duration::from_secs(2),
    )
    .unwrap();
    let (frame, tail) = parse_frame(&buf).unwrap();
    assert!(tail.is_empty());
    assert_eq!(frame.flags, 0x07);
    assert_eq!(frame.payload, b"fast");

    // 2) يرفض فورًا إذا كانت المهلة قد انقضت مسبقًا دون تخصيص
    let mut expired_reader = io::Cursor::new(&wire);
    let mut fresh_buf = Vec::new();
    let err = read_bounded_frame_with_deadline(
        &mut expired_reader,
        &mut fresh_buf,
        Instant::now() - Duration::from_millis(1),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert_eq!(fresh_buf.capacity(), 0);

    // 3) قارئ بطيء (Slowloris) يقطّر بايتًا واحدًا في كل مرة يتجاوز المهلة الإجمالية وسط الحمولة ويفرّغ buf
    let mut slow_reader = SlowTrickleReader {
        data: &wire,
        pos: 0,
        delay_per_byte: Duration::from_millis(10),
    };
    let mut partial_buf = vec![0xAA];
    let err = read_bounded_frame_with_deadline(
        &mut slow_reader,
        &mut partial_buf,
        Instant::now() + Duration::from_millis(55),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(partial_buf.is_empty());
}

#[test]
fn bounded_frame_readers_clear_stale_buffer_on_all_header_errors() {
    let cases: [(&[u8], ErrorKind); 3] = [
        // 1) ترويسة مقطوعة قبل إتمام 4 بايتات
        (&[0x01, 0x00], ErrorKind::UnexpectedEof),
        // 2) إصدار بروتوكول غير مدعوم
        (&[0x09, 0x00, 0x00, 0x00], ErrorKind::InvalidData),
        // 3) طول حمولة يتجاوز MAX_PAYLOAD (1025)
        (&[0x01, 0x00, 0x04, 0x01], ErrorKind::InvalidData),
    ];

    for (wire, expected_kind) in cases {
        let mut buf = b"stale-previous-frame".to_vec();
        let err = read_bounded_frame(&mut io::Cursor::new(wire), &mut buf).unwrap_err();
        assert_eq!(err.kind(), expected_kind);
        assert!(buf.is_empty());

        let mut buf_deadline = b"stale-previous-frame".to_vec();
        let err = read_bounded_frame_with_deadline(
            &mut io::Cursor::new(wire),
            &mut buf_deadline,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(err.kind(), expected_kind);
        assert!(buf_deadline.is_empty());
    }
}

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
