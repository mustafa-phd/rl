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
