#![cfg(test)]

use level_12_verification::protocol::*;
use proptest::prelude::*;

#[test]
fn roundtrip_all_kinds_and_boundary_payloads() {
    for (idx, kind) in [
        FrameKind::Telemetry,
        FrameKind::Command,
        FrameKind::Heartbeat,
    ]
    .into_iter()
    .enumerate()
    {
        let payload = match idx {
            0 => Vec::new(),
            1 => b"set-rate=100".to_vec(),
            _ => vec![0xAB; MAX_PAYLOAD_LEN],
        };
        let frame = Frame::new(kind, (idx as u32) + 42, payload).expect("valid frame");
        let wire = frame.encode();
        assert_eq!(wire.len(), HEADER_LEN + frame.payload().len());

        let decoded = decode_exact(&wire).expect("decode_exact succeeds");
        assert_eq!(decoded, frame.as_ref());
        assert_eq!(decoded.kind(), frame.kind());
        assert_eq!(decoded.seq(), frame.seq());
        assert_eq!(decoded.payload(), frame.payload());
    }
}

#[test]
fn frame_and_frame_ref_accessors_and_validated_constructors() {
    let payload = b"telemetry-42";
    let frame_ref = FrameRef::new(FrameKind::Telemetry, 99, payload).expect("valid FrameRef");
    assert_eq!(frame_ref.kind(), FrameKind::Telemetry);
    assert_eq!(frame_ref.seq(), 99);
    assert_eq!(frame_ref.payload(), payload);

    let owned = frame_ref.to_owned_frame();
    assert_eq!(owned.kind(), FrameKind::Telemetry);
    assert_eq!(owned.seq(), 99);
    assert_eq!(owned.payload(), payload);
    assert_eq!(owned.into_payload(), payload.to_vec());

    let max_payload = vec![0xCC; MAX_PAYLOAD_LEN];
    assert!(FrameRef::new(FrameKind::Command, 1, &max_payload).is_ok());

    let oversized = vec![0xDD; MAX_PAYLOAD_LEN + 1];
    assert_eq!(
        FrameRef::new(FrameKind::Command, 2, &oversized),
        Err(ProtocolError::PayloadTooLarge {
            declared: MAX_PAYLOAD_LEN + 1,
            max: MAX_PAYLOAD_LEN,
        })
    );
}

#[test]
fn rejects_truncated_header_and_bad_fields() {
    for len in 0..HEADER_LEN {
        let raw = vec![0u8; len];
        assert_eq!(
            decode_exact(&raw),
            Err(ProtocolError::TruncatedHeader {
                actual: len,
                expected: HEADER_LEN,
            })
        );
    }

    let valid = Frame::new(FrameKind::Telemetry, 7, b"ok")
        .expect("valid")
        .encode();
    let mutate_bytes = |f: fn(&mut Vec<u8>)| {
        let mut buf = valid.to_vec();
        f(&mut buf);
        buf
    };

    assert_eq!(
        decode_exact(&mutate_bytes(|b| b[0] = b'X')),
        Err(ProtocolError::InvalidMagic {
            found: u16::from_be_bytes(*b"XL")
        })
    );
    assert_eq!(
        decode_exact(&mutate_bytes(|b| b[2] = 99)),
        Err(ProtocolError::UnsupportedVersion { found: 99 })
    );
    assert_eq!(
        decode_exact(&mutate_bytes(|b| b[3] = 0)),
        Err(ProtocolError::UnknownKind { found: 0 })
    );
    assert_eq!(
        decode_exact(&mutate_bytes(|b| {
            b[8..10].copy_from_slice(&(MAX_PAYLOAD_LEN as u16 + 1).to_be_bytes());
        })),
        Err(ProtocolError::PayloadTooLarge {
            declared: MAX_PAYLOAD_LEN + 1,
            max: MAX_PAYLOAD_LEN,
        })
    );
    assert_eq!(
        decode_exact(&valid[..valid.len() - 1]),
        Err(ProtocolError::TruncatedPayload {
            declared: 2,
            actual: 1,
        })
    );
    assert!(matches!(
        decode_exact(&mutate_bytes(|b| {
            if let Some(last) = b.last_mut() {
                *last ^= 0x01;
            }
        })),
        Err(ProtocolError::ChecksumMismatch { .. })
    ));
    assert_eq!(
        decode_exact(&mutate_bytes(|b| b.extend_from_slice(&[0xFF, 0xEE]))),
        Err(ProtocolError::TrailingBytes { trailing: 2 })
    );
}

#[test]
fn stream_decode_handles_concatenated_frames_and_buffer_bounds() {
    let f1 = Frame::new(FrameKind::Heartbeat, 1, []).expect("f1");
    let f2 = Frame::new(FrameKind::Command, 2, b"drain").expect("f2");

    let mut stream = f1.encode();
    stream.extend_from_slice(&f2.encode());

    let (d1, c1) = decode_frame(&stream).expect("d1");
    assert_eq!(d1, f1.as_ref());
    let (d2, c2) = decode_frame(&stream[c1..]).expect("d2");
    assert_eq!(d2, f2.as_ref());
    assert_eq!(c1 + c2, stream.len());

    let mut small = [0u8; HEADER_LEN - 1];
    assert_eq!(
        encode_into(f1.as_ref(), &mut small),
        Err(ProtocolError::BufferTooSmall {
            required: HEADER_LEN,
            available: HEADER_LEN - 1,
        })
    );

    assert_eq!(
        Frame::new(FrameKind::Telemetry, 3, vec![0u8; MAX_PAYLOAD_LEN + 1]),
        Err(ProtocolError::PayloadTooLarge {
            declared: MAX_PAYLOAD_LEN + 1,
            max: MAX_PAYLOAD_LEN,
        })
    );
}

fn fletcher16_reference(header_prefix: &[u8; 10], payload: &[u8]) -> u16 {
    let mut sum1: u16 = 0;
    let mut sum2: u16 = 0;
    for &b in header_prefix.iter().chain(payload.iter()) {
        sum1 = (sum1 + u16::from(b)) % 255;
        sum2 = (sum2 + sum1) % 255;
    }
    (sum2 << 8) | sum1
}

#[test]
fn fletcher16_deferred_matches_reference_formula_across_boundaries() {
    let headers: [[u8; 10]; 3] = [
        [0u8; 10],
        [0xFFu8; 10],
        [b'R', b'L', 1, 2, 0x12, 0x34, 0x56, 0x78, 0x04, 0x00],
    ];
    let payloads: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x00],
        vec![0xFF],
        b"short-payload".to_vec(),
        vec![0xFF; 255],
        vec![0xFF; MAX_PAYLOAD_LEN],
        (0..MAX_PAYLOAD_LEN).map(|i| (i & 0xFF) as u8).collect(),
        // يتجاوز حجم الكتلة الواحدة (4096 بايتًا) للتحقق من الطيّ متعدد الكتل.
        vec![0xFF; 9_000],
    ];

    for header in &headers {
        for payload in &payloads {
            assert_eq!(
                fletcher16(header, payload),
                fletcher16_reference(header, payload),
                "fletcher16 mismatch for payload len={}",
                payload.len()
            );
        }
    }
}

fn kind_strategy() -> impl Strategy<Value = FrameKind> {
    prop_oneof![
        Just(FrameKind::Telemetry),
        Just(FrameKind::Command),
        Just(FrameKind::Heartbeat),
    ]
}

proptest! {
    #[test]
    fn prop_fletcher16_matches_reference(
        header in any::<[u8; 10]>(),
        payload in prop::collection::vec(any::<u8>(), 0..=MAX_PAYLOAD_LEN),
    ) {
        prop_assert_eq!(
            fletcher16(&header, &payload),
            fletcher16_reference(&header, &payload)
        );
    }

    #[test]
    fn prop_protocol_roundtrip(
        kind in kind_strategy(),
        seq in any::<u32>(),
        payload in prop::collection::vec(any::<u8>(), 0..=256),
    ) {
        let frame = Frame::new(kind, seq, payload).expect("within MAX_PAYLOAD_LEN");
        let wire = frame.encode();
        let decoded = decode_exact(&wire).expect("decode_exact succeeds");
        prop_assert_eq!(decoded, frame.as_ref());
    }

    #[test]
    fn prop_protocol_malformed_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..=512)) {
        if let Ok((frame, consumed)) = decode_frame(&raw) {
            prop_assert_eq!(consumed, HEADER_LEN + frame.payload().len());
            prop_assert!(consumed <= raw.len());
            prop_assert!(frame.payload().len() <= MAX_PAYLOAD_LEN);
            let reencoded = encode_frame(frame);
            prop_assert_eq!(reencoded.as_slice(), &raw[..consumed]);
        }
        let _ = decode_exact(&raw);
    }
}
