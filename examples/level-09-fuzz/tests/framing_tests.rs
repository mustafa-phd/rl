#![cfg(test)]

use level_09_fuzz::framing::*;
mod common;
use arbitrary::{Arbitrary, Unstructured};
use common::RAW_REGRESSION_CORPUS;
use level_09_crypto_pqc::framing::{self, MAX_PAYLOAD};
use std::time::{Duration, Instant};

#[test]
fn manual_arbitrary_bounded_frame_spec_borrows_zero_copy_and_roundtrips() {
    let backing = [0x07u8, 0x03, b'r', b'u', b's', b't', 0xFF];
    let mut u = Unstructured::new(&backing);
    let spec = BoundedFrameSpec::arbitrary(&mut u).expect("valid manual arbitrary");
    assert!(spec.payload.len() <= usize::from(MAX_PAYLOAD));
    // تحقق أن الحمولة مستعارة مباشرة من شريحة backing دون نسخ
    let backing_range = backing.as_ptr_range();
    if !spec.payload.is_empty() {
        assert!(backing_range.contains(&spec.payload.as_ptr()));
    }
    fuzz_bounded_frame_spec(&backing);
}

#[test]
fn protocol_msg_rejects_oversized_and_non_empty_close() {
    let oversized = ProtocolMsg {
        op: Opcode::Data,
        seq: 1,
        payload: vec![0u8; usize::from(MAX_PAYLOAD) + 1],
    };
    assert_eq!(
        handle_protocol_msg(&oversized),
        Err(ProtocolError::PayloadTooLarge(usize::from(MAX_PAYLOAD) + 1))
    );

    let bad_close = ProtocolMsg {
        op: Opcode::Close,
        seq: 2,
        payload: vec![1, 2],
    };
    assert_eq!(
        handle_protocol_msg(&bad_close),
        Err(ProtocolError::CloseWithNonEmptyPayload)
    );

    let ok_close = ProtocolMsg {
        op: Opcode::Close,
        seq: 3,
        payload: Vec::new(),
    };
    assert_eq!(handle_protocol_msg(&ok_close), Ok(0));
}

#[test]
fn fuzz_read_bounded_frame_covers_valid_truncated_oversized_and_expired() {
    for sample in RAW_REGRESSION_CORPUS {
        fuzz_read_bounded_frame(sample);
    }

    let empty_payload_frame = framing::encode_frame(framing::PROTOCOL_VERSION, 0x00, b"").unwrap();
    fuzz_read_bounded_frame(&empty_payload_frame);

    let max_payload = vec![0xABu8; usize::from(MAX_PAYLOAD)];
    let max_frame = framing::encode_frame(framing::PROTOCOL_VERSION, 0x0F, &max_payload).unwrap();
    fuzz_read_bounded_frame(&max_frame);

    // إطار صالح متبوع ببايتات زائدة: يجب أن يقرأ الإطار الأول فقط دون خطأ
    let mut with_trailing =
        framing::encode_frame(framing::PROTOCOL_VERSION, 0x05, b"bounded").unwrap();
    with_trailing.extend_from_slice(b"extra-tail");
    fuzz_read_bounded_frame(&with_trailing);

    // إطار ببتّات أعلام محجوزة غير صفرية: يجب أن يُرفض مع إفراغ المخزن
    fuzz_read_bounded_frame(&[framing::PROTOCOL_VERSION, 0x80, 0x00, 0x02, b'n', b'o']);
}

#[test]
fn fragmented_interrupted_reader_exercises_partial_reads_eintr_and_decoder_parity() {
    let wire = framing::encode_frame(framing::PROTOCOL_VERSION, 0x03, b"fragmented-eintr-payload")
        .unwrap();
    let script = [0u8, 0, 1, 0, 2, 0, 1];

    let mut reader = FragmentedInterruptedReader::new(&wire, &script);
    let mut buf = Vec::new();
    framing::read_bounded_frame(&mut reader, &mut buf).unwrap();
    assert_eq!(buf, wire);
    assert!(reader.interrupts_emitted() > 0);
    assert!(reader.partial_reads() > 0);

    let mut deadline_reader = FragmentedInterruptedReader::new(&wire, &script);
    let mut deadline_buf = Vec::new();
    let future = Instant::now() + Duration::from_secs(60);
    framing::read_bounded_frame_with_deadline(&mut deadline_reader, &mut deadline_buf, future)
        .unwrap();
    assert_eq!(deadline_buf, wire);
    assert!(deadline_reader.interrupts_emitted() > 0);
    assert!(deadline_reader.partial_reads() > 0);

    // التحقق التفاضلي لـ FrameDecoder مع سقوف إطارات فارغة متفاوتة (0، 1، والافتراضي)
    let empty = framing::encode_frame(framing::PROTOCOL_VERSION, 0x00, b"").unwrap();
    let non_empty = framing::encode_frame(framing::PROTOCOL_VERSION, 0x01, b"ok").unwrap();
    let mut mixed = Vec::new();
    mixed.extend_from_slice(&empty);
    mixed.extend_from_slice(&non_empty);
    mixed.extend_from_slice(&empty);
    mixed.extend_from_slice(&empty);
    fuzz_frame_decoder(&mixed);
}

#[test]
fn fuzz_frame_decoder_covers_capacity_limit_exceeded_and_buffer_overflow() {
    // cap_hint > MAX_DECODER_MAX_BUF (drawn as little-endian u32) must hit CapacityLimitExceeded.
    let over_cap = (framing::MAX_DECODER_MAX_BUF as u32 + 1).to_le_bytes();
    let mut over_seed = Vec::from(over_cap);
    over_seed
        .extend_from_slice(&framing::encode_frame(framing::PROTOCOL_VERSION, 0, b"hi").unwrap());
    fuzz_frame_decoder(&over_seed);

    assert_eq!(
        framing::FrameDecoder::try_with_capacity(framing::MAX_DECODER_MAX_BUF + 1).unwrap_err(),
        framing::DecodeError::CapacityLimitExceeded {
            requested: framing::MAX_DECODER_MAX_BUF + 1,
            max: framing::MAX_DECODER_MAX_BUF,
        }
    );

    // Valid u32 cap_hint within MAX_DECODER_MAX_BUF must construct and decode cleanly.
    let valid_cap = (framing::MAX_FRAME_LEN as u32).to_le_bytes();
    let mut valid_seed = Vec::from(valid_cap);
    valid_seed.push(4);
    valid_seed
        .extend_from_slice(&framing::encode_frame(framing::PROTOCOL_VERSION, 0, b"ok").unwrap());
    fuzz_frame_decoder(&valid_seed);

    // Pushing more bytes than max_buf must return DecodeError::BufferOverflow.
    let mut decoder = framing::FrameDecoder::try_with_capacity(framing::MAX_FRAME_LEN).unwrap();
    let oversized_chunk = vec![0xAAu8; framing::MAX_FRAME_LEN + 1];
    assert_eq!(
        decoder.push(&oversized_chunk),
        Err(framing::DecodeError::BufferOverflow)
    );
}

#[test]
fn fuzz_frame_decoder_covers_all_capacity_buckets_and_continues_after_over_limit() {
    let valid_frame = framing::encode_frame(framing::PROTOCOL_VERSION, 0x05, b"bucket-ok").unwrap();
    for bucket in 0u8..4u8 {
        // 1-byte non-empty input still enters the structured loop for every bucket
        fuzz_frame_decoder(&[bucket]);

        // Full structured seed: bucket + delta(u16) + empty_limit(u8) + chunk_len + valid frame
        let mut seed = vec![bucket, 0x10, 0x00, 0x03];
        seed.push(valid_frame.len() as u8);
        seed.extend_from_slice(&valid_frame);
        fuzz_frame_decoder(&seed);
    }
}
