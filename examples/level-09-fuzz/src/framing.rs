//! أهداف الاختبار العشوائي للتأطير الثنائي (`framing`) ورسائل البروتوكول المهيكَلة.

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::framing::{self, MAX_PAYLOAD};
use std::io::{Cursor, ErrorKind};
use std::time::{Duration, Instant};

/// رمز عملية بروتوكول يُولَّد آليًا عبر `#[derive(Arbitrary)]`.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    Ping,
    Data,
    Close,
}

/// رسالة بروتوكول مهيكَلة لاختبار منطق الحالات العميقة دون التعثر عند رفض الترويسات الخام.
#[derive(Arbitrary, Debug, Clone, PartialEq, Eq)]
pub struct ProtocolMsg {
    pub op: Opcode,
    pub seq: u16,
    pub payload: Vec<u8>,
}

/// مواصفة إطار ثنائي مضمونة الحدود تُطبّق السمة `Arbitrary<'a>` **يدويًا** عبر `Unstructured<'a>`
/// بحيث تستعير الحمولة صفري النسخ (`&'a [u8]`) من شريحة الـ Fuzzer مباشرة وتفرض سقف `MAX_PAYLOAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedFrameSpec<'a> {
    pub flags: u8,
    pub payload: &'a [u8],
}

impl<'a> Arbitrary<'a> for BoundedFrameSpec<'a> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let flags = u.arbitrary::<u8>()? & framing::ALLOWED_FLAGS_MASK;
        let max_len = u.len().min(usize::from(MAX_PAYLOAD));
        let len = u.int_in_range(0..=max_len)?;
        let payload = u.bytes(len)?;
        Ok(Self { flags, payload })
    }
}

/// هدف اختبار عشوائي يستخدم التنفيذ اليدوي لـ `Arbitrary<'a>` للتحقق من ثبات جولة الترميز والتحليل
/// (`encode_frame` -> `parse_frame`) ورفض بتّات الأعلام المحجوزة دون أي تخصيصات غير محدودة أو `panic!`.
pub fn fuzz_bounded_frame_spec(data: &[u8]) {
    let mut u = Unstructured::new(data);
    if let Ok(spec) = BoundedFrameSpec::arbitrary(&mut u) {
        assert_eq!(spec.flags & !framing::ALLOWED_FLAGS_MASK, 0);
        assert!(spec.payload.len() <= usize::from(MAX_PAYLOAD));
        let wire = framing::encode_frame(framing::PROTOCOL_VERSION, spec.flags, spec.payload)
            .expect("BoundedFrameSpec always obeys PROTOCOL_VERSION, flags mask, and MAX_PAYLOAD");
        let (decoded, tail) = framing::parse_frame(&wire).expect("encoded frame must roundtrip");
        assert!(tail.is_empty());
        assert_eq!(decoded.flags, spec.flags);
        assert_eq!(decoded.payload, spec.payload);

        let reserved_flags = spec.flags | !framing::ALLOWED_FLAGS_MASK;
        assert_eq!(
            framing::encode_frame(framing::PROTOCOL_VERSION, reserved_flags, spec.payload),
            Err(framing::ParseError::InvalidFlags(reserved_flags))
        );
    }
}

/// أخطاء معالجة رسالة البروتوكول المهيكَلة (دون أي `panic!`).
#[derive(Debug, PartialEq, Eq)]
pub enum ProtocolError {
    PayloadTooLarge(usize),
    CloseWithNonEmptyPayload,
}

/// معالج بروتوكول محصَّن ضد الانهيار يستقبل رسالة مهيكَلة ويطبّق حدود الأمان.
pub fn handle_protocol_msg(msg: &ProtocolMsg) -> Result<usize, ProtocolError> {
    if msg.payload.len() > usize::from(MAX_PAYLOAD) {
        return Err(ProtocolError::PayloadTooLarge(msg.payload.len()));
    }
    match msg.op {
        Opcode::Ping => Ok(0),
        Opcode::Data => Ok(msg.payload.len()),
        Opcode::Close => {
            if !msg.payload.is_empty() {
                return Err(ProtocolError::CloseWithNonEmptyPayload);
            }
            Ok(0)
        }
    }
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` (قابلة للاستدعاء مباشرة من `fuzz_target!`).
pub fn fuzz_parse_raw(data: &[u8]) {
    if let Ok((frame, _tail)) = framing::parse_frame(data) {
        // خاصية ثابتة: أي إطار ناجح يجب أن يحترم سقف الحمولة والإصدار وقناع الأعلام دائمًا
        assert_eq!(frame.version, framing::PROTOCOL_VERSION);
        assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
        assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
    }
    let _ = framing::parse_tlv(data);
    if let Ok((val, rest)) = framing::decode_quic_varint(data) {
        assert!(val <= framing::QUIC_VARINT_MAX);
        let consumed = data.len() - rest.len();
        let reencoded = framing::encode_quic_varint(val)
            .expect("decoded QUIC varint must re-encode canonically");
        assert_eq!(reencoded.as_slice(), &data[..consumed]);
    }
}

fn drive_frame_decoder_chunk(decoder: &mut framing::FrameDecoder, chunk: &[u8]) {
    let was_poisoned = decoder.is_poisoned();
    let push_res = decoder.push(chunk);
    if was_poisoned {
        assert_eq!(push_res, Err(framing::DecodeError::Poisoned));
        assert!(!decoder.is_idle());
        assert_eq!(decoder.buffered_len(), 0);
        assert_eq!(decoder.next_frame(), Err(framing::DecodeError::Poisoned));
        return;
    }
    assert!(decoder.buffered_len() <= decoder.max_buf());
    loop {
        match decoder.next_frame() {
            Ok(Some(frame)) => {
                assert_eq!(frame.version, framing::PROTOCOL_VERSION);
                assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
                assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
            }
            Ok(None) => break,
            Err(_) => {
                assert!(decoder.is_poisoned());
                assert!(!decoder.is_idle());
                assert_eq!(decoder.buffered_len(), 0);
                assert_eq!(decoder.next_frame(), Err(framing::DecodeError::Poisoned));
                assert_eq!(decoder.push(&[0x01]), Err(framing::DecodeError::Poisoned));
                break;
            }
        }
        assert!(decoder.buffered_len() <= decoder.max_buf());
    }
    assert!(decoder.buffered_len() <= decoder.max_buf());
}

fn finish_frame_decoder_and_check(decoder: &mut framing::FrameDecoder) {
    if decoder.is_poisoned() {
        assert!(!decoder.is_idle());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Poisoned));
        assert!(decoder.is_poisoned());
    } else if decoder.is_idle() {
        assert_eq!(decoder.finish(), Ok(()));
        assert!(decoder.is_idle());
        assert!(!decoder.is_poisoned());
    } else {
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Truncated));
        assert!(decoder.is_poisoned());
        assert!(!decoder.is_idle());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Poisoned));
    }
    assert_eq!(decoder.buffered_len(), 0);
}

/// دالة هدف Fuzzing متدفّقة لآلة الحالة [`framing::FrameDecoder`] بدفعات ذات أحجام عشوائية
/// تتحقق من ثبات `buffered_len() <= max_buf()` وحدود `version` و `ALLOWED_FLAGS_MASK`
/// و `MAX_PAYLOAD` وسلوك الإغلاق الآمن في الحالة الطرفية `Poisoned`.
pub fn fuzz_frame_decoder(data: &[u8]) {
    let mut decoder = framing::FrameDecoder::new();
    let mut offset = 0usize;
    let mut step = 1usize;
    while offset < data.len() {
        let end = (offset + step).min(data.len());
        drive_frame_decoder_chunk(&mut decoder, &data[offset..end]);
        offset = end;
        step = (step % 7) + 1;
    }
    finish_frame_decoder_and_check(&mut decoder);

    let mut u = Unstructured::new(data);
    if let Ok(cap_hint) = u.arbitrary::<u16>() {
        let mut structured = framing::FrameDecoder::with_capacity(usize::from(cap_hint));
        while !u.is_empty() {
            let remaining = u.len();
            let Ok(chunk_len) = u.int_in_range(0..=remaining) else {
                break;
            };
            let Ok(chunk) = u.bytes(chunk_len) else {
                break;
            };
            drive_frame_decoder_chunk(&mut structured, chunk);
        }
        finish_frame_decoder_and_check(&mut structured);
    }
}

/// دالة هدف Fuzzing لقارئي الإطارات المحدودين بالتدفّق ([`framing::read_bounded_frame`]
/// و [`framing::read_bounded_frame_with_deadline`]) فوق `std::io::Cursor` دون أي `thread::sleep`.
///
/// تتحقق من ثبات سقف `MAX_FRAME_LEN` وصحة `framing::parse_frame(&buf)` وقناع `ALLOWED_FLAGS_MASK` عند النجاح،
/// وإفراغ `buf` عند الخطأ، وصفر تخصيص (`buf.capacity() == 0`) مع `ErrorKind::TimedOut`
/// عند تمرير مهلة منقضية مسبقًا.
pub fn fuzz_read_bounded_frame(data: &[u8]) {
    let mut cursor = Cursor::new(data);
    let mut buf = Vec::new();
    match framing::read_bounded_frame(&mut cursor, &mut buf) {
        Ok(()) => {
            assert!(buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) =
                framing::parse_frame(&buf).expect("read_bounded_frame output must parse cleanly");
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        Err(_) => {
            assert!(buf.is_empty());
        }
    }

    let mut future_cursor = Cursor::new(data);
    let mut future_buf = Vec::new();
    let future_deadline = Instant::now() + Duration::from_secs(60);
    match framing::read_bounded_frame_with_deadline(
        &mut future_cursor,
        &mut future_buf,
        future_deadline,
    ) {
        Ok(()) => {
            assert!(future_buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) = framing::parse_frame(&future_buf)
                .expect("read_bounded_frame_with_deadline output must parse cleanly");
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        Err(_) => {
            assert!(future_buf.is_empty());
        }
    }

    let mut expired_cursor = Cursor::new(data);
    let mut expired_buf = Vec::new();
    let expired_deadline = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let err = framing::read_bounded_frame_with_deadline(
        &mut expired_cursor,
        &mut expired_buf,
        expired_deadline,
    )
    .expect_err("already-expired deadline must fail with TimedOut");
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(expired_buf.is_empty());
    assert_eq!(expired_buf.capacity(), 0);
}

/// دالة هدف Fuzzing واعية بالبنية باستخدام `arbitrary::Unstructured`
/// تتحقق من كل ثوابت `handle_protocol_msg` بدل تجاهل نتيجتها.
pub fn fuzz_protocol_msg(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    if let Ok(msg) = ProtocolMsg::arbitrary(&mut unstructured) {
        let res = handle_protocol_msg(&msg);
        if msg.payload.len() > usize::from(MAX_PAYLOAD) {
            assert_eq!(res, Err(ProtocolError::PayloadTooLarge(msg.payload.len())));
        } else {
            match msg.op {
                Opcode::Ping => assert_eq!(res, Ok(0)),
                Opcode::Data => assert_eq!(res, Ok(msg.payload.len())),
                Opcode::Close if !msg.payload.is_empty() => {
                    assert_eq!(res, Err(ProtocolError::CloseWithNonEmptyPayload));
                }
                Opcode::Close => assert_eq!(res, Ok(0)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::RAW_REGRESSION_CORPUS;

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

        let empty_payload_frame =
            framing::encode_frame(framing::PROTOCOL_VERSION, 0x00, b"").unwrap();
        fuzz_read_bounded_frame(&empty_payload_frame);

        let max_payload = vec![0xABu8; usize::from(MAX_PAYLOAD)];
        let max_frame =
            framing::encode_frame(framing::PROTOCOL_VERSION, 0x0F, &max_payload).unwrap();
        fuzz_read_bounded_frame(&max_frame);

        // إطار صالح متبوع ببايتات زائدة: يجب أن يقرأ الإطار الأول فقط دون خطأ
        let mut with_trailing =
            framing::encode_frame(framing::PROTOCOL_VERSION, 0x05, b"bounded").unwrap();
        with_trailing.extend_from_slice(b"extra-tail");
        fuzz_read_bounded_frame(&with_trailing);

        // إطار ببتّات أعلام محجوزة غير صفرية: يجب أن يُرفض مع إفراغ المخزن
        fuzz_read_bounded_frame(&[framing::PROTOCOL_VERSION, 0x80, 0x00, 0x02, b'n', b'o']);
    }
}
