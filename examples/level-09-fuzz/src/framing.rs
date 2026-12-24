//! أهداف الاختبار العشوائي للتأطير الثنائي (`framing`) ورسائل البروتوكول المهيكَلة.

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::framing::{self, MAX_PAYLOAD};
use std::io::{self, Cursor, ErrorKind, Read};
use std::time::{Duration, Instant};

/// قارئ `Read` حتمي وسريع (بلا `thread::sleep`) يحاكي القراءات الجزئية وإرجاع `ErrorKind::Interrupted`
/// وفق جدول خطوات محدد مسبقًا لاختبار مسارات إعادة المحاولة والتجميع المجزّأ في `read_bounded_frame`.
#[derive(Debug, Clone)]
pub struct FragmentedInterruptedReader<'a> {
    data: &'a [u8],
    pos: usize,
    script: &'a [u8],
    step: usize,
    consecutive_interrupts: u8,
    interrupts_emitted: usize,
    partial_reads: usize,
}

impl<'a> FragmentedInterruptedReader<'a> {
    /// ينشئ قارئًا مجزّأً حتميًا فوق `data` يتحكّم في أحجام الدفعات والمقاطعات عبر `script`.
    #[must_use]
    pub const fn new(data: &'a [u8], script: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            script,
            step: 0,
            consecutive_interrupts: 0,
            interrupts_emitted: 0,
            partial_reads: 0,
        }
    }

    /// يعيد عدد مرات حقن `ErrorKind::Interrupted` أثناء القراءة.
    #[must_use]
    pub const fn interrupts_emitted(&self) -> usize {
        self.interrupts_emitted
    }

    /// يعيد عدد القراءات الجزئية التي أعادت أقل من طول المخزن المطلوب.
    #[must_use]
    pub const fn partial_reads(&self) -> usize {
        self.partial_reads
    }
}

impl Read for FragmentedInterruptedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let code = self.script.get(self.step).copied().unwrap_or(1);
        self.step = if self.script.is_empty() {
            self.step.wrapping_add(1)
        } else {
            (self.step + 1) % self.script.len()
        };

        // حقن ErrorKind::Interrupted بسقف مقاطعتين متتاليتين لضمان التقدّم الحتمي السريع بلا تعليق.
        if (code & 0x03) == 0 && self.consecutive_interrupts < 2 && self.pos < self.data.len() {
            self.consecutive_interrupts += 1;
            self.interrupts_emitted += 1;
            return Err(io::Error::new(
                ErrorKind::Interrupted,
                "deterministic simulated EINTR",
            ));
        }

        self.consecutive_interrupts = 0;
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let max_chunk = (usize::from(code) % 7) + 1;
        let remaining = self.data.len() - self.pos;
        let n = remaining.min(buf.len()).min(max_chunk);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        if n < buf.len() {
            self.partial_reads += 1;
        }
        Ok(n)
    }
}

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

#[derive(Debug, PartialEq, Eq)]
enum ReferenceStreamOutcome {
    Ok(Vec<framing::OwnedFrame>),
    Err {
        frames: Vec<framing::OwnedFrame>,
        error: framing::DecodeError,
    },
}

/// محلّل مرجعي مستقل يبني تسلسل الإطارات والخطأ المتوقَّع باستدعاء [`framing::parse_frame`]
/// المتكرّر مع تتبّع سقف الإطارات الفارغة المتتالية للتحقق التفاضلي من [`framing::FrameDecoder`].
fn parse_frame_stream_oracle(wire: &[u8], max_consecutive_empty: usize) -> ReferenceStreamOutcome {
    let mut rest = wire;
    let mut frames = Vec::new();
    let mut consecutive_empty = 0usize;

    while !rest.is_empty() {
        match framing::parse_frame(rest) {
            Ok((frame, tail)) => {
                if frame.payload.is_empty() {
                    consecutive_empty = consecutive_empty.saturating_add(1);
                    if consecutive_empty > max_consecutive_empty {
                        return ReferenceStreamOutcome::Err {
                            frames,
                            error: framing::DecodeError::EmptyFrameFlood,
                        };
                    }
                } else {
                    consecutive_empty = 0;
                }
                frames.push(framing::OwnedFrame::from(frame));
                rest = tail;
            }
            Err(framing::ParseError::UnsupportedVersion(v)) => {
                return ReferenceStreamOutcome::Err {
                    frames,
                    error: framing::DecodeError::UnsupportedVersion(v),
                };
            }
            Err(framing::ParseError::InvalidFlags(f)) => {
                return ReferenceStreamOutcome::Err {
                    frames,
                    error: framing::DecodeError::InvalidFlags(f),
                };
            }
            Err(framing::ParseError::PayloadTooLarge(n)) => {
                return ReferenceStreamOutcome::Err {
                    frames,
                    error: framing::DecodeError::PayloadTooLarge(n),
                };
            }
            Err(framing::ParseError::Truncated) => {
                return ReferenceStreamOutcome::Err {
                    frames,
                    error: framing::DecodeError::Truncated,
                };
            }
        }
    }

    ReferenceStreamOutcome::Ok(frames)
}

fn drive_frame_decoder_chunk(
    decoder: &mut framing::FrameDecoder,
    chunk: &[u8],
    frames: &mut Vec<framing::OwnedFrame>,
    fatal_error: &mut Option<framing::DecodeError>,
    accepted_wire: &mut Vec<u8>,
) {
    let was_poisoned = decoder.is_poisoned();
    let push_res = decoder.push(chunk);
    if was_poisoned {
        assert_eq!(push_res, Err(framing::DecodeError::Poisoned));
        assert!(!decoder.is_idle());
        assert_eq!(decoder.buffered_len(), 0);
        assert_eq!(decoder.next_frame(), Err(framing::DecodeError::Poisoned));
        return;
    }
    if push_res.is_ok() {
        accepted_wire.extend_from_slice(chunk);
    } else {
        assert_eq!(push_res, Err(framing::DecodeError::BufferOverflow));
    }
    assert!(decoder.buffered_len() <= decoder.max_buf());
    loop {
        match decoder.next_frame() {
            Ok(Some(frame)) => {
                assert_eq!(frame.version, framing::PROTOCOL_VERSION);
                assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
                assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
                frames.push(framing::OwnedFrame::from(frame));
            }
            Ok(None) => break,
            Err(err) => {
                assert!(fatal_error.is_none());
                *fatal_error = Some(err);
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

fn finish_frame_decoder_and_check(
    decoder: &mut framing::FrameDecoder,
    frames: Vec<framing::OwnedFrame>,
    fatal_error: Option<framing::DecodeError>,
    accepted_wire: &[u8],
) {
    let actual_outcome = if decoder.is_poisoned() {
        assert!(!decoder.is_idle());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Poisoned));
        assert!(decoder.is_poisoned());
        ReferenceStreamOutcome::Err {
            frames,
            error: fatal_error.expect("poisoned decoder must have recorded fatal error"),
        }
    } else if decoder.is_idle() {
        assert!(fatal_error.is_none());
        assert_eq!(decoder.finish(), Ok(()));
        assert!(decoder.is_idle());
        assert!(!decoder.is_poisoned());
        ReferenceStreamOutcome::Ok(frames)
    } else {
        assert!(fatal_error.is_none());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Truncated));
        assert!(decoder.is_poisoned());
        assert!(!decoder.is_idle());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Poisoned));
        ReferenceStreamOutcome::Err {
            frames,
            error: framing::DecodeError::Truncated,
        }
    };
    assert_eq!(decoder.buffered_len(), 0);
    assert_eq!(
        actual_outcome,
        parse_frame_stream_oracle(accepted_wire, decoder.max_consecutive_empty_frames()),
        "FrameDecoder differential mismatch against parse_frame"
    );
}

/// دالة هدف Fuzzing متدفّقة لآلة الحالة [`framing::FrameDecoder`] بدفعات ذات أحجام عشوائية
/// وسقوف متفاوتة للإطارات الفارغة، تتحقق من ثبات `buffered_len() <= max_buf()` وحدود `version`
/// و `ALLOWED_FLAGS_MASK` و `MAX_PAYLOAD` وسلوك الإغلاق الآمن في الحالة الطرفية `Poisoned`،
/// وتطابقها التفاضلي التام مع [`framing::parse_frame`].
pub fn fuzz_frame_decoder(data: &[u8]) {
    for empty_limit in [0usize, 1, framing::DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES] {
        let mut decoder =
            framing::FrameDecoder::new().with_max_consecutive_empty_frames(empty_limit);
        let mut frames = Vec::new();
        let mut fatal_error = None;
        let mut accepted_wire = Vec::new();
        let mut offset = 0usize;
        let mut step = 1usize;
        while offset < data.len() {
            let end = (offset + step).min(data.len());
            drive_frame_decoder_chunk(
                &mut decoder,
                &data[offset..end],
                &mut frames,
                &mut fatal_error,
                &mut accepted_wire,
            );
            offset = end;
            step = (step % 7) + 1;
        }
        finish_frame_decoder_and_check(&mut decoder, frames, fatal_error, &accepted_wire);
    }

    let mut u = Unstructured::new(data);
    if let Ok(cap_hint) = u.arbitrary::<u16>() {
        let empty_limit = usize::from(u.arbitrary::<u8>().unwrap_or(0)) % 16;
        let mut structured = framing::FrameDecoder::with_capacity(usize::from(cap_hint))
            .with_max_consecutive_empty_frames(empty_limit);
        let mut frames = Vec::new();
        let mut fatal_error = None;
        let mut accepted_wire = Vec::new();
        while !u.is_empty() {
            let remaining = u.len();
            let Ok(chunk_len) = u.int_in_range(0..=remaining) else {
                break;
            };
            let Ok(chunk) = u.bytes(chunk_len) else {
                break;
            };
            drive_frame_decoder_chunk(
                &mut structured,
                chunk,
                &mut frames,
                &mut fatal_error,
                &mut accepted_wire,
            );
        }
        finish_frame_decoder_and_check(&mut structured, frames, fatal_error, &accepted_wire);
    }
}

/// دالة هدف Fuzzing لقارئي الإطارات المحدودين بالتدفّق ([`framing::read_bounded_frame`]
/// و [`framing::read_bounded_frame_with_deadline`]) فوق كل من `std::io::Cursor`
/// و [`FragmentedInterruptedReader`] دون أي `thread::sleep`.
///
/// تتحقق من ثبات سقف `MAX_FRAME_LEN` وصحة `framing::parse_frame(&buf)` وقناع `ALLOWED_FLAGS_MASK` عند النجاح،
/// وتطابق النتائج التام بين القراءة الكاملة والقراءة المجزّأة مع إعادة محاولة `ErrorKind::Interrupted`،
/// وإفراغ `buf` عند الخطأ، وصفر تخصيص (`buf.capacity() == 0`) مع `ErrorKind::TimedOut`
/// عند تمرير مهلة منقضية مسبقًا.
pub fn fuzz_read_bounded_frame(data: &[u8]) {
    const DEFAULT_SCRIPT: &[u8] = &[0, 1, 0, 2, 0, 3, 1, 0, 5];
    let script = if data.is_empty() {
        DEFAULT_SCRIPT
    } else {
        data
    };

    let mut cursor = Cursor::new(data);
    let mut buf = Vec::new();
    let cursor_res = framing::read_bounded_frame(&mut cursor, &mut buf);

    let mut frag_reader = FragmentedInterruptedReader::new(data, script);
    let mut frag_buf = Vec::new();
    let frag_res = framing::read_bounded_frame(&mut frag_reader, &mut frag_buf);

    match (&cursor_res, &frag_res) {
        (Ok(()), Ok(())) => {
            assert_eq!(buf, frag_buf);
            assert!(buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) =
                framing::parse_frame(&buf).expect("read_bounded_frame output must parse cleanly");
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        (Err(e1), Err(e2)) => {
            assert_eq!(e1.kind(), e2.kind());
            assert!(buf.is_empty());
            assert!(frag_buf.is_empty());
        }
        _ => panic!(
            "Cursor vs FragmentedInterruptedReader mismatch in read_bounded_frame: {cursor_res:?} vs {frag_res:?}"
        ),
    }

    let mut future_cursor = Cursor::new(data);
    let mut future_buf = Vec::new();
    let future_deadline = Instant::now() + Duration::from_secs(60);
    let deadline_cursor_res = framing::read_bounded_frame_with_deadline(
        &mut future_cursor,
        &mut future_buf,
        future_deadline,
    );

    let mut future_frag = FragmentedInterruptedReader::new(data, DEFAULT_SCRIPT);
    let mut future_frag_buf = Vec::new();
    let deadline_frag_res = framing::read_bounded_frame_with_deadline(
        &mut future_frag,
        &mut future_frag_buf,
        future_deadline,
    );

    match (&deadline_cursor_res, &deadline_frag_res) {
        (Ok(()), Ok(())) => {
            assert_eq!(future_buf, future_frag_buf);
            assert_eq!(future_buf, buf);
            assert!(future_buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) = framing::parse_frame(&future_buf)
                .expect("read_bounded_frame_with_deadline output must parse cleanly");
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        (Err(e1), Err(e2)) => {
            assert_eq!(e1.kind(), e2.kind());
            assert!(future_buf.is_empty());
            assert!(future_frag_buf.is_empty());
        }
        _ => panic!(
            "Cursor vs FragmentedInterruptedReader mismatch in read_bounded_frame_with_deadline: {deadline_cursor_res:?} vs {deadline_frag_res:?}"
        ),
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

    #[test]
    fn fragmented_interrupted_reader_exercises_partial_reads_eintr_and_decoder_parity() {
        let wire =
            framing::encode_frame(framing::PROTOCOL_VERSION, 0x03, b"fragmented-eintr-payload")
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
}
