//! أهداف الاختبار العشوائي للتأطير الثنائي (`framing`) ورسائل البروتوكول المهيكَلة.

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::framing::{self, MAX_PAYLOAD};
use std::cell::RefCell;
use std::io::{self, Cursor, ErrorKind, Read};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameRecord {
    version: u8,
    flags: u8,
    offset: usize,
    len: usize,
}

#[derive(Default)]
struct FramingFuzzScratch {
    actual_frames: Vec<FrameRecord>,
    actual_payloads: Vec<u8>,
    oracle_frames: Vec<FrameRecord>,
    oracle_payloads: Vec<u8>,
    accepted_wire: Vec<u8>,
    cursor_buf: Vec<u8>,
    frag_buf: Vec<u8>,
    future_buf: Vec<u8>,
    future_frag_buf: Vec<u8>,
}

impl FramingFuzzScratch {
    const fn new() -> Self {
        Self {
            actual_frames: Vec::new(),
            actual_payloads: Vec::new(),
            oracle_frames: Vec::new(),
            oracle_payloads: Vec::new(),
            accepted_wire: Vec::new(),
            cursor_buf: Vec::new(),
            frag_buf: Vec::new(),
            future_buf: Vec::new(),
            future_frag_buf: Vec::new(),
        }
    }

    fn reset_decoder_run(&mut self) {
        self.actual_frames.clear();
        self.actual_payloads.clear();
        self.oracle_frames.clear();
        self.oracle_payloads.clear();
        self.accepted_wire.clear();
    }
}

thread_local! {
    static FRAMING_FUZZ_SCRATCH: RefCell<FramingFuzzScratch> =
        const { RefCell::new(FramingFuzzScratch::new()) };
}

fn push_frame_record(
    frames: &mut Vec<FrameRecord>,
    payloads: &mut Vec<u8>,
    frame: framing::Frame<'_>,
) {
    let offset = payloads.len();
    payloads.extend_from_slice(frame.payload);
    frames.push(FrameRecord {
        version: frame.version,
        flags: frame.flags,
        offset,
        len: frame.payload.len(),
    });
}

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
            return Err(io::Error::from(ErrorKind::Interrupted));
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
#[non_exhaustive]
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
    match framing::parse_tlv(data) {
        Some((tag, value, tail)) => {
            assert!(data.len() >= 2);
            assert_eq!(tag, data[0]);
            let len = usize::from(data[1]);
            assert_eq!(value.len(), len);
            assert_eq!(value, &data[2..2 + len]);
            assert_eq!(tail, &data[2 + len..]);
            assert_eq!(2 + value.len() + tail.len(), data.len());
        }
        None => {
            assert!(data.len() < 2 || data.len() - 2 < usize::from(data[1]));
        }
    }
    if let Ok((val, rest)) = framing::decode_quic_varint(data) {
        assert!(val <= framing::QUIC_VARINT_MAX);
        let consumed = data.len() - rest.len();
        let reencoded = framing::encode_quic_varint(val)
            .expect("decoded QUIC varint must re-encode canonically");
        assert!(reencoded.len() <= consumed);
        assert_eq!(
            framing::decode_quic_varint(reencoded.as_slice()),
            Ok((val, &[][..]))
        );
    }
    if let Ok((frame_type, rest)) = framing::decode_quic_frame_type(data) {
        assert!(frame_type <= framing::QUIC_VARINT_MAX);
        let consumed = data.len() - rest.len();
        let reencoded = framing::encode_quic_varint(frame_type)
            .expect("decoded QUIC frame type must re-encode canonically");
        assert_eq!(reencoded.as_slice(), &data[..consumed]);
    }
}

/// محلّل مرجعي مستقل يبني تسلسل الإطارات والخطأ المتوقَّع باستدعاء [`framing::parse_frame`]
/// المتكرّر في مخازن معاد استخدامها للتحقق التفاضلي من [`framing::FrameDecoder`] بلا تخصيصات متكررة.
fn parse_frame_stream_oracle_into(
    wire: &[u8],
    max_consecutive_empty: usize,
    frames: &mut Vec<FrameRecord>,
    payloads: &mut Vec<u8>,
) -> Option<framing::DecodeError> {
    frames.clear();
    payloads.clear();
    let mut rest = wire;
    let mut consecutive_empty = 0usize;

    while !rest.is_empty() {
        match framing::parse_frame(rest) {
            Ok((frame, tail)) => {
                if frame.payload.is_empty() {
                    consecutive_empty = consecutive_empty.saturating_add(1);
                    if consecutive_empty > max_consecutive_empty {
                        return Some(framing::DecodeError::EmptyFrameFlood);
                    }
                } else {
                    consecutive_empty = 0;
                }
                push_frame_record(frames, payloads, frame);
                rest = tail;
            }
            Err(err) => {
                return Some(match err {
                    framing::ParseError::UnsupportedVersion(v) => {
                        framing::DecodeError::UnsupportedVersion(v)
                    }
                    framing::ParseError::InvalidFlags(f) => framing::DecodeError::InvalidFlags(f),
                    framing::ParseError::PayloadTooLarge(n) => {
                        framing::DecodeError::PayloadTooLarge(n)
                    }
                    framing::ParseError::Truncated => framing::DecodeError::Truncated,
                    other => panic!("unexpected ParseError variant: {other:?}"),
                });
            }
        }
    }
    None
}

fn drive_frame_decoder_chunk(
    decoder: &mut framing::FrameDecoder,
    chunk: &[u8],
    scratch: &mut FramingFuzzScratch,
    fatal_error: &mut Option<framing::DecodeError>,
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
        scratch.accepted_wire.extend_from_slice(chunk);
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
                push_frame_record(
                    &mut scratch.actual_frames,
                    &mut scratch.actual_payloads,
                    frame,
                );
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
    scratch: &mut FramingFuzzScratch,
    fatal_error: Option<framing::DecodeError>,
) {
    let actual_error = if decoder.is_poisoned() {
        assert!(!decoder.is_idle());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Poisoned));
        assert!(decoder.is_poisoned());
        Some(fatal_error.expect("poisoned decoder must have recorded fatal error"))
    } else if decoder.is_idle() {
        assert!(fatal_error.is_none());
        assert_eq!(decoder.finish(), Ok(()));
        assert!(decoder.is_idle());
        assert!(!decoder.is_poisoned());
        None
    } else {
        assert!(fatal_error.is_none());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Truncated));
        assert!(decoder.is_poisoned());
        assert!(!decoder.is_idle());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Poisoned));
        Some(framing::DecodeError::Truncated)
    };
    assert_eq!(decoder.buffered_len(), 0);
    let oracle_error = parse_frame_stream_oracle_into(
        &scratch.accepted_wire,
        decoder.max_consecutive_empty_frames(),
        &mut scratch.oracle_frames,
        &mut scratch.oracle_payloads,
    );
    assert_eq!(
        actual_error, oracle_error,
        "FrameDecoder differential error mismatch against parse_frame"
    );
    assert_eq!(
        scratch.actual_frames, scratch.oracle_frames,
        "FrameDecoder differential frame metadata mismatch against parse_frame"
    );
    assert_eq!(
        scratch.actual_payloads, scratch.oracle_payloads,
        "FrameDecoder differential payload mismatch against parse_frame"
    );
}

/// دالة هدف Fuzzing متدفّقة لآلة الحالة [`framing::FrameDecoder`] بدفعات ذات أحجام عشوائية
/// وسقوف متفاوتة للإطارات الفارغة، تتحقق من ثبات `buffered_len() <= max_buf()` وحدود `version`
/// و `ALLOWED_FLAGS_MASK` و `MAX_PAYLOAD` وسلوك الإغلاق الآمن في الحالة الطرفية `Poisoned`،
/// وتطابقها التفاضلي التام مع [`framing::parse_frame`].
pub fn fuzz_frame_decoder(data: &[u8]) {
    FRAMING_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        for empty_limit in [0usize, 1, framing::DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES] {
            let mut decoder =
                framing::FrameDecoder::new().with_max_consecutive_empty_frames(empty_limit);
            scratch.reset_decoder_run();
            let mut fatal_error = None;
            let mut offset = 0usize;
            let mut step = 1usize;
            while offset < data.len() {
                let end = (offset + step).min(data.len());
                let chunk = &data[offset..end];
                drive_frame_decoder_chunk(&mut decoder, chunk, &mut scratch, &mut fatal_error);
                offset = end;
                step = (step % 7) + 1;
            }
            finish_frame_decoder_and_check(&mut decoder, &mut scratch, fatal_error);
        }

        let mut u = Unstructured::new(data);
        if let Ok(bucket) = u.arbitrary::<u8>() {
            let delta = usize::from(u.arbitrary::<u16>().unwrap_or(0));
            let empty_limit = usize::from(u.arbitrary::<u8>().unwrap_or(0)) % 16;
            let bounded_cap = framing::MAX_FRAME_LEN
                + (delta % (framing::MAX_DECODER_MAX_BUF - framing::MAX_FRAME_LEN + 1));
            let cap_hint = match bucket % 4 {
                0 => delta % framing::MAX_FRAME_LEN,
                1 => bounded_cap,
                2 => framing::MAX_DECODER_MAX_BUF,
                _ => {
                    let requested = framing::MAX_DECODER_MAX_BUF + 1 + delta;
                    let max = framing::MAX_DECODER_MAX_BUF;
                    let expected = framing::DecodeError::CapacityLimitExceeded { requested, max };
                    assert_eq!(
                        framing::FrameDecoder::try_with_capacity(requested).unwrap_err(),
                        expected
                    );
                    bounded_cap
                }
            };
            let Ok(decoder) = framing::FrameDecoder::try_with_capacity(cap_hint) else {
                return;
            };
            assert_eq!(decoder.max_buf(), cap_hint.max(framing::MAX_FRAME_LEN));
            let mut structured = decoder.with_max_consecutive_empty_frames(empty_limit);
            scratch.reset_decoder_run();
            let mut fatal_error = None;
            while !u.is_empty()
                && let Ok(chunk_len) = u.int_in_range(0..=u.len())
                && let Ok(chunk) = u.bytes(chunk_len)
            {
                drive_frame_decoder_chunk(&mut structured, chunk, &mut scratch, &mut fatal_error);
            }
            finish_frame_decoder_and_check(&mut structured, &mut scratch, fatal_error);
        }
    });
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
    FRAMING_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fuzz_read_bounded_frame_with_scratch(data, &mut scratch);
    });
}

fn fuzz_read_bounded_frame_with_scratch(data: &[u8], scratch: &mut FramingFuzzScratch) {
    const DEFAULT_SCRIPT: &[u8] = &[0, 1, 0, 2, 0, 3, 1, 0, 5];
    let script = if data.is_empty() {
        DEFAULT_SCRIPT
    } else {
        data
    };

    let mut cursor = Cursor::new(data);
    scratch.cursor_buf.clear();
    let cursor_res = framing::read_bounded_frame(&mut cursor, &mut scratch.cursor_buf);

    let mut frag_reader = FragmentedInterruptedReader::new(data, script);
    scratch.frag_buf.clear();
    let frag_res = framing::read_bounded_frame(&mut frag_reader, &mut scratch.frag_buf);

    match (&cursor_res, &frag_res) {
        (Ok(()), Ok(())) => {
            assert_eq!(scratch.cursor_buf, scratch.frag_buf);
            assert!(scratch.cursor_buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) = framing::parse_frame(&scratch.cursor_buf)
                .expect("read_bounded_frame output must parse cleanly");
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        (Err(e1), Err(e2)) => {
            assert_eq!(e1.kind(), e2.kind());
            assert!(scratch.cursor_buf.is_empty());
            assert!(scratch.frag_buf.is_empty());
        }
        _ => panic!(
            "Cursor vs FragmentedInterruptedReader mismatch in read_bounded_frame: {cursor_res:?} vs {frag_res:?}"
        ),
    }

    let mut future_cursor = Cursor::new(data);
    scratch.future_buf.clear();
    let future_deadline = Instant::now() + Duration::from_secs(60);
    let deadline_cursor_res = framing::read_bounded_frame_with_deadline(
        &mut future_cursor,
        &mut scratch.future_buf,
        future_deadline,
    );

    let mut future_frag = FragmentedInterruptedReader::new(data, DEFAULT_SCRIPT);
    scratch.future_frag_buf.clear();
    let deadline_frag_res = framing::read_bounded_frame_with_deadline(
        &mut future_frag,
        &mut scratch.future_frag_buf,
        future_deadline,
    );

    match (&deadline_cursor_res, &deadline_frag_res) {
        (Ok(()), Ok(())) => {
            assert_eq!(scratch.future_buf, scratch.future_frag_buf);
            assert_eq!(scratch.future_buf, scratch.cursor_buf);
            assert!(scratch.future_buf.len() <= framing::MAX_FRAME_LEN);
            let (frame, tail) = framing::parse_frame(&scratch.future_buf)
                .expect("read_bounded_frame_with_deadline output must parse cleanly");
            assert!(tail.is_empty());
            assert_eq!(frame.version, framing::PROTOCOL_VERSION);
            assert_eq!(frame.flags & !framing::ALLOWED_FLAGS_MASK, 0);
            assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
        }
        (Err(e1), Err(e2)) => {
            assert_eq!(e1.kind(), e2.kind());
            assert!(scratch.future_buf.is_empty());
            assert!(scratch.future_frag_buf.is_empty());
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
