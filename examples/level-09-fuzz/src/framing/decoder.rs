//! أهداف الاختبار العشوائي التفاضلي لآلة الحالة [`framing::FrameDecoder`].

use arbitrary::Unstructured;
use level_09_crypto_pqc::framing::{self, MAX_PAYLOAD};
use std::cell::RefCell;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameRecord {
    version: u8,
    flags: u8,
    offset: usize,
    len: usize,
}

#[derive(Default)]
struct DecoderFuzzScratch {
    actual_frames: Vec<FrameRecord>,
    actual_payloads: Vec<u8>,
    oracle_frames: Vec<FrameRecord>,
    oracle_payloads: Vec<u8>,
    accepted_wire: Vec<u8>,
}

impl DecoderFuzzScratch {
    const fn new() -> Self {
        Self {
            actual_frames: Vec::new(),
            actual_payloads: Vec::new(),
            oracle_frames: Vec::new(),
            oracle_payloads: Vec::new(),
            accepted_wire: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.actual_frames.clear();
        self.actual_payloads.clear();
        self.oracle_frames.clear();
        self.oracle_payloads.clear();
        self.accepted_wire.clear();
    }
}

thread_local! {
    static DECODER_FUZZ_SCRATCH: RefCell<DecoderFuzzScratch> =
        const { RefCell::new(DecoderFuzzScratch::new()) };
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
                    other => {
                        let known_variant = false;
                        assert!(known_variant, "unexpected ParseError variant: {other:?}");
                        return None;
                    }
                });
            }
        }
    }
    None
}

fn drive_frame_decoder_chunk(
    decoder: &mut framing::FrameDecoder,
    chunk: &[u8],
    scratch: &mut DecoderFuzzScratch,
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
    scratch: &mut DecoderFuzzScratch,
    fatal_error: Option<framing::DecodeError>,
) {
    let actual_error = if decoder.is_poisoned() {
        assert!(!decoder.is_idle());
        assert_eq!(decoder.finish(), Err(framing::DecodeError::Poisoned));
        assert!(decoder.is_poisoned());
        Some(crate::assert_some(
            fatal_error,
            "poisoned decoder must have recorded fatal error",
        ))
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
    DECODER_FUZZ_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        for empty_limit in [0usize, 1, framing::DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES] {
            let mut decoder =
                framing::FrameDecoder::new().with_max_consecutive_empty_frames(empty_limit);
            scratch.reset();
            let mut fatal_error = None;
            let mut offset = 0usize;
            let mut step = 1usize;
            while offset < data.len() {
                let end = (offset + step).min(data.len());
                let Some(chunk) = data.get(offset..end) else {
                    break;
                };
                drive_frame_decoder_chunk(&mut decoder, chunk, &mut scratch, &mut fatal_error);
                offset = end;
                step = (step % 7) + 1;
            }
            finish_frame_decoder_and_check(&mut decoder, &mut scratch, fatal_error);
        }

        let mut unstructured = Unstructured::new(data);
        if let Ok(bucket) = unstructured.arbitrary::<u8>() {
            let delta = usize::from(unstructured.arbitrary::<u16>().unwrap_or(0));
            let empty_limit = usize::from(unstructured.arbitrary::<u8>().unwrap_or(0)) % 16;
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
                        framing::FrameDecoder::try_with_capacity(requested).err(),
                        Some(expected)
                    );
                    bounded_cap
                }
            };
            let Ok(decoder) = framing::FrameDecoder::try_with_capacity(cap_hint) else {
                return;
            };
            assert_eq!(decoder.max_buf(), cap_hint.max(framing::MAX_FRAME_LEN));
            let mut structured = decoder.with_max_consecutive_empty_frames(empty_limit);
            scratch.reset();
            let mut fatal_error = None;
            while !unstructured.is_empty()
                && let Ok(chunk_len) = unstructured.int_in_range(0..=unstructured.len())
                && let Ok(chunk) = unstructured.bytes(chunk_len)
            {
                drive_frame_decoder_chunk(&mut structured, chunk, &mut scratch, &mut fatal_error);
            }
            finish_frame_decoder_and_check(&mut structured, &mut scratch, fatal_error);
        }
    });
}
