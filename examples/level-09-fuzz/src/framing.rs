//! أهداف الاختبار العشوائي للتأطير الثنائي (`framing`) ورسائل البروتوكول المهيكَلة.

mod decoder;
mod reader;

use arbitrary::{Arbitrary, Unstructured};
use level_09_crypto_pqc::framing::{self, MAX_PAYLOAD};

pub use self::decoder::fuzz_frame_decoder;
pub use self::reader::{FragmentedInterruptedReader, fuzz_read_bounded_frame};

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
/// بحيث تستعير الحمولة صفري النسخ (`&'a [u8]`) من شريحة الاختبار العشوائي (`Fuzzer`) مباشرة وتفرض سقف `MAX_PAYLOAD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedFrameSpec<'a> {
    pub flags: u8,
    pub payload: &'a [u8],
}

impl<'a> Arbitrary<'a> for BoundedFrameSpec<'a> {
    fn arbitrary(unstructured: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let flags = unstructured.arbitrary::<u8>()? & framing::ALLOWED_FLAGS_MASK;
        let max_len = unstructured.len().min(usize::from(MAX_PAYLOAD));
        let len = unstructured.int_in_range(0..=max_len)?;
        let payload = unstructured.bytes(len)?;
        Ok(Self { flags, payload })
    }
}

/// هدف اختبار عشوائي يستخدم التنفيذ اليدوي لـ `Arbitrary<'a>` للتحقق من ثبات جولة الترميز والتحليل
/// (`encode_frame` -> `parse_frame`) ورفض بتّات الأعلام المحجوزة دون أي تخصيصات غير محدودة أو `panic!`.
pub fn fuzz_bounded_frame_spec(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    if let Ok(spec) = BoundedFrameSpec::arbitrary(&mut unstructured) {
        assert_eq!(spec.flags & !framing::ALLOWED_FLAGS_MASK, 0);
        assert!(spec.payload.len() <= usize::from(MAX_PAYLOAD));
        let wire = crate::assert_ok(
            framing::encode_frame(framing::PROTOCOL_VERSION, spec.flags, spec.payload),
            "BoundedFrameSpec always obeys PROTOCOL_VERSION, flags mask, and MAX_PAYLOAD",
        );
        let (decoded, tail) =
            crate::assert_ok(framing::parse_frame(&wire), "encoded frame must roundtrip");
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
            assert_eq!(Some(&tag), data.first());
            let Some(&len_byte) = data.get(1) else {
                return;
            };
            let len = usize::from(len_byte);
            assert_eq!(value.len(), len);
            assert_eq!(Some(value), data.get(2..2 + len));
            assert_eq!(Some(tail), data.get(2 + len..));
            assert_eq!(2 + value.len() + tail.len(), data.len());
        }
        None => {
            assert!(
                data.len() < 2
                    || data
                        .get(1)
                        .is_some_and(|&byte| data.len() - 2 < usize::from(byte))
            );
        }
    }
    if let Ok((val, rest)) = framing::decode_quic_varint(data) {
        assert!(val <= framing::QUIC_VARINT_MAX);
        let consumed = data.len() - rest.len();
        let reencoded = crate::assert_ok(
            framing::encode_quic_varint(val),
            "decoded QUIC varint must re-encode canonically",
        );
        assert!(reencoded.len() <= consumed);
        assert_eq!(
            framing::decode_quic_varint(reencoded.as_slice()),
            Ok((val, &[][..]))
        );
    }
    if let Ok((frame_type, rest)) = framing::decode_quic_frame_type(data) {
        assert!(frame_type <= framing::QUIC_VARINT_MAX);
        let consumed = data.len() - rest.len();
        let reencoded = crate::assert_ok(
            framing::encode_quic_varint(frame_type),
            "decoded QUIC frame type must re-encode canonically",
        );
        assert_eq!(Some(reencoded.as_slice()), data.get(..consumed));
    }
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
