//! الدرس 8.4: أهداف الاختبار العشوائي الخام (`&[u8]`) والواعي بالبنية (`#[derive(Arbitrary)]`)
//! مع اختبارات تراجع حتمية (Corpus Regression Tests) تعمل تحت `cargo test` على Rust المستقر
//! دون الحاجة إلى `libfuzzer-sys` أو Nightly.

use crate::framing::{self, MAX_PAYLOAD};
use arbitrary::{Arbitrary, Unstructured};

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
        // خاصية ثابتة: أي إطار ناجح يجب أن يحترم سقف الحمولة والإصدار دائمًا
        assert_eq!(frame.version, framing::PROTOCOL_VERSION);
        assert!(frame.payload.len() <= usize::from(MAX_PAYLOAD));
    }
    let _ = framing::parse_tlv(data);
}

/// دالة هدف Fuzzing واعية بالبنية باستخدام `arbitrary::Unstructured`.
pub fn fuzz_protocol_msg(data: &[u8]) {
    let mut unstructured = Unstructured::new(data);
    if let Ok(msg) = ProtocolMsg::arbitrary(&mut unstructured) {
        let _ = handle_protocol_msg(&msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// عينات عطل حدودية (تحاكي ملفات `fuzz/artifacts/crash-*`) تُحفظ كاختبار تراجع دائم.
    const RAW_REGRESSION_CORPUS: &[&[u8]] = &[
        &[],
        &[0x01],
        &[0x01, 0x00, 0x00],
        &[0x01, 0x00, 0x00, 0x05, 0xAA, 0xBB], // حمولة مقطوعة
        &[0x01, 0x00, 0x04, 0x01, 0xFF],       // طول 1025 > MAX_PAYLOAD
        &[0xFF, 0xFF, 0xFF, 0xFF],             // إصدار غير مدعوم + طول أقصى
        &[0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!'],
        &[0x0A, 0x02, 0xCA, 0xFE],
    ];

    #[test]
    fn raw_corpus_regression_never_panics() {
        for sample in RAW_REGRESSION_CORPUS {
            fuzz_parse_raw(sample);
        }
    }

    #[test]
    fn structured_arbitrary_corpus_regression_is_deterministic_and_panic_free() {
        // توليد حتمي لـ 256 عينة بايتات (xorshift64 ثابت البذرة) لتشغيلها في cargo test العادي
        let mut seed: u64 = 0x5EED_CAFE_1234_5678;
        let mut buf = [0u8; 64];

        for case in 0..256usize {
            let len = case % buf.len();
            for byte in &mut buf[..len] {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = (seed & 0xFF) as u8;
            }
            fuzz_parse_raw(&buf[..len]);
            fuzz_protocol_msg(&buf[..len]);
        }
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
}
