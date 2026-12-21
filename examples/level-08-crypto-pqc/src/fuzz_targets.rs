//! الدرس 8.4: أهداف الاختبار العشوائي الخام (`&[u8]`) والواعي بالبنية (`#[derive(Arbitrary)]`)
//! مع اختبارات تراجع حتمية (Corpus Regression Tests) تعمل تحت `cargo test` على Rust المستقر
//! دون الحاجة إلى `libfuzzer-sys` أو Nightly.

use crate::binary_vm;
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

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لمحلّلات الصيغ الثنائية (`ELF64` و `PE`).
pub fn fuzz_parse_binary(data: &[u8]) {
    if let Ok(hdr) = binary_vm::parse_elf64_header(data) {
        assert!(data.len() >= binary_vm::ELF64_HEADER_LEN);
        assert_eq!(data.get(0..4), Some(b"\x7fELF".as_slice()));
        let _ = hdr.section_table(data);
    }
    if let Ok(pe_off) = binary_vm::parse_pe_signature(data) {
        let pe_end = pe_off.checked_add(4).expect("validated PE offset");
        assert_eq!(data.get(pe_off..pe_end), Some(b"PE\0\0".as_slice()));
    }
}

/// دالة هدف Fuzzing على بايتات خام `&[u8]` لآلة البايت كود بميزانية وقود محدودة.
pub fn fuzz_run_vm(data: &[u8]) {
    const FUZZ_VM_FUEL: u32 = 256;
    let _ = binary_vm::run_vm(data, FUZZ_VM_FUEL);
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

    /// عينات حدودية لمحلّلات ELF64/PE وآلة البايت كود (تشمل الحلقات اللانهائية والفيضان).
    const BINARY_AND_VM_CORPUS: &[&[u8]] = &[
        &[],
        b"\x7fELF",
        b"MZ\x00\x00",
        &[binary_vm::OP_HALT],
        &[binary_vm::OP_JMP, 0], // حلقة لا نهائية يوقفها سقف الوقود
        &[
            binary_vm::OP_PUSH_U8,
            10,
            binary_vm::OP_PUSH_U8,
            32,
            binary_vm::OP_ADD,
            binary_vm::OP_HALT,
        ],
        &[
            binary_vm::OP_PUSH_I64,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0x7F,
            binary_vm::OP_PUSH_U8,
            1,
            binary_vm::OP_ADD,
            binary_vm::OP_HALT,
        ],
        &[binary_vm::OP_PUSH_U8], // معامل مقطوع
    ];

    #[test]
    fn raw_corpus_regression_never_panics() {
        for sample in RAW_REGRESSION_CORPUS {
            fuzz_parse_raw(sample);
        }
        for sample in BINARY_AND_VM_CORPUS {
            fuzz_parse_binary(sample);
            fuzz_run_vm(sample);
        }
    }

    #[test]
    fn structured_arbitrary_corpus_regression_is_deterministic_and_panic_free() {
        // توليد حتمي لـ 256 عينة بايتات (xorshift64 ثابت البذرة) لتشغيلها في cargo test العادي
        let mut seed: u64 = 0x5EED_CAFE_1234_5678;
        let mut buf = [0u8; 128];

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
            fuzz_parse_binary(&buf[..len]);
            fuzz_run_vm(&buf[..len]);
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
