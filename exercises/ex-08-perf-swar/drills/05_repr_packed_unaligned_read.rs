//! تدريب 05 — قراءة حقل غير محاذٍ داخل `#[repr(C, packed)]` (`E0793`).
//!
//! المهمة: أخذ مرجع Rust عادي لحقل داخل هيكل `#[repr(C, packed)]` مرفوض بـ `E0793`
//! لأن مراجع Rust تشترط محاذاة كاملة. أصلح `read_payload_len` بقراءة الحقل غير المحاذى
//! عبر مؤشر خام دون تكوين مرجع عادي، مع توثيق `// SAFETY:`.

#![crate_type = "lib"]

use wire::PackedPayloadLen;

pub mod wire {
    /// مغلّف شفاف غير قابل للنسخ (`!Copy`) لمنع التحايل على `E0793` بالنسخ الضمني للحقل.
    #[repr(transparent)]
    pub struct PackedPayloadLen(u32);

    impl PackedPayloadLen {
        pub const fn new(len: u32) -> Self {
            Self(len)
        }

        pub const fn get(self) -> u32 {
            self.0
        }
    }
}

#[repr(C, packed)]
pub struct WireFrameHeader {
    pub version: u8,
    pub payload_len: PackedPayloadLen,
}

pub fn read_payload_len(hdr: &WireFrameHeader) -> u32 {
    let len_ref: &PackedPayloadLen = &hdr.payload_len;
    let _ = len_ref;
    0
}
