//! تدريب 05 — قراءة حقل غير محاذٍ داخل `#[repr(C, packed)]` (`E0793`).
//!
//! المهمة: أخذ مرجع Rust عادي `&hdr.payload_len` من هيكل `#[repr(C, packed)]`
//! مرفوض بـ `E0793` لأن مراجع Rust تشترط محاذاة كاملة. أصلح `read_payload_len`
//! باستخراج مؤشر خام (`&raw const`) واستخدام `std::ptr::read_unaligned` مع `// SAFETY:`.

use std::mem::size_of;
use wire::PackedPayloadLen;

mod wire {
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
struct WireFrameHeader {
    version: u8,
    payload_len: PackedPayloadLen,
}

fn read_payload_len(hdr: &WireFrameHeader) -> u32 {
    let len_ref: &PackedPayloadLen = &hdr.payload_len;
    let _ = len_ref;
    0
}

fn main() {
    let hdr = WireFrameHeader {
        version: 2,
        payload_len: PackedPayloadLen::new(4096),
    };
    assert_eq!(size_of::<WireFrameHeader>(), 5);
    assert_eq!(hdr.version, 2);
    assert_eq!(read_payload_len(&hdr), 4096);
}
