//! تدريب 05 — قراءة حقل غير محاذٍ داخل `#[repr(C, packed)]` (`E0793`).
//!
//! المهمة: أخذ مرجع Rust عادي `&hdr.payload_len` من هيكل `#[repr(C, packed)]`
//! مرفوض بـ `E0793` لأن مراجع Rust تشترط محاذاة كاملة. أصلح `read_payload_len`
//! باستخراج مؤشر خام (`&raw const`) واستخدام `std::ptr::read_unaligned` مع `// SAFETY:`.

use std::mem::size_of;

#[repr(C, packed)]
struct WireFrameHeader {
    version: u8,
    payload_len: u32,
}

fn read_payload_len(hdr: &WireFrameHeader) -> u32 {
    let len_ref: &u32 = &hdr.payload_len;
    *len_ref
}

fn main() {
    let hdr = WireFrameHeader {
        version: 2,
        payload_len: 4096,
    };
    assert_eq!(size_of::<WireFrameHeader>(), 5);
    assert_eq!(hdr.version, 2);
    assert_eq!(read_payload_len(&hdr), 4096);
}
