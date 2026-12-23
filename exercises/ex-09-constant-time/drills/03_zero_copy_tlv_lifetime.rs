//! تدريب 03 — مدد الصلاحية في محلّل `TLV` صفري النسخ (`Zero-Copy Slice Lifetime` — `E0515`).
//!
//! المهمة: يجب أن تستعير الشريحة المُرجَعة `TlvSlice<'a>` مباشرةً من مخزن المستدعي دون
//! إنشاء `Vec` محلي يُحرَّر بنهاية الدالة.
//! أصلح `extract_first_tlv` لتربط مدة صلاحية المخرج بمدخل المستدعي بصفر نسخ وبلا `Vec`.

#[derive(Debug, PartialEq, Eq)]
struct TlvSlice<'a> {
    tag: u8,
    value: &'a [u8],
}

fn parse_first_tlv<'a>(buf: &'a [u8]) -> Option<TlvSlice<'a>> {
    let (hdr, rest) = buf.split_at_checked(3)?;
    let tag = hdr[0];
    let len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
    let (value, _) = rest.split_at_checked(len)?;
    Some(TlvSlice { tag, value })
}

fn extract_first_tlv<'a>(raw: &[u8]) -> Option<TlvSlice<'a>> {
    let local_copy = raw.to_vec();
    // خطأ مقصود (E0515): لا يمكن إرجاع شريحة تستعير من `local_copy` المحلي الذي يُحرَّر هنا!
    parse_first_tlv(&local_copy)
}

fn main() {
    let packet = [0x0A, 0x00, 0x03, b't', b'l', b'v', 0xFF];
    let record = extract_first_tlv(&packet).expect("valid TLV record");
    assert_eq!(
        record,
        TlvSlice {
            tag: 0x0A,
            value: b"tlv",
        }
    );
}
