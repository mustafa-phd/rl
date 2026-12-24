//! تدريب 03 — مدد الصلاحية في محلّل `TLV` صفري النسخ (`Zero-Copy Slice Lifetime` — `E0515`).
//!
//! المهمة: يجب أن تستعير الشريحة المُرجَعة `TlvSlice<'a>` مباشرةً من مخزن المستدعي دون
//! إنشاء `Vec` محلي يُحرَّر بنهاية الدالة.
//! أصلح `extract_first_tlv` لتربط مدة صلاحية المخرج بمدخل المستدعي بصفر نسخ وبلا `Vec`.

#![crate_type = "lib"]

#[derive(Debug, PartialEq, Eq)]
pub struct TlvSlice<'a> {
    pub tag: u8,
    pub value: &'a [u8],
}

pub fn parse_first_tlv<'a>(buf: &'a [u8]) -> Option<TlvSlice<'a>> {
    let (hdr, rest) = buf.split_at_checked(3)?;
    let tag = hdr[0];
    let len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
    let (value, _) = rest.split_at_checked(len)?;
    Some(TlvSlice { tag, value })
}

pub fn extract_first_tlv<'a>(raw: &[u8]) -> Option<TlvSlice<'a>> {
    let local_copy = raw.to_vec();
    parse_first_tlv(&local_copy)
}
