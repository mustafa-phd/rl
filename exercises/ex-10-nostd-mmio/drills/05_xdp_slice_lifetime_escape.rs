//! تدريب 05 — ربط عمر شريحة حزمة `XDP` الصفرية النسخ ومنع هروب المكدس (`E0515`).
//!
//! المهمة: في تحليل الحزم الصفري النسخ يجب استعارة شريحة الطبقة الثالثة مباشرةً من `pkt`
//! بدل نسخها إلى مصفوفة محلية ومحاولة إرجاع مرجع إليها.
//! أصلح `extract_l3_header` لتعيد شريحة مستعارة مباشرةً من `pkt` (بطول 20 بايت بدءًا من الإزاحة 14)
//! دون تخصيص `Heap` ودون هروب مرجع إلى مكدس محلي.

const ETH_HLEN: usize = 14;
const IPV4_MIN_HLEN: usize = 20;

// خطأ مقصود (E0515): محاولة إرجاع مرجع إلى مصفوفة محلية على المكدس بدل الاستعارة من `pkt`!
fn extract_l3_header(pkt: &[u8]) -> Option<&'static [u8]> {
    let mut local_copy = [0u8; IPV4_MIN_HLEN];
    let slice = pkt.get(ETH_HLEN..ETH_HLEN + IPV4_MIN_HLEN)?;
    local_copy.copy_from_slice(slice);
    Some(&local_copy)
}

fn main() {
    let mut frame = [0u8; ETH_HLEN + IPV4_MIN_HLEN];
    frame[ETH_HLEN] = 0x45;
    frame[ETH_HLEN + 9] = 6;

    let l3 = extract_l3_header(&frame).expect("valid IPv4 frame");
    assert_eq!(l3.len(), IPV4_MIN_HLEN);
    assert_eq!(l3[0], 0x45);
    assert_eq!(l3[9], 6);
    assert_eq!(l3.as_ptr(), frame[ETH_HLEN..].as_ptr());
    assert_eq!(extract_l3_header(&frame[..20]), None);
}
