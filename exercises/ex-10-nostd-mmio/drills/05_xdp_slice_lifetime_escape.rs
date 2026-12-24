//! تدريب 05 — ربط عمر شريحة حزمة `XDP` الصفرية النسخ ومنع هروب المكدس (`E0515`).
//!
//! المهمة: في تحليل الحزم الصفري النسخ يجب استعارة شريحة الطبقة الثالثة مباشرةً من `pkt`
//! بدل نسخها إلى مصفوفة محلية ومحاولة إرجاع مرجع إليها.
//! أصلح `pub fn extract_l3_header` لتعيد شريحة مستعارة مباشرةً من `pkt` (بطول 20 بايت بدءًا من الإزاحة 14)
//! دون تخصيص `Heap` ودون `unsafe` ودون هروب مرجع إلى مكدس محلي.

const ETH_HLEN: usize = 14;
const IPV4_MIN_HLEN: usize = 20;

pub fn extract_l3_header(pkt: &[u8]) -> Option<&'static [u8]> {
    let mut local_copy = [0u8; IPV4_MIN_HLEN];
    let slice = pkt.get(ETH_HLEN..ETH_HLEN + IPV4_MIN_HLEN)?;
    local_copy.copy_from_slice(slice);
    Some(&local_copy)
}
