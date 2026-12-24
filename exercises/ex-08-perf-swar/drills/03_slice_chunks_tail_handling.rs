//! تدريب 03 — معالجة ذيل الشرائح غير المحاذية (`E0308`) وتقنيع البايتات الصالحة.
//!
//! المهمة: `u64::from_le_bytes` تشترط مصفوفة ثابتة `[u8; 8]` لا شريحة ديناميكية `&[u8]`.
//! أصلح `count_zero_bytes_tail` لنسخ الذيل إلى مخزن ثابت على المكدّس وتقنيع النتيجة
//! بطول الذيل الفعلي حتى لا تُحتسب أصفار الحشو كبايتات صفرية من المدخل.

#![crate_type = "lib"]

pub fn count_zero_bytes_tail(rem: &[u8]) -> u32 {
    assert!(rem.len() < 8);
    let word = u64::from_le_bytes(rem);
    let mut matches = 0u8;
    for i in 0..8 {
        if ((word >> (i * 8)) & 0xFF) == 0 {
            matches |= 1u8 << i;
        }
    }
    matches.count_ones()
}
