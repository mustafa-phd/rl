//! تدريب 03 — معالجة ذيل الشرائح غير المحاذية (`E0308`) وتقنيع البايتات الصالحة.
//!
//! المهمة: `u64::from_le_bytes` تشترط مصفوفة ثابتة `[u8; 8]` لا شريحة ديناميكية `&[u8]`.
//! أصلح `count_zero_bytes_tail` لنسخ الذيل إلى مخزن ثابت على المكدّس وتقنيع النتيجة
//! بطول الذيل الفعلي حتى لا تُحتسب أصفار الحشو كبايتات صفرية من المدخل.

fn count_zero_bytes_tail(rem: &[u8]) -> u32 {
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

fn main() {
    assert_eq!(count_zero_bytes_tail(&[]), 0);
    assert_eq!(count_zero_bytes_tail(b"abc"), 0);
    assert_eq!(count_zero_bytes_tail(&[0, b'x', 0]), 2);
    assert_eq!(count_zero_bytes_tail(&[1, 2, 3, 4, 5, 6, 0]), 1);
}
