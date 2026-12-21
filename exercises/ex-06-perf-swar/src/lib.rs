//! # مختبر المستوى 6: تخطيط الذاكرة، المسار الصفري التخصيص، وماسح `SWAR`
//!
//! الهدف: إتقان أربع لبنات أداء عالية في Rust الآمنة دون تبعيات خارجية:
//! 1. **التمرين 1 (درس 6.1):** تقليص حشو `#[repr(C)]` في `CompactRecord` (24B → 16B) وعزل سطر الكاش في `CachePaddedSlot` (`#[repr(align(64))]`).
//! 2. **التمرين 2 (درس 6.3):** إعادة استخدام `String` دون إعادة تخصيص (`append_csv_reuse`) والاستعارة الصفرية عبر `Cow` (`sanitize_tabs`).
//! 3. **التمرين 3 (درس 6.5):** بدائيات `SWAR` المحمولة `eq_mask_u64` و `prefix_xor`.
//! 4. **التمرين 4 (درس 6.5):** عدّ الفواصل الهيكلية `count_structural_commas` مع ترحيل حالة الاقتباس وقناع الذيل `valid`.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-06-perf-swar
//! ```

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::sync::atomic::AtomicU64;

// ============================================================================
// التمرين 1 (درس 6.1): تخطيط الذاكرة ومحاذاة سطر الكاش
// ============================================================================

/// سجلّ ذو تخطيط C ثابت (`#[repr(C)]`) يحتوي حشوًا مهدرًا عمدًا (24 بايت).
///
/// المطلوب: أعد ترتيب الحقول من الأكبر محاذاة إلى الأصغر مع الإبقاء على `#[repr(C)]`
/// حتى ينخفض `size_of::<CompactRecord>()` من `24` بايت إلى `16` بايت دون تغيير أسماء الحقول.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct CompactRecord {
    // ثابت مكسور عمدًا: 1 + (7 pad) + 8 + 1 + (7 pad) = 24 بايت.
    pub tag: u8,
    pub timestamp: u64,
    pub flags: u8,
}

/// عدّاد ذرّي معزول على سطر كاش مستقل (64 بايت) لمنع التشارك الزائف (`False Sharing`).
///
/// المطلوب: أضف سمة المحاذاة `#[repr(align(64))]` حتى يصبح كلٌّ من
/// `align_of::<CachePaddedSlot>()` و `size_of::<CachePaddedSlot>()` مساويًا لـ `64` بايت.
#[derive(Debug)]
// ثابت مكسور عمدًا: المحاذاة الحالية 8 بايت فقط؛ أضف #[repr(align(64))].
pub struct CachePaddedSlot {
    pub counter: AtomicU64,
}

impl CachePaddedSlot {
    pub fn new(initial: u64) -> Self {
        Self {
            counter: AtomicU64::new(initial),
        }
    }
}

// ============================================================================
// التمرين 2 (درس 6.3): التحسين الصفري التخصيص وإعادة استخدام المخازن
// ============================================================================

/// اكتب عناصر `items` مفصولة بفاصلة `,` داخل `buf` بعد تفريغه بـ `buf.clear()` دون تحرير سعته.
///
/// - إذا كانت `items` فارغة، يصبح `buf` فارغًا مع بقاء `capacity()` كما هي.
/// - تلميح: استخدم `std::fmt::Write` (`write!(buf, "{n}")`) بدل `format!`.
#[allow(unused_variables, clippy::ptr_arg)]
pub fn append_csv_reuse(buf: &mut String, items: &[u32]) {
    todo!("فرّغ buf بـ clear() ثم اكتب العناصر مفصولة بفاصلة عبر std::fmt::Write دون تخصيص جديد")
}

/// استبدل محرف الجدولة `'\t'` بمسافة `' '` دون تخصيص Heap عندما يكون النص نظيفًا.
///
/// - إذا لم يحتوِ `input` على `'\t'`: أعد `Cow::Borrowed(input)` (صفر تخصيص).
/// - إذا احتوى على `'\t'`: أعد `Cow::Owned(input.replace('\t', " "))`.
#[allow(unused_variables)]
pub fn sanitize_tabs(input: &str) -> Cow<'_, str> {
    todo!("أعد Cow::Borrowed للنص النظيف و Cow::Owned عند وجود '\\t'")
}

// ============================================================================
// التمرين 3 (درس 6.5): بدائيات SWAR المحمولة للأقنعة البتّية
// ============================================================================

/// قناع 8-بت يضيء البت `i` (`1`) إذا ساوى البايت `i` في `word` (بترتيب Little-Endian) القيمة `target`.
///
/// تلميح (`SWAR` محمول بلا استلاف بين البايتات، يعمل على `x86_64` و `ARM64`):
/// - `LO = 0x0101_0101_0101_0101u64`, `MASK_7F = 0x7F7F_7F7F_7F7F_7F7Fu64`
/// - `MOVEMASK = 0x0002_0408_1020_4081u64`
/// - احسب `x = word ^ (LO * u64::from(target))` ثم
///   `z = !(((x & MASK_7F) + MASK_7F) | x | MASK_7F)`
///   ثم `(z.wrapping_mul(MOVEMASK) >> 56) as u8`.
#[allow(unused_variables)]
pub fn eq_mask_u64(word: u64, target: u8) -> u8 {
    todo!("نفّذ اختبار التطابق البايتي بلا استلاف (SWAR) مع movemask")
}

/// حساب قناع «داخل الاقتباس» بلا تفرّع عبر XOR التراكمي (`prefix_xor`).
///
/// كل بت `1` في `mask` يقلب حالة جميع البتات الأعلى منه داخل الكتلة:
/// `m ^= m << 1; m ^= m << 2; m ^= m << 4;`
#[allow(unused_variables)]
pub fn prefix_xor(mask: u8) -> u8 {
    todo!("نفّذ prefix_xor بثلاث إزاحات XOR (1 و 2 و 4)")
}

// ============================================================================
// التمرين 4 (درس 6.5): ماسح فواصل هيكلي بكتل 8 بايت وترحيل الحالة وتقنيع الذيل
// ============================================================================

/// عدّ الفواصل الهيكلية `,` الواقعة **خارج** علامات الاقتباس البسيطة `"..."` (دون تهريب `\`).
///
/// المطلوب:
/// 1. قسّم `input` إلى كتل 8 بايت (`chunks(8)` أو `as_chunks::<8>()`).
/// 2. للذيل الأقصر من 8 بايت: انسخه إلى `[0u8; 8]` واستخدم القناع `valid = (1u8 << len) - 1`.
/// 3. احسب قناع الاقتباس `quotes = eq_mask_u64(word, b'"') & valid`
///    ثم `in_str_mask = prefix_xor(quotes) ^ in_str`.
/// 4. رحّل حالة الاقتباس للكتلة التالية بلا تفرّع: `in_str = ((in_str_mask as i8) >> 7) as u8`.
/// 5. اجمع `(eq_mask_u64(word, b',') & valid & !in_str_mask).count_ones() as usize`.
#[allow(unused_variables)]
pub fn count_structural_commas(input: &[u8]) -> usize {
    todo!("ادمج eq_mask_u64 و prefix_xor وترحيل in_str وتقنيع الذيل valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};
    use std::sync::atomic::Ordering;

    #[test]
    fn compact_record_reordered_to_16_bytes() {
        let rec = CompactRecord {
            tag: 7,
            timestamp: 0x0102_0304_0506_0708,
            flags: 0xAA,
        };
        assert_eq!(rec.tag, 7);
        assert_eq!(rec.timestamp, 0x0102_0304_0506_0708);
        assert_eq!(rec.flags, 0xAA);
        assert_eq!(size_of::<CompactRecord>(), 16);
        assert_eq!(align_of::<CompactRecord>(), 8);
    }

    #[test]
    fn cache_padded_slot_aligned_to_cache_line() {
        let slot = CachePaddedSlot::new(42);
        assert_eq!(slot.counter.load(Ordering::Relaxed), 42);
        assert_eq!(align_of::<CachePaddedSlot>(), 64);
        assert_eq!(size_of::<CachePaddedSlot>(), 64);
    }

    #[test]
    fn append_csv_reuse_preserves_capacity_without_realloc() {
        let mut buf = String::with_capacity(64);
        let initial_cap = buf.capacity();
        let initial_ptr = buf.as_ptr();

        append_csv_reuse(&mut buf, &[10, 20, 30]);
        assert_eq!(buf, "10,20,30");

        append_csv_reuse(&mut buf, &[1, 2, 3, 4]);
        assert_eq!(buf, "1,2,3,4");

        append_csv_reuse(&mut buf, &[]);
        assert_eq!(buf, "");

        assert_eq!(buf.capacity(), initial_cap);
        assert_eq!(buf.as_ptr(), initial_ptr);
    }

    #[test]
    fn sanitize_tabs_borrows_clean_and_owns_dirty() {
        let clean = "rust-2024-zero-alloc";
        let res_clean = sanitize_tabs(clean);
        assert!(matches!(res_clean, Cow::Borrowed(_)));
        assert_eq!(res_clean.as_ref(), clean);
        assert_eq!(res_clean.as_ptr(), clean.as_ptr());

        let dirty = "col1\tcol2\tcol3";
        let res_dirty = sanitize_tabs(dirty);
        assert!(matches!(res_dirty, Cow::Owned(_)));
        assert_eq!(res_dirty.as_ref(), "col1 col2 col3");
    }

    #[test]
    fn eq_mask_u64_matches_all_256_patterns_and_edge_targets() {
        for expected in 0u8..=255 {
            let mut bytes = [b'x'; 8];
            for (i, slot) in bytes.iter_mut().enumerate() {
                if (expected & (1 << i)) != 0 {
                    *slot = b',';
                }
            }
            let word = u64::from_le_bytes(bytes);
            assert_eq!(eq_mask_u64(word, b','), expected);
        }

        // التحقق من قيمتي الحد 0x00 و 0xFF
        let zero_word = u64::from_le_bytes([0, 1, 0, 255, 0, 0, 2, 0]);
        assert_eq!(eq_mask_u64(zero_word, 0x00), 0b1011_0101);
        assert_eq!(eq_mask_u64(zero_word, 0xFF), 0b0000_1000);
    }

    #[test]
    fn prefix_xor_matches_scalar_reference_for_all_u8() {
        for mask in 0u8..=255 {
            let mut expected = 0u8;
            let mut parity = 0u8;
            for bit in 0..8 {
                parity ^= (mask >> bit) & 1;
                expected |= parity << bit;
            }
            assert_eq!(prefix_xor(mask), expected, "mismatch for mask={mask:#010b}");
        }
    }

    #[test]
    fn count_structural_commas_handles_quotes_chunks_and_unaligned_tails() {
        // مدخل فارغ وذيول أقصر من 8 بايت
        assert_eq!(count_structural_commas(b""), 0);
        assert_eq!(count_structural_commas(b","), 1);
        assert_eq!(count_structural_commas(b"a,b,c"), 2);
        assert_eq!(count_structural_commas(b"\"a,b\",c"), 1);

        // كتلة 8 بايت بالضبط
        assert_eq!(count_structural_commas(b"a,\"b,c\","), 2);

        // اقتباس يعبر حدّ كتلة 8 بايت (ترحيل حالة in_str عبر الكتل)
        let cross_chunk = b"123456\"a,b,c,d\"7,8,9";
        assert_eq!(count_structural_commas(cross_chunk), 2);

        // كتل متعددة مع عدة أزواج اقتباس وذيل غير محاذٍ
        let multi = br#"k1,"v1,v2",k2,"long,value,across,eight,bytes",k3,k4"#;
        assert_eq!(count_structural_commas(multi), 5);

        // اقتباس غير مغلق يمتد إلى الذيل (< 8 بايت)
        let unterminated = b"a,b,\"c,d,e,f,g";
        assert_eq!(count_structural_commas(unterminated), 2);
    }
}
