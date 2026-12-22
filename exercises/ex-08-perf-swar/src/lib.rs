//! # مختبر المستوى 8: تخطيط الذاكرة، القياس الدقيق، المسار الصفري التخصيص، Auto-Vectorization، وماسح `SWAR`
//!
//! الهدف: إتقان سبع لبنات أداء عالية تغطي دروس المستوى 8 الخمسة في Rust الآمنة دون تبعيات خارجية:
//! 1. **التمرين 1 (درس 8.1):** تقليص حشو `#[repr(C)]` في `CompactRecord` (24B → 16B) وعزل سطر الكاش في `CachePaddedSlot` (`#[repr(align(128))]`).
//! 2. **التمرين 2 (درس 8.2):** قياس متوسط زمن التنفيذ بالنانو ثانية عبر `std::time::Instant` وحاجز `std::hint::black_box` (`measure_ns_per_iter`).
//! 3. **التمرين 3 (درس 8.3):** إعادة استخدام `String` دون إعادة تخصيص (`append_csv_reuse`) والاستعارة الصفرية عبر `Cow` (`sanitize_tabs`).
//! 4. **التمرين 4 (درس 8.4):** الضرب النقطي الصديق للتحويل التلقائي `dot_product_auto_simd` عبر `as_chunks::<8>()` و 8 مجمّعات.
//! 5. **التمرين 5 (درس 8.5):** بدائيات `SWAR` المحمولة `eq_mask_u64` و `prefix_xor`.
//! 6. **التمرين 6 (درس 8.5):** عدّ الفواصل الهيكلية `count_structural_commas` مع ترحيل حالة الاقتباس وقناع الذيل `valid`.
//! 7. **التمرين 7 (اختياري/تكميلي — درس 8.5):** قناع التهريب بلا تفرّع عبر حدود 64 بايت (`compute_escaped_mask_u64`).
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-08-perf-swar
//! ```

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::sync::atomic::AtomicU64;

// ============================================================================
// التمرين 1 (درس 8.1): تخطيط الذاكرة ومحاذاة سطر الكاش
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

/// عدّاد ذرّي معزول بمحاذاة 128 بايت لمنع التشارك الزائف (`False Sharing`) مع مُجلِب الكاش المكاني (Spatial Prefetcher) على `x86_64` ومعالجات Apple Silicon.
///
/// المطلوب: أضف سمة المحاذاة `#[repr(align(128))]` حتى يصبح كلٌّ من
/// `align_of::<CachePaddedSlot>()` و `size_of::<CachePaddedSlot>()` مساويًا لـ `128` بايت.
#[derive(Debug)]
// ثابت مكسور عمدًا: المحاذاة الحالية 8 بايت فقط؛ أضف #[repr(align(128))].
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
// التمرين 2 (درس 8.2): القياس الدقيق ومنع حذف الكود الميت عبر black_box
// ============================================================================

/// قِس متوسط زمن تنفيذ الدالة `f` بالنانو ثانية عبر `iters` دورة باستخدام `std::time::Instant`
/// وحاجز التحسين `std::hint::black_box`.
///
/// المطلوب:
/// - إذا كان `iters == 0`: أعد `0` مباشرةً دون استدعاء `f` ودون قسمة على صفر.
/// - وإلا: ابدأ القياس بـ `std::time::Instant::now()`، ثم نفّذ `f()` عدد `iters` مرة مع تغليف
///   ناتج كل استدعاء بـ `std::hint::black_box(f())` لمنع LLVM من حذف الحساب (`DCE`) أو رفعه خارج الحلقة،
///   ثم أعد `start.elapsed().as_nanos() / u128::from(iters)`.
#[allow(unused_variables, unused_mut)]
pub fn measure_ns_per_iter<F, R>(iters: u32, mut f: F) -> u128
where
    F: FnMut() -> R,
{
    todo!("احرس iters == 0، وقِس الزمن بـ Instant::now() مع لفّ ناتج f() بـ std::hint::black_box")
}

// ============================================================================
// التمرين 3 (درس 8.3): التحسين الصفري التخصيص وإعادة استخدام المخازن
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
// التمرين 4 (درس 8.4): الضرب النقطي الصديق للتحويل التلقائي (Auto-Vectorization)
// ============================================================================

/// احسب الضرب النقطي لشريحتَين من `f32` بنمط صديق للتحويل التلقائي (`Auto-Vectorization`)
/// باستخدام `as_chunks::<8>()` و 8 مجمّعات مستقلة `[0.0f32; 8]`.
///
/// المطلوب:
/// - تعامل مع الشرائح الفارغة والأطوال غير المتساوية بأمان دون `panic!` عبر اقتطاع الطول إلى `n = a.len().min(b.len())`.
/// - قسّم `&a[..n]` و `&b[..n]` عبر `as_chunks::<8>()` واجمع حاصل ضرب كل كتلة في مصفوفة `acc = [0.0f32; 8]`.
/// - اجمع الذيل المتبقي (`a_rem.iter().zip(b_rem)`) وأضفه إلى `acc.into_iter().sum::<f32>()`.
#[allow(unused_variables)]
pub fn dot_product_auto_simd(a: &[f32], b: &[f32]) -> f32 {
    todo!("استخدم a.len().min(b.len()) و as_chunks::<8>() و 8 مجمّعات [0.0f32; 8] مع معالجة الذيل")
}

// ============================================================================
// التمرين 5 (درس 8.5): بدائيات SWAR المحمولة للأقنعة البتّية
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
// التمرين 6 (درس 8.5): ماسح فواصل هيكلي بكتل 8 بايت وترحيل الحالة وتقنيع الذيل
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

// ============================================================================
// التمرين 7 (اختياري/تكميلي — درس 8.5): قناع التهريب بلا تفرّع عبر حدود 64 بايت
// ============================================================================

/// احسب قناع البايتات المُهرَّبة بعد `\` بلا تفرّع على كتلة 64 بايت مع ترحيل الحالة عبر الحدود
/// (`simdjson` odd/even run algorithm — مطابق لدرس 8.5 و `scanner.rs`).
///
/// المطلوب:
/// - `bs_mask`: قناع بتّي لمواضع الشرطة المائلة `\` داخل كتلة 64 بايت.
/// - `prev_escaped`: يحمل `0` أو `1` من الكتلة السابقة (`1` يعني أن الكتلة السابقة انتهت بسلسلة `\`
///   فردية الطول، وبالتالي فالبت `0` من الكتلة الحالية مُهرَّب).
/// - حيّد البت 0 المرحَّل: `let bs = bs_mask & !prev;`، ثم اعزل بدايات السلاسل `starts = bs & !(bs << 1)`.
/// - افصل البدايات الزوجية (`EVEN_BITS = 0x5555_5555_5555_5555`) والفردية (`ODD_BITS = 0xAAAA_AAAA_AAAA_AAAA`)،
///   واستخدم `wrapping_add` / `overflowing_add` لإشعال سلاسل الحمل وتحديث `*prev_escaped = u64::from(odd_overflow)`.
/// - أعد `(((even_carries ^ bs) & ODD_BITS) | ((odd_carries ^ bs) & EVEN_BITS)) | prev`.
#[allow(unused_variables)]
pub fn compute_escaped_mask_u64(bs_mask: u64, prev_escaped: &mut u64) -> u64 {
    todo!(
        "نفّذ خوارزمية simdjson لسلاسل الشرطات المائلة الزوجية/الفردية عبر overflowing_add وترحيل prev_escaped"
    )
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
        assert_eq!(align_of::<CachePaddedSlot>(), 128);
        assert_eq!(size_of::<CachePaddedSlot>(), 128);
    }

    #[test]
    fn measure_ns_per_iter_guards_zero_and_executes_exact_iterations() {
        // حراسة iters == 0 تمنع القسمة على صفر ولا تستدعي الدالة
        let mut zero_calls = 0u32;
        let zero_ns = measure_ns_per_iter(0, || {
            zero_calls += 1;
            zero_calls
        });
        assert_eq!(zero_ns, 0);
        assert_eq!(zero_calls, 0);

        // تنفيذ دقيق لعدد الدورات المطلوب مع إرجاع قيمة قابلة للتغليف بـ black_box
        let mut calls = 0u32;
        let data: Vec<u64> = (1..=256).collect();
        let avg_ns = measure_ns_per_iter(50, || {
            calls += 1;
            data.iter().map(|&x| x.wrapping_mul(x)).sum::<u64>()
        });
        assert_eq!(calls, 50);
        assert!(avg_ns < 10_000_000_000);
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
    fn dot_product_auto_simd_handles_empty_chunks_tails_and_mismatched_lengths() {
        // ملاحظة: استخدام `assert_eq!` هنا آمن لأن مدخلات الاختبار قوى دقيقة للعدد `2` في معيار
        // IEEE-754 (تمثيل ثنائي بلا تقريب)، أما الكسور العشرية الاعتباطية فقد تختلف في آخر بت (ULP)
        // عند تغيّر ترتيب الجمع بين المسار القياسي والمجمّعات المتجهية.
        // شرائح فارغة
        assert_eq!(dot_product_auto_simd(&[], &[]), 0.0);
        assert_eq!(dot_product_auto_simd(&[], &[1.0, 2.0, 3.0]), 0.0);
        assert_eq!(dot_product_auto_simd(&[1.0, 2.0, 3.0], &[]), 0.0);

        // كتل 8 عناصر بالضبط ومضاعفاتها
        assert_eq!(dot_product_auto_simd(&[1.0; 8], &[2.0; 8]), 16.0);
        assert_eq!(dot_product_auto_simd(&[0.5; 16], &[4.0; 16]), 32.0);

        // ذيول غير من مضاعفات 8 وشرائح فرعية غير محاذية
        assert_eq!(
            dot_product_auto_simd(&[1.5, -2.0, 4.0], &[2.0, 3.0, -0.5]),
            -5.0
        );
        assert_eq!(dot_product_auto_simd(&[1.0; 19], &[3.0; 19]), 57.0);

        let a: Vec<f32> = (0..25).map(|i| ((i % 4) as f32) * 0.5).collect();
        let b: Vec<f32> = (0..25).map(|i| (((i + 1) % 4) as f32) * 2.0).collect();
        let expected_sub: f32 = a[1..18].iter().zip(&b[2..19]).map(|(x, y)| x * y).sum();
        assert_eq!(dot_product_auto_simd(&a[1..18], &b[2..19]), expected_sub);

        // أطوال غير متساوية: يقتطع حتى min(a.len(), b.len()) دون panic
        assert_eq!(
            dot_product_auto_simd(
                &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0],
                &[2.0; 9]
            ),
            90.0
        );
        assert_eq!(dot_product_auto_simd(&[2.0; 5], &[3.0; 12]), 30.0);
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

        // اختبار تراجع فخّ استلاف Mycroft: `','` (0x2C) متبوعة بـ `'-'` (0x2D == ',' ^ 1)
        // صيغة Mycroft تُضيء البت 3 كذبًا (0b0000_1100)، بينما الصيغة الخالية من الاستلاف تضيء البت 2 فقط
        let mycroft_trap = u64::from_le_bytes(*b"[1,-2]  ");
        assert_eq!(eq_mask_u64(mycroft_trap, b','), 0b0000_0100);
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

        // اختبار تراجع فخّ استلاف Mycroft: `"#` (`0x22`, `0x23`) في الكتلة 0 و `,-` (`0x2C`, `0x2D`) في الكتلة 1
        assert_eq!(count_structural_commas(br##"{"a":"#{,}"},-1,-2"##), 2);
    }

    #[test]
    fn compute_escaped_mask_u64_handles_escaped_quotes_runs_and_64_byte_carry() {
        // 1) اقتباس مُهرَّب `\"`: الشرطة عند البت 0 تُهرِّب الاقتباس عند البت 1
        let mut prev = 0u64;
        let bs_single = 1u64 << 0;
        let quote_after_single = 1u64 << 1;
        let esc_single = compute_escaped_mask_u64(bs_single, &mut prev);
        assert_eq!(esc_single, 1u64 << 1);
        assert_eq!(quote_after_single & !esc_single, 0);
        assert_eq!(prev, 0);

        // 2) شرطتان متتاليتان `\\"`: الأولى تُهرِّب الثانية (بت 5)، ولا تُهرِّب الاقتباس (بت 6)
        //    وثلاث شرطات `\\\"` عند 10..=12 تُهرِّب بت 11 وبت 13 (الاقتباس)
        let mut prev_runs = 0u64;
        let bs_runs = (0b11u64 << 4) | (0b111u64 << 10);
        let esc_runs = compute_escaped_mask_u64(bs_runs, &mut prev_runs);
        assert_eq!(esc_runs, (1u64 << 5) | (1u64 << 11) | (1u64 << 13));
        assert_eq!((1u64 << 6) & !esc_runs, 1u64 << 6); // الاقتباس بعد `\\` غير مُهرَّب
        assert_eq!((1u64 << 13) & !esc_runs, 0); // الاقتباس بعد `\\\` مُهرَّب
        assert_eq!(prev_runs, 0);

        // 3) عبور حد 64 بايت بسلسلة فردية: 3 شرطات `\\\` عند البتات 61..=63 ترحّل prev=1 للكتلة التالية
        let mut carry = 0u64;
        let esc_block0 = compute_escaped_mask_u64(0b111u64 << 61, &mut carry);
        assert_eq!(esc_block0, 1u64 << 62);
        assert_eq!(carry, 1);

        // الكتلة التالية تبدأ بـ `\"` (بت 0 = `\` وبت 1 = `"`): البت 0 مُهرَّب بواسطة carry=1 فلا يهرّب البت 1!
        let esc_block1 = compute_escaped_mask_u64(1u64 << 0, &mut carry);
        assert_eq!(esc_block1, 1u64 << 0);
        assert_eq!((1u64 << 1) & !esc_block1, 1u64 << 1);
        assert_eq!(carry, 0);

        // 4) عبور حد 64 بايت بسلسلة زوجية (`\\` عند 62..=63): لا يرحّل carry للكتلة التالية
        let mut even_carry = 0u64;
        let esc_even_end = compute_escaped_mask_u64(0b11u64 << 62, &mut even_carry);
        assert_eq!(esc_even_end, 1u64 << 63);
        assert_eq!(even_carry, 0);

        // 5) كتلة كاملة من 64 شرطة مائلة (`u64::MAX`): طول 64 زوجي مع prev=0، وفردي فعليًا (63) مع prev=1
        let mut all_bs_carry = 0u64;
        let esc_all_even = compute_escaped_mask_u64(u64::MAX, &mut all_bs_carry);
        assert_eq!(esc_all_even, 0xAAAA_AAAA_AAAA_AAAA);
        assert_eq!(all_bs_carry, 0);

        let mut all_bs_with_prev = 1u64;
        let esc_all_odd = compute_escaped_mask_u64(u64::MAX, &mut all_bs_with_prev);
        assert_eq!(esc_all_odd, 0x5555_5555_5555_5555);
        assert_eq!(all_bs_with_prev, 1);
    }
}
