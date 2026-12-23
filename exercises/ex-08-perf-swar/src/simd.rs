//! # وحدة المعالجة المتجهية (`simd` — درس 8.4)
//!
//! هذه هي الوحدة **الوحيدة** في المختبر المسموح لها باستخدام `unsafe` (معزولًا خلف واجهات آمنة
//! وتوثيق `// SAFETY:` صريح)، بينما تفرض الوحدات الثلاث الأخرى `#[forbid(unsafe_code)]`.
//!
//! التمارين:
//! 1. [`dot_product_auto_simd`]: ضرب نقطي آمن صديق للتحويل التلقائي عبر `as_chunks::<8>()` و 8 مجمّعات.
//! 2. [`add_slices_i32_scalar`] و [`add_slices_i32_simd`]: جمع شريحتَي `i32` مع رفع فحص الميزة
//!    (`Dispatch Hoisting`) وقت التشغيل إلى `AVX2` (`x86_64`) أو `NEON` (`aarch64`) ومسار قياسي احتياطي.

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

/// جمع شريحتَي `i32` قياسيًا (`wrapping_add`) كخط أساس ومسار احتياطي آمن لجميع المعماريات.
///
/// المطلوب:
/// - احسب `n = a.len().min(b.len()).min(out.len())`.
/// - اكتب `x.wrapping_add(y)` في `out[..n]` دون لمس أي عناصر خارج `..n`.
#[allow(unused_variables)]
pub fn add_slices_i32_scalar(a: &[i32], b: &[i32], out: &mut [i32]) {
    todo!("اجمع a و b بـ wrapping_add في out حتى n = a.len().min(b.len()).min(out.len())")
}

/// نواة `AVX2` لجمع شريحتَي `i32` بكتل 8 عناصر (`256-bit`) مع ذيل قياسي.
///
/// # Safety
/// يجب استدعاء هذه الدالة فقط بعد التحقق وقت التشغيل من دعم المعالج لـ `avx2`
/// عبر `std::arch::is_x86_feature_detected!("avx2")`.
///
/// تلميح التطبيق (انظر `examples/level-08-performance/src/lib.rs`):
/// - قسّم الشرائح بـ `as_chunks::<8>()` و `as_chunks_mut::<8>()`.
/// - استخدم `_mm256_loadu_si256` و `_mm256_add_epi32` و `_mm256_storeu_si256` مع كتل `unsafe`
///   وتعليقات `// SAFETY:` صريحة (التحميل والتخزين غير المحاذى `loadu`/`storeu` آمن لأي محاذاة `i32`).
/// - عالج الذيل (`a_rem`, `b_rem`, `out_rem`) بـ `wrapping_add`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(unused_variables)]
unsafe fn add_slices_i32_avx2(a: &[i32], b: &[i32], out: &mut [i32]) {
    todo!(
        "نفّذ نواة AVX2 عبر as_chunks::<8>() و _mm256_loadu_si256 / _mm256_add_epi32 / _mm256_storeu_si256"
    )
}

/// نواة `NEON` لجمع شريحتَي `i32` بكتل 4 عناصر (`128-bit`) مع ذيل قياسي.
///
/// # Safety
/// تعليمات `neon` إلزامية ومضمونة على جميع معالجات `aarch64`.
///
/// تلميح التطبيق:
/// - قسّم الشرائح بـ `as_chunks::<4>()` و `as_chunks_mut::<4>()`.
/// - استخدم `vld1q_s32` و `vaddq_s32` و `vst1q_s32` مع تعليقات `// SAFETY:` صريحة ثم عالج الذيل بـ `wrapping_add`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[allow(unused_variables)]
unsafe fn add_slices_i32_neon(a: &[i32], b: &[i32], out: &mut [i32]) {
    todo!("نفّذ نواة NEON عبر as_chunks::<4>() و vld1q_s32 / vaddq_s32 / vst1q_s32")
}

/// جمع شريحتَي `i32` مع رفع فحص ميزة العتاد (`Dispatch Hoisting`) مرة واحدة خارج الحلقة:
/// - على `x86_64`: يفحص `is_x86_feature_detected!("avx2")` ويوجه إلى `add_slices_i32_avx2` أو [`add_slices_i32_scalar`].
/// - على `aarch64`: يوجه إلى `add_slices_i32_neon`.
/// - على بقية المعماريات: يستخدم المسار القياسي الآمن [`add_slices_i32_scalar`].
pub fn add_slices_i32_simd(a: &[i32], b: &[i32], out: &mut [i32]) {
    let n = a.len().min(b.len()).min(out.len());
    let (a, b, out) = (&a[..n], &b[..n], &mut out[..n]);

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: تحقّقنا مرة واحدة وقت التشغيل أن المعالج يدعم AVX2 قبل دخول حلقة الشريحة الكاملة.
            unsafe { add_slices_i32_avx2(a, b, out) };
            return;
        }
        add_slices_i32_scalar(a, b, out);
    }

    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: تعليمات NEON إلزامية ومضمونة دائمًا في معمارية AArch64.
        unsafe { add_slices_i32_neon(a, b, out) };
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        add_slices_i32_scalar(a, b, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn add_slices_i32_scalar_matches_wrapping_addition() {
        let mut empty = [];
        add_slices_i32_scalar(&[], &[], &mut empty);

        let a = [1, -5, i32::MAX, i32::MIN];
        let b = [2, 10, 1, -1];
        let mut out = [0; 4];
        add_slices_i32_scalar(&a, &b, &mut out);
        assert_eq!(out, [3, 5, i32::MIN, i32::MAX]);
    }

    #[test]
    fn add_slices_i32_simd_handles_empty_exact_chunks_and_tails() {
        for len in [0usize, 1, 3, 4, 7, 8, 9, 16, 23, 33] {
            let a: Vec<i32> = (0..len).map(|i| (i as i32) * 3 - 7).collect();
            let b: Vec<i32> = (0..len).map(|i| (i as i32) * -2 + 11).collect();
            let mut got = vec![0i32; len];
            let mut expected = vec![0i32; len];

            add_slices_i32_simd(&a, &b, &mut got);
            add_slices_i32_scalar(&a, &b, &mut expected);
            assert_eq!(got, expected, "mismatch at len={len}");
        }
    }

    #[test]
    fn add_slices_i32_simd_handles_unaligned_subslices_and_mismatched_lengths() {
        let a: Vec<i32> = (0..30).map(|i| i * 5).collect();
        let b: Vec<i32> = (0..30).map(|i| i * -3 + 1).collect();
        let mut out = [999i32; 25];

        // شرائح فرعية غير محاذية وأطوال غير متساوية (n = min(19, 17, 15) = 15)
        add_slices_i32_simd(&a[1..20], &b[3..20], &mut out[2..17]);

        assert_eq!(out[0], 999);
        assert_eq!(out[1], 999);
        for i in 0..15 {
            assert_eq!(out[2 + i], a[1 + i].wrapping_add(b[3 + i]));
        }
        for &sentinel in &out[17..] {
            assert_eq!(sentinel, 999);
        }
    }

    #[test]
    fn add_slices_i32_simd_wraps_on_overflow_matching_scalar() {
        let a = [
            i32::MAX,
            i32::MIN,
            i32::MAX,
            i32::MIN,
            100,
            -100,
            i32::MAX,
            i32::MIN,
            i32::MAX,
            i32::MIN,
            42,
        ];
        let b = [1, -1, i32::MAX, i32::MIN, -100, 100, 10, -10, 1, -1, -42];
        let mut got = [0i32; 11];
        let mut expected = [0i32; 11];

        add_slices_i32_simd(&a, &b, &mut got);
        add_slices_i32_scalar(&a, &b, &mut expected);
        assert_eq!(got, expected);
    }
}
