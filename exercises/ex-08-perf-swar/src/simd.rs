//! # وحدة المعالجة المتجهية (`simd` — درس 8.4)
//!
//! هذه هي الوحدة **الوحيدة** في المختبر المسموح لها باستخدام `unsafe` (معزولًا خلف واجهات آمنة
//! وتوثيق `// SAFETY:` صريح)، بينما تفرض الوحدات الأخرى `#[forbid(unsafe_code)]`.
//!
//! التمارين:
//! 1. [`dot_product_auto_simd`]: ضرب نقطي آمن صديق للتحويل التلقائي (كسر تبعية الجمع العشري).
//! 2. [`add_slices_i32_scalar`] و [`add_slices_i32_simd`]: جمع شريحتَي `i32` مع رفع فحص الميزة
//!    (`Dispatch Hoisting`) وقت التشغيل ومسار قياسي احتياطي مطابق في حالات الفيضان.

/// احسب الضرب النقطي لشريحتَين من `f32` بنمط آمن صديق للتحويل التلقائي (`Auto-Vectorization`).
///
/// العقد المطلوب:
/// - اقتطع الطول إلى `min(a.len(), b.len())` دون `panic!` عند الفراغ أو اختلاف الأطوال.
/// - اكسر تبعية الجمع العشري بمجمّعات عمودية متعددة على كتل ثابتة الطول مع معالجة الذيل غير المحاذى.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn dot_product_auto_simd(a: &[f32], b: &[f32]) -> f32 {
    todo!("نفّذ الضرب النقطي الصديق للتحويل التلقائي مع معالجة الذيل")
}

/// جمع شريحتَي `i32` قياسيًا بدلالة التفاف الفيضان (`wrapping_add`) كخط أساس آمن لجميع المعماريات.
///
/// العقد المطلوب:
/// - عالج العناصر حتى `min(a.len(), b.len(), out.len())` فقط ولا تلمس أي عنصر خارج هذا الحد.
/// - التزم بدلالة التفاف الفيضان المطابقة لتعليمات العتاد المتجهية.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn add_slices_i32_scalar(a: &[i32], b: &[i32], out: &mut [i32]) {
    todo!("نفّذ الجمع القياسي الملتف لشريحتَي i32")
}

/// نواة `AVX2` لجمع شريحتَي `i32` بكتل 256-بت مع ذيل قياسي.
///
/// # Safety
/// يجب استدعاء هذه الدالة فقط بعد التحقق وقت التشغيل من دعم المعالج لـ `avx2`.
///
/// العقد المطلوب:
/// - تعامل بأمان مع الشرائح غير المحاذية لحدود 32 بايت والأطوال غير المضاعفة لـ 8.
/// - التزم بقاعدة `unsafe_op_in_unsafe_fn` (Edition 2024) ووثّق كل كتلة `unsafe` بـ `// SAFETY:`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
unsafe fn add_slices_i32_avx2(a: &[i32], b: &[i32], out: &mut [i32]) {
    todo!("نفّذ نواة AVX2 لجمع شرائح i32 غير المحاذية مع الذيل")
}

/// نواة `NEON` لجمع شريحتَي `i32` بكتل 128-بت مع ذيل قياسي.
///
/// # Safety
/// تعليمات `neon` إلزامية ومضمونة على جميع معالجات `aarch64`.
///
/// العقد المطلوب:
/// - تعامل بأمان مع الشرائح غير المحاذية والأطوال غير المضاعفة لـ 4.
/// - التزم بقاعدة `unsafe_op_in_unsafe_fn` (Edition 2024) ووثّق كل كتلة `unsafe` بـ `// SAFETY:`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
unsafe fn add_slices_i32_neon(a: &[i32], b: &[i32], out: &mut [i32]) {
    todo!("نفّذ نواة NEON لجمع شرائح i32 مع الذيل")
}

/// جمع شريحتَي `i32` مع رفع فحص ميزة العتاد (`Dispatch Hoisting`) مرة واحدة خارج الحلقة:
/// - على `x86_64`: يوجّه إلى نواة `AVX2` عند توفرها وإلا إلى [`add_slices_i32_scalar`].
/// - على `aarch64`: يوجّه إلى نواة `NEON`.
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
        assert_eq!(dot_product_auto_simd(&[], &[]), 0.0);
        assert_eq!(dot_product_auto_simd(&[], &[1.0, 2.0, 3.0]), 0.0);
        assert_eq!(dot_product_auto_simd(&[1.0, 2.0, 3.0], &[]), 0.0);

        assert_eq!(dot_product_auto_simd(&[1.0; 8], &[2.0; 8]), 16.0);
        assert_eq!(dot_product_auto_simd(&[0.5; 16], &[4.0; 16]), 32.0);
        assert_eq!(
            dot_product_auto_simd(&[1.5, -2.0, 4.0], &[2.0, 3.0, -0.5]),
            -5.0
        );
        assert_eq!(dot_product_auto_simd(&[1.0; 19], &[3.0; 19]), 57.0);

        let a: Vec<f32> = (0..25).map(|i| ((i % 4) as f32) * 0.5).collect();
        let b: Vec<f32> = (0..25).map(|i| (((i + 1) % 4) as f32) * 2.0).collect();
        let expected_sub: f32 = a[1..18].iter().zip(&b[2..19]).map(|(x, y)| x * y).sum();
        assert_eq!(dot_product_auto_simd(&a[1..18], &b[2..19]), expected_sub);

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
        let mut out = [77; 6];
        add_slices_i32_scalar(&a, &b, &mut out);
        assert_eq!(out, [3, 5, i32::MIN, i32::MAX, 77, 77]);
    }

    #[test]
    fn add_slices_i32_simd_handles_empty_exact_chunks_and_tails() {
        for len in [0usize, 1, 3, 4, 7, 8, 9, 15, 16, 17, 23, 32, 33, 64, 65] {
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
