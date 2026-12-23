//! # وحدة المعالجة المتجهية (`simd` — درس 8.4)
//!
//! هذه هي الوحدة **الوحيدة** في المختبر المسموح لها باستخدام `unsafe` (معزولًا خلف واجهات آمنة
//! وتوثيق `// SAFETY:` صريح)، بينما تفرض الوحدات الأخرى `#[forbid(unsafe_code)]`.
//!
//! التمارين:
//! 1. [`squared_l2_distance_auto_simd`]: مربع المسافة الإقليدية (`L2^2`) الآمن الصديق للتحويل التلقائي
//!    باستخدام `as_chunks::<8>()` و8 مجمّعات عمودية لكسر تبعية الجمع العشري.
//! 2. [`max_slices_i32_scalar`] و [`max_slices_i32_simd`]: الحد الأقصى الموقَّع لكل مسار بين شريحتَي `i32`
//!    مع رفع فحص الميزة (`Dispatch Hoisting`) وقت التشغيل ومسار قياسي احتياطي مطابق.

/// احسب مربع المسافة الإقليدية (`Σ (a[i] - b[i])²`) لشريحتَين من `f32` بنمط آمن صديق للتحويل التلقائي (`Auto-Vectorization`).
///
/// العقد المطلوب:
/// - اقتطع الطول إلى `min(a.len(), b.len())` دون `panic!` عند الفراغ أو اختلاف الأطوال.
/// - قسّم الشريحتَين عبر `as_chunks::<8>()` واكسر تبعية الجمع العشري باستخدام 8 مجمّعات عمودية مستقلة
///   (`[0.0f32; 8]`) ثم اجمع المسارات الثمانية مع الذيل غير المحاذى.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn squared_l2_distance_auto_simd(a: &[f32], b: &[f32]) -> f32 {
    todo!("نفّذ مربع المسافة الإقليدية الصديق للتحويل التلقائي عبر as_chunks::<8>() و8 مجمّعات")
}

/// احسب الحد الأقصى الموقَّع لكل عنصر (`a[i].max(b[i])`) لشريحتَي `i32` قياسيًا كخط أساس آمن لجميع المعماريات.
///
/// العقد المطلوب:
/// - عالج العناصر حتى `min(a.len(), b.len(), out.len())` فقط ولا تلمس أي عنصر خارج هذا الحد.
/// - استخدم المقارنة الموقَّعة القياسية (`i32::max`) المطابقة لتعليمات العتاد المتجهية الموقَّعة.
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
pub fn max_slices_i32_scalar(a: &[i32], b: &[i32], out: &mut [i32]) {
    todo!("نفّذ الحد الأقصى القياسي الموقَّع لشريحتَي i32")
}

/// نواة `AVX2` آمنة (`#[target_feature]` في Rust 2024) لحساب الحد الأقصى الموقَّع لكل مسار في شريحتَي `i32` بكتل 256-بت (`_mm256_max_epi32`) مع ذيل قياسي.
///
/// ملاحظة: الدالة نفسها آمنة (`fn` وليست `unsafe fn`) وفق `target_feature_11`، لكن استدعاءها من مستدعٍ عادي
/// يظل يتطلب `unsafe` بعد التحقق وقت التشغيل من دعم المعالج لـ `avx2`.
///
/// العقد المطلوب:
/// - استخدم `_mm256_loadu_si256` و `_mm256_max_epi32` و `_mm256_storeu_si256` على كتل 8 عناصر (`as_chunks::<8>()`).
/// - تعامل بأمان مع الشرائح غير المحاذية لحدود 32 بايت والأطوال غير المضاعفة لـ 8.
/// - وثّق كل كتلة `unsafe` داخلية حول `loadu`/`storeu` بتعليق `// SAFETY:` صريح.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
fn max_slices_i32_avx2(a: &[i32], b: &[i32], out: &mut [i32]) {
    todo!("نفّذ نواة AVX2 لحساب الحد الأقصى الموقَّع لشرائح i32 غير المحاذية مع الذيل")
}

/// نواة `NEON` آمنة (`#[target_feature]` في Rust 2024) لحساب الحد الأقصى الموقَّع لكل مسار في شريحتَي `i32` بكتل 128-بت (`vmaxq_s32`) مع ذيل قياسي.
///
/// ملاحظة: الدالة نفسها آمنة (`fn` وليست `unsafe fn`) وفق `target_feature_11`، وتعليمات `neon`
/// إلزامية ومضمونة على جميع معالجات `aarch64`.
///
/// العقد المطلوب:
/// - استخدم `vld1q_s32` و `vmaxq_s32` و `vst1q_s32` على كتل 4 عناصر (`as_chunks::<4>()`).
/// - تعامل بأمان مع الشرائح غير المحاذية والأطوال غير المضاعفة لـ 4.
/// - وثّق كل كتلة `unsafe` داخلية حول `vld1q_s32`/`vst1q_s32` بتعليق `// SAFETY:` صريح.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[expect(
    unused_variables,
    reason = "معامل غير مستخدم في قالب البداية حتى يكتمل الحل"
)]
fn max_slices_i32_neon(a: &[i32], b: &[i32], out: &mut [i32]) {
    todo!("نفّذ نواة NEON لحساب الحد الأقصى الموقَّع لشرائح i32 مع الذيل")
}

/// حساب الحد الأقصى الموقَّع لشريحتَي `i32` مع رفع فحص ميزة العتاد (`Dispatch Hoisting`) مرة واحدة خارج الحلقة:
/// - على `x86_64`: يوجّه إلى نواة `AVX2` عند توفرها وإلا إلى [`max_slices_i32_scalar`].
/// - على `aarch64`: يوجّه إلى نواة `NEON`.
/// - على بقية المعماريات: يستخدم المسار القياسي الآمن [`max_slices_i32_scalar`].
pub fn max_slices_i32_simd(a: &[i32], b: &[i32], out: &mut [i32]) {
    let n = a.len().min(b.len()).min(out.len());
    let (a, b, out) = (&a[..n], &b[..n], &mut out[..n]);

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: تحقّقنا مرة واحدة وقت التشغيل أن المعالج يدعم AVX2 قبل دخول حلقة الشريحة الكاملة.
            unsafe { max_slices_i32_avx2(a, b, out) };
            return;
        }
        max_slices_i32_scalar(a, b, out);
    }

    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: تعليمات NEON إلزامية ومضمونة دائمًا في معمارية AArch64.
        unsafe { max_slices_i32_neon(a, b, out) };
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        max_slices_i32_scalar(a, b, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn squared_l2_distance_auto_simd_handles_empty_chunks_tails_and_non_assoc() {
        assert_eq!(squared_l2_distance_auto_simd(&[], &[]), 0.0);
        assert_eq!(squared_l2_distance_auto_simd(&[], &[1.0, 2.0, 3.0]), 0.0);
        assert_eq!(squared_l2_distance_auto_simd(&[1.0, 2.0, 3.0], &[]), 0.0);

        assert_eq!(squared_l2_distance_auto_simd(&[3.0; 8], &[1.0; 8]), 32.0);
        assert_eq!(squared_l2_distance_auto_simd(&[0.5; 16], &[2.5; 16]), 64.0);
        assert_eq!(
            squared_l2_distance_auto_simd(&[1.5, -2.0, 4.0], &[0.5, 1.0, 2.0]),
            14.0
        );
        assert_eq!(squared_l2_distance_auto_simd(&[5.0; 19], &[2.0; 19]), 171.0);

        let a: Vec<f32> = (0..25).map(|i| ((i % 4) as f32) * 0.5).collect();
        let b: Vec<f32> = (0..25).map(|i| (((i + 1) % 4) as f32) * 1.5).collect();
        let expected_sub: f32 = a[1..18]
            .iter()
            .zip(&b[2..19])
            .map(|(x, y)| {
                let d = x - y;
                d * d
            })
            .sum();
        assert_eq!(
            squared_l2_distance_auto_simd(&a[1..18], &b[2..19]),
            expected_sub
        );

        assert_eq!(squared_l2_distance_auto_simd(&[1.0; 10], &[3.0; 9]), 36.0);
        assert_eq!(squared_l2_distance_auto_simd(&[4.0; 5], &[1.0; 12]), 45.0);

        // متجه عشري غير تجميعي (IEEE-754 f32) يميّز بدقة البت بين 8 مجمّعات عمودية والمجمّع المفرد:
        // الفارق في العنصر 0 هو 4097.0 - 1.0 = 4096.0 ومربّعه 2^24 (16_777_216.0).
        // عند 2^24 تُبتلع إضافة 1.0 في المجمّع المفرد (أو 2/4 مسارات)،
        // بينما تُجمع 1.0 + 1.0 = 2.0 في المسارات 1..=7 بشكل مستقل قبل الاختزال الأفقي لتنتج 16_777_230.0 بالضبط.
        let non_assoc_a = [
            4097.0_f32, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 1.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0,
        ];
        let non_assoc_b = [1.0_f32; 16];
        let got_bits = squared_l2_distance_auto_simd(&non_assoc_a, &non_assoc_b).to_bits();
        assert_eq!(
            got_bits,
            16_777_230.0_f32.to_bits(),
            "يجب أن تستخدم squared_l2_distance_auto_simd 8 مجمّعات عمودية مستقلة لكسر تبعية الجمع العشري"
        );

        let prod_src = strip_comments_and_tests(include_str!("simd.rs"));
        let l2_body = extract_fn_body(&prod_src, "squared_l2_distance_auto_simd")
            .expect("يجب أن تبقى الدالة squared_l2_distance_auto_simd معرّفة في simd.rs");
        assert!(
            l2_body.contains("as_chunks"),
            "يجب أن تستخدم squared_l2_distance_auto_simd التقطيع الثابت as_chunks::<8>() على كتل 8 عناصر"
        );
    }

    #[test]
    fn max_slices_i32_scalar_matches_signed_maximum() {
        let mut empty = [];
        max_slices_i32_scalar(&[], &[], &mut empty);

        let a = [1, -5, i32::MAX, i32::MIN];
        let b = [2, -10, -1, 0];
        let mut out = [77; 6];
        max_slices_i32_scalar(&a, &b, &mut out);
        assert_eq!(out, [2, -5, i32::MAX, 0, 77, 77]);
    }

    #[test]
    fn max_slices_i32_simd_handles_empty_exact_chunks_and_tails() {
        for len in [0usize, 1, 3, 4, 7, 8, 9, 15, 16, 17, 23, 32, 33, 64, 65] {
            let a: Vec<i32> = (0..len).map(|i| (i as i32) * 3 - 20).collect();
            let b: Vec<i32> = (0..len).map(|i| (i as i32) * -2 + 11).collect();
            let mut got = vec![0i32; len];
            let mut expected = vec![0i32; len];

            max_slices_i32_simd(&a, &b, &mut got);
            max_slices_i32_scalar(&a, &b, &mut expected);
            assert_eq!(got, expected, "mismatch at len={len}");
        }

        // فحص ثوابت المصدر: السماح بتفويض الذيل القياسي مع اشتراط تعليمات التحميل/المقارنة/التخزين المتجهية ومنع تفويض الشريحة الكاملة
        verify_simd_source_guards();

        let prod_src = strip_comments_and_tests(include_str!("simd.rs"));
        let avx2_body = extract_fn_body(&prod_src, "max_slices_i32_avx2")
            .expect("يجب أن تبقى الدالة max_slices_i32_avx2 معرّفة في simd.rs");
        assert!(
            !has_whole_slice_scalar_delegation(avx2_body),
            "يُمنع تفويض الشريحة الكاملة في max_slices_i32_avx2 إلى max_slices_i32_scalar(a, b, out)؛ يُسمح بالمسار القياسي للذيل المتبقي فقط"
        );
        #[cfg(target_arch = "x86_64")]
        assert!(
            uses_avx2_intrinsics(avx2_body),
            "يجب أن تستخدم max_slices_i32_avx2 تعليمات التحميل والحد الأقصى الموقَّع والتخزين المتجهية (_mm256_loadu_si256 و _mm256_max_epi32 و _mm256_storeu_si256)"
        );

        let neon_body = extract_fn_body(&prod_src, "max_slices_i32_neon")
            .expect("يجب أن تبقى الدالة max_slices_i32_neon معرّفة في simd.rs");
        assert!(
            !has_whole_slice_scalar_delegation(neon_body),
            "يُمنع تفويض الشريحة الكاملة في max_slices_i32_neon إلى max_slices_i32_scalar(a, b, out)؛ يُسمح بالمسار القياسي للذيل المتبقي فقط"
        );
        #[cfg(target_arch = "aarch64")]
        assert!(
            uses_neon_intrinsics(neon_body),
            "يجب أن تستخدم max_slices_i32_neon تعليمات التحميل والحد الأقصى الموقَّع والتخزين المتجهية (vld1q_s32 و vmaxq_s32 و vst1q_s32)"
        );
    }

    fn has_whole_slice_scalar_delegation(body: &str) -> bool {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        compact.contains("max_slices_i32_scalar(a,b,out)")
    }

    fn uses_avx2_intrinsics(body: &str) -> bool {
        body.contains("_mm256_loadu_si256")
            && body.contains("_mm256_max_epi32")
            && body.contains("_mm256_storeu_si256")
    }

    fn uses_neon_intrinsics(body: &str) -> bool {
        body.contains("vld1q_s32") && body.contains("vmaxq_s32") && body.contains("vst1q_s32")
    }

    fn verify_simd_source_guards() {
        let valid_avx2_with_tail = r#"{
            let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());
            let vb = _mm256_loadu_si256(b.as_ptr().add(i).cast());
            _mm256_storeu_si256(out.as_mut_ptr().add(i).cast(), _mm256_max_epi32(va, vb));
            max_slices_i32_scalar(&a[i..], &b[i..], &mut out[i..]);
        }"#;
        assert!(uses_avx2_intrinsics(valid_avx2_with_tail));
        assert!(!has_whole_slice_scalar_delegation(valid_avx2_with_tail));

        let valid_neon_with_tail = r#"{
            let va = vld1q_s32(a.as_ptr().add(i));
            let vb = vld1q_s32(b.as_ptr().add(i));
            vst1q_s32(out.as_mut_ptr().add(i), vmaxq_s32(va, vb));
            max_slices_i32_scalar(&a[i..], &b[i..], &mut out[i..]);
        }"#;
        assert!(uses_neon_intrinsics(valid_neon_with_tail));
        assert!(!has_whole_slice_scalar_delegation(valid_neon_with_tail));

        let whole_slice_fallback =
            "{\n    max_slices_i32_scalar(\n        a,\n        b,\n        out\n    );\n}";
        assert!(has_whole_slice_scalar_delegation(whole_slice_fallback));
        assert!(!uses_avx2_intrinsics(whole_slice_fallback));
        assert!(!uses_neon_intrinsics(whole_slice_fallback));
    }

    fn strip_comments_and_tests(src: &str) -> String {
        let head = src.split("#[cfg(test)]").next().unwrap_or(src);
        let bytes = head.as_bytes();
        let mut out = String::with_capacity(head.len());
        let mut i = 0;
        let mut block_depth = 0usize;
        let mut in_string = false;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_string {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'\'' {
                if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                if i + 2 < bytes.len() && bytes[i + 1] != b'\'' && bytes[i + 2] == b'\'' {
                    out.push(' ');
                    i += 3;
                    continue;
                }
            }
            if bytes[i] == b'"' {
                in_string = true;
                out.push('"');
                i += 1;
                continue;
            }
            let ch = head[i..].chars().next().expect("valid utf-8 char");
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn extract_fn_body<'a>(src: &'a str, fn_name: &str) -> Option<&'a str> {
        let needle = format!("fn {fn_name}");
        let start = src.find(&needle)?;
        let rest = &src[start + needle.len()..];
        let open_rel = rest.find('{')?;
        let body_start = start + needle.len() + open_rel;
        let mut depth = 0usize;
        for (offset, ch) in src[body_start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&src[body_start..=body_start + offset]);
                    }
                }
                _ => {}
            }
        }
        None
    }

    #[test]
    fn max_slices_i32_simd_handles_unaligned_subslices_and_mismatched_lengths() {
        let a: Vec<i32> = (0..30).map(|i| i * 5 - 40).collect();
        let b: Vec<i32> = (0..30).map(|i| i * -3 + 10).collect();
        let mut out = [999i32; 25];

        max_slices_i32_simd(&a[1..20], &b[3..20], &mut out[2..17]);

        assert_eq!(out[0], 999);
        assert_eq!(out[1], 999);
        for i in 0..15 {
            assert_eq!(out[2 + i], a[1 + i].max(b[3 + i]));
        }
        for &sentinel in &out[17..] {
            assert_eq!(sentinel, 999);
        }
    }

    #[test]
    fn max_slices_i32_simd_handles_signed_extremes_matching_scalar() {
        // مقارنة موقَّعة حقيقية: القيم السالبة يجب أن تكون أصغر من الصفر ومن القيم الموجبة
        // (التعليمات غير الموقَّعة _mm256_max_epu32 تخطئ هنا وتعدّ -1 أكبر من 0 و i32::MIN أكبر من i32::MAX)
        let a = [
            i32::MAX,
            i32::MIN,
            -1,
            0,
            -100,
            100,
            i32::MIN,
            i32::MAX,
            -1,
            i32::MIN,
            42,
        ];
        let b = [
            i32::MIN,
            i32::MAX,
            0,
            -1,
            -200,
            -100,
            -1,
            i32::MAX,
            1,
            i32::MIN,
            -42,
        ];
        let mut got = [0i32; 11];
        let mut expected = [0i32; 11];

        max_slices_i32_simd(&a, &b, &mut got);
        max_slices_i32_scalar(&a, &b, &mut expected);
        assert_eq!(got, expected);
        assert_eq!(
            got,
            [
                i32::MAX,
                i32::MAX,
                0,
                0,
                -100,
                100,
                -1,
                i32::MAX,
                1,
                i32::MIN,
                42
            ]
        );
    }
}
