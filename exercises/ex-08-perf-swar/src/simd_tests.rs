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

    let parsed = parsed_simd_source();
    let l2_body = parsed
        .fn_body("squared_l2_distance_auto_simd")
        .expect("يجب أن تبقى الدالة squared_l2_distance_auto_simd معرّفة في simd.rs");
    assert!(
        l2_body.contains_call("as_chunks"),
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

    let parsed = parsed_simd_source();
    let avx2_body = parsed
        .fn_body("max_slices_i32_avx2")
        .expect("يجب أن تبقى الدالة max_slices_i32_avx2 معرّفة في simd.rs");
    assert!(
        !has_whole_slice_scalar_delegation(&avx2_body),
        "يُمنع تفويض الشريحة الكاملة في max_slices_i32_avx2 إلى max_slices_i32_scalar(a, b, out)؛ يُسمح بالمسار القياسي للذيل المتبقي فقط"
    );
    #[cfg(target_arch = "x86_64")]
    assert!(
        uses_avx2_intrinsics(&avx2_body),
        "يجب أن تستخدم max_slices_i32_avx2 تعليمات التحميل والحد الأقصى الموقَّع والتخزين المتجهية (_mm256_loadu_si256 و _mm256_max_epi32 و _mm256_storeu_si256)"
    );

    let neon_body = parsed
        .fn_body("max_slices_i32_neon")
        .expect("يجب أن تبقى الدالة max_slices_i32_neon معرّفة في simd.rs");
    assert!(
        !has_whole_slice_scalar_delegation(&neon_body),
        "يُمنع تفويض الشريحة الكاملة في max_slices_i32_neon إلى max_slices_i32_scalar(a, b, out)؛ يُسمح بالمسار القياسي للذيل المتبقي فقط"
    );
    #[cfg(target_arch = "aarch64")]
    assert!(
        uses_neon_intrinsics(&neon_body),
        "يجب أن تستخدم max_slices_i32_neon تعليمات التحميل والحد الأقصى الموقَّع والتخزين المتجهية (vld1q_s32 و vmaxq_s32 و vst1q_s32)"
    );
}

fn parsed_simd_source() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("simd.rs"))
}

fn has_whole_slice_scalar_delegation(body: &ex_guard_kit::FnBody<'_>) -> bool {
    body.has_call_with_exact_ident_args("max_slices_i32_scalar", &["a", "b", "out"])
}

fn uses_avx2_intrinsics(body: &ex_guard_kit::FnBody<'_>) -> bool {
    body.contains_call("_mm256_loadu_si256")
        && body.contains_call("_mm256_max_epi32")
        && body.contains_call("_mm256_storeu_si256")
}

fn uses_neon_intrinsics(body: &ex_guard_kit::FnBody<'_>) -> bool {
    body.contains_call("vld1q_s32")
        && body.contains_call("vmaxq_s32")
        && body.contains_call("vst1q_s32")
}

fn verify_simd_source_guards() {
    let valid_avx2_with_tail = ex_guard_kit::ParsedBlock::parse(
        r#"{
            let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());
            let vb = _mm256_loadu_si256(b.as_ptr().add(i).cast());
            _mm256_storeu_si256(out.as_mut_ptr().add(i).cast(), _mm256_max_epi32(va, vb));
            max_slices_i32_scalar(&a[i..], &b[i..], &mut out[i..]);
        }"#,
    )
    .expect("تحليل عيّنة AVX2");
    assert!(uses_avx2_intrinsics(&valid_avx2_with_tail.as_body()));
    assert!(!has_whole_slice_scalar_delegation(
        &valid_avx2_with_tail.as_body()
    ));

    let valid_neon_with_tail = ex_guard_kit::ParsedBlock::parse(
        r#"{
            let va = vld1q_s32(a.as_ptr().add(i));
            let vb = vld1q_s32(b.as_ptr().add(i));
            vst1q_s32(out.as_mut_ptr().add(i), vmaxq_s32(va, vb));
            max_slices_i32_scalar(&a[i..], &b[i..], &mut out[i..]);
        }"#,
    )
    .expect("تحليل عيّنة NEON");
    assert!(uses_neon_intrinsics(&valid_neon_with_tail.as_body()));
    assert!(!has_whole_slice_scalar_delegation(
        &valid_neon_with_tail.as_body()
    ));

    let whole_slice_fallback = ex_guard_kit::ParsedBlock::parse(
        "{\n    max_slices_i32_scalar(\n        a,\n        b,\n        out\n    );\n}",
    )
    .expect("تحليل عيّنة التفويض القياسي");
    let whole_body = whole_slice_fallback.as_body();
    assert!(has_whole_slice_scalar_delegation(&whole_body));
    assert!(!uses_avx2_intrinsics(&whole_body));
    assert!(!uses_neon_intrinsics(&whole_body));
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
