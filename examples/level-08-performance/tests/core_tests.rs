#![cfg(test)]

use level_08_performance::*;

#[test]
fn sum_squares_matches_formula() {
    let data: Vec<u64> = (1..=100).collect();
    // مجموع المربعات من 1 إلى n يساوي n(n+1)(2n+1)/6
    assert_eq!(sum_squares(&data), 100 * 101 * 201 / 6);
}

#[test]
fn sum_squares_wraps_without_panicking_in_debug() {
    assert_eq!(sum_squares(&[]), 0);
    let x = 3_037_000_500u64;
    let expected = x.wrapping_mul(x).wrapping_add(x.wrapping_mul(x));
    assert_eq!(sum_squares(&[x, x]), expected);
    assert_eq!(sum_squares(&[x, x]), 290_948_384u64);
}

#[test]
fn aos_and_soa_produce_identical_positions() {
    let mut aos = sample_particles_aos(128);
    let mut soa = ParticlesSoa::from_aos(&aos);
    let dt = 0.016f32;

    update_positions_aos(&mut aos, dt);
    update_positions_soa(&mut soa, dt);

    for (i, p) in aos.iter().enumerate() {
        assert_eq!(p.x, soa.xs[i]);
        assert_eq!(p.y, soa.ys[i]);
    }
}

#[test]
fn buffer_reuse_matches_alloc_and_preserves_capacity() {
    let ids: Vec<u32> = (0..500).collect();
    assert_eq!(format_batch_reuse(&ids), format_batch_alloc(&ids));

    let mut buf = String::with_capacity(64);
    let initial_cap = buf.capacity();
    append_csv(&mut buf, &[10, 20, 30]);
    assert_eq!(buf, "10,20,30");
    append_csv(&mut buf, &[1, 2, 3, 4]);
    assert_eq!(buf, "1,2,3,4");
    assert_eq!(buf.capacity(), initial_cap);
}

#[test]
fn normalize_path_collapses_duplicate_slashes_and_preserves_root() {
    use std::borrow::Cow;

    // المسارات النظيفة تُستعار بصفر تخصيص
    assert!(matches!(normalize_path(""), Cow::Borrowed("")));
    assert!(matches!(normalize_path("/"), Cow::Borrowed("/")));
    assert!(matches!(
        normalize_path("/api/v1/health"),
        Cow::Borrowed("/api/v1/health")
    ));
    assert!(matches!(normalize_path("/a/b/"), Cow::Borrowed("/a/b/")));

    // اختبار الانحدار الحرج: "//" و "///" يجب أن تُعيد "/" لا ""
    assert_eq!(normalize_path("//"), Cow::Owned::<str>("/".to_string()));
    assert_eq!(normalize_path("///"), Cow::Owned::<str>("/".to_string()));
    assert_eq!(
        normalize_path("/api//v1///health").as_ref(),
        "/api/v1/health"
    );
    assert_eq!(normalize_path("/a//b/").as_ref(), "/a/b/");
    assert_eq!(normalize_path("a//b").as_ref(), "a/b");

    // خاصية التكرار (Idempotence): التطبيع الثاني يُستعار دائمًا دون تغيير
    for sample in ["", "/", "//", "///", "/a//b/", "/api//v1///health", "a///b"] {
        let once = normalize_path(sample);
        let twice = normalize_path(once.as_ref());
        assert!(matches!(twice, Cow::Borrowed(_)));
        assert_eq!(twice.as_ref(), once.as_ref());
    }
}

#[test]
fn dot_product_implementations_match_exactly_on_binary_floats() {
    let cases: &[(&[f32], &[f32])] = &[
        (&[], &[]),
        (&[1.5, -2.0, 4.0], &[2.0, 3.0, -0.5]),
        (&[1.0; 8], &[2.0; 8]),
        (&[1.0; 19], &[3.0; 19]),
        // أطوال غير متساوية للتأكد من استخدام min(len) بشكل متطابق
        (
            &[1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0],
            &[2.0; 9],
        ),
    ];

    for &(a, b) in cases {
        let scalar = dot_product_scalar(a, b);
        let auto_simd = dot_product_auto_simd(a, b);
        let portable_wide = dot_product_wide(a, b);

        assert_eq!(scalar, auto_simd);
        assert_eq!(scalar, portable_wide);
    }
}

#[test]
fn dot_product_implementations_agree_on_large_vectors() {
    let a: Vec<f32> = (0..1027).map(|i| ((i % 16) as f32) * 0.25).collect();
    let b: Vec<f32> = (0..1027).map(|i| (((i + 3) % 16) as f32) * 0.5).collect();

    let scalar = dot_product_scalar(&a, &b);
    let auto_simd = dot_product_auto_simd(&a, &b);
    let portable_wide = dot_product_wide(&a, &b);

    assert_eq!(scalar, auto_simd);
    assert_eq!(scalar, portable_wide);
}

#[test]
fn add_i32x8_matches_scalar_including_wrapping() {
    let a = [1, -5, i32::MAX, i32::MIN, 42, 0, -100, 7];
    let b = [2, 5, 1, -1, 58, 0, 25, -7];
    let expected = core::array::from_fn(|i| a[i].wrapping_add(b[i]));

    assert_eq!(add_i32x8(a, b), expected);
}

#[test]
fn add_slices_i32_simd_matches_scalar_on_all_edge_cases() {
    // 1) شرائح فارغة وأطوال صغيرة ومحاذية وغير محاذية
    for len in [0usize, 1, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 1027] {
        let a: Vec<i32> = (0..len)
            .map(|i| (i as i32).wrapping_mul(1_000_003).wrapping_sub(500_000))
            .collect();
        let b: Vec<i32> = (0..len)
            .map(|i| (i as i32).wrapping_mul(-999_983).wrapping_add(123_456))
            .collect();
        let mut out_scalar = vec![0i32; len];
        let mut out_simd = vec![0i32; len];

        add_slices_i32_scalar(&a, &b, &mut out_scalar);
        add_slices_i32_simd(&a, &b, &mut out_simd);
        assert_eq!(out_simd, out_scalar, "mismatch at len={len}");
    }

    // 2) شرائح فرعية غير محاذية (إزاحات مختلفة عن حدود 16B/32B)
    let a: Vec<i32> = (0..70).map(|i| i * 7 - 20).collect();
    let b: Vec<i32> = (0..70).map(|i| i * -3 + 11).collect();
    let mut out_scalar = vec![0i32; 70];
    let mut out_simd = vec![0i32; 70];
    add_slices_i32_scalar(&a[1..66], &b[3..68], &mut out_scalar[2..67]);
    add_slices_i32_simd(&a[1..66], &b[3..68], &mut out_simd[2..67]);
    assert_eq!(out_simd, out_scalar);

    // 3) حالات الفيضان (Wrapping) عبر متجه كامل وذيل متبقٍ
    let wrap_a = [
        i32::MAX,
        i32::MIN,
        i32::MAX,
        i32::MIN,
        0,
        -1,
        123456789,
        -123456789,
        i32::MAX,
        i32::MIN,
        42,
    ];
    let wrap_b = [
        1,
        -1,
        i32::MAX,
        i32::MIN,
        0,
        1,
        i32::MAX,
        i32::MIN,
        10,
        -10,
        -42,
    ];
    let mut wrap_scalar = [0i32; 11];
    let mut wrap_simd = [0i32; 11];
    add_slices_i32_scalar(&wrap_a, &wrap_b, &mut wrap_scalar);
    add_slices_i32_simd(&wrap_a, &wrap_b, &mut wrap_simd);
    assert_eq!(wrap_simd, wrap_scalar);

    // 4) أطوال غير متساوية: يكتب حتى min(a.len(), b.len(), out.len()) فقط دون لمس الباقي
    let mut short_out_scalar = vec![99i32; 12];
    let mut short_out_simd = vec![99i32; 12];
    add_slices_i32_scalar(&wrap_a, &wrap_b[..5], &mut short_out_scalar);
    add_slices_i32_simd(&wrap_a, &wrap_b[..5], &mut short_out_simd);
    assert_eq!(short_out_simd, short_out_scalar);
    assert_eq!(&short_out_simd[5..], &[99i32; 7]);
}

#[test]
fn power_of_two_stride_causes_cache_set_conflicts_unlike_coprime_stride() {
    // ذاكرة تخزين مؤقت L1d نموذجي: 32 KiB، 8-way، سطر 64B => 64 مجموعة (كل way = 4096B)
    let line_bytes = 64;
    let num_sets = 64;

    // خطوة 4096B (قوة للعدد 2) تسقط كل 64 وصولًا في مجموعة واحدة فقط (تصادم تام!)
    assert_eq!(
        count_unique_cache_sets(0, 4096, 64, line_bytes, num_sets),
        1
    );
    // خطوة 4160B (65 * 64B، أولي نسبيًا مع 64) تغطي جميع المجموعات الأربع والستين (`64`) بالتساوي
    assert_eq!(
        count_unique_cache_sets(0, 4160, 64, line_bytes, num_sets),
        64
    );

    let buf: Vec<u64> = (0..16_384)
        .map(|i| (i as u64).wrapping_mul(3) + 1)
        .collect();
    assert_eq!(strided_sum_u64(&[], 512, 16), 0);
    assert_eq!(strided_sum_u64(&buf, 0, 16), 0);
    let s_pow2 = strided_sum_u64(&buf, 512, 64);
    let s_coprime = strided_sum_u64(&buf, 520, 64);
    assert!(s_pow2 > 0);
    assert!(s_coprime > 0);
}

#[test]
fn count_unique_cache_sets_stack_and_heap_bitsets_match_oracle() {
    use std::collections::HashSet;

    fn oracle(
        base_offset: usize,
        stride_bytes: usize,
        steps: usize,
        line_bytes: usize,
        num_sets: usize,
    ) -> usize {
        let mut seen = HashSet::new();
        for step in 0..steps {
            let offset = base_offset.wrapping_add(step.wrapping_mul(stride_bytes));
            seen.insert(cache_set_index(offset, line_bytes, num_sets));
        }
        seen.len()
    }

    let line_bytes = 64;
    // 64، 512، 4096 عبر مجموعة البتات المكدسة `[u64; 64]`، و 8192 عبر المسار الاحتياطي `Vec<u64>`
    for num_sets in [64usize, 512, 4096, 8192] {
        let full_way_stride = num_sets * line_bytes;
        // 1) صفر خطوات
        assert_eq!(
            count_unique_cache_sets(0, line_bytes, 0, line_bytes, num_sets),
            0
        );
        // 2) تصادم تام على مجموعة واحدة (خطوة = num_sets * line_bytes)
        assert_eq!(
            count_unique_cache_sets(128, full_way_stride, num_sets, line_bytes, num_sets),
            1
        );
        // 3) خطوة أولية نسبيًا تغطي جميع المجموعات بالتساوي (بما فيها المجموعة الأخيرة `num_sets - 1`)
        assert_eq!(
            count_unique_cache_sets(
                64,
                full_way_stride + line_bytes,
                num_sets,
                line_bytes,
                num_sets
            ),
            num_sets
        );
        // 4) خطوة زوجية تغطي نصف المجموعات بالضبط
        assert_eq!(
            count_unique_cache_sets(0, line_bytes * 2, num_sets, line_bytes, num_sets),
            num_sets / 2
        );
        // 5) مطابقة المرجع على خطوات وإزاحات جزئية متنوعة
        for (base, stride, steps) in [
            (0, 64 * 3, 17),
            (192, 64 * 65, 250),
            (4096, 64 * 129, num_sets + 13),
        ] {
            assert_eq!(
                count_unique_cache_sets(base, stride, steps, line_bytes, num_sets),
                oracle(base, stride, steps, line_bytes, num_sets),
                "mismatch for num_sets={num_sets}, base={base}, stride={stride}, steps={steps}"
            );
        }
    }
}

#[test]
fn strided_sum_u64_handles_large_strides_and_edge_cases_without_overflow() {
    fn expected_strided_sum(buf: &[u64], stride_elems: usize, steps: usize) -> u64 {
        if buf.is_empty() || stride_elems == 0 {
            return 0;
        }
        let len = buf.len() as u128;
        let stride = stride_elems as u128;
        let mut idx = 0u128;
        let mut acc = 0u64;
        for _ in 0..steps {
            acc = acc.wrapping_add(buf[idx as usize]);
            idx = (idx + stride) % len;
        }
        acc
    }

    // Empty slice and zero-stride / zero-step edge cases
    assert_eq!(strided_sum_u64(&[], usize::MAX, 8), 0);
    assert_eq!(strided_sum_u64(&[], 0, 8), 0);
    assert_eq!(strided_sum_u64(&[10, 20, 30, 40], 0, 8), 0);
    assert_eq!(strided_sum_u64(&[10, 20, 30, 40], usize::MAX, 0), 0);

    // Single-element slice (len == 1)
    assert_eq!(strided_sum_u64(&[42], 1, 5), 42 * 5);
    assert_eq!(strided_sum_u64(&[42], usize::MAX, 5), 42 * 5);

    // Stride equal to buf.len() (step == 0, stays at index 0)
    let data_pow2 = [10u64, 20, 30, 40];
    assert_eq!(strided_sum_u64(&data_pow2, data_pow2.len(), 6), 10 * 6);
    assert_eq!(
        strided_sum_u64(&data_pow2, data_pow2.len() * 2, 6),
        expected_strided_sum(&data_pow2, data_pow2.len() * 2, 6)
    );

    // Power-of-two (len = 4) and non-power-of-two (len = 6, len = 7) slices with extreme strides
    let data_non_pow2 = [1u64, 2, 4, 8, 16, 32];
    let data_prime = [3u64, 5, 7, 11, 13, 17, 19];
    for buf in [&data_pow2[..], &data_non_pow2[..], &data_prime[..]] {
        for stride in [usize::MAX, usize::MAX - 1, buf.len(), buf.len() + 1] {
            for steps in [0, 1, 2, 10] {
                assert_eq!(
                    strided_sum_u64(buf, stride, steps),
                    expected_strided_sum(buf, stride, steps),
                    "mismatch for len={}, stride={stride}, steps={steps}",
                    buf.len()
                );
            }
        }
    }
}

#[test]
fn false_sharing_counters_layout_and_counts_are_exact() {
    use std::mem::{align_of, size_of};

    assert_eq!(size_of::<UnpaddedCounters>(), 16);
    assert_eq!(align_of::<UnpaddedCounters>(), 8);
    assert_eq!(align_of::<CachePaddedU64>(), 128);
    assert_eq!(size_of::<CachePaddedU64>(), 128);
    assert_eq!(align_of::<CachePaddedCounters>(), 128);
    assert_eq!(size_of::<CachePaddedCounters>(), 256);

    let iters = 5_000;
    let unpadded = UnpaddedCounters::new();
    let padded = CachePaddedCounters::new();

    assert_eq!(
        increment_unpadded_counters(&unpadded, iters),
        (iters, iters)
    );
    assert_eq!(
        increment_cache_padded_counters(&padded, iters),
        (iters, iters)
    );
}
