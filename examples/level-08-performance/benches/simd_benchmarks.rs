#![forbid(unsafe_code)]

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use level_08_performance::{
    add_i32x8, add_slices_i32_scalar, add_slices_i32_simd, dot_product_auto_simd,
    dot_product_scalar, dot_product_wide, strided_sum_u64,
};
use std::hint::black_box;
use std::mem::size_of;

fn bench_dot_product(c: &mut Criterion) {
    let mut group = c.benchmark_group("dot_product_16k");
    let a: Vec<f32> = (0..16_384).map(|i| ((i % 32) as f32) * 0.25).collect();
    let b: Vec<f32> = (0..16_384).map(|i| (((i + 5) % 32) as f32) * 0.5).collect();

    group.bench_function("scalar", |bencher| {
        bencher.iter(|| dot_product_scalar(black_box(&a), black_box(&b)))
    });

    group.bench_function("auto_simd_as_chunks_8", |bencher| {
        bencher.iter(|| dot_product_auto_simd(black_box(&a), black_box(&b)))
    });

    group.bench_function("portable_wide_f32x8", |bencher| {
        bencher.iter(|| dot_product_wide(black_box(&a), black_box(&b)))
    });

    group.finish();
}

// ملاحظة: قياس `add_i32x8` لمتجه واحد هو مثال نحوي مبسّط فقط؛
// انظر `bench_add_slices_i32` لقياس رفع الفحص (`Dispatch Hoisting`) فوق شريحة كاملة.
fn bench_add_i32x8(c: &mut Criterion) {
    let a = [1, 2, 3, 4, 5, 6, 7, 8];
    let b = [8, 7, 6, 5, 4, 3, 2, 1];
    c.bench_function("add_i32x8_runtime_dispatch", |bencher| {
        bencher.iter(|| add_i32x8(black_box(a), black_box(b)))
    });
}

fn bench_add_slices_i32(c: &mut Criterion) {
    let len = 16_384usize;
    let a: Vec<i32> = (0..len).map(|i| (i as i32).wrapping_mul(3)).collect();
    let b: Vec<i32> = (0..len).map(|i| (i as i32).wrapping_mul(-5) + 7).collect();
    let mut out = vec![0i32; len];

    let mut group = c.benchmark_group("add_slices_i32_16k");
    group.throughput(Throughput::Bytes((len * size_of::<i32>()) as u64));

    group.bench_function("scalar", |bencher| {
        bencher.iter(|| {
            add_slices_i32_scalar(black_box(&a), black_box(&b), black_box(&mut out));
        })
    });

    group.bench_function("hoisted_simd", |bencher| {
        bencher.iter(|| {
            add_slices_i32_simd(black_box(&a), black_box(&b), black_box(&mut out));
        })
    });

    group.finish();
}

fn bench_cache_set_stride(c: &mut Criterion) {
    // 64 KiB * 8 = 512 KiB (65,536 عنصر u64) لتجاوز سعة L1d وإبراز تصادم مجموعات ذاكرة التخزين المؤقت
    let buf: Vec<u64> = (0..65_536)
        .map(|i| (i as u64).wrapping_mul(17) + 1)
        .collect();
    let steps = 4_096usize;

    let mut group = c.benchmark_group("cache_set_stride_4k_steps");

    // خطوة 512 عنصرًا = 4096B (قوة للعدد 2): تصادمات مجموعات ذاكرة التخزين المؤقت (Conflict Misses)
    group.bench_function("pow2_stride_4096B_conflict", |bencher| {
        bencher.iter(|| strided_sum_u64(black_box(&buf), black_box(512), black_box(steps)))
    });

    // خطوة 520 عنصرًا = 4160B (65 * 64B): توزيع متوازن عبر جميع مجموعات ذاكرة التخزين المؤقت
    group.bench_function("coprime_stride_4160B_spread", |bencher| {
        bencher.iter(|| strided_sum_u64(black_box(&buf), black_box(520), black_box(steps)))
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_dot_product,
    bench_add_i32x8,
    bench_add_slices_i32,
    bench_cache_set_stride
);
criterion_main!(benches);
