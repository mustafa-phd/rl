use criterion::{criterion_group, criterion_main, Criterion};
use level_06_performance::{
    add_i32x8, dot_product_auto_simd, dot_product_scalar, dot_product_wide,
};
use std::hint::black_box;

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
// في الإنتاج يجب رفع فحص ميزة العتاد (`is_x86_feature_detected!`) خارج الحلقة فوق الشريحة الكاملة.
fn bench_add_i32x8(c: &mut Criterion) {
    let a = [1, 2, 3, 4, 5, 6, 7, 8];
    let b = [8, 7, 6, 5, 4, 3, 2, 1];
    c.bench_function("add_i32x8_runtime_dispatch", |bencher| {
        bencher.iter(|| add_i32x8(black_box(a), black_box(b)))
    });
}

criterion_group!(benches, bench_dot_product, bench_add_i32x8);
criterion_main!(benches);
