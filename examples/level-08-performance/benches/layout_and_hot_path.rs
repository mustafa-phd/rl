#![forbid(unsafe_code)]

use criterion::{Criterion, criterion_group, criterion_main};
use level_08_performance::{
    CachePaddedCounters, ParticlesSoa, UnpaddedCounters, format_batch_alloc, format_batch_reuse,
    increment_cache_padded_counters, increment_unpadded_counters, sample_particles_aos,
    sum_squares, update_positions_aos, update_positions_soa,
};
use std::hint::black_box;

fn bench_sum_squares(c: &mut Criterion) {
    let data: Vec<u64> = (1..=10_000).collect();
    c.bench_function("sum_squares_10k", |b| {
        b.iter(|| sum_squares(black_box(&data)))
    });
}

fn bench_aos_vs_soa(c: &mut Criterion) {
    let mut group = c.benchmark_group("particle_layout_16k");
    let mut aos = sample_particles_aos(16_384);
    let mut soa = ParticlesSoa::from_aos(&aos);
    let dt = 0.016f32;

    group.bench_function("aos_update", |b| {
        b.iter(|| update_positions_aos(black_box(&mut aos), black_box(dt)))
    });

    group.bench_function("soa_update", |b| {
        b.iter(|| update_positions_soa(black_box(&mut soa), black_box(dt)))
    });

    group.finish();
}

fn bench_buffer_reuse(c: &mut Criterion) {
    let mut group = c.benchmark_group("hot_path_formatting_1k");
    let ids: Vec<u32> = (0..1_000).collect();

    group.bench_function("format_alloc_each_iter", |b| {
        b.iter(|| format_batch_alloc(black_box(&ids)))
    });

    group.bench_function("string_clear_reuse", |b| {
        b.iter(|| format_batch_reuse(black_box(&ids)))
    });

    group.finish();
}

fn bench_false_sharing(c: &mut Criterion) {
    let mut group = c.benchmark_group("false_sharing_atomics");
    let unpadded = UnpaddedCounters::new();
    let padded = CachePaddedCounters::new();
    let iters = 50_000u64;

    group.bench_function("unpadded_atomics", |b| {
        b.iter(|| increment_unpadded_counters(black_box(&unpadded), black_box(iters)))
    });

    group.bench_function("cache_padded_atomics", |b| {
        b.iter(|| increment_cache_padded_counters(black_box(&padded), black_box(iters)))
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_sum_squares,
    bench_aos_vs_soa,
    bench_buffer_reuse,
    bench_false_sharing
);
criterion_main!(benches);
