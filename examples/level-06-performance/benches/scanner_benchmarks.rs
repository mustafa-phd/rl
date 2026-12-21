use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use level_06_performance::scanner::{sample_json_payload, scan_naive, scan_simd, scan_swar};
use std::hint::black_box;

fn bench_structural_scanners(c: &mut Criterion) {
    let payload = sample_json_payload(512);
    let mut group = c.benchmark_group("structural_scanner_tape");
    group.throughput(Throughput::Bytes(payload.len() as u64));

    group.bench_function("naive_byte_by_byte", |bencher| {
        bencher.iter(|| scan_naive(black_box(&payload)))
    });

    group.bench_function("swar_u64_bitmask_tape", |bencher| {
        bencher.iter(|| scan_swar(black_box(&payload)))
    });

    group.bench_function("simd_64b_bitmask_tape", |bencher| {
        bencher.iter(|| scan_simd(black_box(&payload)))
    });

    group.finish();
}

criterion_group!(benches, bench_structural_scanners);
criterion_main!(benches);
