#![forbid(unsafe_code)]

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use level_08_performance::gigatoken::{
    PreTokenSpanTape, sample_gigatoken_payload, tokenize_naive_into, tokenize_simd_into,
};
use level_08_performance::scanner::{
    TokenSpanTape, sample_json_payload, scan_naive_into, scan_simd_into, scan_swar_into,
};
use level_08_performance::simdxml::{
    XmlSpanTape, sample_xml_payload, scan_xml_naive_into, scan_xml_simd_into,
};
use level_08_performance::utf8::validate_utf8_simd_checked;
use std::hint::black_box;

fn bench_structural_scanners(c: &mut Criterion) {
    let payload = sample_json_payload(512);
    let mut group = c.benchmark_group("structural_scanner_tape");
    group.throughput(Throughput::Bytes(payload.len() as u64));

    group.bench_function("naive_byte_by_byte", |bencher| {
        let mut tape = TokenSpanTape::with_capacity(payload.len() / 4);
        assert!(scan_naive_into(&payload, &mut tape).is_ok());
        bencher.iter(|| {
            assert!(scan_naive_into(black_box(&payload), &mut tape).is_ok());
            black_box(tape.len())
        })
    });

    group.bench_function("swar_u64_bitmask_tape", |bencher| {
        let mut tape = TokenSpanTape::with_capacity(payload.len() / 4);
        assert!(scan_swar_into(&payload, &mut tape).is_ok());
        bencher.iter(|| {
            assert!(scan_swar_into(black_box(&payload), &mut tape).is_ok());
            black_box(tape.len())
        })
    });

    group.bench_function("simd_64b_bitmask_tape", |bencher| {
        let mut tape = TokenSpanTape::with_capacity(payload.len() / 4);
        assert!(scan_simd_into(&payload, &mut tape).is_ok());
        bencher.iter(|| {
            assert!(scan_simd_into(black_box(&payload), &mut tape).is_ok());
            black_box(tape.len())
        })
    });

    group.finish();
}

fn bench_gigatoken_scanners(c: &mut Criterion) {
    let payload = sample_gigatoken_payload(512);
    let Ok(valid) = validate_utf8_simd_checked(&payload) else {
        unreachable!("sample_gigatoken_payload must be valid UTF-8");
    };
    let mut group = c.benchmark_group("gigatoken_pretokenizer");
    group.throughput(Throughput::Bytes(payload.len() as u64));

    group.bench_function("naive_byte_by_byte", |bencher| {
        let mut tape = PreTokenSpanTape::with_capacity(payload.len() / 4 + 1);
        tokenize_naive_into(valid, &mut tape);
        bencher.iter(|| {
            tokenize_naive_into(black_box(valid), &mut tape);
            black_box(tape.len())
        })
    });

    group.bench_function("simd_64b_bitmask", |bencher| {
        let mut tape = PreTokenSpanTape::with_capacity(payload.len() / 4 + 1);
        tokenize_simd_into(valid, &mut tape);
        bencher.iter(|| {
            tokenize_simd_into(black_box(valid), &mut tape);
            black_box(tape.len())
        })
    });

    group.finish();
}

fn bench_simdxml_scanners(c: &mut Criterion) {
    let payload = sample_xml_payload(256);
    let mut group = c.benchmark_group("simdxml_flat_tape");
    group.throughput(Throughput::Bytes(payload.len() as u64));

    group.bench_function("naive_byte_by_byte", |bencher| {
        let mut tape = XmlSpanTape::with_capacity(payload.len() / 8);
        assert!(scan_xml_naive_into(&payload, &mut tape).is_ok());
        bencher.iter(|| {
            assert!(scan_xml_naive_into(black_box(&payload), &mut tape).is_ok());
            black_box(tape.len())
        })
    });

    group.bench_function("simd_64b_bitmask_tape", |bencher| {
        let mut tape = XmlSpanTape::with_capacity(payload.len() / 8);
        assert!(scan_xml_simd_into(&payload, &mut tape).is_ok());
        bencher.iter(|| {
            assert!(scan_xml_simd_into(black_box(&payload), &mut tape).is_ok());
            black_box(tape.len())
        })
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_structural_scanners,
    bench_gigatoken_scanners,
    bench_simdxml_scanners
);
criterion_main!(benches);
