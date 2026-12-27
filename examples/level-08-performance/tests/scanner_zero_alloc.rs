//! اختبارات تكاملية لإثبات انعدام التخصيص على الكومة (`AllocDelta::ZERO`) عند إعادة استخدام
//! أشرطة الإزاحات الخالية من مدد الصلاحية (`SpanTape<K>`) عبر مدخلات قصيرة العمر متمايزة.

use std::hint::black_box;

use level_08_performance::gigatoken::{
    PreTokenSpan, PreTokenSpanTape, sample_gigatoken_payload, tokenize_naive, tokenize_naive_into,
    tokenize_simd, tokenize_simd_into, tokenize_simd_portable_into,
};
use level_08_performance::scanner::{
    TokenSpan, TokenSpanTape, sample_json_payload, scan_naive, scan_naive_into, scan_simd,
    scan_simd_into, scan_simd_portable_into, scan_swar_into,
};
use level_08_performance::simdxml::{
    XmlSpanTape, XmlTokenSpan, sample_xml_payload, scan_xml_naive, scan_xml_naive_into,
    scan_xml_simd, scan_xml_simd_into, scan_xml_simd_portable_into,
};
use level_08_performance::utf8::{ValidatedUtf8, validate_utf8_simd_checked};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn verify_scanner_zero_alloc() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<TokenSpan>(), 24);

    let payloads = [
        sample_json_payload(8),
        sample_json_payload(12),
        br#"{"k":"skip {a,b:[1:2]} \"ok\"","arr":[1,2,3],"nested":{"x":"y"}}"#.to_vec(),
    ];
    let expected: Vec<_> = payloads.iter().map(|p| scan_naive(p).unwrap()).collect();
    let max_tokens = expected.iter().map(Vec::len).max().unwrap_or(0);

    let mut tape = TokenSpanTape::with_capacity(max_tokens + 16);
    let initial_cap = tape.capacity();

    // 1) مسح متكرر عبر مخازن مدخلات مختلفة مع التحقق من صفر تخصيصات (`AllocDelta::ZERO`)
    ALLOC.assert_zero_allocs("scanner *_into across distinct buffers", || {
        for (idx, payload) in payloads.iter().enumerate() {
            for scan_fn in [
                scan_naive_into,
                scan_swar_into,
                scan_simd_portable_into,
                scan_simd_into,
            ] {
                scan_fn(black_box(payload.as_slice()), &mut tape).unwrap();
                assert_eq!(tape.len(), expected[idx].len());
                for (span, exp) in tape.iter().zip(&expected[idx]) {
                    assert_eq!(span.to_token(payload), Some(*exp));
                }
            }
        }
    });

    // 2) إثبات إعادة الاستخدام عبر إطارات قصيرة العمر مكدسة محليًا داخل حلقة (لا ثبات تباين)
    ALLOC.assert_zero_allocs("scanner scan_simd_into on short-lived local frames", || {
        for digit in b'0'..=b'9' {
            let mut frame = *br#"{"frame":"f0","msg":"{a,b:[1:2]} \"ok\"","n":[1,2,3]}"#;
            frame[11] = digit;
            scan_simd_into(black_box(&frame), &mut tape).unwrap();
            assert!(!tape.is_empty());
            assert_eq!(tape[1].slice(&frame), Some(&b"frame"[..]));
            assert_eq!(tape[3].slice(&frame), Some(&[b'f', digit][..]));
        }
    });

    assert_eq!(tape.capacity(), initial_cap);
}

fn verify_simdxml_zero_alloc() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<XmlTokenSpan>(), 24);

    let payloads = [
        sample_xml_payload(6),
        sample_xml_payload(10),
        br#"<doc a="1>2"><!-- skip <fake> -->hi<![CDATA[<raw>1>2</raw>]]></doc>"#.to_vec(),
    ];
    let expected: Vec<_> = payloads
        .iter()
        .map(|p| scan_xml_naive(p).unwrap())
        .collect();
    let max_tokens = expected.iter().map(Vec::len).max().unwrap_or(0);

    let mut tape = XmlSpanTape::with_capacity(max_tokens + 16);
    let initial_cap = tape.capacity();

    ALLOC.assert_zero_allocs("simdxml *_into across distinct buffers", || {
        for (idx, payload) in payloads.iter().enumerate() {
            for scan_fn in [
                scan_xml_naive_into,
                scan_xml_simd_portable_into,
                scan_xml_simd_into,
            ] {
                scan_fn(black_box(payload.as_slice()), &mut tape).unwrap();
                assert_eq!(tape.len(), expected[idx].len());
                for (span, exp) in tape.iter().zip(&expected[idx]) {
                    assert_eq!(span.to_token(payload), Some(*exp));
                }
            }
        }
    });

    ALLOC.assert_zero_allocs(
        "simdxml scan_xml_simd_into on short-lived local frames",
        || {
            for digit in b'0'..=b'9' {
                let mut frame = *b"<item id=\"0\">hi<![CDATA[raw]]>ok</item>";
                frame[10] = digit;
                scan_xml_simd_into(black_box(&frame), &mut tape).unwrap();
                assert_eq!(tape.len(), 5);
                assert_eq!(tape[1].slice(&frame), Some(&b"hi"[..]));
                assert_eq!(tape[2].slice(&frame), Some(&b"raw"[..]));
                assert_eq!(tape[4].slice(&frame), Some(&b"item"[..]));
            }
        },
    );

    assert_eq!(tape.capacity(), initial_cap);
}

fn verify_gigatoken_zero_alloc() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<PreTokenSpan>(), 24);

    let payloads = [
        sample_gigatoken_payload(8),
        sample_gigatoken_payload(12),
        "مرحبا rust_simd 2026: أمان+أداء=100%! 🦀\n"
            .as_bytes()
            .to_vec(),
    ];
    let expected: Vec<_> = payloads
        .iter()
        .map(|p| tokenize_naive(validate_utf8_simd_checked(p).unwrap()))
        .collect();
    let max_tokens = expected.iter().map(Vec::len).max().unwrap_or(0);

    let mut tape = PreTokenSpanTape::with_capacity(max_tokens + 16);
    let initial_cap = tape.capacity();

    ALLOC.assert_zero_allocs("gigatoken *_into across distinct buffers", || {
        for (idx, payload) in payloads.iter().enumerate() {
            let valid = validate_utf8_simd_checked(black_box(payload.as_slice())).unwrap();
            for tok_fn in [
                tokenize_naive_into,
                tokenize_simd_portable_into,
                tokenize_simd_into,
            ] {
                tok_fn(black_box(valid), &mut tape);
                assert_eq!(tape.len(), expected[idx].len());
                for (span, exp) in tape.iter().zip(&expected[idx]) {
                    assert_eq!(span.to_token(payload), Some(*exp));
                }
            }
        }
    });

    ALLOC.assert_zero_allocs(
        "gigatoken tokenize_simd_into on short-lived local frames",
        || {
            for digit in b'0'..=b'9' {
                let mut frame = *b"rust_simd 2020: fast+safe=100%!";
                frame[13] = digit;
                let valid = validate_utf8_simd_checked(black_box(&frame)).unwrap();
                tokenize_simd_into(black_box(valid), &mut tape);
                assert!(!tape.is_empty());
                assert_eq!(tape[0].slice(&frame), Some(&b"rust_simd"[..]));
                assert_eq!(tape[2].slice(&frame), Some(&[b'2', b'0', b'2', digit][..]));
            }
        },
    );

    assert_eq!(tape.capacity(), initial_cap);
}

fn verify_returning_tape_single_pass_alloc() {
    // 1) المدخلات الفارغة لا تُجري أي تخصيص على الكومة إطلاقًا
    ALLOC.assert_zero_allocs("returning-tape APIs on empty input", || {
        assert!(scan_simd(black_box(b"")).unwrap().is_empty());
        assert!(tokenize_simd(black_box(ValidatedUtf8::from(""))).is_empty());
        assert!(scan_xml_simd(black_box(b"")).unwrap().is_empty());
    });

    // 2) `scan_simd`: تمريرة واحدة بتخصيص متجه واحد فقط وصفر تحريرات وسيطة (`spans_to_tape` محذوفة)
    let json_payload = sample_json_payload(12);
    let json_expected = scan_naive(&json_payload).unwrap();
    let (json_tape, json_stats) =
        ALLOC.measure_stats(|| scan_simd(black_box(&json_payload)).unwrap());
    assert_eq!(
        json_stats.allocs, 1,
        "scan_simd must perform a single vector allocation: {json_stats:?}"
    );
    assert_eq!(
        json_stats.reallocs, 0,
        "scan_simd must not reallocate on typical JSON payload: {json_stats:?}"
    );
    assert_eq!(
        json_stats.deallocs, 0,
        "scan_simd must not allocate/drop an intermediate SpanTape: {json_stats:?}"
    );
    assert_eq!(json_tape, json_expected);
    drop(json_tape);

    // 3) `tokenize_simd`: تمريرة واحدة بتخصيص متجه واحد فقط وصفر تحريرات وسيطة
    let tok_payload = sample_gigatoken_payload(12);
    let tok_valid = validate_utf8_simd_checked(&tok_payload).unwrap();
    let tok_expected = tokenize_naive(tok_valid);
    let (tok_tape, tok_stats) = ALLOC.measure_stats(|| tokenize_simd(black_box(tok_valid)));
    assert_eq!(
        tok_stats.allocs, 1,
        "tokenize_simd must perform a single vector allocation: {tok_stats:?}"
    );
    assert_eq!(
        tok_stats.reallocs, 0,
        "tokenize_simd must not reallocate on typical payload: {tok_stats:?}"
    );
    assert_eq!(
        tok_stats.deallocs, 0,
        "tokenize_simd must not allocate/drop an intermediate SpanTape: {tok_stats:?}"
    );
    assert_eq!(tok_tape, tok_expected);
    drop(tok_tape);

    // 4) `scan_xml_simd`: تمريرة واحدة بتخصيص متجه واحد فقط وصفر تحريرات وسيطة
    let xml_payload = sample_xml_payload(10);
    let xml_expected = scan_xml_naive(&xml_payload).unwrap();
    let (xml_tape, xml_stats) =
        ALLOC.measure_stats(|| scan_xml_simd(black_box(&xml_payload)).unwrap());
    assert_eq!(
        xml_stats.allocs, 1,
        "scan_xml_simd must perform a single vector allocation: {xml_stats:?}"
    );
    assert_eq!(
        xml_stats.reallocs, 0,
        "scan_xml_simd must not reallocate on typical XML payload: {xml_stats:?}"
    );
    assert_eq!(
        xml_stats.deallocs, 0,
        "scan_xml_simd must not allocate/drop an intermediate SpanTape: {xml_stats:?}"
    );
    assert_eq!(xml_tape, xml_expected);
    drop(xml_tape);
}

fn verify_count_unique_cache_sets_zero_alloc() {
    use level_08_performance::count_unique_cache_sets;

    // 1) جميع أحجام ذاكرة التخزين المؤقت ضمن حدود المكدس (`num_sets <= 4096`) تعمل بصفر تخصيصات على الكومة (`AllocDelta::ZERO`)
    ALLOC.assert_zero_allocs(
        "count_unique_cache_sets stack bitset (num_sets <= 4096)",
        || {
            for num_sets in [64usize, 512, 4096] {
                let line_bytes = 64;
                let way_stride = num_sets * line_bytes;
                assert_eq!(
                    count_unique_cache_sets(
                        black_box(0),
                        black_box(way_stride),
                        black_box(num_sets),
                        line_bytes,
                        num_sets,
                    ),
                    1
                );
                assert_eq!(
                    count_unique_cache_sets(
                        black_box(0),
                        black_box(way_stride + line_bytes),
                        black_box(num_sets),
                        line_bytes,
                        num_sets,
                    ),
                    num_sets
                );
            }
        },
    );

    // 2) المسار الاحتياطي على الكومة (`num_sets == 8192 > 4096`) ينتج نفس الدقة
    assert_eq!(
        count_unique_cache_sets(0, 8192 * 64 + 64, 8192, 64, 8192),
        8192
    );
}

/// تشغيل جميع إثباتات الصفر-تخصيص بالتتابع داخل اختبار واحد لمنع تداخل خيوط الاختبار
/// المتوازية على عدّاد [`CountingAllocator`] العام.
#[test]
fn all_scanners_reuse_span_tapes_with_zero_heap_allocations() {
    verify_scanner_zero_alloc();
    verify_simdxml_zero_alloc();
    verify_gigatoken_zero_alloc();
    verify_returning_tape_single_pass_alloc();
    verify_count_unique_cache_sets_zero_alloc();
}
