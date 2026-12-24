use std::borrow::Cow;
use std::collections::HashMap;

use level_01_log_scanner::{
    LogLevel, LogRecord, RedactedPreview, ScanSummary, record_service_hit, redact_secrets,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

/// Runs all zero-allocation checks sequentially in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn clean_lines_and_repeated_service_keys_perform_zero_heap_allocations() {
    let clean_msg = "user=alice notasecret=public action=login 🦀";
    let (redacted, d1) = measure_allocs(|| redact_secrets(clean_msg));
    assert!(matches!(redacted, Cow::Borrowed(_)));
    assert!(std::ptr::eq(redacted.as_ptr(), clean_msg.as_ptr()));
    assert_eq!(d1, AllocDelta::ZERO);

    let clean_line = "INFO|auth-svc|سلام 🦀 Rust";
    let (parsed, d2) = measure_allocs(|| LogRecord::parse_and_redact(clean_line));
    let rec = parsed.expect("valid clean record");
    assert_eq!(rec.level(), LogLevel::Info);
    assert_eq!(rec.service(), "auth-svc");
    assert_eq!(rec.message(), "سلام 🦀 Rust");
    assert!(!rec.is_redacted());
    assert_eq!(d2, AllocDelta::ZERO);

    // Pre-populate service map with existing key and verify repeated lookups do not allocate.
    let mut counts: HashMap<String, usize> = HashMap::with_capacity(4);
    record_service_hit(&mut counts, "auth-svc");
    let (_, d3) = measure_allocs(|| {
        for _ in 0..16 {
            record_service_hit(&mut counts, "auth-svc");
        }
    });
    assert_eq!(counts.get("auth-svc"), Some(&17));
    assert_eq!(d3, AllocDelta::ZERO);

    // Warm up ScanSummary with an existing service and level, then process clean lines with zero allocs.
    let mut summary = ScanSummary::default();
    summary.counts_by_level.reserve(4);
    summary.counts_by_service.reserve(4);
    let _ = summary.record_line_silent(clean_line);
    let (_, d4) = measure_allocs(|| {
        for _ in 0..8 {
            let rec = summary
                .record_line_silent(clean_line)
                .expect("valid clean record");
            assert!(!rec.is_redacted());
        }
    });
    assert_eq!(summary.valid_lines, 9);
    assert_eq!(summary.counts_by_service.get("auth-svc"), Some(&9));
    assert_eq!(d4, AllocDelta::ZERO);

    // Verify RedactedPreview preserves zero heap allocations on clean malformed and valid lines.
    let clean_malformed = "plain_malformed_line_without_secrets 🦀";
    let (raw_preview, d5) = measure_allocs(|| RedactedPreview::from_raw(clean_malformed, 24));
    assert_eq!(raw_preview.as_str(), "plain_malformed_line_wit");
    assert_eq!(d5, AllocDelta::ZERO);

    let (record_preview, d6) = measure_allocs(|| rec.preview(16));
    assert_eq!(record_preview.as_str(), "سلام 🦀 Ru");
    assert_eq!(d6, AllocDelta::ZERO);

    let (from_record_preview, d7) = measure_allocs(|| RedactedPreview::from_record(&rec, 16));
    assert_eq!(from_record_preview.as_str(), "سلام 🦀 Ru");
    assert_eq!(d7, AllocDelta::ZERO);
}
