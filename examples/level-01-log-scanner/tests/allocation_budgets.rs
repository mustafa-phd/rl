use std::borrow::Cow;
use std::collections::HashMap;

use level_01_log_scanner::{
    LogLevel, LogRecord, RedactedPreview, ScanSummary, record_service_hit, redact_secrets,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

/// Runs all zero-allocation checks sequentially in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn clean_lines_and_repeated_service_keys_perform_zero_heap_allocations() {
    let clean_msg = "user=alice notasecret=public action=login 🦀";
    let redacted =
        ALLOC.assert_zero_allocs("redact_secrets(clean_msg)", || redact_secrets(clean_msg));
    assert!(matches!(redacted, Cow::Borrowed(_)));
    assert!(std::ptr::eq(redacted.as_ptr(), clean_msg.as_ptr()));

    let clean_line = "INFO|auth-svc|سلام 🦀 Rust";
    let rec = ALLOC
        .assert_zero_allocs("LogRecord::parse_and_redact(clean_line)", || {
            LogRecord::parse_and_redact(clean_line)
        })
        .expect("valid clean record");
    assert_eq!(rec.level(), LogLevel::Info);
    assert_eq!(rec.service(), "auth-svc");
    assert_eq!(rec.message(), "سلام 🦀 Rust");
    assert!(!rec.is_redacted());

    // Pre-populate service map with existing key and verify repeated lookups do not allocate.
    let mut counts: HashMap<String, usize> = HashMap::with_capacity(4);
    record_service_hit(&mut counts, "auth-svc");
    ALLOC.assert_zero_allocs("record_service_hit repeated key", || {
        for _ in 0..16 {
            record_service_hit(&mut counts, "auth-svc");
        }
    });
    assert_eq!(counts.get("auth-svc"), Some(&17));

    // Warm up ScanSummary with an existing service and level, then process clean lines with zero allocs.
    let mut summary = ScanSummary::default();
    summary.counts_by_level.reserve(4);
    summary.counts_by_service.reserve(4);
    let _ = summary.record_line_silent(clean_line);
    ALLOC.assert_zero_allocs("ScanSummary::record_line_silent steady state", || {
        for _ in 0..8 {
            let rec = summary
                .record_line_silent(clean_line)
                .expect("valid clean record");
            assert!(!rec.is_redacted());
        }
    });
    assert_eq!(summary.valid_lines, 9);
    assert_eq!(summary.counts_by_service.get("auth-svc"), Some(&9));

    // Verify RedactedPreview preserves zero heap allocations on clean malformed and valid lines.
    let clean_malformed = "plain_malformed_line_without_secrets 🦀";
    let raw_preview = ALLOC.assert_zero_allocs("RedactedPreview::from_raw", || {
        RedactedPreview::from_raw(clean_malformed, 24)
    });
    assert_eq!(raw_preview.as_str(), "plain_malformed_line_wit");

    let record_preview = ALLOC.assert_zero_allocs("LogRecord::preview", || rec.preview(16));
    assert_eq!(record_preview.as_str(), "سلام 🦀 Ru");

    let from_record_preview = ALLOC.assert_zero_allocs("RedactedPreview::from_record", || {
        RedactedPreview::from_record(&rec, 16)
    });
    assert_eq!(from_record_preview.as_str(), "سلام 🦀 Ru");

    // Verify saturated ScanSummary performs zero heap allocations for unseen overflow service names.
    let mut capped = ScanSummary::with_max_services(2);
    capped.counts_by_level.reserve(4);
    capped.counts_by_service.reserve(2);
    let _ = capped.record_line_silent("INFO|svc-1|ok");
    let _ = capped.record_line_silent("INFO|svc-2|ok");
    let overflow_lines = [
        "INFO|svc-overflow-alpha|clean",
        "INFO|svc-overflow-beta|clean",
        "INFO|svc-overflow-gamma|clean",
    ];
    ALLOC.assert_zero_allocs("ScanSummary::record_line_silent saturated overflow", || {
        for line in overflow_lines {
            let parsed = capped
                .record_line_silent(line)
                .expect("valid overflow record");
            assert!(!parsed.is_redacted());
        }
    });
    assert_eq!(capped.counts_by_service.len(), 2);
    assert_eq!(capped.overflow_service_hits, 3);
}
