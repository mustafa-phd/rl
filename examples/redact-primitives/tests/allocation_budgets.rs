use std::borrow::Cow;

use redact_primitives::{LogLevel, is_sensitive_key, redact_secrets, safe_utf8_prefix};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

/// Runs all zero-allocation checks sequentially in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn clean_redaction_and_helpers_perform_zero_heap_allocations() {
    let clean_kv = "user=alice notasecret=public notatoken=ok key=plain_id action=login";
    let (res_kv, d1) = measure_allocs(|| redact_secrets(clean_kv));
    assert!(matches!(res_kv, Cow::Borrowed(_)));
    assert!(std::ptr::eq(res_kv.as_ptr(), clean_kv.as_ptr()));
    assert_eq!(d1, AllocDelta::ZERO);

    let clean_json = r#"{"user": "alice", "notasecret": ["a", "b"], "nested": {"ok": true}}"#;
    let (res_json, d2) = measure_allocs(|| redact_secrets(clean_json));
    assert!(matches!(res_json, Cow::Borrowed(_)));
    assert!(std::ptr::eq(res_json.as_ptr(), clean_json.as_ptr()));
    assert_eq!(d2, AllocDelta::ZERO);

    let clean_prose = "token refreshed successfully for خدمة-الأمن 🦀";
    let (res_prose, d3) = measure_allocs(|| redact_secrets(clean_prose));
    assert!(matches!(res_prose, Cow::Borrowed(_)));
    assert!(std::ptr::eq(res_prose.as_ptr(), clean_prose.as_ptr()));
    assert_eq!(d3, AllocDelta::ZERO);

    let (lvl, d4) = measure_allocs(|| LogLevel::parse("AUDIT"));
    assert_eq!(lvl, Some(LogLevel::Audit));
    assert_eq!(d4, AllocDelta::ZERO);

    let (prefix, d5) = measure_allocs(|| safe_utf8_prefix("سلام 🦀 Rust", 6));
    assert_eq!(prefix, "سلا");
    assert_eq!(d5, AllocDelta::ZERO);

    let (sens, d6) = measure_allocs(|| is_sensitive_key("AWS_SECRET_ACCESS_KEY"));
    assert!(sens);
    assert_eq!(d6, AllocDelta::ZERO);
}
