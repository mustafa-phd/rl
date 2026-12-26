use std::borrow::Cow;

use redact_primitives::{LogLevel, is_sensitive_key, redact_secrets, safe_utf8_prefix};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

/// Runs all zero-allocation checks sequentially in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn clean_redaction_and_helpers_perform_zero_heap_allocations() {
    let clean_kv = "user=alice notasecret=public notatoken=ok key=plain_id action=login";
    let res_kv = ALLOC.assert_zero_allocs("redact_secrets(clean_kv)", || redact_secrets(clean_kv));
    assert!(matches!(res_kv, Cow::Borrowed(_)));
    assert!(std::ptr::eq(res_kv.as_ptr(), clean_kv.as_ptr()));

    let clean_json = r#"{"user": "alice", "notasecret": ["a", "b"], "nested": {"ok": true}}"#;
    let res_json =
        ALLOC.assert_zero_allocs("redact_secrets(clean_json)", || redact_secrets(clean_json));
    assert!(matches!(res_json, Cow::Borrowed(_)));
    assert!(std::ptr::eq(res_json.as_ptr(), clean_json.as_ptr()));

    let clean_prose = "token refreshed successfully for خدمة-الأمن 🦀";
    let res_prose = ALLOC.assert_zero_allocs("redact_secrets(clean_prose)", || {
        redact_secrets(clean_prose)
    });
    assert!(matches!(res_prose, Cow::Borrowed(_)));
    assert!(std::ptr::eq(res_prose.as_ptr(), clean_prose.as_ptr()));

    let lvl = ALLOC.assert_zero_allocs("LogLevel::parse", || LogLevel::parse("AUDIT"));
    assert_eq!(lvl, Some(LogLevel::Audit));

    let prefix =
        ALLOC.assert_zero_allocs("safe_utf8_prefix", || safe_utf8_prefix("سلام 🦀 Rust", 6));
    assert_eq!(prefix, "سلا");

    let sens = ALLOC.assert_zero_allocs("is_sensitive_key", || {
        is_sensitive_key("AWS_SECRET_ACCESS_KEY")
    });
    assert!(sens);
}
