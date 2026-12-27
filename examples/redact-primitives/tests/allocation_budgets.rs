use std::borrow::Cow;

use redact_primitives::{
    LogLevel, escape_html, is_sensitive_key, redact_secrets, redact_secrets_into, safe_utf8_prefix,
};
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

    let clean_html = "مرحبًا Rust 2024: safe profile bio without markup 123";
    let escaped_clean = ALLOC.assert_zero_allocs("escape_html(clean)", || escape_html(clean_html));
    assert!(matches!(escaped_clean, Cow::Borrowed(_)));
    assert!(std::ptr::eq(escaped_clean.as_ptr(), clean_html.as_ptr()));

    let dirty_html = r#"<script>alert("xss" & 'pwnd')</script>"#;
    let escaped_dirty = escape_html(dirty_html);
    assert!(matches!(escaped_dirty, Cow::Owned(_)));
    assert_eq!(
        escaped_dirty,
        "&lt;script&gt;alert(&quot;xss&quot; &amp; &#x27;pwnd&#x27;)&lt;/script&gt;"
    );

    let mut stack_buf = [0u8; 128];
    let redacted_len = ALLOC.assert_zero_allocs("redact_secrets_into(secret)", || {
        redact_secrets_into("token=super_secret_999 user=alice", &mut stack_buf).len()
    });
    assert_eq!(
        std::str::from_utf8(&stack_buf[..redacted_len]).unwrap(),
        "token=[REDACTED] user=alice"
    );

    let mut trunc_buf = [0u8; 12];
    let trunc_len = ALLOC.assert_zero_allocs("redact_secrets_into(utf8 truncation)", || {
        redact_secrets_into("سلام token=secret_123", &mut trunc_buf).len()
    });
    let trunc_str = std::str::from_utf8(&trunc_buf[..trunc_len]).unwrap();
    assert!(trunc_str.len() <= trunc_buf.len());
    assert!(!trunc_str.contains("secret_123"));
}
