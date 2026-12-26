#![forbid(unsafe_code)]

use std::borrow::Cow;

use level_01_basics::{
    longest_slice, safe_utf8_prefix, simple_redact_kv, split_key_value, take_field,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn level_01_basics_allocation_budgets() {
    let longer = ALLOC.assert_zero_allocs("longest_slice", || longest_slice("short", "longer"));
    assert_eq!(longer, "longer");

    let prefix = ALLOC.assert_zero_allocs("safe_utf8_prefix", || safe_utf8_prefix("مرحبًا Rust", 8));
    assert!(prefix.len() <= 8);

    let kv = ALLOC.assert_zero_allocs("split_key_value", || split_key_value("user=alice"));
    assert_eq!(kv, Some(("user", "alice")));

    let field = ALLOC.assert_zero_allocs("take_field", || {
        let mut cursor = "a,b,c";
        take_field(&mut cursor, ',')
    });
    assert_eq!(field, "a");

    let borrowed = ALLOC.assert_zero_allocs("simple_redact_kv(non-sensitive)", || {
        simple_redact_kv("user=alice")
    });
    assert!(matches!(borrowed, Cow::Borrowed("user=alice")));

    let redacted =
        ALLOC.assert_max_allocs("simple_redact_kv(sensitive)", AllocDelta::new(2, 1), || {
            simple_redact_kv("token=super-secret-value")
        });
    assert!(matches!(redacted, Cow::Owned(_)));
    assert!(redacted.contains("[REDACTED]"));
}
