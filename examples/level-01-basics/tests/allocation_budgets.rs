#![cfg(test)]
#![forbid(unsafe_code)]

use level_01_basics::{
    longest_slice, safe_utf8_prefix, simple_redact_kv, split_key_value, take_field,
};
use rl_alloc_counter::AllocDelta;
rl_alloc_counter::allocation_budget_suite! {
    test level_01_basics_allocation_budgets {
    let longer = ALLOC.assert_zero_allocs("longest_slice", || longest_slice("short", "longer"));
    assert_eq!(longer, "longer");

    let prefix = ALLOC.assert_zero_allocs("safe_utf8_prefix", || safe_utf8_prefix("مرحبًا Rust", 8));
    assert!(prefix.len() <= 8);

    let kv = ALLOC.assert_zero_allocs("split_key_value", || split_key_value("user=alice"));
    assert_eq!(kv, (true, "user", "alice"));

    let field = ALLOC.assert_zero_allocs("take_field", || {
        let mut cursor = "a,b,c";
        take_field(&mut cursor, ',')
    });
    assert_eq!(field, "a");

    let mut clean_buf = String::with_capacity(64);
    let clean_changed = ALLOC.assert_zero_allocs("simple_redact_kv(non-sensitive)", || {
        simple_redact_kv("user=alice", &mut clean_buf)
    });
    assert!(!clean_changed);
    assert_eq!(clean_buf, "user=alice");

    let mut secret_buf = String::with_capacity(64);
    let redacted_changed =
        ALLOC.assert_max_allocs("simple_redact_kv(sensitive)", AllocDelta::new(2, 1), || {
            simple_redact_kv("token=super-secret-value", &mut secret_buf)
        });
    assert!(redacted_changed);
    assert!(secret_buf.contains("[REDACTED]"));
}
}
