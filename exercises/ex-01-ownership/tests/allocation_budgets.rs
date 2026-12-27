#![forbid(unsafe_code)]

use std::borrow::Cow;

use ex_01_ownership::{
    longest_slice, redact_secret_cow, safe_utf8_prefix, split_key_value, take_field,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_01_ownership_allocation_budgets() {
    let longest = ALLOC.assert_zero_allocs("longest_slice", || longest_slice("rust", "systems"));
    assert_eq!(longest, "systems");

    let prefix =
        ALLOC.assert_zero_allocs("safe_utf8_prefix", || safe_utf8_prefix("سلام 🦀 Rust", 6));
    assert_eq!(prefix, "سلا");

    let kv = ALLOC.assert_zero_allocs("split_key_value", || {
        split_key_value(" region = eu-west-1 ")
    });
    assert_eq!(kv, Some(("region", "eu-west-1")));

    let field = ALLOC.assert_zero_allocs("take_field", || {
        let mut cursor = "INFO|auth|ok";
        take_field(&mut cursor, '|')
    });
    assert_eq!(field, "INFO");

    let clean = ALLOC.assert_zero_allocs("redact_secret_cow(clean)", || {
        redact_secret_cow("user=alice action=login")
    });
    assert!(matches!(clean, Cow::Borrowed("user=alice action=login")));
}
