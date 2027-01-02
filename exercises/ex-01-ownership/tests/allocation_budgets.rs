#![cfg(test)]
#![forbid(unsafe_code)]

use ex_01_ownership::{
    longest_slice, redact_secret_into, safe_utf8_prefix, split_key_value, take_field,
};
rl_alloc_counter::allocation_budget_suite! {
    test ex_01_ownership_allocation_budgets {
    let longest = ALLOC.assert_zero_allocs("longest_slice", || longest_slice("rust", "systems"));
    assert_eq!(longest, "systems");

    let prefix =
        ALLOC.assert_zero_allocs("safe_utf8_prefix", || safe_utf8_prefix("سلام 🦀 Rust", 6));
    assert_eq!(prefix, "سلا");

    let kv = ALLOC.assert_zero_allocs("split_key_value", || {
        split_key_value(" region = eu-west-1 ")
    });
    assert_eq!(kv, (true, "region", "eu-west-1"));

    let field = ALLOC.assert_zero_allocs("take_field", || {
        let mut cursor = "INFO|auth|ok";
        take_field(&mut cursor, '|')
    });
    assert_eq!(field, "INFO");

    let mut scratch = String::with_capacity(64);
    let clean = ALLOC.assert_zero_allocs("redact_secret_into(clean)", || {
        redact_secret_into("user=alice action=login", &mut scratch)
    });
    assert!(!clean);
    assert_eq!(scratch, "user=alice action=login");
}
}
