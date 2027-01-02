#![cfg(test)]
#![forbid(unsafe_code)]

use ex_06_web_security::constant_time_eq;
rl_alloc_counter::allocation_budget_suite! {
    test ex_06_web_security_allocation_budgets {
    let matched = ALLOC.assert_zero_allocs("constant_time_eq(equal)", || {
        constant_time_eq(b"csrf-token-value-01", b"csrf-token-value-01")
    });
    assert!(matched);

    let mismatched = ALLOC.assert_zero_allocs("constant_time_eq(different)", || {
        constant_time_eq(b"csrf-token-value-01", b"csrf-token-value-99")
    });
    assert!(!mismatched);

    let len_mismatch = ALLOC.assert_zero_allocs("constant_time_eq(length mismatch)", || {
        constant_time_eq(b"short", b"longer-token")
    });
    assert!(!len_mismatch);
}
}
