#![cfg(test)]
#![forbid(unsafe_code)]

use rl_test_utils::{SplitMix64, assert_copy, assert_send_sync_static};

rl_alloc_counter::allocation_budget_suite! {
    test rl_test_utils_zero_allocation_budgets {
    assert_copy::<SplitMix64>();
    assert_send_sync_static::<SplitMix64>();

    let sum = ALLOC.assert_zero_allocs("SplitMix64 deterministic stream", || {
        let mut rng = SplitMix64::new(2026);
        let mut acc = 0u64;
        for _ in 0..64 {
            acc = acc.wrapping_add(rng.next_u64());
        }
        acc.wrapping_add(u64::from(rng.next_byte()))
    });
    assert_ne!(sum, 0);
}
}
