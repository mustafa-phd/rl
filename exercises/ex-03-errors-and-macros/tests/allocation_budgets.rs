#![forbid(unsafe_code)]

use ex_03_errors_and_macros::{
    QuotaMeter, RetryBudgetError, can_admit_request, parse_retry_delay_ms,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

struct FixedMeter(u64);

impl QuotaMeter for FixedMeter {
    fn consumed_units(&self) -> u64 {
        self.0
    }
}

#[test]
fn ex_03_errors_and_macros_allocation_budgets() {
    let valid = ALLOC.assert_zero_allocs("parse_retry_delay_ms(valid)", || {
        parse_retry_delay_ms("250")
    });
    assert_eq!(valid, Ok(250));

    let missing = ALLOC.assert_zero_allocs("parse_retry_delay_ms(missing)", || {
        parse_retry_delay_ms("   ")
    });
    assert_eq!(missing, Err(RetryBudgetError::MissingDuration));

    let meter = FixedMeter(75);
    let admitted = ALLOC.assert_zero_allocs("can_admit_request(within limit)", || {
        can_admit_request(100, 25, &meter)
    });
    assert!(admitted);

    let rejected = ALLOC.assert_zero_allocs("can_admit_request(overflow)", || {
        can_admit_request(u64::MAX, u64::MAX, &meter)
    });
    assert!(!rejected);
}
