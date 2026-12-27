#![forbid(unsafe_code)]

use ex_05_web_db::{admit_request, parse_user_id};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_05_web_db_allocation_budgets() {
    let parsed_ok = ALLOC.assert_zero_allocs("parse_user_id(valid)", || parse_user_id("/users/42"));
    assert_eq!(parsed_ok, Ok(42));

    let parsed_missing =
        ALLOC.assert_zero_allocs("parse_user_id(not found)", || parse_user_id("/orders/42"));
    assert_eq!(parsed_missing, Err(404));

    let parsed_bad = ALLOC.assert_zero_allocs("parse_user_id(bad id)", || {
        parse_user_id("/users/not-a-number")
    });
    assert_eq!(parsed_bad, Err(400));

    let health = ALLOC.assert_zero_allocs("admit_request(health bypass)", || {
        admit_request(10, 10, "GET", "/health")
    });
    assert_eq!(health, 200);

    let rejected = ALLOC.assert_zero_allocs("admit_request(backpressure 503)", || {
        admit_request(10, 10, "GET", "/users/42")
    });
    assert_eq!(rejected, 503);
}
