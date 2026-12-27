#![forbid(unsafe_code)]

use std::borrow::Cow;

use ex_02_typestate::{
    AccessEvent, Counter, extract_admin_id, max_metric_value, normalize_slashes, parse_endpoint,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_02_typestate_allocation_budgets() {
    let anon = AccessEvent::Anonymous;
    let admin_id =
        ALLOC.assert_zero_allocs("extract_admin_id(anonymous)", || extract_admin_id(&anon));
    assert_eq!(admin_id, None);

    let endpoint = ALLOC.assert_zero_allocs("parse_endpoint(valid)", || {
        parse_endpoint("api.internal:443")
    });
    assert_eq!(endpoint, Some(("api.internal", 443)));

    let clean_path = ALLOC.assert_zero_allocs("normalize_slashes(clean)", || {
        normalize_slashes("/api/v1/health")
    });
    assert!(matches!(clean_path, Cow::Borrowed("/api/v1/health")));

    let counters = [
        Counter {
            name: "req",
            count: 12,
        },
        Counter {
            name: "err",
            count: 3,
        },
    ];
    let max_val = ALLOC.assert_zero_allocs("max_metric_value", || max_metric_value(&counters));
    assert_eq!(max_val, Some(12));
}
