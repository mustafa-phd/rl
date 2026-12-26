#![cfg(not(loom))]
#![forbid(unsafe_code)]

use level_04_loom::{BoundedCounter, oneshot};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

/// Runs in a dedicated integration test target guarded by `cfg(not(loom))` so
/// `CountingAllocator` never conflicts with `loom` model-checking instrumentation.
#[test]
fn level_04_loom_allocation_budgets() {
    let counter = ALLOC.assert_zero_allocs("BoundedCounter::new", || BoundedCounter::new(3));
    let inc1 = ALLOC.assert_zero_allocs("BoundedCounter::try_increment(1)", || {
        counter.try_increment()
    });
    assert_eq!(inc1, Some(1));
    assert_eq!(counter.try_increment(), Some(2));
    assert_eq!(counter.try_increment(), Some(3));
    let capped = ALLOC.assert_zero_allocs("BoundedCounter::try_increment(capped)", || {
        counter.try_increment()
    });
    assert_eq!(capped, None);
    assert_eq!(counter.current(), 3);
    assert_eq!(counter.max(), 3);

    // oneshot::<u64>() allocates exactly one shared Arc<OneShotInner<u64>> with zero reallocs.
    let (tx, rx) = ALLOC.assert_exact_allocs(
        "oneshot::<u64>() channel allocation",
        AllocDelta::new(1, 0),
        oneshot::<u64>,
    );
    let received = ALLOC.assert_zero_allocs("oneshot send + try_recv", || {
        tx.send(42);
        rx.try_recv()
    });
    assert!(matches!(received, Ok(42)));
}
