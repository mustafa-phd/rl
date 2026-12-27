#![forbid(unsafe_code)]

use ex_04_atomics::{BoundedCounter, DropBarrier, OnceSignal};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_04_atomics_allocation_budgets() {
    let counter = BoundedCounter::new(2);
    let first = ALLOC.assert_zero_allocs("BoundedCounter::try_increment(1)", || {
        counter.try_increment()
    });
    assert_eq!(first, Some(1));

    let signal = OnceSignal::new();
    let published = ALLOC.assert_zero_allocs("OnceSignal::publish", || signal.publish(42));
    assert!(published);
    let read = ALLOC.assert_zero_allocs("OnceSignal::try_read", || signal.try_read());
    assert_eq!(read, Some(42));

    let barrier = DropBarrier::new(1);
    let last_owner = ALLOC.assert_zero_allocs("DropBarrier::release_one", || barrier.release_one());
    assert!(last_owner);
}
