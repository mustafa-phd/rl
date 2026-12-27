#![forbid(unsafe_code)]

use ex_07_unsafe_ffi::{SharedCounter, split_at_mut_raw};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_07_unsafe_ffi_allocation_budgets() {
    let mut data = [1u32, 2, 3, 4];
    ALLOC.assert_zero_allocs("split_at_mut_raw", || {
        let (left, right) = split_at_mut_raw(&mut data, 2);
        left[0] += 10;
        right[1] += 20;
    });
    assert_eq!(data, [11, 2, 3, 24]);

    let counter = SharedCounter::new(10);
    let next = ALLOC.assert_zero_allocs("SharedCounter::inc", || counter.inc());
    assert_eq!(next, 11);
    let current = ALLOC.assert_zero_allocs("SharedCounter::get", || counter.get());
    assert_eq!(current, 11);
}
