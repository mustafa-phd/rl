#![forbid(unsafe_code)]

use ex_12_invariants::{
    BoundedIndex, PositiveBalance, binary_search_sorted, clamp_u32, read_slot, safe_midpoint,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_12_invariants_allocation_budgets() {
    let mid = ALLOC.assert_zero_allocs("safe_midpoint", || safe_midpoint(u32::MAX - 2, u32::MAX));
    assert_eq!(mid, u32::MAX - 1);

    let clamped = ALLOC.assert_zero_allocs("clamp_u32", || clamp_u32(42, 10, 30));
    assert_eq!(clamped, 30);

    let sorted = [1u32, 4, 9, 16, 25];
    let found =
        ALLOC.assert_zero_allocs("binary_search_sorted", || binary_search_sorted(&sorted, 16));
    assert_eq!(found, Some(3));

    let table = [10u32, 20, 30, 40];
    let slot = ALLOC.assert_zero_allocs("BoundedIndex::new + read_slot", || {
        let idx = BoundedIndex::<4>::new(2).expect("2 < 4");
        read_slot(&table, idx)
    });
    assert_eq!(slot, 30);

    let remaining = ALLOC.assert_zero_allocs("PositiveBalance::sub", || {
        PositiveBalance::new(100).and_then(|b| b.sub(25))
    });
    assert_eq!(remaining.map(PositiveBalance::get), Some(75));
}
