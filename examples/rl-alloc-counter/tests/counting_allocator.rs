use std::hint::black_box;
use std::panic::catch_unwind;

use rl_alloc_counter::{
    AllocDelta, CountingAllocator, assert_zero_allocs, measure_allocs, measure_stats,
};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn assert_zero_alloc_paths() {
    let sum = assert_zero_allocs(&ALLOC, "stack arithmetic", || {
        (0u64..64).fold(0u64, |acc, n| acc.wrapping_add(black_box(n)))
    });
    assert_eq!(sum, 2016);

    let (val, delta) = measure_allocs(&ALLOC, || black_box(42usize) * 2);
    assert_eq!(val, 84);
    assert_eq!(delta, AllocDelta::ZERO);
    assert!(delta.is_zero());
}

fn assert_alloc_zeroed_realloc_and_dealloc_accounting() {
    let (_, stats) = measure_stats(&ALLOC, || {
        let zeroed = vec![0u8; 256];
        assert_eq!(black_box(&zeroed).len(), 256);

        let mut numbers: Vec<u64> = Vec::with_capacity(4);
        for i in 0..64 {
            numbers.push(i * i);
        }
        numbers.truncate(8);
        numbers.shrink_to_fit();
        assert_eq!(black_box(&numbers).len(), 8);

        let message = String::from("rl-alloc-counter verification");
        assert!(!black_box(&message).is_empty());
    });

    assert!(stats.allocs > 0, "expected at least one allocation");
    assert!(
        stats.allocs_zeroed > 0,
        "expected at least one alloc_zeroed call"
    );
    assert!(stats.reallocs > 0, "expected at least one realloc call");
    assert_eq!(
        stats.allocs, stats.deallocs,
        "every allocation in scope must be deallocated"
    );
    assert_eq!(
        stats.bytes_allocated, stats.bytes_deallocated,
        "allocated and deallocated byte counts must match"
    );
    assert_eq!(
        stats.to_delta(),
        AllocDelta::new(stats.allocs, stats.reallocs)
    );
}

fn assert_zero_alloc_helper_panics_on_heap_allocation() {
    let outcome = catch_unwind(|| {
        let _ = ALLOC.assert_zero_allocs("intentional heap alloc", || {
            let v: Vec<u8> = Vec::with_capacity(32);
            black_box(v)
        });
    });
    assert!(
        outcome.is_err(),
        "assert_zero_allocs must panic when the closure allocates on the heap"
    );
}

/// Runs all `CountingAllocator` checks sequentially in a single test thread so the
/// global allocator observes deterministic counts without parallel test noise.
#[test]
fn counting_allocator_behavior() {
    assert_zero_alloc_paths();
    assert_alloc_zeroed_realloc_and_dealloc_accounting();
    assert_zero_alloc_helper_panics_on_heap_allocation();
}
