use std::hint::black_box;
use std::panic::catch_unwind;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use rl_alloc_counter::{
    AllocDelta, AllocStats, CountingAllocator, assert_zero_allocs, measure_allocs, measure_stats,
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

/// Runs baseline `CountingAllocator` checks on the current thread.
#[test]
fn counting_allocator_behavior() {
    assert_zero_alloc_paths();
    assert_alloc_zeroed_realloc_and_dealloc_accounting();
    assert_zero_alloc_helper_panics_on_heap_allocation();
}

/// Regression test proving that continuous heap allocations on a background thread
/// do not pollute `assert_zero_allocs`, `measure_allocs`, or `measure_stats` on the
/// measuring thread, while process-wide `snapshot()` continues to observe them.
#[test]
fn thread_scoped_measurement_ignores_background_thread_allocations() {
    let start_barrier = Arc::new(Barrier::new(2));
    let stop = Arc::new(AtomicBool::new(false));
    let bg_iters = Arc::new(AtomicUsize::new(0));

    let bg_barrier = Arc::clone(&start_barrier);
    let bg_stop = Arc::clone(&stop);
    let bg_counter = Arc::clone(&bg_iters);

    let handle = thread::spawn(move || {
        bg_barrier.wait();
        while !bg_stop.load(Ordering::Relaxed) {
            let mut buf: Vec<u8> = Vec::with_capacity(16);
            buf.extend_from_slice(&[7u8; 64]);
            let zeroed = vec![0u8; 128];
            let s = String::from("background-noise-allocation");
            black_box((&buf, &zeroed, &s));
            bg_counter.fetch_add(1, Ordering::Release);
            thread::yield_now();
        }
    });

    let global_before = ALLOC.snapshot();
    start_barrier.wait();

    // Wait until the background thread has actually completed some allocations.
    while bg_iters.load(Ordering::Acquire) < 4 {
        thread::yield_now();
    }

    let rounds: usize = if cfg!(miri) { 8 } else { 64 };
    for _ in 0..rounds {
        let sum = assert_zero_allocs(&ALLOC, "zero-alloc under background noise", || {
            (0u64..32).fold(0u64, |acc, n| acc.wrapping_add(black_box(n)))
        });
        assert_eq!(sum, 496);

        let (_, zero_stats) = measure_stats(&ALLOC, || black_box(123usize).wrapping_mul(3));
        assert_eq!(zero_stats, AllocStats::default());

        let (boxed, box_delta) = measure_allocs(&ALLOC, || black_box(Box::new(black_box(99u64))));
        assert_eq!(*boxed, 99);
        assert_eq!(box_delta, AllocDelta::new(1, 0));

        let (_, exact_stats) = measure_stats(&ALLOC, || {
            let mut v: Vec<u8> = Vec::with_capacity(32);
            v.push(black_box(1));
            let z = vec![0u8; 64];
            black_box((&v, &z));
        });
        assert_eq!(exact_stats.allocs, 2);
        assert_eq!(exact_stats.allocs_zeroed, 1);
        assert_eq!(exact_stats.reallocs, 0);
        assert_eq!(exact_stats.deallocs, 2);
        assert_eq!(exact_stats.bytes_allocated, 32 + 64);
        assert_eq!(exact_stats.bytes_deallocated, 32 + 64);
        thread::yield_now();
    }

    let observed_iters = bg_iters.load(Ordering::Acquire);
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("background allocator thread panicked");

    let global_after = ALLOC.snapshot();
    let global_delta = global_after.delta_since(global_before);
    assert!(
        observed_iters >= 4,
        "expected background thread to run at least 4 iterations, saw {observed_iters}"
    );
    assert!(
        global_delta.allocs > rounds * 3,
        "process-wide snapshot() must include background thread allocations: {global_delta:?}"
    );
}

/// Verifies nested measurement scopes and RAII state restoration when a measured closure panics.
#[test]
fn nested_scopes_and_panic_unwind_restore_thread_state() {
    // Nested scopes on the same thread: outer observes inner + outer allocations.
    let (_, outer_delta) = measure_allocs(&ALLOC, || {
        let a = black_box(Box::new(black_box(1u64)));
        let (_, inner_delta) = measure_allocs(&ALLOC, || {
            let b = black_box(Box::new(black_box(2u64)));
            let c = black_box(Box::new(black_box(3u64)));
            black_box((b, c))
        });
        assert_eq!(inner_delta, AllocDelta::new(2, 0));
        black_box(a)
    });
    assert_eq!(outer_delta, AllocDelta::new(3, 0));

    // Panic inside a top-level measurement scope must restore TLS via MeasureGuard::drop.
    let top_level_panic = catch_unwind(|| {
        let _ = measure_stats(&ALLOC, || {
            let tmp = Vec::<u8>::with_capacity(64);
            black_box(&tmp);
            panic!("intentional panic inside top-level measure_stats");
        });
    });
    assert!(top_level_panic.is_err());

    // Subsequent measurements on the same thread must still be exact.
    assert_zero_allocs(&ALLOC, "post-panic zero alloc", || black_box(7usize) + 1);
    let (_, post_panic_delta) = measure_allocs(&ALLOC, || black_box(Box::new(black_box(10u64))));
    assert_eq!(post_panic_delta, AllocDelta::new(1, 0));

    // Panic inside a nested measurement scope caught by the outer scope must restore outer depth.
    let (_, outer_after_caught_panic) = measure_allocs(&ALLOC, || {
        let _ = catch_unwind(|| {
            let _ = measure_allocs(&ALLOC, || {
                let tmp = Vec::<u8>::with_capacity(32);
                black_box(&tmp);
                panic!("intentional panic inside nested measure_allocs");
            });
        });
        let after = black_box(Box::new(black_box(42u64)));
        black_box(after)
    });
    assert!(
        outer_after_caught_panic.allocs >= 2,
        "outer scope must remain active after inner panic unwind: {outer_after_caught_panic:?}"
    );

    // After the outer scope finishes, TLS state must be completely clean again.
    assert_zero_allocs(&ALLOC, "post-nested-panic zero alloc", || {
        black_box(99u64).wrapping_mul(2)
    });
}
