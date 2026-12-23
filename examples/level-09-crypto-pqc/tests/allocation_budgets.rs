use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use level_09_crypto_pqc::framing::{
    QUIC_VARINT_MAX, QuicVarintError, decode_quic_varint, encode_quic_varint,
};

struct CountingAllocator {
    allocs: AtomicUsize,
    reallocs: AtomicUsize,
}

impl CountingAllocator {
    const fn new() -> Self {
        Self {
            allocs: AtomicUsize::new(0),
            reallocs: AtomicUsize::new(0),
        }
    }

    fn snapshot(&self) -> (usize, usize) {
        (
            self.allocs.load(Ordering::SeqCst),
            self.reallocs.load(Ordering::SeqCst),
        )
    }
}

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

// SAFETY: Delegates directly to `std::alloc::System` with identical layouts and pointers,
// using only lock-free atomic counters to avoid re-entrancy or internal heap allocations.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees valid non-zero `layout`; delegated directly to `System`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.allocs.fetch_add(1, Ordering::SeqCst);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees valid non-zero `layout`; delegated directly to `System`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.allocs.fetch_add(1, Ordering::SeqCst);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::realloc` preconditions; delegated directly to `System`.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            self.reallocs.fetch_add(1, Ordering::SeqCst);
        }
        new_ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Caller guarantees `ptr` was allocated by this allocator with `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AllocDelta {
    allocs: usize,
    reallocs: usize,
}

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    let (allocs_before, reallocs_before) = ALLOC.snapshot();
    let result = f();
    let (allocs_after, reallocs_after) = ALLOC.snapshot();
    (
        result,
        AllocDelta {
            allocs: allocs_after - allocs_before,
            reallocs: reallocs_after - reallocs_before,
        },
    )
}

fn assert_quic_varint_zero_allocs() {
    let cases = [
        (0u64, 1usize),
        (63, 1),
        (64, 2),
        (16_383, 2),
        (16_384, 4),
        (1_073_741_823, 4),
        (1_073_741_824, 8),
        (QUIC_VARINT_MAX, 8),
    ];

    for (value, expected_len) in cases {
        let (encoded, enc_delta) = measure_allocs(|| encode_quic_varint(value));
        let encoded = encoded.expect("valid varint must encode");
        assert_eq!(encoded.len(), expected_len);
        assert_eq!(
            enc_delta,
            AllocDelta {
                allocs: 0,
                reallocs: 0
            },
            "encode_quic_varint({value}) must perform zero heap allocations: {enc_delta:?}"
        );

        let (decoded, dec_delta) = measure_allocs(|| decode_quic_varint(&encoded));
        assert_eq!(decoded, Ok((value, &[][..])));
        assert_eq!(
            dec_delta,
            AllocDelta {
                allocs: 0,
                reallocs: 0
            },
            "decode_quic_varint({value}) must perform zero heap allocations: {dec_delta:?}"
        );
    }

    let (oob_res, oob_delta) = measure_allocs(|| encode_quic_varint(QUIC_VARINT_MAX + 1));
    assert_eq!(oob_res, Err(QuicVarintError::ValueOutOfRange));
    assert_eq!(
        oob_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );
}

/// Runs all level-09-crypto-pqc allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn framing_allocation_budgets() {
    assert_quic_varint_zero_allocs();
}
