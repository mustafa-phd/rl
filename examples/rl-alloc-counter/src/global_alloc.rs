//! التنفيذ المعزول لـ `GlobalAlloc` فوق `std::alloc::System` في `rl-alloc-counter`.

use std::alloc::{GlobalAlloc, Layout, System};

use crate::CountingAllocator;

// SAFETY: Delegates `alloc`, `alloc_zeroed`, `realloc`, and `dealloc` directly to
// `std::alloc::System` with identical `Layout`, pointer, and size arguments, without
// performing any heap allocation, formatting, or locking inside any `GlobalAlloc` hook.
// Process-wide totals use lock-free `AtomicUsize` operations, and thread-scoped counters
// use `const`-initialized `thread_local!` storage (`Cell<usize>`/`Cell<bool>` with no
// destructor) accessed via `try_with` and guarded by `in_hook` so hooks never panic,
// deadlock, or allocate recursively even during thread teardown (`AccessError`).
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees a valid non-zero `layout`; delegated directly to `System`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.on_alloc(layout.size(), false);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees a valid non-zero `layout`; delegated directly to
        // `System.alloc_zeroed` so OS zero-page fast paths (`calloc`) are preserved.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.on_alloc(layout.size(), true);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::realloc` preconditions; delegated directly to
        // `System.realloc`. Counters are updated only when `new_ptr` is non-null because the
        // original allocation remains live on failure.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            self.on_realloc(layout.size(), new_size);
        }
        new_ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.on_dealloc(layout.size());
        // SAFETY: Caller guarantees `ptr` was allocated by this allocator with `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}
