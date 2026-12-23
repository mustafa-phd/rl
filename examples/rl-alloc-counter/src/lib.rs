#![deny(unsafe_op_in_unsafe_fn)]

//! مخصّص عدّ التخصيصات المشترك للاختبارات والأمثلة (`dev-dependencies` فقط) عبر مساحة عمل الدورة.
//!
//! تجمع هذه الحزمة المعزولة التنفيذ الوحيد المدقَّق لـ [`GlobalAlloc`] فوق [`System`] بصفر
//! تبعيات خارجية، مع واجهة قياس نطاقية ([`CountingAllocator`] و [`AllocStats`] و [`AllocDelta`]
//! و [`measure_allocs`] و [`assert_zero_allocs`]) بحيث تبقى اختبارات ميزانية التخصيص وأمثلة
//! المستويات خالية تمامًا من كتل `unsafe` المكرَّرة.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cmp::Ordering as CmpOrdering;
use std::sync::atomic::{AtomicUsize, Ordering};

/// مخصّص ذاكرة يلتف حول [`System`] ويُسجّل عدد العمليات والبايتات بعدّادات ذرّية خالية من الأقفال.
pub struct CountingAllocator {
    allocs: AtomicUsize,
    allocs_zeroed: AtomicUsize,
    reallocs: AtomicUsize,
    deallocs: AtomicUsize,
    bytes_allocated: AtomicUsize,
    bytes_deallocated: AtomicUsize,
}

impl CountingAllocator {
    /// ينشئ مخصّصًا بعدّادات صفرية قابلًا للاستخدام كـ `#[global_allocator]` ثابت.
    pub const fn new() -> Self {
        Self {
            allocs: AtomicUsize::new(0),
            allocs_zeroed: AtomicUsize::new(0),
            reallocs: AtomicUsize::new(0),
            deallocs: AtomicUsize::new(0),
            bytes_allocated: AtomicUsize::new(0),
            bytes_deallocated: AtomicUsize::new(0),
        }
    }

    /// يلتقط لقطة فورية متسقة لجميع عدّادات التخصيص والتحرير والبايتات.
    pub fn snapshot(&self) -> AllocStats {
        AllocStats {
            allocs: self.allocs.load(Ordering::SeqCst),
            allocs_zeroed: self.allocs_zeroed.load(Ordering::SeqCst),
            reallocs: self.reallocs.load(Ordering::SeqCst),
            deallocs: self.deallocs.load(Ordering::SeqCst),
            bytes_allocated: self.bytes_allocated.load(Ordering::SeqCst),
            bytes_deallocated: self.bytes_deallocated.load(Ordering::SeqCst),
        }
    }

    /// ينفّذ الدالة `f` ويُرجع نتيجتها مع فرق الإحصاءات الكاملة ([`AllocStats`]) خلال النطاق.
    pub fn measure_stats<T>(&self, f: impl FnOnce() -> T) -> (T, AllocStats) {
        let before = self.snapshot();
        let result = f();
        let after = self.snapshot();
        (result, after.delta_since(before))
    }

    /// ينفّذ الدالة `f` ويُرجع نتيجتها مع فرق التخصيصات وإعادات التخصيص ([`AllocDelta`]).
    pub fn measure_allocs<T>(&self, f: impl FnOnce() -> T) -> (T, AllocDelta) {
        let (result, stats) = self.measure_stats(f);
        (result, stats.to_delta())
    }

    /// يتحقق من أن الدالة `f` لا تُجري أي تخصيص أو إعادة تخصيص على الكومة، وإلا يُطلق panic واضحًا.
    pub fn assert_zero_allocs<T>(&self, label: &str, f: impl FnOnce() -> T) -> T {
        let (result, delta) = self.measure_allocs(f);
        assert_eq!(
            delta,
            AllocDelta::ZERO,
            "{label} must perform zero heap allocations: {delta:?}"
        );
        result
    }
}

impl Default for CountingAllocator {
    fn default() -> Self {
        Self::new()
    }
}

/// لقطة كاملة لإحصاءات التخصيص والتحرير وحجم البايتات التي سجلها [`CountingAllocator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocStats {
    pub allocs: usize,
    pub allocs_zeroed: usize,
    pub reallocs: usize,
    pub deallocs: usize,
    pub bytes_allocated: usize,
    pub bytes_deallocated: usize,
}

impl AllocStats {
    /// يحسب الفرق بين اللقطة الحالية ولقطة سابقة (`self - before`).
    pub const fn delta_since(self, before: Self) -> Self {
        Self {
            allocs: self.allocs.saturating_sub(before.allocs),
            allocs_zeroed: self.allocs_zeroed.saturating_sub(before.allocs_zeroed),
            reallocs: self.reallocs.saturating_sub(before.reallocs),
            deallocs: self.deallocs.saturating_sub(before.deallocs),
            bytes_allocated: self.bytes_allocated.saturating_sub(before.bytes_allocated),
            bytes_deallocated: self
                .bytes_deallocated
                .saturating_sub(before.bytes_deallocated),
        }
    }

    /// يستخلص ملخّص التخصيصات وإعادات التخصيص ([`AllocDelta`]) لاختبارات الميزانية.
    pub const fn to_delta(&self) -> AllocDelta {
        AllocDelta {
            allocs: self.allocs,
            reallocs: self.reallocs,
        }
    }
}

/// فرق التخصيصات وإعادات التخصيص المقيسة عبر نطاق تنفيذ واحد.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllocDelta {
    pub allocs: usize,
    pub reallocs: usize,
}

impl AllocDelta {
    /// قيمة الميزانية الصفرية (صفر تخصيصات وصفر إعادات تخصيص).
    pub const ZERO: Self = Self {
        allocs: 0,
        reallocs: 0,
    };

    /// ينشئ قيمة [`AllocDelta`] محدَّدة لعدد التخصيصات وإعادات التخصيص.
    pub const fn new(allocs: usize, reallocs: usize) -> Self {
        Self { allocs, reallocs }
    }

    /// يُعيد `true` إذا لم يحدث أي تخصيص أو إعادة تخصيص خلال النطاق.
    pub const fn is_zero(self) -> bool {
        self.allocs == 0 && self.reallocs == 0
    }
}

/// دالة مساعدة حرة لقياس [`AllocDelta`] باستخدام مخصّص [`CountingAllocator`] مُمرَّر.
pub fn measure_allocs<T>(allocator: &CountingAllocator, f: impl FnOnce() -> T) -> (T, AllocDelta) {
    allocator.measure_allocs(f)
}

/// دالة مساعدة حرة لقياس [`AllocStats`] الكاملة باستخدام مخصّص [`CountingAllocator`] مُمرَّر.
pub fn measure_stats<T>(allocator: &CountingAllocator, f: impl FnOnce() -> T) -> (T, AllocStats) {
    allocator.measure_stats(f)
}

/// دالة مساعدة حرة لتأكيد انعدام التخصيص على الكومة باستخدام مخصّص [`CountingAllocator`] مُمرَّر.
pub fn assert_zero_allocs<T>(
    allocator: &CountingAllocator,
    label: &str,
    f: impl FnOnce() -> T,
) -> T {
    allocator.assert_zero_allocs(label, f)
}

// SAFETY: Delegates `alloc`, `alloc_zeroed`, `realloc`, and `dealloc` directly to
// `std::alloc::System` with identical `Layout`, pointer, and size arguments, without
// performing any heap allocation, formatting, or locking inside any `GlobalAlloc` hook;
// only lock-free `AtomicUsize` operations are executed to prevent re-entrancy or deadlocks.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees a valid non-zero `layout`; delegated directly to `System`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.allocs.fetch_add(1, Ordering::SeqCst);
            self.bytes_allocated
                .fetch_add(layout.size(), Ordering::SeqCst);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller guarantees a valid non-zero `layout`; delegated directly to
        // `System.alloc_zeroed` so OS zero-page fast paths (`calloc`) are preserved.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.allocs.fetch_add(1, Ordering::SeqCst);
            self.allocs_zeroed.fetch_add(1, Ordering::SeqCst);
            self.bytes_allocated
                .fetch_add(layout.size(), Ordering::SeqCst);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::realloc` preconditions; delegated directly to
        // `System.realloc`. Counters are updated only when `new_ptr` is non-null because the
        // original allocation remains live on failure.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            self.reallocs.fetch_add(1, Ordering::SeqCst);
            match new_size.cmp(&layout.size()) {
                CmpOrdering::Greater => {
                    self.bytes_allocated
                        .fetch_add(new_size - layout.size(), Ordering::SeqCst);
                }
                CmpOrdering::Less => {
                    self.bytes_deallocated
                        .fetch_add(layout.size() - new_size, Ordering::SeqCst);
                }
                CmpOrdering::Equal => {}
            }
        }
        new_ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.deallocs.fetch_add(1, Ordering::SeqCst);
        self.bytes_deallocated
            .fetch_add(layout.size(), Ordering::SeqCst);
        // SAFETY: Caller guarantees `ptr` was allocated by this allocator with `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}
