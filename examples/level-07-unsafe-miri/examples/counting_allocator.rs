//! مثال قابل للتشغيل: مخصّص ذاكرة مخصص (`GlobalAlloc`) يحسب التخصيصات والتحريرات ذريًا.
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator`
//!
//! > ملاحظة: نضع `#[global_allocator]` في هذا المثال المعزول بدل `src/lib.rs`
//! > حتى تبقى اختبارات المكتبة واختبارات **Miri** مستقلة عن خطافات المخصّص العام.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// مخصّص ذاكرة يلتف حول [`System`] ويُسجّل عدد العمليات والبايتات بعدّادات ذرّية.
struct CountingAllocator {
    allocs: AtomicUsize,
    deallocs: AtomicUsize,
    bytes_allocated: AtomicUsize,
    bytes_deallocated: AtomicUsize,
}

impl CountingAllocator {
    const fn new() -> Self {
        Self {
            allocs: AtomicUsize::new(0),
            deallocs: AtomicUsize::new(0),
            bytes_allocated: AtomicUsize::new(0),
            bytes_deallocated: AtomicUsize::new(0),
        }
    }

    fn snapshot(&self) -> AllocStats {
        AllocStats {
            allocs: self.allocs.load(Ordering::Relaxed),
            deallocs: self.deallocs.load(Ordering::Relaxed),
            bytes_allocated: self.bytes_allocated.load(Ordering::Relaxed),
            bytes_deallocated: self.bytes_deallocated.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct AllocStats {
    allocs: usize,
    deallocs: usize,
    bytes_allocated: usize,
    bytes_deallocated: usize,
}

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

// SAFETY: نفوّض التخصيص والتحرير مباشرة إلى `std::alloc::System` بنفس `Layout`،
// ولا نخصّص أي ذاكرة (ولا نستدعي `println!`) داخل `alloc` أو `dealloc` لتجنّب الاستدعاء اللانهائي.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.allocs.fetch_add(1, Ordering::Relaxed);
            self.bytes_allocated
                .fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.deallocs.fetch_add(1, Ordering::Relaxed);
        self.bytes_deallocated
            .fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }
}

fn main() {
    let before = ALLOC.snapshot();

    // نطاق داخلي لتنفيذ عدة تخصيصات على الكومة ثم تحريرها بالكامل عند نهاية النطاق
    {
        let mut numbers: Vec<u64> = Vec::with_capacity(64);
        for i in 0..64 {
            numbers.push(i * i);
        }
        let message = String::from("تتبّع التخصيصات عبر GlobalAlloc بدون تخصيص داخلي");
        assert_eq!(numbers.len(), 64);
        assert!(!message.is_empty());
    }

    // نلتقط اللقطة قبل الطباعة حتى تعكس عمليات النطاق أعلاه بدقة
    let after = ALLOC.snapshot();
    let delta_allocs = after.allocs - before.allocs;
    let delta_deallocs = after.deallocs - before.deallocs;
    let delta_bytes_alloc = after.bytes_allocated - before.bytes_allocated;
    let delta_bytes_dealloc = after.bytes_deallocated - before.bytes_deallocated;

    assert!(delta_allocs > 0, "expected at least one heap allocation");
    assert!(
        delta_deallocs > 0,
        "expected at least one heap deallocation"
    );

    println!("=== إحصائيات CountingAllocator ===");
    println!("التخصيصات (allocs)          : {delta_allocs}");
    println!("التحريرات (deallocs)        : {delta_deallocs}");
    println!("البايتات المخصّصة (bytes)    : {delta_bytes_alloc}");
    println!("البايتات المحرَّرة (bytes)   : {delta_bytes_dealloc}");
}
