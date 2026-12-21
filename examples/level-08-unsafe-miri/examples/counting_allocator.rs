//! مثال قابل للتشغيل: مخصّص ذاكرة مخصص (`GlobalAlloc`) يحسب التخصيصات والتحريرات ذريًا.
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --example counting_allocator`
//!
//! > ملاحظة: نضع `#[global_allocator]` في هذا المثال المعزول بدل `src/lib.rs`
//! > حتى تبقى اختبارات المكتبة واختبارات **Miri** مستقلة عن خطافات المخصّص العام.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cmp::Ordering as CmpOrdering;
use std::sync::atomic::{AtomicUsize, Ordering};

/// مخصّص ذاكرة يلتف حول [`System`] ويُسجّل عدد العمليات والبايتات بعدّادات ذرّية.
struct CountingAllocator {
    allocs: AtomicUsize,
    allocs_zeroed: AtomicUsize,
    reallocs: AtomicUsize,
    deallocs: AtomicUsize,
    bytes_allocated: AtomicUsize,
    bytes_deallocated: AtomicUsize,
}

impl CountingAllocator {
    const fn new() -> Self {
        Self {
            allocs: AtomicUsize::new(0),
            allocs_zeroed: AtomicUsize::new(0),
            reallocs: AtomicUsize::new(0),
            deallocs: AtomicUsize::new(0),
            bytes_allocated: AtomicUsize::new(0),
            bytes_deallocated: AtomicUsize::new(0),
        }
    }

    fn snapshot(&self) -> AllocStats {
        AllocStats {
            allocs: self.allocs.load(Ordering::Relaxed),
            allocs_zeroed: self.allocs_zeroed.load(Ordering::Relaxed),
            reallocs: self.reallocs.load(Ordering::Relaxed),
            deallocs: self.deallocs.load(Ordering::Relaxed),
            bytes_allocated: self.bytes_allocated.load(Ordering::Relaxed),
            bytes_deallocated: self.bytes_deallocated.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct AllocStats {
    allocs: usize,
    allocs_zeroed: usize,
    reallocs: usize,
    deallocs: usize,
    bytes_allocated: usize,
    bytes_deallocated: usize,
}

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

// SAFETY: نفوّض `alloc` و`alloc_zeroed` و`realloc` و`dealloc` مباشرةً إلى `std::alloc::System`
// بنفس `Layout` و`ptr` و`new_size` دون تغيير العقود، ولا نقوم بأي تخصيص على الكومة أو تنسيق
// (مثل `println!` أو `format!`) أو استخدام أقفال داخل أي دالة من دوال `GlobalAlloc`؛ فقط عمليات
// `AtomicUsize` خالية من الأقفال لتجنّب إعادة الدخول أو الاستدعاء اللانهائي أو الجمود.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: يضمن المستدعي صحة `layout` (حجم غير صفري)، والتفويض مباشر إلى `System`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.allocs.fetch_add(1, Ordering::Relaxed);
            self.bytes_allocated
                .fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: نفوّض مباشرةً إلى `System.alloc_zeroed` للاستفادة من المسار السريع للنظام (`calloc`/صفحات الصفر)
        // دون تخصيص داخلي أو تنسيق أو أقفال، ولا نحدّث العدّادات إلا عند نجاح التخصيص (`!ptr.is_null()`).
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.allocs.fetch_add(1, Ordering::Relaxed);
            self.allocs_zeroed.fetch_add(1, Ordering::Relaxed);
            self.bytes_allocated
                .fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: نفوّض مباشرةً إلى `System.realloc` للحفاظ على التوسيع في المكان (`mremap`/`realloc`)
        // دون تخصيص داخلي أو تنسيق أو أقفال. عند إرجاع مؤشر صفري تبقى الكتلة الأصلية حيّة،
        // لذلك نحدّث العدّادات فقط عندما يكون `new_ptr` غير صفري.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            self.reallocs.fetch_add(1, Ordering::Relaxed);
            match new_size.cmp(&layout.size()) {
                CmpOrdering::Greater => {
                    self.bytes_allocated
                        .fetch_add(new_size - layout.size(), Ordering::Relaxed);
                }
                CmpOrdering::Less => {
                    self.bytes_deallocated
                        .fetch_add(layout.size() - new_size, Ordering::Relaxed);
                }
                CmpOrdering::Equal => {}
            }
        }
        new_ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.deallocs.fetch_add(1, Ordering::Relaxed);
        self.bytes_deallocated
            .fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: يضمن المستدعي أن `ptr` خُصّص عبر هذا المخصّص بنفس `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }
}

fn main() {
    let before = ALLOC.snapshot();

    // نطاق داخلي لتنفيذ تخصيص عادي (`alloc`) وتخصيص مصفّر (`alloc_zeroed`) وتوسيع (`realloc`)
    // ثم تحرير جميع التخصيصات بالكامل عند نهاية النطاق.
    {
        // يختبر `alloc_zeroed` عبر تخصيص مخزن مؤقت مصفّر
        let zeroed = vec![0u8; 256];
        assert_eq!(zeroed.len(), 256);
        assert!(zeroed.iter().all(|&b| b == 0));

        // يختبر `realloc` عبر توسيع `Vec` بما يتجاوز سعته الابتدائية
        let mut numbers: Vec<u64> = Vec::with_capacity(4);
        for i in 0..64 {
            numbers.push(i * i);
        }
        assert_eq!(numbers.len(), 64);
        assert!(numbers.capacity() >= 64);

        let message = String::from("تتبّع التخصيصات عبر GlobalAlloc بدون تخصيص داخلي");
        assert!(!message.is_empty());
    }

    // نلتقط اللقطة قبل الطباعة حتى تعكس عمليات النطاق أعلاه بدقة
    let after = ALLOC.snapshot();
    let delta_allocs = after.allocs - before.allocs;
    let delta_allocs_zeroed = after.allocs_zeroed - before.allocs_zeroed;
    let delta_reallocs = after.reallocs - before.reallocs;
    let delta_deallocs = after.deallocs - before.deallocs;
    let delta_bytes_alloc = after.bytes_allocated - before.bytes_allocated;
    let delta_bytes_dealloc = after.bytes_deallocated - before.bytes_deallocated;

    assert!(delta_allocs > 0, "expected at least one heap allocation");
    assert!(
        delta_allocs_zeroed > 0,
        "expected at least one alloc_zeroed call"
    );
    assert!(delta_reallocs > 0, "expected at least one realloc call");
    assert_eq!(
        delta_allocs, delta_deallocs,
        "expected every allocation in scope to be deallocated"
    );
    assert_eq!(
        delta_bytes_alloc, delta_bytes_dealloc,
        "expected allocated and deallocated bytes to match"
    );

    println!("=== إحصائيات CountingAllocator ===");
    println!("التخصيصات (allocs)           : {delta_allocs}");
    println!("التخصيصات المصفّرة (zeroed)   : {delta_allocs_zeroed}");
    println!("إعادة التخصيص (reallocs)     : {delta_reallocs}");
    println!("التحريرات (deallocs)         : {delta_deallocs}");
    println!("البايتات المخصّصة (bytes)     : {delta_bytes_alloc}");
    println!("البايتات المحرَّرة (bytes)    : {delta_bytes_dealloc}");
}
