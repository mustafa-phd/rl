//! مثال قابل للتشغيل: مخصّص ذاكرة مخصص (`GlobalAlloc`) يحسب التخصيصات والتحريرات ذريًا.
//!
//! شغّله عبر:
//! `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator`
//!
//! > ملاحظة: نضع `#[global_allocator]` في هذا المثال المعزول بدل `src/lib.rs`
//! > حتى تبقى اختبارات المكتبة واختبارات **Miri** مستقلة عن خطافات المخصّص العام،
//! > ونستورد التنفيذ المرجعي الوحيد [`CountingAllocator`] من حزمة `rl-alloc-counter`.

#![forbid(unsafe_code)]

use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn main() {
    // نطاق داخلي لتنفيذ تخصيص عادي (`alloc`) وتخصيص مصفّر (`alloc_zeroed`) وتوسيع (`realloc`)
    // ثم تحرير جميع التخصيصات بالكامل عند نهاية النطاق قبل الطباعة.
    let (_, stats) = ALLOC.measure_stats(|| {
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
    });

    let delta_allocs = stats.allocs;
    let delta_allocs_zeroed = stats.allocs_zeroed;
    let delta_reallocs = stats.reallocs;
    let delta_deallocs = stats.deallocs;
    let delta_bytes_alloc = stats.bytes_allocated;
    let delta_bytes_dealloc = stats.bytes_deallocated;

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
