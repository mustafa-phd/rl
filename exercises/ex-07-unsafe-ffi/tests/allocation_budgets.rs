#![forbid(unsafe_code)]

use ex_07_unsafe_ffi::{OwnedBox, SharedCounter, split_at_mut_raw};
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

    let (_, non_zst_stats) = ALLOC.measure_stats(|| {
        let mut boxed = OwnedBox::new([0xABu8; 64]);
        assert_eq!(boxed.get()[0], 0xAB);
        boxed.get_mut()[0] = 0xCD;
        assert_eq!(boxed.get()[0], 0xCD);
    });
    assert!(
        non_zst_stats.allocs >= 1,
        "OwnedBox::<[u8; 64]> يجب أن يخصّص على الكومة: {non_zst_stats:?}"
    );
    assert_eq!(
        non_zst_stats.deallocs, non_zst_stats.allocs,
        "OwnedBox::<[u8; 64]> يجب أن يحرّر جميع التخصيصات عند Drop دون تسريب: {non_zst_stats:?}"
    );
    assert_eq!(
        non_zst_stats.bytes_deallocated, non_zst_stats.bytes_allocated,
        "OwnedBox::<[u8; 64]> يجب أن يحرّر كامل البايتات المخصّصة عند Drop: {non_zst_stats:?}"
    );

    let (_, zst_stats) = ALLOC.measure_stats(|| {
        let zst_box = OwnedBox::new(());
        let _ = zst_box.get();
    });
    assert_eq!(
        zst_stats.allocs, 0,
        "OwnedBox::<()> (ZST) يجب ألّا يجري أي تخصيص على الكومة: {zst_stats:?}"
    );
    assert_eq!(
        zst_stats.deallocs, 0,
        "OwnedBox::<()> (ZST) يجب ألّا يجري أي تحرير على الكومة: {zst_stats:?}"
    );
    assert_eq!(
        zst_stats.bytes_allocated, 0,
        "OwnedBox::<()> (ZST) يجب أن يخصّص صفر بايت: {zst_stats:?}"
    );
    assert_eq!(
        zst_stats.bytes_deallocated, 0,
        "OwnedBox::<()> (ZST) يجب أن يحرّر صفر بايت: {zst_stats:?}"
    );
}
