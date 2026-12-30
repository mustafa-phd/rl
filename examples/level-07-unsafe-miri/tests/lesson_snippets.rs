//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 7 المستخرجة حيًّا عبر `rl-snippet-harness`.

use std::mem::MaybeUninit;

use level_07_unsafe_miri::{MiniCell, TaggedRef, init_array_with, split_at_mut_raw};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[test]
fn l71_extracted_copy_prefix_into_uninit_initializes_bounded_prefix() {
    l71_copy_prefix_into_uninit::run();
    let mut small = [const { MaybeUninit::<u8>::uninit() }; 3];
    let clipped = l71_copy_prefix_into_uninit::copy_prefix_into_uninit(&mut small, b"abcdef");
    assert_eq!(clipped, b"abc");
}

#[test]
fn l72_extracted_tagged_ref_preserves_provenance_and_recovers_tag() {
    let (recovered_tag, target_val) = l72_tagged_ref::run();
    assert_eq!(recovered_tag, 0b101);
    assert_eq!(target_val, 42);
}

#[test]
fn l73_extracted_codec_mode_try_from_rejects_unknown_c_discriminants() {
    use l73_codec_mode::CodecMode;

    assert!(matches!(CodecMode::try_from(0), Ok(CodecMode::Fast)));
    assert!(matches!(CodecMode::try_from(1), Ok(CodecMode::Verified)));
    assert!(matches!(CodecMode::try_from(-1), Err(-1)));
    assert!(matches!(CodecMode::try_from(99), Err(99)));
}

#[test]
fn l74_extracted_dealloc_guard_handles_zst_and_heap_allocation_safely() {
    l74_dealloc_guard::run();
    let layout = std::alloc::Layout::new::<u64>();
    // SAFETY: `layout` has non-zero size for `u64`.
    let raw = unsafe { std::alloc::alloc(layout) }.cast::<u64>();
    let ptr = std::ptr::NonNull::new(raw).expect("non-null allocation");
    // SAFETY: `ptr` is valid for writes of `u64` and then dropped via `drop_slot`.
    unsafe {
        ptr.as_ptr().write(0xDEAD_BEEF);
        l74_dealloc_guard::drop_slot(ptr, layout);
    }
}

#[test]
fn l74_extracted_stage_guard_drops_only_on_unwind_path() {
    let (pair, drops) = l74_stage_guard::run();
    assert_eq!(pair, (10, 20));
    assert_eq!(drops, 1);
}

#[test]
fn l75_extracted_check_range_blocks_overflow_and_out_of_bounds() {
    l75_check_range::run();
    assert_eq!(l75_check_range::check_range(16, 12, 4), Some(16));
    assert_eq!(l75_check_range::check_range(16, 12, 5), None);
    assert_eq!(l75_check_range::check_range(16, usize::MAX - 2, 3), None);
}

#[test]
fn l76_extracted_read_i32_uses_rust_2024_raw_const_pointer() {
    l76_read_i32::run();
    let x = 77;
    // SAFETY: `&raw const x` points to initialized and aligned `x`.
    let v = unsafe { l76_read_i32::read_i32(&raw const x) };
    assert_eq!(v, 77);
}

#[test]
fn l7_companion_crate_parity_and_expanded_snippets() {
    l71_null_ptr_size::run();
    l72_update_and_read::run();
    l73_offset_of_layout::run();
    l73_ffi_size_of::run();
    l75_get_mut_bounds::run();
    l75_atomic_race_free::run();
    l75_checked_slice::run();

    // Parity with `level_07_unsafe_miri` companion crate APIs.
    let val: u64 = 42;
    let tagged = TaggedRef::try_from_ref(&val, 0b101).expect("u64 alignment holds 3 tag bits");
    assert_eq!(tagged.tag(), 0b101);
    assert_eq!(*tagged.as_ref(), 42);

    let initialized: [usize; 4] = init_array_with(|i| i * 10);
    assert_eq!(initialized, [0, 10, 20, 30]);

    let cell = MiniCell::new(7u32);
    cell.set(99);
    assert_eq!(cell.get(), 99);

    let mut data = [1u32, 2, 3, 4];
    let (left, right) = split_at_mut_raw(&mut data, 2);
    assert_eq!(left, &[1, 2]);
    assert_eq!(right, &[3, 4]);
}
