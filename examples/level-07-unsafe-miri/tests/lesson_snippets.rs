//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 7 المستخرجة حيًّا عبر `rl-snippet-harness`.

use std::mem::MaybeUninit;

use level_07_unsafe_miri::{MiniCell, TaggedRef, init_array_with, split_at_mut_raw};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/extra.rs"]
mod extra;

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
    struct DropSpy<'a>(&'a std::cell::Cell<usize>);
    impl Drop for DropSpy<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    l74_dealloc_guard::run();
    let dropped = std::cell::Cell::new(0usize);
    let layout = std::alloc::Layout::new::<DropSpy<'_>>();
    // SAFETY: `layout` has non-zero size for `DropSpy`.
    let raw = unsafe { std::alloc::alloc(layout) }.cast::<DropSpy<'_>>();
    let ptr = std::ptr::NonNull::new(raw).expect("non-null allocation");
    // SAFETY: `ptr` is valid for writes of `DropSpy` and then dropped + deallocated via `drop_slot`.
    unsafe {
        ptr.as_ptr().write(DropSpy(&dropped));
        assert_eq!(l74_dealloc_guard::drop_slot(ptr, layout), ());
    }
    assert_eq!(dropped.get(), 1);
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
    assert_eq!(l71_null_ptr_size::run(), (true, true, true));
    assert_eq!(l71_raw_mut_add::run(), 50);
    assert_eq!(l71_base_add_two::run(), 30);
    assert!(l71_maybe_uninit_string::run());

    assert_eq!(l72_update_and_read::run(), (2, 42));
    assert_eq!(l72_provenance_arr::run(), [11, 22]);
    assert_eq!(l72_local_gauge::run(), 20);
    assert_eq!(l72_raw_ptr_write::run(), 30);
    assert_eq!(l72_packed_header::run(), (1, 200));

    assert_eq!(l73_offset_of_layout::run(), (7, 12, 4, 8));
    assert_eq!(l73_ffi_size_of::run(), 8);
    assert_eq!(l73_cstring_borrowed::run(), 7);
    assert!(l73_cstring_interior_nul::run());
    assert_eq!(l73_nullable_cb::run(), 42);

    assert_eq!(l74_init_squares::run(), [1, 4, 9, 16]);
    assert!(l74_alloc_drop_string::run());
    assert_eq!(l74_make_zero_to_n::run(), [0, 1, 2, 3, 4]);

    assert_eq!(l75_get_mut_bounds::run(), vec![10, 20, 30, 255]);
    assert_eq!(l75_atomic_race_free::run(), 20_000);
    assert_eq!(l75_checked_slice::run(), (Some(vec![0x20, 0x30]), true));
    assert_eq!(l75_wrapping_vs_checked::run(), (true, false));

    assert_eq!(l76_toggle_flag_bit::run(), (0b0110, 0b0110));
    assert_eq!(l76_parse_port_never::run(), (8080, 0));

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
