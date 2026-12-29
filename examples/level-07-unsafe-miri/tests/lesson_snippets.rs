#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 7 المستخرجة حيًّا عبر `rl-snippet-harness`.

#[allow(dead_code, unused_imports)]
mod l73_codec_mode {
    include!(concat!(env!("OUT_DIR"), "/l73_codec_mode.rs"));
}

const L71_COPY_PREFIX_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l71_copy_prefix_into_uninit.rs"));
const L72_TAGGED_REF_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l72_tagged_ref.rs"));
const L74_DEALLOC_GUARD_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l74_dealloc_guard.rs"));
const L74_STAGE_GUARD_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l74_stage_guard.rs"));
const CHECK_RANGE_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l75_check_range.rs"));
const READ_I32_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l76_read_i32.rs"));

#[test]
fn l71_extracted_copy_prefix_into_uninit_initializes_bounded_prefix() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l71_copy_prefix_into_uninit",
        L71_COPY_PREFIX_SNIPPET,
        r#"
        assert_eq!(out, b"Hello");
        let mut small = [const { MaybeUninit::<u8>::uninit() }; 3];
        let clipped = copy_prefix_into_uninit(&mut small, b"abcdef");
        assert_eq!(clipped, b"abc");
        "#,
    );
}

#[test]
fn l72_extracted_tagged_ref_preserves_provenance_and_recovers_tag() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l72_tagged_ref",
        L72_TAGGED_REF_SNIPPET,
        r#"
        assert_eq!(recovered_tag, 0b101);
        assert_eq!(*target, 42);
        "#,
    );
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
    rl_snippet_harness::compile_and_run_std_snippet(
        "l74_dealloc_guard",
        L74_DEALLOC_GUARD_SNIPPET,
        r#"
        let layout = std::alloc::Layout::new::<u64>();
        // SAFETY: `layout` has non-zero size for `u64`.
        let raw = unsafe { std::alloc::alloc(layout) }.cast::<u64>();
        let ptr = std::ptr::NonNull::new(raw).expect("non-null allocation");
        // SAFETY: `ptr` is valid for writes of `u64` and then dropped via `drop_slot`.
        unsafe {
            ptr.as_ptr().write(0xDEAD_BEEF);
            drop_slot(ptr, layout);
        }
        "#,
    );
}

#[test]
fn l74_extracted_stage_guard_drops_only_on_unwind_path() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l74_stage_guard",
        L74_STAGE_GUARD_SNIPPET,
        r#"
        assert_eq!(pair, (10, 20));
        assert_eq!(drops.get(), 1);
        "#,
    );
}

#[test]
fn l75_extracted_check_range_blocks_overflow_and_out_of_bounds() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l75_check_range",
        CHECK_RANGE_SNIPPET,
        r#"
        assert_eq!(check_range(16, 12, 4), Some(16));
        assert_eq!(check_range(16, 12, 5), None);
        assert_eq!(check_range(16, usize::MAX - 2, 3), None);
        "#,
    );
}

#[test]
fn l76_extracted_read_i32_uses_rust_2024_raw_const_pointer() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l76_read_i32",
        READ_I32_SNIPPET,
        r#"
        assert_eq!(v, 77);
        "#,
    );
}
