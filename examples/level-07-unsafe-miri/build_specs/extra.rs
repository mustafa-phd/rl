use rl_snippet_harness::SnippetSpec;

pub(crate) fn extra_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l71_split_pair_slice",
            "01-raw-pointers-and-soundness.md",
            &["fn split_pair(slice: &mut [i32], mid: usize)"],
        )
        .with_replacements(&[
            ("fn split_pair(", "pub(crate) fn split_pair("),
            ("fn main()", "pub(crate) fn main()"),
        ]),
        SnippetSpec::new(
            "l71_as_mut_view",
            "01-raw-pointers-and-soundness.md",
            &["fn as_mut_view(slice: &mut [i32]) -> &mut [i32]"],
        )
        .with_run_fn_return("nums", "[i32; 3]"),
        SnippetSpec::new(
            "l71_fill_prefix_uninit",
            "01-raw-pointers-and-soundness.md",
            &["fn fill_prefix<'a>(buf: &'a mut [MaybeUninit<u8>]"],
        )
        .with_run_fn_return("std::str::from_utf8(initialized).unwrap().to_string()", "String"),
        SnippetSpec::new(
            "l71_shrink_nonnull",
            "01-raw-pointers-and-soundness.md",
            &["fn shrink_nonnull<'a>(ptr: NonNull<&'static str>)"],
        )
        .with_run_fn_return("text.to_string()", "String"),
        SnippetSpec::new(
            "l71_dangling_empty_and_zst",
            "01-raw-pointers-and-soundness.md",
            &["let empty_ptr: NonNull<u32> = NonNull::dangling();"],
        )
        .with_run_fn_return("empty.len()", "usize"),
        SnippetSpec::new(
            "l72_unsafe_cell_interior",
            "02-aliasing-and-stacked-borrows.md",
            &["let cell = UnsafeCell::new(10i32);"],
        )
        .with_replacements(&[
            ("fn main()", "pub(crate) fn main() -> (i32, i32)"),
            (
                "println!(\"before={before}, after={after}\");",
                "println!(\"before={before}, after={after}\");\n    (before, after)",
            ),
        ]),
        SnippetSpec::new(
            "l72_aligned_node_strict_provenance",
            "02-aliasing-and-stacked-borrows.md",
            &["struct AlignedNode(u64);", "const TAG_MASK: usize"],
        )
        .with_run_fn_return("(tagged.addr() & TAG_MASK, val)", "(usize, u64)"),
        SnippetSpec::new(
            "l72_raw_pair_swap_fields",
            "02-aliasing-and-stacked-borrows.md",
            &["struct RawPair {", "fn swap_fields(&mut self)"],
        )
        .with_run_fn_return("(pair.a, pair.b)", "(i32, i32)"),
        SnippetSpec::new(
            "l73_rust_count_digits_ffi",
            "03-c-ffi-and-abi.md",
            &["pub unsafe extern \"C\" fn rust_count_digits("],
        )
        .with_replacements(&[("#[unsafe(no_mangle)]\n", "")]),
        SnippetSpec::new(
            "l73_guarded_add_ffi",
            "03-c-ffi-and-abi.md",
            &["pub unsafe extern \"C\" fn guarded_add("],
        ),
        SnippetSpec::new(
            "l73_unaligned_ptr_check",
            "03-c-ffi-and-abi.md",
            &["let unaligned: *mut c_int = unsafe { buf.as_mut_ptr().cast::<u8>().add(1).cast() };"],
        )
        .with_run_fn_return("unaligned.is_aligned()", "bool"),
        SnippetSpec::new(
            "l73_rust_add_checked_ffi",
            "03-c-ffi-and-abi.md",
            &["pub unsafe extern \"C\" fn rust_add_checked("],
        )
        .with_replacements(&[("#[unsafe(no_mangle)]\n", "")]),
        SnippetSpec::new(
            "l73_with_c_u16_samples",
            "03-c-ffi-and-abi.md",
            &["pub enum SliceBoundaryError {", "pub unsafe fn with_c_u16_samples<"],
        ),
        SnippetSpec::new(
            "l74_alloc_dealloc_layout",
            "04-custom-allocators-and-miri.md",
            &["let mut slot = MaybeUninit::<u32>::uninit();", "ptr.write(0x1337);"],
        )
        .with_replacements(&[
            ("fn main()", "pub(crate) fn main() -> (u32, u64)"),
            (
                "println!(\"stack={stack_val}, heap={:#X}\", ptr.read());",
                "let heap_val = ptr.read();\n        println!(\"stack={stack_val}, heap={heap_val:#X}\");",
            ),
            (
                "dealloc(ptr.as_ptr().cast(), layout);\n    }",
                "dealloc(ptr.as_ptr().cast(), layout);\n        (stack_val, heap_val)\n    }",
            ),
        ]),
        SnippetSpec::new(
            "l74_stage_guard_uninit_drop",
            "04-custom-allocators-and-miri.md",
            &["struct StageGuard<'a, A>(&'a mut MaybeUninit<A>);"],
        )
        .with_replacements(&[(
            "println!(\"pair={:?}\", (unsafe { first.assume_init() }, second));",
            "let pair = (unsafe { first.assume_init() }, second);\nprintln!(\"pair={pair:?}\");",
        )])
        .with_run_fn_return("pair", "(String, u8)"),
        SnippetSpec::new(
            "l74_cleanup_flag_unwind",
            "04-custom-allocators-and-miri.md",
            &["struct CleanupFlag<'a>(&'a Cell<usize>);"],
        )
        .with_run_fn_return("(res.is_err(), freed.get())", "(bool, usize)"),
        SnippetSpec::new(
            "l75_ext_tracing_instrument_skip",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["#[tracing::instrument(skip(secret_key, payload)", "fn handle_request("],
        )
        .with_replacements(&[("fn handle_request(", "pub(crate) fn handle_request(")]),
        SnippetSpec::new(
            "l76_raw_const_mut_static",
            "06-rust-2024-edition-features.md",
            &["static SAFE_REQUESTS: AtomicU64", "unsafe fn bump_raw()"],
        )
        .with_run_fn_return("(SAFE_REQUESTS.load(Ordering::Relaxed), raw)", "(u64, u32)"),
    ]
}
