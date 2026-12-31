#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

mod build_specs {
    pub(crate) mod extra;
}

fn main() {
    println!("cargo::rerun-if-changed=csrc/ffi_demo.c");
    println!("cargo::rerun-if-changed=csrc/ffi_demo.h");

    cc::Build::new()
        .file("csrc/ffi_demo.c")
        .include("csrc")
        .warnings(true)
        .warnings_into_errors(true)
        .compile("ffi_demo");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-07-unsafe-ffi-and-miri");

    let mut specs = core_specs();
    specs.extend(extended_specs());
    specs.extend(build_specs::extra::extra_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn core_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l71_copy_prefix_into_uninit",
            "01-raw-pointers-and-soundness.md",
            &["fn copy_prefix_into_uninit<"],
        )
        .with_replacements(&[(
            "fn copy_prefix_into_uninit<",
            "pub(crate) fn copy_prefix_into_uninit<",
        )])
        .with_module_and_run_from("let mut buf ="),
        SnippetSpec::new(
            "l72_tagged_ref",
            "02-aliasing-and-stacked-borrows.md",
            &["struct TaggedRef<'a, T> {"],
        )
        .with_run_fn_return("(recovered_tag, *target)", "(usize, u64)"),
        SnippetSpec::new(
            "l73_codec_mode",
            "03-c-ffi-and-abi.md",
            &["pub enum CodecMode"],
        ),
        SnippetSpec::new(
            "l74_dealloc_guard",
            "04-custom-allocators-and-miri.md",
            &["struct DeallocGuard {"],
        )
        .with_replacements(&[("unsafe fn drop_slot<", "pub(crate) unsafe fn drop_slot<")])
        .with_module_and_run_from("// SAFETY: `()`"),
        SnippetSpec::new(
            "l74_stage_guard",
            "04-custom-allocators-and-miri.md",
            &["struct StageGuard<'a, A> {"],
        )
        .with_run_fn_return("(pair, drops.get())", "((u8, u8), usize)"),
        SnippetSpec::new(
            "l75_check_range",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["fn check_range("],
        )
        .with_replacements(&[("fn check_range(", "pub(crate) fn check_range(")])
        .with_module_and_run_from("assert_eq!(check_range("),
        SnippetSpec::new(
            "l71_null_ptr_size",
            "01-raw-pointers-and-soundness.md",
            &["let null_ptr: *const i32 = ptr::null();"],
        )
        .with_run_fn_return(
            "(null_ptr.is_null(), opt.is_none(), size_of::<Option<NonNull<i32>>>() == size_of::<*mut i32>())",
            "(bool, bool, bool)",
        ),
        SnippetSpec::new(
            "l71_raw_mut_add",
            "01-raw-pointers-and-soundness.md",
            &["let ptr: *mut i32 = &raw mut value;", "*ptr += 8;"],
        )
        .with_run_fn_return("value", "i32"),
        SnippetSpec::new(
            "l71_base_add_two",
            "01-raw-pointers-and-soundness.md",
            &["let arr = [10i32, 20, 30];", "let third = unsafe { *base.add(2) };"],
        )
        .with_run_fn_return("third", "i32"),
        SnippetSpec::new(
            "l71_maybe_uninit_string",
            "01-raw-pointers-and-soundness.md",
            &["let mut slot: MaybeUninit<String> = MaybeUninit::uninit();"],
        )
        .with_run_fn_return("true", "bool"),
        SnippetSpec::new(
            "l72_update_and_read",
            "02-aliasing-and-stacked-borrows.md",
            &["pub fn update_and_read(target: &mut u64, source: &u64) -> u64 {"],
        )
        .with_run_fn_return("(update_and_read(&mut dst_value, &src_value), dst_value)", "(u64, u64)"),
        SnippetSpec::new(
            "l72_provenance_arr",
            "02-aliasing-and-stacked-borrows.md",
            &["let mut arr = [10, 20];", "*base.add(1) += 2;"],
        )
        .with_run_fn_return("arr", "[i32; 2]"),
        SnippetSpec::new(
            "l72_local_gauge",
            "02-aliasing-and-stacked-borrows.md",
            &["struct LocalGauge(UnsafeCell<i64>);"],
        )
        .with_run_fn_return("gauge.record_delta(8)", "i64"),
        SnippetSpec::new(
            "l72_raw_ptr_write",
            "02-aliasing-and-stacked-borrows.md",
            &["let mut target: i32 = 10;", "// SAFETY: لم نكتب عبر", "*raw_ptr = 30;"],
        )
        .with_run_fn_return("target", "i32"),
        SnippetSpec::new(
            "l72_packed_header",
            "02-aliasing-and-stacked-borrows.md",
            &["#[repr(C, packed)]", "len_mut.write_unaligned(200);"],
        )
        .with_run_fn_return("(tag, len_val)", "(u8, u32)"),
    ]
}

fn extended_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l73_offset_of_layout",
            "03-c-ffi-and-abi.md",
            &["use std::mem::{offset_of, size_of};"],
        )
        .with_run_fn_return(
            "(hdr.tag, size_of::<CFrameHeader>(), offset_of!(CFrameHeader, length), offset_of!(CFrameHeader, flags))",
            "(u8, usize, usize, usize)",
        ),
        SnippetSpec::new(
            "l73_ffi_size_of",
            "03-c-ffi-and-abi.md",
            &["use std::mem::size_of;"],
        )
        .with_first_match()
        .with_run_fn_return("size_of::<RustFrameHeader>()", "usize"),
        SnippetSpec::new(
            "l73_cstring_borrowed",
            "03-c-ffi-and-abi.md",
            &["let owned = CString::new(\"node-v7\")"],
        )
        .with_run_fn_return("borrowed.to_bytes().len()", "usize"),
        SnippetSpec::new(
            "l73_cstring_interior_nul",
            "03-c-ffi-and-abi.md",
            &["CString::new(\"abc\\0def\").is_err()"],
        )
        .with_run_fn_return("CString::new(\"abc\\0def\").is_err()", "bool"),
        SnippetSpec::new(
            "l73_nullable_cb",
            "03-c-ffi-and-abi.md",
            &["type NullableCb = Option<extern \"C\" fn(c_int) -> c_int>;"],
        )
        .with_run_fn_return("cb.map_or(-1, |func| func(21))", "std::ffi::c_int"),
        SnippetSpec::new(
            "l74_init_squares",
            "04-custom-allocators-and-miri.md",
            &["fn init_squares() -> [u32; 4] {"],
        )
        .with_run_fn_return("sq", "[u32; 4]"),
        SnippetSpec::new(
            "l74_alloc_drop_string",
            "04-custom-allocators-and-miri.md",
            &["let layout = Layout::new::<String>();", "ptr.drop_in_place();"],
        )
        .with_run_fn_return("layout.size() > 0", "bool"),
        SnippetSpec::new(
            "l74_make_zero_to_n",
            "04-custom-allocators-and-miri.md",
            &["fn make_zero_to_n() -> [usize; 5] {"],
        )
        .with_run_fn_return("make_zero_to_n()", "[usize; 5]"),
        SnippetSpec::new(
            "l75_get_mut_bounds",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["if let Some(slot) = buf.get_mut(3) {"],
        )
        .with_run_fn_return("buf", "Vec<u8>"),
        SnippetSpec::new(
            "l75_atomic_race_free",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["use std::sync::{Arc, atomic::{AtomicU64, Ordering}};"],
        )
        .with_run_fn_return("counter.load(Ordering::Relaxed)", "u64"),
        SnippetSpec::new(
            "l75_checked_slice",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["fn checked_slice<'a>(buf: &'a [u8], offset: usize, len: usize) -> Option<&'a [u8]> {"],
        )
        .with_run_fn_return(
            "(checked_slice(&packet, 1, 2).map(|s| s.to_vec()), checked_slice(&packet, usize::MAX, 1).is_none())",
            "(Option<Vec<u8>>, bool)",
        ),
        SnippetSpec::new(
            "l75_wrapping_vs_checked",
            "05-sanitizers-tracing-and-core-dumps.md",
            &["let wrapped_ok = offset.wrapping_add(len) <= cap;"],
        )
        .with_run_fn_return("(wrapped_ok, checked_ok)", "(bool, bool)"),
        SnippetSpec::new(
            "l76_toggle_flag_bit",
            "06-rust-2024-edition-features.md",
            &["unsafe fn toggle_flag_bit(flags: *mut u32, mask: u32) -> u32 {"],
        )
        .with_run_fn_return("(updated, observed)", "(u32, u32)"),
        SnippetSpec::new(
            "l76_parse_port_never",
            "06-rust-2024-edition-features.md",
            &["fn abort_protocol(code: i32) -> ! {"],
        )
        .with_run_fn_return("(port, zeroed_u32)", "(u16, u32)"),
        SnippetSpec::new(
            "l76_read_i32",
            "06-rust-2024-edition-features.md",
            &["unsafe fn read_i32("],
        )
        .with_replacements(&[("unsafe fn read_i32(", "pub(crate) unsafe fn read_i32(")])
        .with_module_and_run_from("let source = 77;"),
    ]
}
