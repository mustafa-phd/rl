use super::*;
use std::alloc::{Layout, dealloc};
use std::ffi::c_int;
use std::ptr::NonNull;

#[test]
fn l71_and_l72_newly_wired_snippets_verify_nonnull_pin_and_send_sync() {
    assert_eq!(l71_nonnull_niche_and_mut::run(), 50);

    l72_shared_view_send_sync::run();
    let val = 99u64;
    let view = l72_shared_view_send_sync::view::SharedView::from_ref(&val);
    assert_eq!(view.read(), 99);

    assert!(l72_pinned_sensor_frame::run());
    assert_eq!(l72_pinned_val_rc_clone::run(), 47);

    l72_shared_tag_send_sync::run();
    let n = 123u64;
    let tag = l72_shared_tag_send_sync::tagged::SharedTag::new(&n, 0b111).unwrap();
    assert_eq!(tag.tag(), 0b111);
    assert!(l72_shared_tag_send_sync::tagged::SharedTag::new(&n, 8).is_none());
}

#[test]
fn l73_l74_and_l76_newly_wired_snippets_verify_ffi_alloc_and_rust2024() {
    assert_eq!(
        l73_packet_meta_main::run_captured(),
        vec!["status=0, text=rust-ffi"]
    );
    assert_eq!(l73_extern_libc_abs::run(), 7);

    l73_ffi_invoke_callback_demo::run();
    assert_eq!(
        l73_ffi_invoke_callback_demo::ffi_invoke_callback(
            Some(l73_ffi_invoke_callback_demo::double_ok),
            21
        ),
        42
    );
    assert_eq!(
        l73_ffi_invoke_callback_demo::ffi_invoke_callback(None, 21),
        -1
    );
    assert_eq!(
        l73_ffi_invoke_callback_demo::ffi_invoke_callback(
            Some(l73_ffi_invoke_callback_demo::panic_cb),
            21
        ),
        -2
    );

    l73_opaque_timer_guard::run();
    let raw_timer = l73_opaque_timer_guard::sim_timer_open();
    assert!(!raw_timer.is_null());
    let guard = NonNull::new(raw_timer.cast::<l73_opaque_timer_guard::OpaqueTimer>())
        .map(l73_opaque_timer_guard::TimerGuard)
        .expect("non-null timer");
    drop(guard);

    l74_alloc_aligned64::run();
    assert_eq!(
        l74_alloc_aligned64::alloc_aligned64::<()>(),
        NonNull::dangling()
    );
    let ptr = l74_alloc_aligned64::alloc_aligned64::<u64>();
    assert_eq!(ptr.as_ptr().addr() % 64, 0);
    let layout = Layout::from_size_align(size_of::<u64>(), 64).unwrap();
    // SAFETY: `ptr` was allocated by `alloc_aligned64::<u64>()` with matching `layout`.
    unsafe { dealloc(ptr.as_ptr().cast::<u8>(), layout) };

    assert_eq!(
        l76_export_name_clamp_pct::run_captured(),
        vec!["input=140, clamped=100"]
    );
    assert_eq!(l76_export_name_clamp_pct::clamp_impl(-5), 0);
    assert_eq!(l76_export_name_clamp_pct::clamp_impl(55), 55);

    l76_link_name_add_saturating::run();
    assert_eq!(
        l76_link_name_add_saturating::c_abi::add_sat(c_int::MAX, 1),
        c_int::MAX
    );
    assert_eq!(l76_link_name_add_saturating::c_abi::add_sat(10, 20), 30);

    assert_eq!(l76_unsafe_extern_abs_strlen::run(), (9, 8));
}

#[test]
fn l72_l73_companion_unsafe_pinned_and_bindgen_abi_invariants() {
    // Companion host-side behavioral test for:
    // - 02-aliasing-and-stacked-borrows.md blk#14 (`#![feature(unsafe_pinned)]` nightly)
    // - 03-c-ffi-and-abi.md blk#17 (`bindgen::Builder` / `libclang`)
    #[repr(C)]
    struct CFrameHeader {
        magic: u32,
        len: u16,
        flags: u16,
    }
    assert_eq!(size_of::<CFrameHeader>(), 8);
    assert_eq!(align_of::<CFrameHeader>(), 4);

    let pinned_cell = std::cell::UnsafeCell::new(0x1234_u32);
    let ptr = pinned_cell.get();
    // SAFETY: exclusive access to `pinned_cell` within this test frame.
    unsafe {
        *ptr = 0x5678_u32;
        assert_eq!(*ptr, 0x5678_u32);
    }
}
