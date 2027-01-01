use super::*;

#[test]
fn l7_extra_unsafe_ffi_and_miri_snippets() {
    // 01: raw pointers & soundness
    let mut arr = [10, 20, 30, 40];
    let (l, r) = l71_split_pair_slice::split_pair(&mut arr, 2);
    assert_eq!(l, &[10, 20]);
    assert_eq!(r, &[30, 40]);
    assert_eq!(l71_as_mut_view::run(), [1, 99, 3]);
    assert_eq!(l71_fill_prefix_uninit::run(), "rust-uninit");
    assert_eq!(l71_shrink_nonnull::run(), "principal-rust");
    assert_eq!(l71_dangling_empty_and_zst::run(), 0);

    // 02: aliasing & strict provenance
    assert_eq!(
        l72_unsafe_cell_interior::run_captured(),
        vec!["before=10, after=15"]
    );
    assert_eq!(l72_aligned_node_strict_provenance::run(), (0b101, 0xCAFE));
    assert_eq!(l72_raw_pair_swap_fields::run(), (9, 1));

    // 03: C FFI & ABI safety
    // SAFETY: valid NUL-terminated C string literal and null pointer check.
    unsafe {
        assert_eq!(
            l73_rust_count_digits_ffi::rust_count_digits(std::ptr::null()),
            -1
        );
        assert_eq!(
            l73_rust_count_digits_ffi::rust_count_digits(c"a1b23c".as_ptr()),
            3
        );
    }
    let mut out = 0;
    // SAFETY: `out` is a valid, aligned mutable pointer; null check is also exercised.
    unsafe {
        assert_eq!(
            l73_guarded_add_ffi::guarded_add(1, 2, std::ptr::null_mut()),
            -1
        );
        assert_eq!(l73_guarded_add_ffi::guarded_add(10, 20, &mut out), 0);
        assert_eq!(out, 30);
        assert_eq!(l73_guarded_add_ffi::guarded_add(i32::MAX, 1, &mut out), -3);
        assert_eq!(
            l73_rust_add_checked_ffi::rust_add_checked(7, 8, &mut out),
            0
        );
        assert_eq!(out, 15);
        assert_eq!(
            l73_rust_add_checked_ffi::rust_add_checked(i32::MAX, 1, &mut out),
            -3
        );
    }
    assert!(!l73_unaligned_ptr_check::run());
    let samples = [10u16, 20, 30];
    // SAFETY: `samples` is valid and aligned for 3 `u16` elements during the callback.
    let sum = unsafe {
        l73_with_c_u16_samples::with_c_u16_samples(samples.as_ptr(), samples.len(), |s| {
            s.iter().sum::<u16>()
        })
    };
    assert_eq!(sum, Ok(60));
    // SAFETY: null pointer with non-zero count is rejected before dereference.
    let null_err =
        unsafe { l73_with_c_u16_samples::with_c_u16_samples(std::ptr::null(), 1, |s| s.len()) };
    assert_eq!(
        null_err,
        Err(l73_with_c_u16_samples::SliceBoundaryError::NullPointer)
    );

    // 04: allocators & unwind safety
    assert_eq!(
        l74_alloc_dealloc_layout::run_captured(),
        vec!["stack=42, heap=0x1337"]
    );
    assert_eq!(l74_stage_guard_uninit_drop::run(), (String::from("ok"), 7));
    assert_eq!(l74_cleanup_flag_unwind::run(), (true, 1));

    // 05: tracing instrument skip(secret_key, payload)
    let log_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let writer_buf = std::sync::Arc::clone(&log_buf);
    struct VecWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for VecWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || VecWriter(std::sync::Arc::clone(&writer_buf)))
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let logged = {
        l75_ext_tracing_instrument_skip::handle_request(9042, &[0x10, 0x20], b"TOP-SECRET-KEY");
        String::from_utf8(log_buf.lock().unwrap().clone()).unwrap()
    };
    assert!(logged.contains("request verified") && logged.contains("9042"));
    assert!(!logged.contains("TOP-SECRET-KEY"));

    // 06: Rust 2024 raw static pointers
    let (safe_reqs, raw_cnt) = l76_raw_const_mut_static::run();
    assert!(safe_reqs >= 1);
    assert!(raw_cnt >= 1);
}
