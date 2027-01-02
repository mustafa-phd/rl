#![cfg(test)]
use std::ffi::{CString, c_int};
use std::ptr::{self, NonNull};

use level_07_unsafe_miri::{
    FFI_ERR_NULL, FFI_ERR_OVERFLOW, FFI_ERR_UNALIGNED, FFI_OK, FfiCallback, FfiSliceError,
    FfiStatus, MiniCell, PacketStat, PinnedSelfRef, RawBox, TaggedPtr, TaggedPtrError, TaggedRef,
    checked_ffi_slice, checked_ffi_slice_mut, ffi_add_checked, ffi_bool_from_u8, ffi_guarded_div,
    ffi_inspect_cstr, ffi_invoke_callback, init_array_with, is_valid_ffi_slice_len,
    split_at_mut_raw, with_ffi_bytes,
};
use rl_alloc_counter::AllocDelta;
rl_alloc_counter::allocation_budget_suite! {
    test level_07_unsafe_miri_allocation_budgets {
    let arr = ALLOC.assert_zero_allocs("init_array_with", || {
        init_array_with::<u32, 4>(|i| (i as u32) * 10)
    });
    assert_eq!(arr, [0, 10, 20, 30]);

    let cell_final = ALLOC.assert_zero_allocs("MiniCell operations", || {
        let cell = MiniCell::new(5u32);
        cell.update(|x| x + 7);
        assert_eq!(cell.replace(99), 12);
        cell.set(100);
        cell.into_inner()
    });
    assert_eq!(cell_final, 100);

    let mut data = [1u32, 2, 3, 4];
    ALLOC.assert_zero_allocs("split_at_mut_raw", || {
        let (left, right) = split_at_mut_raw(&mut data, 2);
        left[0] += 10;
        right[1] += 20;
    });
    assert_eq!(data, [11, 2, 3, 24]);

    #[repr(align(8))]
    struct AlignedItem(u64);
    let item = AlignedItem(0xABCD);
    ALLOC.assert_zero_allocs("TaggedPtr and TaggedRef", || {
        let tagged = TaggedPtr::try_new(NonNull::from(&item), 0b101).expect("valid tag");
        assert_eq!(tagged.tag(), 0b101);
        // SAFETY: `item` is live and unaliased for the duration of the closure.
        assert_eq!(unsafe { tagged.with_ref(|x| x.0) }, 0xABCD);
        let overflow = TaggedPtr::try_new(
            NonNull::from(&item),
            TaggedPtr::<AlignedItem>::tag_mask() + 1,
        );
        assert_eq!(overflow, Err(TaggedPtrError::TagOverflow));

        let tref = TaggedRef::try_from_ref(&item, 0b011).expect("valid tag");
        assert_eq!(tref.tag(), 0b011);
        assert_eq!(tref.as_ref().0, 0xABCD);
    });

    let mut buf = [1u8, 2, 3, 4];
    let msg = CString::new("facade").expect("valid CString");
    ALLOC.assert_zero_allocs("FFI slice, status, CStr, arithmetic, and callback", || {
        assert_eq!(checked_ffi_slice(&buf, 1, 2), Some(&[2, 3][..]));
        if let Some(sub) = checked_ffi_slice_mut(&mut buf, 1, 2) {
            sub[0] = 20;
        }
        assert_eq!(FfiStatus::try_from(FFI_OK), Ok(FfiStatus::Ok));
        assert_eq!(FfiStatus::try_from(FFI_ERR_NULL), Ok(FfiStatus::ErrNull));
        assert!(!ffi_bool_from_u8(0));
        assert!(ffi_bool_from_u8(7));
        assert!(is_valid_ffi_slice_len::<u64>(8));
        assert!(!is_valid_ffi_slice_len::<u64>(usize::MAX));

        assert_eq!(
            // SAFETY: `(NULL, 0)` is handled without dereferencing.
            unsafe { with_ffi_bytes(ptr::null(), 0, |b| b.len()) },
            Ok(0)
        );
        assert_eq!(
            // SAFETY: Non-zero length with `NULL` is rejected before creating a slice.
            unsafe { with_ffi_bytes(ptr::null(), 1, |b| b.len()) },
            Err(FfiSliceError::NullPointer)
        );
        assert_eq!(
            // SAFETY: `buf` is valid for `buf.len()` initialized bytes.
            unsafe { with_ffi_bytes(buf.as_ptr(), buf.len(), |b| b.iter().sum::<u8>()) },
            Ok(28)
        );

        // SAFETY: `msg` is a valid NUL-terminated C string.
        let stat = unsafe { ffi_inspect_cstr(msg.as_ptr()) };
        assert_eq!(
            stat,
            PacketStat {
                code: FFI_OK,
                len: 6,
            }
        );

        let mut out: c_int = 0;
        // SAFETY: `&mut out` is valid, aligned, and writable.
        assert_eq!(unsafe { ffi_add_checked(20, 22, &mut out) }, FFI_OK);
        assert_eq!(out, 42);
        // SAFETY: `&mut out` is valid, aligned, and writable; divisor is non-zero.
        assert_eq!(unsafe { ffi_guarded_div(84, 2, &mut out) }, FFI_OK);
        assert_eq!(out, 42);
        assert_eq!(
            // SAFETY: Null output pointer is rejected before any write.
            unsafe { ffi_add_checked(1, 2, ptr::null_mut()) },
            FFI_ERR_NULL
        );

        #[repr(align(8))]
        struct AlignedBuf([u8; 8]);
        let mut raw_buf = AlignedBuf([0u8; 8]);
        // SAFETY: Offset +1 stays inside `raw_buf` and produces a misaligned `*mut c_int`.
        let unaligned = unsafe { raw_buf.0.as_mut_ptr().add(1) }.cast::<c_int>();
        assert_eq!(
            // SAFETY: Unaligned output pointer is rejected before any write.
            unsafe { ffi_add_checked(20, 22, unaligned) },
            FFI_ERR_UNALIGNED
        );

        extern "C-unwind" fn inc(x: c_int) -> c_int {
            x.checked_add(1).unwrap_or(FFI_ERR_OVERFLOW)
        }
        let cb: FfiCallback = Some(inc);
        assert_eq!(ffi_invoke_callback(cb, 41), 42);
        assert_eq!(ffi_invoke_callback(None, 41), FFI_ERR_NULL);
    });

    let boxed = ALLOC.assert_exact_allocs("RawBox::new(u64)", AllocDelta::new(1, 0), || {
        RawBox::new(0xDEAD_BEEF_u64)
    });
    assert_eq!(boxed.into_inner(), 0xDEAD_BEEF_u64);

    let pinned = ALLOC.assert_max_allocs("PinnedSelfRef::new", AllocDelta::new(2, 0), || {
        PinnedSelfRef::new(b"alloc-budget-pin")
    });
    assert_eq!(pinned.as_ref().as_bytes(), b"alloc-budget-pin");
}
}
