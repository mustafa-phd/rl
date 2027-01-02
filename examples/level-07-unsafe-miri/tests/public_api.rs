#![cfg(test)]
use std::ffi::{CString, c_int};
use std::ptr::{self, NonNull};

use level_07_unsafe_miri::{
    FFI_ERR_NULL, FFI_ERR_OVERFLOW, FFI_ERR_PANIC, FFI_ERR_UNALIGNED, FFI_OK, FfiCallback,
    FfiSliceError, FfiStatus, MiniCell, OpaqueCContext, OpaqueHandle, PacketStat, PinnedSelfRef,
    RawBox, TaggedPtr, TaggedPtrError, TaggedRef, checked_ffi_slice, checked_ffi_slice_mut,
    ffi_add_checked, ffi_bool_from_u8, ffi_ctx_create, ffi_ctx_destroy, ffi_ctx_destroy_count,
    ffi_guarded_div, ffi_inspect_cstr, ffi_invoke_callback, init_array_with,
    is_valid_ffi_slice_len, split_at_mut_raw, with_ffi_bytes,
};

#[test]
fn crate_root_public_api_uninit_raw_box_cell_and_pinned() {
    let arr = init_array_with::<u32, 4>(|i| (i as u32) * 10);
    assert_eq!(arr, [0, 10, 20, 30]);

    let mut boxed = RawBox::new(String::from("encapsulated"));
    boxed.push_str("-ok");
    assert_eq!(boxed.as_str(), "encapsulated-ok");
    assert_eq!(boxed.into_inner(), "encapsulated-ok");

    let cell = MiniCell::new(5u32);
    cell.update(|x| x + 7);
    assert_eq!(cell.replace(99), 12);
    cell.set(100);
    assert_eq!(cell.into_inner(), 100);

    let mut data = [1, 2, 3, 4];
    let (left, right) = split_at_mut_raw(&mut data, 2);
    left[0] += 10;
    right[1] += 20;
    assert_eq!(data, [11, 2, 3, 24]);

    let pinned = PinnedSelfRef::new(b"public-api-pin");
    assert_eq!(pinned.as_ref().as_bytes(), b"public-api-pin");
}

#[test]
fn crate_root_public_api_tagged_ptr_and_tagged_ref() {
    #[repr(align(8))]
    struct Item(u64);

    let item = Item(0xABCD);
    let tagged = TaggedPtr::try_new(NonNull::from(&item), 0b101).expect("valid tag");
    assert_eq!(tagged.tag(), 0b101);
    // SAFETY: `item` is alive and unaliased for the duration of the closure.
    assert_eq!(unsafe { tagged.with_ref(|x| x.0) }, 0xABCD);

    let overflow = TaggedPtr::try_new(NonNull::from(&item), TaggedPtr::<Item>::tag_mask() + 1);
    assert_eq!(overflow, Err(TaggedPtrError::TagOverflow));

    let tref = TaggedRef::try_from_ref(&item, 0b011).expect("valid tag");
    assert_eq!(tref.tag(), 0b011);
    assert_eq!(tref.as_ref().0, 0xABCD);
    assert_eq!(tref.0, 0xABCD);
}

#[test]
fn crate_root_public_api_ffi_surface() {
    let mut buf = [1u8, 2, 3, 4];
    assert_eq!(checked_ffi_slice(&buf, 1, 2), Some(&[2, 3][..]));
    if let Some(sub) = checked_ffi_slice_mut(&mut buf, 1, 2) {
        sub[0] = 20;
    }
    assert_eq!(buf, [1, 20, 3, 4]);

    assert_eq!(FfiStatus::try_from(FFI_OK), Ok(FfiStatus::Ok));
    assert_eq!(FfiStatus::try_from(FFI_ERR_NULL), Ok(FfiStatus::ErrNull));
    assert_eq!(FfiStatus::try_from(FFI_ERR_PANIC), Ok(FfiStatus::ErrPanic));
    assert_eq!(
        FfiStatus::try_from(FFI_ERR_OVERFLOW),
        Ok(FfiStatus::ErrOverflow)
    );
    assert_eq!(
        FfiStatus::try_from(FFI_ERR_UNALIGNED),
        Ok(FfiStatus::ErrUnaligned)
    );
    assert!(!ffi_bool_from_u8(0));
    assert!(ffi_bool_from_u8(7));
    assert!(is_valid_ffi_slice_len::<u64>(8));
    assert!(!is_valid_ffi_slice_len::<u64>(usize::MAX));

    assert_eq!(
        // SAFETY: `(NULL, 0)` is explicitly handled by `with_ffi_bytes` without dereferencing.
        unsafe { with_ffi_bytes(ptr::null(), 0, |b| b.len()) },
        Ok(0)
    );
    assert_eq!(
        // SAFETY: Non-zero length with `NULL` is rejected before creating a slice.
        unsafe { with_ffi_bytes(ptr::null(), 1, |b| b.len()) },
        Err(FfiSliceError::NullPointer)
    );
    assert_eq!(
        // SAFETY: `buf` is a valid initialized byte array for the duration of the closure.
        unsafe { with_ffi_bytes(buf.as_ptr(), buf.len(), |b| b.iter().sum::<u8>()) },
        Ok(28)
    );

    let msg = CString::new("facade").expect("valid CString");
    // SAFETY: `msg` is a live NUL-terminated C string for the duration of the call.
    let stat = unsafe { ffi_inspect_cstr(msg.as_ptr()) };
    assert_eq!(
        stat,
        PacketStat {
            code: FFI_OK,
            len: 6
        }
    );

    let mut out: c_int = 0;
    // SAFETY: `&mut out` is a valid aligned writable pointer to `c_int`.
    assert_eq!(unsafe { ffi_add_checked(20, 22, &mut out) }, FFI_OK);
    assert_eq!(out, 42);
    // SAFETY: `&mut out` is valid; division by zero panic is caught by `catch_unwind`.
    assert_eq!(unsafe { ffi_guarded_div(42, 0, &mut out) }, FFI_ERR_PANIC);
    assert_eq!(out, 42);

    #[repr(align(8))]
    struct AlignedBuf([u8; 8]);
    let mut raw_buf = AlignedBuf([0u8; 8]);
    // SAFETY: Offset +1 stays inside `raw_buf` and produces a misaligned `*mut c_int`.
    let unaligned = unsafe { raw_buf.0.as_mut_ptr().add(1) }.cast::<c_int>();
    assert_eq!(
        // SAFETY: Unaligned output pointers are rejected before any write.
        unsafe { ffi_add_checked(20, 22, unaligned) },
        FFI_ERR_UNALIGNED
    );
    assert_eq!(
        // SAFETY: Unaligned output pointers are rejected before any write.
        unsafe { ffi_guarded_div(84, 2, unaligned) },
        FFI_ERR_UNALIGNED
    );

    extern "C-unwind" fn inc(x: c_int) -> c_int {
        x.checked_add(1).unwrap_or(FFI_ERR_OVERFLOW)
    }
    extern "C-unwind" fn panicking_cb(_x: c_int) -> c_int {
        panic!("intentional callback panic in public_api")
    }
    let cb: FfiCallback = Some(inc);
    assert_eq!(ffi_invoke_callback(cb, 41), 42);
    assert_eq!(ffi_invoke_callback(Some(panicking_cb), 41), FFI_ERR_PANIC);
    assert_eq!(ffi_invoke_callback(None, 41), FFI_ERR_NULL);

    let before = ffi_ctx_destroy_count();
    let raw: *mut OpaqueCContext = ffi_ctx_create();
    // SAFETY: `raw` was just allocated by `ffi_ctx_create` and is uniquely owned.
    let handle = unsafe { OpaqueHandle::from_raw(raw) }.expect("non-null opaque handle");
    assert_eq!(handle.as_raw(), raw);
    let transferred = handle.into_raw();
    // SAFETY: `transferred` was released via `into_raw` and has not been destroyed yet.
    unsafe { ffi_ctx_destroy(transferred) };
    assert!(ffi_ctx_destroy_count() > before);
}
