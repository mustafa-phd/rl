#![cfg(test)]

use core::error::Error;
use core::fmt::Write;
use core::marker::PhantomData;
use level_10_nostd::fixed_buf::FixedStr;
use level_10_nostd::frame::*;

#[test]
fn parses_and_verifies_zero_copy_frame() {
    let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x10, 0x20];
    let tag = compute_xor_tag(&wire[6..]);
    assert_eq!(tag, 0x30);

    let frame = SecureFrame::parse(&wire).unwrap().verify_tag(tag).unwrap();
    assert_eq!(frame.suite_id(), HYBRID_PQC_SUITE_ID);
    assert_eq!(frame.seq(), 7);
    assert_eq!(frame.payload(), &[0x10, 0x20]);
    // التحقق من أن الحمولة صفرية النسخ (تشير مباشرة إلى نفس عنوان الذاكرة)
    assert_eq!(frame.payload().as_ptr(), wire[6..].as_ptr());
}

#[test]
fn rejects_truncated_header_and_empty_payload() {
    assert_eq!(SecureFrame::parse(&[]), Err(KernelErr::Truncated));
    assert_eq!(
        SecureFrame::parse(&[0x01, 0x01, 0x00]),
        Err(KernelErr::Truncated)
    );
    // ترويسة كاملة (6 بايت) لكن بلا حمولة
    assert_eq!(
        SecureFrame::parse(&[0x01, 0x01, 0x00, 0x00, 0x00, 0x01]),
        Err(KernelErr::Truncated)
    );
}

#[test]
fn rejects_unsupported_suite() {
    let wire = [0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0xAA];
    assert_eq!(SecureFrame::parse(&wire), Err(KernelErr::UnsupportedSuite));
}

#[test]
fn rejects_bad_authentication_tag() {
    let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x09, 0x10, 0x20];
    let unverified = SecureFrame::parse(&wire).unwrap();
    assert_eq!(unverified.verify_tag(0x31), Err(KernelErr::BadTag));
}

#[test]
fn sealed_typestate_marker_is_zero_sized_and_preserves_send_sync() {
    use rl_test_utils::assert_send_sync;
    assert_send_sync::<SecureFrame<'_, Unverified>>();
    assert_send_sync::<SecureFrame<'_, Verified>>();
    assert_eq!(core::mem::size_of::<PhantomData<fn() -> Verified>>(), 0);
    assert_eq!(core::mem::size_of::<Verified>(), 0);
}

fn assert_core_error<E: Error>(err: &E) {
    assert!(err.source().is_none());
}

#[test]
fn kernel_err_implements_display_and_core_error_in_nostd() {
    let mut msg = FixedStr::<96>::new();
    for err in [
        KernelErr::Truncated,
        KernelErr::UnsupportedSuite,
        KernelErr::BadTag,
    ] {
        assert_core_error(&err);
        msg.clear();
        write!(&mut msg, "{err}").unwrap();
        assert!(!msg.as_str().is_empty());
    }
}
