use super::*;
use core::fmt::Write;
use core::hash::{Hash, Hasher};
use std::collections::hash_map::DefaultHasher;

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[test]
fn volatile_zeroize_wipes_nonempty_and_empty_slices() {
    let mut secret = *b"0123456789abcdef";
    volatile_zeroize(&mut secret);
    assert_eq!(secret, [0u8; 16]);

    let mut empty: [u8; 0] = [];
    volatile_zeroize(&mut empty);
    assert_eq!(empty, []);
}

#[test]
fn fixed_buf_clear_then_clear_zeroize_wipes_entire_backing_array() {
    let mut buf = FixedBuf::<8>::new();
    buf.push_slice(b"SECRET99").unwrap();
    buf.clear();
    assert!(buf.is_empty());
    // بعد clear() وحده تبقى البايتات في المصفوفة الخلفية؛ clear_zeroize() يمسح كامل [0..N]
    assert_eq!(buf.backing_data(), b"SECRET99");

    buf.clear_zeroize();
    assert!(buf.is_empty());
    assert_eq!(buf.backing_data(), &[0u8; 8]);

    // وحتى بعد الكتابة الأقصر فوق ذيل قديم
    buf.push_slice(b"SECRET99").unwrap();
    buf.clear();
    buf.push_slice(b"ok").unwrap();
    buf.clear_zeroize();
    assert!(buf.is_empty());
    assert_eq!(buf.backing_data(), &[0u8; 8]);
}

#[test]
fn fixed_buf_truncate_zeroize_and_as_mut_bytes_wipe_tail() {
    let mut buf = FixedBuf::<8>::new();
    buf.push_slice(b"SECRET99").unwrap();
    buf.as_mut_bytes()[0] = b's';
    assert_eq!(buf.as_bytes(), b"sECRET99");

    buf.truncate_zeroize(4);
    assert_eq!(buf.len(), 4);
    assert_eq!(buf.as_bytes(), b"sECR");
    assert_eq!(&buf.backing_data()[4..], &[0u8; 4]);

    // تقصير بطول أكبر من الطول الحالي لا يغيّر شيئًا
    buf.truncate_zeroize(8);
    assert_eq!(buf.len(), 4);
    assert_eq!(buf.as_bytes(), b"sECR");
}

#[test]
fn fixed_str_clear_then_clear_zeroize_wipes_entire_backing_array() {
    let mut text = FixedStr::<8>::new();
    text.push_str("SECRET99").unwrap();
    text.clear();
    assert!(text.is_empty());
    assert_eq!(text.backing_data(), b"SECRET99");

    text.clear_zeroize();
    assert!(text.is_empty());
    assert_eq!(text.backing_data(), &[0u8; 8]);

    text.push_str("SECRET99").unwrap();
    text.clear();
    text.push_str("ok").unwrap();
    text.clear_zeroize();
    assert!(text.is_empty());
    assert_eq!(text.backing_data(), &[0u8; 8]);
}

#[test]
fn fixed_str_utf8_and_atomic_writes() {
    let mut text = FixedStr::<16>::new();
    write!(&mut text, "cpu={} ", 0).unwrap();
    assert_eq!(text.push_char('✓'), Ok(()));
    assert_eq!(text.push_char('🦀'), Ok(()));
    assert_eq!(text.as_str(), "cpu=0 ✓🦀");
    assert_eq!(text.as_ref(), "cpu=0 ✓🦀");
    assert_eq!(format!("{text}"), "cpu=0 ✓🦀");

    let mut small = FixedStr::<3>::new();
    assert_eq!(small.push_char('🦀'), Err(BufFull));
    assert!(small.is_empty());
    assert_eq!(small.as_str(), "");
}

#[test]
fn fixed_buf_and_str_slice_semantics_ignore_stale_tail() {
    let mut buf = FixedBuf::<8>::new();
    buf.push_slice(b"SECRET99").unwrap();
    buf.clear();
    buf.push_slice(b"ok").unwrap();

    let mut fresh = FixedBuf::<8>::new();
    fresh.push_slice(b"ok").unwrap();
    assert_eq!(buf, fresh);
    assert_eq!(buf, b"ok"[..]);
    assert_eq!(hash_of(&buf), hash_of(&fresh));
    assert_eq!(format!("{buf:?}"), format!("{fresh:?}"));

    let mut s = FixedStr::<8>::new();
    s.push_str("SECRET99").unwrap();
    s.clear();
    s.push_str("ok").unwrap();

    let mut fresh_s = FixedStr::<8>::new();
    fresh_s.push_str("ok").unwrap();
    assert_eq!(s, fresh_s);
    assert_eq!(s, *"ok");
    assert_eq!(hash_of(&s), hash_of(&fresh_s));
    assert_eq!(format!("{s:?}"), format!("{fresh_s:?}"));
}

#[test]
fn zero_capacity_buffers_work_without_panicking() {
    let mut buf = FixedBuf::<0>::new();
    assert_eq!(buf.push_byte(1), Err(BufFull));
    assert_eq!(buf.try_as_str(), Ok(""));
    buf.clear_zeroize();

    let mut s = FixedStr::<0>::new();
    assert_eq!(s.push_str("x"), Err(BufFull));
    assert_eq!(s.push_str(""), Ok(()));
    assert_eq!(s.as_str(), "");
    s.clear_zeroize();

    let empty_ascii = FixedAscii::<0>::from_array([]).unwrap();
    assert!(empty_ascii.is_empty());
    assert_eq!(empty_ascii.len(), 0);
    assert_eq!(empty_ascii.as_str(), "");
    assert_eq!(empty_ascii.slice(0..0), Some(""));
    assert_eq!(empty_ascii.slice(0..1), None);
    assert_eq!(FixedAscii::<0>::from_lower_hex(&[]), empty_ascii);
    assert_eq!(FixedAscii::<0>::try_encode_lower_hex(&[]), Ok(empty_ascii));
}

#[test]
fn fixed_ascii_checked_constructors_hex_and_subslice_views() {
    let a = FixedAscii::<4>::from_array(*b"rust").unwrap();
    let copied = a;
    assert_eq!(copied, a);
    assert_eq!(a.as_str(), "rust");
    assert_eq!(&*a, "rust");
    assert_eq!(a, "rust");
    assert_eq!(a, *"rust");
    assert_eq!(format!("{a}"), "rust");
    assert_eq!(format!("{a:?}"), "FixedAscii(\"rust\")");
    assert_eq!(a.slice(0..2), Some("ru"));
    assert_eq!(a.slice(2..4), Some("st"));
    let rev_start = 3;
    let rev_end = 2;
    assert_eq!(a.slice(rev_start..rev_end), None);
    assert_eq!(a.slice(0..5), None);

    assert_eq!(
        FixedAscii::<4>::from_array([b'o', b'k', 0x80, b'!']),
        Err(FixedAsciiError::NonAsciiByte {
            index: 2,
            byte: 0x80
        })
    );
    assert_eq!(
        FixedAscii::<4>::from_bytes(b"abc"),
        Err(FixedAsciiError::LengthMismatch {
            expected: 4,
            actual: 3
        })
    );
    assert_eq!(
        FixedAscii::<4>::from_str_exact("ok✓"),
        Err(FixedAsciiError::LengthMismatch {
            expected: 4,
            actual: 5
        })
    );
    assert_eq!(
        FixedAscii::<4>::from_str_exact("a✓"),
        Err(FixedAsciiError::NonAsciiByte {
            index: 1,
            byte: 0xe2
        })
    );

    let hex = FixedAscii::<8>::from_lower_hex(&[0x00, 0x0f, 0xa5, 0xff]);
    assert_eq!(hex.as_str(), "000fa5ff");
    assert_eq!(hex.slice(2..6), Some("0fa5"));
    assert_eq!(
        FixedAscii::<8>::try_encode_lower_hex(&[0x00, 0x0f, 0xa5, 0xff]),
        Ok(hex)
    );
    assert_eq!(
        FixedAscii::<8>::try_encode_lower_hex(&[0x00, 0x0f]),
        Err(FixedAsciiError::LengthMismatch {
            expected: 8,
            actual: 4
        })
    );
}

#[test]
fn stack_scratch_initializes_only_requested_prefix_and_rejects_overflow() {
    let mut scratch = StackScratch::<32>::new();
    assert_eq!(scratch.capacity(), 32);
    assert_eq!(scratch.initialized_len(), 0);

    {
        let empty = scratch.init_prefix_zeroed(0).unwrap();
        assert!(empty.is_empty());
    }
    assert_eq!(scratch.initialized_len(), 0);

    {
        let first = scratch.init_prefix_zeroed(5).unwrap();
        assert_eq!(first, &[0u8; 5]);
        first.copy_from_slice(b"hello");
    }
    assert_eq!(scratch.initialized_len(), 5);

    // Requesting a shorter prefix zeroes [0..3] (no stale bytes) while keeping the high-water mark.
    {
        let shorter = scratch.init_prefix_zeroed(3).unwrap();
        assert_eq!(shorter, &[0u8; 3]);
        shorter.copy_from_slice(b"abc");
    }
    assert_eq!(scratch.initialized_len(), 5);

    // Growing the prefix zeroes the entire [0..10] range, wiping both "abc" and the stale tail "lo".
    {
        let grown = scratch.init_prefix_zeroed(10).unwrap();
        assert_eq!(grown, &[0u8; 10]);
        grown.copy_from_slice(b"0123456789");
    }
    assert_eq!(scratch.initialized_len(), 10);

    assert_eq!(scratch.init_prefix_zeroed(33), Err(BufFull));
    assert_eq!(scratch.initialized_len(), 10);

    scratch.clear_zeroize();
    assert_eq!(scratch.initialized_len(), 0);
    // Calling clear_zeroize on an already-zeroized scratch is a safe no-op.
    scratch.clear_zeroize();
    assert_eq!(scratch.initialized_len(), 0);

    let mut zero_cap = StackScratch::<0>::new();
    assert_eq!(zero_cap.init_prefix_zeroed(0).unwrap().len(), 0);
    assert_eq!(zero_cap.init_prefix_zeroed(1), Err(BufFull));
    zero_cap.clear_zeroize();
    assert_eq!(zero_cap.initialized_len(), 0);
}

#[test]
fn stack_scratch_clear_zeroize_wipes_prior_secret_and_resets_initialized_len() {
    let mut scratch = StackScratch::<16>::new();
    {
        let secret = scratch.init_prefix_zeroed(12).unwrap();
        secret.copy_from_slice(b"SUPER-SECRET");
    }
    assert_eq!(scratch.initialized_len(), 12);

    scratch.clear_zeroize();
    assert_eq!(scratch.initialized_len(), 0);

    // Verify the backing bytes [0..12] were actually zeroed by volatile_zeroize.
    for slot in &scratch.backing_buf()[..12] {
        // SAFETY: clear_zeroize() wrote 0u8 via volatile_zeroize to every byte in [0..12].
        assert_eq!(unsafe { slot.assume_init() }, 0u8);
    }

    let reused = scratch.init_prefix_zeroed(6).unwrap();
    assert_eq!(reused, &[0u8; 6]);
    assert_eq!(scratch.initialized_len(), 6);
}
