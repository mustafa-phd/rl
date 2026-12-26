#![forbid(unsafe_code)]

use rl_alloc_counter::CountingAllocator;
use stack_buf_primitives::{
    BufFull, FixedAscii, FixedBuf, FixedStr, InlineLabel, StackScratch, volatile_zeroize,
};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn stack_buf_primitives_zero_allocation_budgets() {
    let bytes = ALLOC.assert_zero_allocs("FixedBuf push/clear_zeroize", || {
        let mut buf = FixedBuf::<16>::new();
        buf.push_slice(b"hello").unwrap();
        let overflow = buf.push_slice(&[b'x'; 32]);
        assert_eq!(overflow, Err(BufFull));
        let len = buf.len();
        buf.clear_zeroize();
        len
    });
    assert_eq!(bytes, 5);

    let s_len = ALLOC.assert_zero_allocs("FixedStr push_str", || {
        let mut s = FixedStr::<16>::new();
        s.push_str("rust-2024").unwrap();
        assert_eq!(s.as_str(), "rust-2024");
        s.len()
    });
    assert_eq!(s_len, 9);

    let hex = ALLOC.assert_zero_allocs("FixedAscii::from_lower_hex", || {
        FixedAscii::<8>::from_lower_hex(&[0xDE, 0xAD, 0xBE, 0xEF])
    });
    assert_eq!(hex.as_str(), "deadbeef");

    let label = ALLOC.assert_zero_allocs("InlineLabel::from_str_trunc", || {
        InlineLabel::from_str_trunc("auth.session.verify")
    });
    assert_eq!(label.as_str(), "auth.session.verify");

    let scratch_ok = ALLOC.assert_zero_allocs("StackScratch + volatile_zeroize", || {
        let mut scratch = StackScratch::<32>::new();
        let slice = scratch.init_prefix_zeroed(16).unwrap();
        slice.fill(0xAA);
        volatile_zeroize(slice);
        let all_zero = slice.iter().all(|&b| b == 0);
        scratch.clear_zeroize();
        all_zero
    });
    assert!(scratch_ok);
}
