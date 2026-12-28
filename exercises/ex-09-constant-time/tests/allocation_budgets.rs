#![forbid(unsafe_code)]

use ex_09_constant_time::{FrameError, PROTOCOL_VERSION, ct_eq, ct_select, parse_bounded_frame};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn ex_09_constant_time_allocation_budgets() {
    let eq_ok = ALLOC.assert_zero_allocs("ct_eq(equal)", || ct_eq(b"hmac-tag-1", b"hmac-tag-1"));
    assert!(eq_ok);

    let selected = ALLOC.assert_zero_allocs("ct_select", || ct_select(1, 0xAA, 0x55));
    assert_eq!(selected, 0xAA);

    let frame = [PROTOCOL_VERSION, 0x01, 0x00, 0x03, b'o', b'k', b'!'];
    let (parsed, rest) = ALLOC
        .assert_zero_allocs("parse_bounded_frame(valid)", || parse_bounded_frame(&frame))
        .expect("valid frame should parse");
    assert_eq!(parsed.payload(), b"ok!");
    assert!(rest.is_empty());

    let truncated = ALLOC.assert_zero_allocs("parse_bounded_frame(truncated)", || {
        parse_bounded_frame(&[PROTOCOL_VERSION, 0x00])
    });
    assert_eq!(truncated, Err(FrameError::Truncated));
}
