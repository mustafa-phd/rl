#![forbid(unsafe_code)]

use quic_varint_primitives::{
    QUIC_VARINT_MAX, QuicVarintError, decode_quic_frame_type, decode_quic_varint,
    encode_quic_varint,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn quic_varint_primitives_zero_allocation_budgets() {
    let encoded_1 =
        ALLOC.assert_zero_allocs("encode_quic_varint(37)", || encode_quic_varint(37).unwrap());
    assert_eq!(encoded_1.as_slice(), &[0x25]);

    let encoded_8 = ALLOC.assert_zero_allocs("encode_quic_varint(QUIC_VARINT_MAX)", || {
        encode_quic_varint(QUIC_VARINT_MAX).unwrap()
    });
    assert_eq!(encoded_8.as_slice(), &[0xFF; 8]);

    let out_of_range = ALLOC.assert_zero_allocs("encode_quic_varint(out_of_range)", || {
        encode_quic_varint(QUIC_VARINT_MAX + 1)
    });
    assert_eq!(out_of_range, Err(QuicVarintError::ValueOutOfRange));

    let decoded = ALLOC.assert_zero_allocs("decode_quic_varint", || {
        decode_quic_varint(&[0x9D, 0x7F, 0x3E, 0x7D]).unwrap()
    });
    assert_eq!(decoded, (494_878_333, [].as_slice()));

    let frame_ty = ALLOC.assert_zero_allocs("decode_quic_frame_type(canonical)", || {
        decode_quic_frame_type(&[0x7B, 0xBD]).unwrap()
    });
    assert_eq!(frame_ty, (15_293, [].as_slice()));

    let non_canonical = ALLOC.assert_zero_allocs("decode_quic_frame_type(non_canonical)", || {
        decode_quic_frame_type(&[0x40, 0x25])
    });
    assert_eq!(non_canonical, Err(QuicVarintError::NonCanonical));
}
