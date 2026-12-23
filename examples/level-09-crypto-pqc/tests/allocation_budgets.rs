use level_09_crypto_pqc::framing::{
    QUIC_VARINT_MAX, QuicVarintError, decode_quic_varint, encode_quic_varint,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

fn assert_quic_varint_zero_allocs() {
    let cases = [
        (0u64, 1usize),
        (63, 1),
        (64, 2),
        (16_383, 2),
        (16_384, 4),
        (1_073_741_823, 4),
        (1_073_741_824, 8),
        (QUIC_VARINT_MAX, 8),
    ];

    for (value, expected_len) in cases {
        let (encoded, enc_delta) = measure_allocs(|| encode_quic_varint(value));
        let encoded = encoded.expect("valid varint must encode");
        assert_eq!(encoded.len(), expected_len);
        assert_eq!(
            enc_delta,
            AllocDelta {
                allocs: 0,
                reallocs: 0
            },
            "encode_quic_varint({value}) must perform zero heap allocations: {enc_delta:?}"
        );

        let (decoded, dec_delta) = measure_allocs(|| decode_quic_varint(&encoded));
        assert_eq!(decoded, Ok((value, &[][..])));
        assert_eq!(
            dec_delta,
            AllocDelta {
                allocs: 0,
                reallocs: 0
            },
            "decode_quic_varint({value}) must perform zero heap allocations: {dec_delta:?}"
        );
    }

    let (oob_res, oob_delta) = measure_allocs(|| encode_quic_varint(QUIC_VARINT_MAX + 1));
    assert_eq!(oob_res, Err(QuicVarintError::ValueOutOfRange));
    assert_eq!(
        oob_delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        }
    );
}

/// Runs all level-09-crypto-pqc allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn framing_allocation_budgets() {
    assert_quic_varint_zero_allocs();
}
