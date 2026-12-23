use level_09_crypto_pqc::framing::{
    FrameDecoder, PROTOCOL_VERSION, QUIC_VARINT_MAX, QuicVarintError, decode_quic_varint,
    encode_frame, encode_quic_varint,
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

fn assert_frame_decoder_zero_allocs() {
    let f1 = encode_frame(PROTOCOL_VERSION, 0x01, &[0xAB; 128]).unwrap();
    let f2 = encode_frame(PROTOCOL_VERSION, 0x02, b"zero-copy-steady-state").unwrap();
    let f3 = encode_frame(PROTOCOL_VERSION, 0x03, b"").unwrap();
    let mut batch = Vec::with_capacity(f1.len() + f2.len() + f3.len());
    batch.extend_from_slice(&f1);
    batch.extend_from_slice(&f2);
    batch.extend_from_slice(&f3);

    // Pre-allocate decoder once; steady-state push/next_frame/compaction must allocate 0 times.
    let mut decoder = FrameDecoder::new();

    let (decoded_frames, delta) = measure_allocs(|| {
        let mut count = 0usize;
        for _ in 0..64 {
            // Split mid-header and mid-payload to exercise fragmentation + compaction paths.
            decoder.push(&batch[..3]).unwrap();
            assert!(decoder.next_frame().unwrap().is_none());

            let mid = f1.len() + 5;
            decoder.push(&batch[3..mid]).unwrap();
            {
                let first = decoder.next_frame().unwrap().expect("first frame");
                assert_eq!(first.version, PROTOCOL_VERSION);
                assert_eq!(first.flags, 0x01);
                assert_eq!(first.payload.len(), 128);
                count += 1;
            }
            assert!(decoder.next_frame().unwrap().is_none());

            decoder.push(&batch[mid..]).unwrap();
            {
                let second = decoder.next_frame().unwrap().expect("second frame");
                assert_eq!(second.flags, 0x02);
                assert_eq!(second.payload, b"zero-copy-steady-state");
                count += 1;
            }
            {
                let third = decoder.next_frame().unwrap().expect("third frame");
                assert_eq!(third.flags, 0x03);
                assert!(third.payload.is_empty());
                count += 1;
            }
            assert!(decoder.next_frame().unwrap().is_none());
        }
        decoder.finish().unwrap();
        count
    });

    assert_eq!(decoded_frames, 64 * 3);
    assert_eq!(
        delta,
        AllocDelta {
            allocs: 0,
            reallocs: 0
        },
        "steady-state FrameDecoder decoding must perform zero heap allocations/reallocations: {delta:?}"
    );
}

/// Runs all level-09-crypto-pqc allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn framing_allocation_budgets() {
    assert_quic_varint_zero_allocs();
    assert_frame_decoder_zero_allocs();
}
