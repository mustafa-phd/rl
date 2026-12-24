#![forbid(unsafe_code)]

use level_09_crypto_pqc::binary_vm::{
    CAP_EMIT, MAX_CODE_LEN, MAX_EMIT, MAX_MEM, MAX_STACK, OP_ADD, OP_HALT, OP_HOST_EMIT, OP_JMP,
    OP_JNZ, OP_LOAD, OP_PUSH_U8, OP_STORE, OP_SUB, VerifiedProgram, VmError,
};
use level_09_crypto_pqc::framing::{
    FrameDecoder, PROTOCOL_VERSION, QUIC_VARINT_MAX, QuicVarintError, decode_quic_varint,
    encode_frame, encode_quic_varint,
};
use level_09_crypto_pqc::fuzz_targets::fuzz_run_vm;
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

fn assert_binary_vm_zero_allocs() {
    // 1) Countdown loop with conditional jump and linear memory: sum(5..=1) = 15.
    let countdown_sum = [
        OP_PUSH_U8, 5, OP_STORE, 0, OP_PUSH_U8, 0, OP_STORE, 1, OP_LOAD, 1, OP_LOAD, 0, OP_ADD,
        OP_STORE, 1, OP_LOAD, 0, OP_PUSH_U8, 1, OP_SUB, OP_STORE, 0, OP_LOAD, 0, OP_JNZ, 8,
        OP_LOAD, 1, OP_HALT,
    ];

    let (verified_loop, verify_loop_delta) =
        measure_allocs(|| VerifiedProgram::verify(&countdown_sum));
    let verified_loop = verified_loop.expect("countdown_sum must verify");
    assert_eq!(
        verify_loop_delta,
        AllocDelta::ZERO,
        "VerifiedProgram::verify must perform zero heap allocations: {verify_loop_delta:?}"
    );

    let (loop_res, exec_loop_delta) = measure_allocs(|| verified_loop.execute(200, 0));
    let (loop_val, loop_out) = loop_res.expect("countdown_sum must execute");
    assert_eq!(loop_val, 15);
    assert!(loop_out.is_empty());
    assert_eq!(
        exec_loop_delta,
        AllocDelta::ZERO,
        "VerifiedProgram::execute(countdown_sum) must perform zero heap allocations: {exec_loop_delta:?}"
    );

    // 2) MAX_STACK workload: push MAX_STACK values (1 each), reduce them with MAX_STACK - 1 adds.
    let mut max_stack_prog = Vec::with_capacity(MAX_STACK * 3);
    for _ in 0..MAX_STACK {
        max_stack_prog.extend_from_slice(&[OP_PUSH_U8, 1]);
    }
    max_stack_prog.extend(std::iter::repeat_n(OP_ADD, MAX_STACK - 1));
    max_stack_prog.push(OP_HALT);

    let (verified_stack, verify_stack_delta) =
        measure_allocs(|| VerifiedProgram::verify(&max_stack_prog));
    let verified_stack = verified_stack.expect("MAX_STACK workload must verify");
    assert_eq!(verify_stack_delta, AllocDelta::ZERO);

    let (stack_res, exec_stack_delta) = measure_allocs(|| verified_stack.execute(500, 0));
    let (stack_sum, stack_out) = stack_res.expect("MAX_STACK workload must succeed");
    assert_eq!(stack_sum, MAX_STACK as i64);
    assert!(stack_out.is_empty());
    assert_eq!(
        exec_stack_delta,
        AllocDelta::ZERO,
        "VerifiedProgram::execute(MAX_STACK workload) must perform zero heap allocations: {exec_stack_delta:?}"
    );

    // 3) MAX_EMIT workload: emit MAX_EMIT distinct values into inline VmOutput.
    let mut max_emit_prog = Vec::with_capacity(MAX_EMIT * 3 + 3);
    let mut expected_emitted = [0i64; MAX_EMIT];
    for (i, slot) in expected_emitted.iter_mut().enumerate() {
        max_emit_prog.extend_from_slice(&[OP_PUSH_U8, i as u8, OP_HOST_EMIT]);
        *slot = i as i64;
    }
    max_emit_prog.extend_from_slice(&[OP_PUSH_U8, 99, OP_HALT]);

    let (verified_emit, verify_emit_delta) =
        measure_allocs(|| VerifiedProgram::verify(&max_emit_prog));
    let verified_emit = verified_emit.expect("MAX_EMIT workload must verify");
    assert_eq!(verify_emit_delta, AllocDelta::ZERO);

    let (emit_denied, denied_delta) = measure_allocs(|| verified_emit.execute(200, 0));
    assert_eq!(emit_denied, Err(VmError::CapabilityDenied));
    assert_eq!(denied_delta, AllocDelta::ZERO);

    let (emit_ok, exec_emit_delta) = measure_allocs(|| verified_emit.execute(200, CAP_EMIT));
    let (emit_top, emit_out) = emit_ok.expect("MAX_EMIT workload must succeed with CAP_EMIT");
    assert_eq!(emit_top, 99);
    assert_eq!(emit_out.len(), MAX_EMIT);
    assert_eq!(emit_out.as_slice(), &expected_emitted);
    assert_eq!(
        exec_emit_delta,
        AllocDelta::ZERO,
        "VerifiedProgram::execute(MAX_EMIT workload) must perform zero heap allocations: {exec_emit_delta:?}"
    );

    // 4) Error paths during verification (invalid jump target, out-of-range memory slots, & oversized bytecode).
    let bad_jmp = [OP_PUSH_U8, 0, OP_JMP, 1, OP_HALT];
    let (bad_jmp_res, bad_jmp_delta) = measure_allocs(|| VerifiedProgram::verify(&bad_jmp));
    assert_eq!(bad_jmp_res, Err(VmError::InvalidJumpTarget));
    assert_eq!(bad_jmp_delta, AllocDelta::ZERO);

    let bad_store = [OP_PUSH_U8, 1, OP_STORE, MAX_MEM as u8, OP_HALT];
    let (bad_store_res, bad_store_delta) = measure_allocs(|| VerifiedProgram::verify(&bad_store));
    assert_eq!(bad_store_res, Err(VmError::MemoryOutOfBounds));
    assert_eq!(bad_store_delta, AllocDelta::ZERO);

    let bad_load = [OP_LOAD, MAX_MEM as u8, OP_HALT];
    let (bad_load_res, bad_load_delta) = measure_allocs(|| VerifiedProgram::verify(&bad_load));
    assert_eq!(bad_load_res, Err(VmError::MemoryOutOfBounds));
    assert_eq!(bad_load_delta, AllocDelta::ZERO);

    let oversized = vec![OP_HALT; MAX_CODE_LEN + 1];
    let (oversized_res, oversized_delta) = measure_allocs(|| VerifiedProgram::verify(&oversized));
    assert_eq!(oversized_res, Err(VmError::CodeTooLarge));
    assert_eq!(oversized_delta, AllocDelta::ZERO);

    // 5) fuzz_run_vm across valid, emit-heavy, stack-heavy, and malformed inputs.
    let fuzz_samples: &[&[u8]] = &[
        &countdown_sum,
        &max_stack_prog,
        &max_emit_prog,
        &bad_jmp,
        &oversized,
        &[OP_JMP, 0],
        &[],
    ];
    for sample in fuzz_samples {
        let ((), fuzz_delta) = measure_allocs(|| fuzz_run_vm(sample));
        assert_eq!(
            fuzz_delta,
            AllocDelta::ZERO,
            "fuzz_run_vm must perform zero heap allocations: {fuzz_delta:?}"
        );
    }
}

/// Runs all level-09-crypto-pqc allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn framing_allocation_budgets() {
    assert_quic_varint_zero_allocs();
    assert_frame_decoder_zero_allocs();
    assert_binary_vm_zero_allocs();
}
