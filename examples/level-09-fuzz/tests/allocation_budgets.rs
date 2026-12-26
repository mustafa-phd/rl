#![forbid(unsafe_code)]

use level_09_crypto_pqc::aead::{
    DEFAULT_MAX_WRAPPED_DEK_LEN, FixedBuf, KekHandle, KekProvider, KmsError, SecretKey,
};
use level_09_crypto_pqc::binary_vm::{
    ELF64_HEADER_LEN, ELF64_PHDR_MIN_SIZE, MAX_CODE_LEN, MAX_EMIT, MAX_STACK, OP_ADD, OP_HALT,
    OP_HOST_EMIT, OP_JMP, OP_JNZ, OP_LOAD, OP_PUSH_U8, OP_STORE, OP_SUB, PF_R, PF_W, PF_X, PT_LOAD,
};
use level_09_fuzz::{
    FuzzKms, fuzz_aead_open, fuzz_aead_roundtrip_mutation, fuzz_differential_binary,
    fuzz_directional_and_in_place_aead, fuzz_frame_decoder, fuzz_nonce_sequence, fuzz_parse_binary,
    fuzz_parse_raw, fuzz_read_bounded_frame, fuzz_run_vm, fuzz_tokens,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn build_minimal_valid_elf64() -> Vec<u8> {
    let mut elf = vec![0u8; 0x3000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&(ELF64_HEADER_LEN as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
    elf[54..56].copy_from_slice(&ELF64_PHDR_MIN_SIZE.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());

    let write_phdr = |buf: &mut [u8], idx: usize, flags: u32, off: u64, vaddr: u64| {
        let base = ELF64_HEADER_LEN + idx * usize::from(ELF64_PHDR_MIN_SIZE);
        buf[base..base + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&64u64.to_le_bytes());
        buf[base + 40..base + 48].copy_from_slice(&64u64.to_le_bytes());
        buf[base + 48..base + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    write_phdr(&mut elf, 0, PF_R | PF_X, 0x1000, 0x40_1000);
    write_phdr(&mut elf, 1, PF_R | PF_W, 0x2000, 0x40_2000);
    elf
}

fn assert_fuzz_run_vm_zero_allocs() {
    let countdown_sum = [
        OP_PUSH_U8, 5, OP_STORE, 0, OP_PUSH_U8, 0, OP_STORE, 1, OP_LOAD, 1, OP_LOAD, 0, OP_ADD,
        OP_STORE, 1, OP_LOAD, 0, OP_PUSH_U8, 1, OP_SUB, OP_STORE, 0, OP_LOAD, 0, OP_JNZ, 8,
        OP_LOAD, 1, OP_HALT,
    ];

    let mut max_stack_prog = Vec::with_capacity(MAX_STACK * 3);
    for _ in 0..MAX_STACK {
        max_stack_prog.extend_from_slice(&[OP_PUSH_U8, 1]);
    }
    max_stack_prog.extend(std::iter::repeat_n(OP_ADD, MAX_STACK - 1));
    max_stack_prog.push(OP_HALT);

    let mut max_emit_prog = Vec::with_capacity(MAX_EMIT * 3 + 3);
    for i in 0..MAX_EMIT {
        max_emit_prog.extend_from_slice(&[OP_PUSH_U8, i as u8, OP_HOST_EMIT]);
    }
    max_emit_prog.extend_from_slice(&[OP_PUSH_U8, 99, OP_HALT]);

    let bad_jmp = [OP_PUSH_U8, 0, OP_JMP, 1, OP_HALT];
    let oversized = vec![OP_HALT; MAX_CODE_LEN + 1];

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
        let ((), fuzz_delta) = ALLOC.measure_allocs(|| fuzz_run_vm(sample));
        assert_eq!(
            fuzz_delta,
            AllocDelta::ZERO,
            "fuzz_run_vm must perform zero heap allocations: {fuzz_delta:?}"
        );
    }
}

fn assert_binary_fuzz_steady_state_zero_allocs() {
    let elf = build_minimal_valid_elf64();

    // Warm up thread-local BinaryFuzzBuffers
    fuzz_parse_binary(&elf);

    let ((), parse_delta) = ALLOC.measure_allocs(|| fuzz_parse_binary(&elf));
    assert_eq!(
        parse_delta,
        AllocDelta::ZERO,
        "fuzz_parse_binary(ELF64) must perform zero steady-state allocations: {parse_delta:?}"
    );

    let ((), diff_delta) = ALLOC.measure_allocs(|| fuzz_differential_binary(&elf));
    assert_eq!(
        diff_delta,
        AllocDelta::ZERO,
        "fuzz_differential_binary(ELF64) must perform zero steady-state allocations: {diff_delta:?}"
    );
}

fn assert_tokens_fuzz_steady_state_bounded_allocs() {
    // Warm up OnceLock ALLOWED_HOSTS + thread-local TokenFuzzScratch, then verify steady-state
    // calls only incur bounded library return-value allocations (PASETO/PAE/JWS) with 0 reallocs.
    for sample in [
        b"https://auth.example.com".as_slice(),
        b"https://auth.example.com/jwks.json".as_slice(),
    ] {
        fuzz_tokens(sample);
        let ((), delta) = ALLOC.measure_allocs(|| fuzz_tokens(sample));
        assert!(
            delta.allocs <= 8 && delta.reallocs == 0,
            "fuzz_tokens(steady-state) must have strictly bounded allocations after warmup: {delta:?}"
        );
    }
}

fn assert_fuzz_kms_zero_allocs() {
    let kms = FuzzKms::new([0x5Au8; 32], false, false);
    let kek = KekHandle::new(7, 3);
    let dek = SecretKey::new([0x33u8; 32]);
    let mut wrapped = FixedBuf::<DEFAULT_MAX_WRAPPED_DEK_LEN>::new();

    for _ in 0..32 {
        let (wrap_res, wrap_delta) =
            ALLOC.measure_allocs(|| kms.wrap_dek_into(&kek, &dek, &mut wrapped));
        wrap_res.expect("FuzzKms::wrap_dek_into must succeed");
        assert_eq!(wrapped.len(), 60);
        assert_eq!(
            wrap_delta,
            AllocDelta::ZERO,
            "FuzzKms::wrap_dek_into must perform zero heap allocations: {wrap_delta:?}"
        );

        let (unwrap_res, unwrap_delta) =
            ALLOC.measure_allocs(|| kms.unwrap_dek(&kek, wrapped.as_bytes()));
        let unwrapped = unwrap_res.expect("FuzzKms::unwrap_dek must succeed");
        assert_eq!(unwrapped.as_bytes(), dek.as_bytes());
        assert_eq!(
            unwrap_delta,
            AllocDelta::ZERO,
            "FuzzKms::unwrap_dek must perform zero heap allocations: {unwrap_delta:?}"
        );
    }

    // Tampered wrapped DEK rejection must also perform zero heap allocations.
    let mut tampered = [0u8; 60];
    tampered.copy_from_slice(wrapped.as_bytes());
    tampered[59] ^= 0x01;
    let (bad_res, bad_delta) = ALLOC.measure_allocs(|| kms.unwrap_dek(&kek, &tampered));
    assert_eq!(bad_res.unwrap_err(), KmsError::InvalidWrappedDek);
    assert_eq!(
        bad_delta,
        AllocDelta::ZERO,
        "FuzzKms::unwrap_dek rejecting tampered payload must perform zero heap allocations: {bad_delta:?}"
    );
}

fn assert_framing_fuzz_steady_state_budgets() {
    use level_09_crypto_pqc::framing;

    // Valid framed stream with two protocol frames
    let single_frame = framing::encode_frame(framing::PROTOCOL_VERSION, 0, b"ping")
        .expect("valid v1 frame must encode");
    let mut framed = single_frame.clone();
    framed.extend_from_slice(
        &framing::encode_frame(framing::PROTOCOL_VERSION, 0, b"pong")
            .expect("valid v1 frame must encode"),
    );

    // 1) fuzz_parse_raw must perform zero allocations
    let ((), raw_delta) = ALLOC.measure_allocs(|| fuzz_parse_raw(&framed));
    assert_eq!(
        raw_delta,
        AllocDelta::ZERO,
        "fuzz_parse_raw must perform zero heap allocations: {raw_delta:?}"
    );

    // 2) fuzz_read_bounded_frame: warmup thread-local FramingFuzzScratch, then only the
    //    expired-deadline std::io::Error::new(...) inside read_bounded_frame_with_deadline
    //    allocates (3 small boxes for Custom + dyn Error + String), with 0 harness allocs/reallocs.
    fuzz_read_bounded_frame(&single_frame);
    let ((), bounded_delta) = ALLOC.measure_allocs(|| fuzz_read_bounded_frame(&single_frame));
    assert!(
        bounded_delta.allocs <= 3 && bounded_delta.reallocs == 0,
        "fuzz_read_bounded_frame must have at most 3 steady-state allocations (expired io::Error) after warmup: {bounded_delta:?}"
    );

    // 3) fuzz_frame_decoder: warmup thread-local FramingFuzzScratch, then verify strictly bounded
    //    decoder-internal allocations (FrameDecoder internal Vec) with zero harness reallocations.
    fuzz_frame_decoder(&framed);
    let ((), dec_delta) = ALLOC.measure_allocs(|| fuzz_frame_decoder(&framed));
    assert!(
        dec_delta.allocs <= 4 && dec_delta.reallocs == 0,
        "fuzz_frame_decoder must have strictly bounded decoder-only allocations after warmup: {dec_delta:?}"
    );
}

fn assert_aead_fuzz_steady_state_budgets() {
    // 1) fuzz_nonce_sequence uses stack array -> zero allocations
    let mut nonce_input = vec![0x11u8; 12];
    nonce_input.push(0); // mode = with_limit
    nonce_input.push(24); // steps = 24
    nonce_input.push(16); // limit = 16
    let ((), nonce_delta) = ALLOC.measure_allocs(|| fuzz_nonce_sequence(&nonce_input));
    assert_eq!(
        nonce_delta,
        AllocDelta::ZERO,
        "fuzz_nonce_sequence must perform zero heap allocations: {nonce_delta:?}"
    );

    // 2) fuzz_aead_open reuses thread-local AeadFuzzScratch -> zero steady-state allocations
    let mut open_input = vec![0x42u8; 32];
    open_input.extend_from_slice(&[0x01u8; 12]);
    open_input.extend_from_slice(&[0xAAu8; 40]);
    fuzz_aead_open(&open_input);
    let ((), open_delta) = ALLOC.measure_allocs(|| fuzz_aead_open(&open_input));
    assert_eq!(
        open_delta,
        AllocDelta::ZERO,
        "fuzz_aead_open must perform zero steady-state allocations after warmup: {open_delta:?}"
    );

    // 3) fuzz_aead_roundtrip_mutation: warmup AeadFuzzScratch, then only open_bounded allocates
    let mut rt_input = vec![0x01u8; 32]; // key_bytes
    rt_input.extend_from_slice(&[0x22u8; 12]); // static_iv
    rt_input.push(0); // FlipCiphertextByte
    rt_input.extend_from_slice(&[0x01, 0x00, 0x04]); // idx + mask
    rt_input.push(4); // aad len
    rt_input.extend_from_slice(b"hdr!");
    rt_input.push(12); // plaintext len
    rt_input.extend_from_slice(b"rekey-sample");
    fuzz_aead_roundtrip_mutation(&rt_input);
    let ((), rt_delta) = ALLOC.measure_allocs(|| fuzz_aead_roundtrip_mutation(&rt_input));
    assert!(
        rt_delta.allocs <= 2 && rt_delta.reallocs == 0,
        "fuzz_aead_roundtrip_mutation must have strictly bounded steady-state allocations: {rt_delta:?}"
    );

    // 4) fuzz_directional_and_in_place_aead: warmup AeadFuzzScratch, then only allocating oneshot parity allocates
    let mut dir_input = vec![0x42u8; 32];
    dir_input.extend_from_slice(&[0x19u8; 12]);
    dir_input.push(5);
    dir_input.extend_from_slice(b"hdr-1");
    dir_input.push(16);
    dir_input.extend_from_slice(b"first-reused-msg");
    dir_input.push(17);
    dir_input.extend_from_slice(b"second-reused-msg");
    fuzz_directional_and_in_place_aead(&dir_input);
    let ((), dir_delta) = ALLOC.measure_allocs(|| fuzz_directional_and_in_place_aead(&dir_input));
    assert!(
        dir_delta.allocs <= 2 && dir_delta.reallocs == 0,
        "fuzz_directional_and_in_place_aead must have strictly bounded steady-state allocations: {dir_delta:?}"
    );
}

/// Runs all level-09-fuzz allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn level_09_fuzz_allocation_budgets() {
    assert_fuzz_run_vm_zero_allocs();
    assert_binary_fuzz_steady_state_zero_allocs();
    assert_framing_fuzz_steady_state_budgets();
    assert_aead_fuzz_steady_state_budgets();
    assert_tokens_fuzz_steady_state_bounded_allocs();
    assert_fuzz_kms_zero_allocs();
}
