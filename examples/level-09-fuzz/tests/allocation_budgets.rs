#![forbid(unsafe_code)]

use level_09_crypto_pqc::aead::{
    DEFAULT_MAX_WRAPPED_DEK_LEN, FixedBuf, KekHandle, KekProvider, KmsError, SecretKey,
};
use level_09_crypto_pqc::binary_vm::{
    ELF64_HEADER_LEN, ELF64_PHDR_MIN_SIZE, MAX_CODE_LEN, MAX_EMIT, MAX_STACK, OP_ADD, OP_HALT,
    OP_HOST_EMIT, OP_JMP, OP_JNZ, OP_LOAD, OP_PUSH_U8, OP_STORE, OP_SUB, PF_R, PF_W, PF_X, PT_LOAD,
};
use level_09_fuzz::{
    FuzzKms, fuzz_differential_binary, fuzz_parse_binary, fuzz_run_vm, fuzz_tokens,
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

fn build_minimal_valid_pe() -> Vec<u8> {
    let mut pe = vec![0u8; 0x3000];
    pe[0..2].copy_from_slice(b"MZ");
    let pe_off: usize = 0x80;
    pe[60..64].copy_from_slice(&(pe_off as u32).to_le_bytes());
    pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    pe[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
    pe[coff + 16..coff + 18].copy_from_slice(&112u16.to_le_bytes()); // PE32+ opt header

    let opt = coff + 20;
    pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    pe[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    pe[opt + 36..opt + 40].copy_from_slice(&0x0200u32.to_le_bytes()); // FileAlignment
    pe[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
    pe[opt + 60..opt + 64].copy_from_slice(&0x0400u32.to_le_bytes()); // SizeOfHeaders
    pe[opt + 108..opt + 112].copy_from_slice(&0u32.to_le_bytes()); // NumberOfRvaAndSizes

    let sec = opt + 112;
    // Section 0: .text (R|X)
    pe[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    pe[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&0x0400u32.to_le_bytes());
    pe[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    // Section 1: .data (R|W)
    let sec1 = sec + 40;
    pe[sec1..sec1 + 8].copy_from_slice(b".data\0\0\0");
    pe[sec1 + 8..sec1 + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[sec1 + 16..sec1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[sec1 + 20..sec1 + 24].copy_from_slice(&0x0600u32.to_le_bytes());
    pe[sec1 + 36..sec1 + 40].copy_from_slice(&0xC000_0040u32.to_le_bytes());
    pe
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
    let pe = build_minimal_valid_pe();

    // Warm up thread-local BinaryFuzzBuffers
    fuzz_parse_binary(&elf);
    fuzz_parse_binary(&pe);

    for (label, sample) in [("ELF64", elf.as_slice()), ("PE/COFF", pe.as_slice())] {
        let ((), parse_delta) = ALLOC.measure_allocs(|| fuzz_parse_binary(sample));
        assert_eq!(
            parse_delta,
            AllocDelta::ZERO,
            "fuzz_parse_binary({label}) must perform zero steady-state allocations: {parse_delta:?}"
        );

        let ((), diff_delta) = ALLOC.measure_allocs(|| fuzz_differential_binary(sample));
        assert_eq!(
            diff_delta,
            AllocDelta::ZERO,
            "fuzz_differential_binary({label}) must perform zero steady-state allocations: {diff_delta:?}"
        );
    }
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

/// Runs all level-09-fuzz allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn level_09_fuzz_allocation_budgets() {
    assert_fuzz_run_vm_zero_allocs();
    assert_binary_fuzz_steady_state_zero_allocs();
    assert_tokens_fuzz_steady_state_bounded_allocs();
    assert_fuzz_kms_zero_allocs();
}
