use std::fmt::Write as _;

use level_09_crypto_pqc::binary_vm::{
    BinaryParseError, CAP_EMIT, ELF64_HEADER_LEN, ELF64_PHDR_MIN_SIZE, Elf64ProgramHeader,
    HeaderParseScratch, MAX_CODE_LEN, MAX_EMIT, MAX_MEM, MAX_STACK, OP_ADD, OP_HALT, OP_HOST_EMIT,
    OP_JMP, OP_JNZ, OP_LOAD, OP_PUSH_U8, OP_STORE, OP_SUB, PF_R, PF_W, PF_X, PT_GNU_STACK, PT_LOAD,
    VerifiedProgram, VmError, parse_elf64_header, parse_elf64_program_headers_into,
};
use level_09_crypto_pqc::framing::{
    FrameDecoder, PROTOCOL_VERSION, QUIC_VARINT_MAX, QuicVarintError, decode_quic_frame_type,
    decode_quic_varint, encode_frame, encode_quic_varint,
};

use super::ALLOC;

pub(crate) fn assert_quic_varint_zero_allocs() {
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
        let encoded = ALLOC
            .assert_zero_allocs("encode_quic_varint", || encode_quic_varint(value))
            .expect("valid varint must encode");
        assert_eq!(encoded.len(), expected_len);

        let decoded =
            ALLOC.assert_zero_allocs("decode_quic_varint", || decode_quic_varint(&encoded));
        assert_eq!(decoded, Ok((value, &[][..])));
    }

    let oob_res = ALLOC.assert_zero_allocs("encode_quic_varint(oob)", || {
        encode_quic_varint(QUIC_VARINT_MAX + 1)
    });
    assert_eq!(oob_res, Err(QuicVarintError::ValueOutOfRange));

    let non_min_res = ALLOC.assert_zero_allocs("decode_quic_varint(non-min)", || {
        decode_quic_varint(&[0x40, 0x25])
    });
    assert_eq!(non_min_res, Ok((37, &[][..])));

    let ft_reject = ALLOC.assert_zero_allocs("decode_quic_frame_type(non-canonical)", || {
        decode_quic_frame_type(&[0x40, 0x25])
    });
    assert_eq!(ft_reject, Err(QuicVarintError::NonCanonical));
}

pub(crate) fn assert_frame_decoder_zero_allocs() {
    let f1 = encode_frame(PROTOCOL_VERSION, 0x01, &[0xAB; 128]).unwrap();
    let f2 = encode_frame(PROTOCOL_VERSION, 0x02, b"zero-copy-steady-state").unwrap();
    let f3 = encode_frame(PROTOCOL_VERSION, 0x03, b"").unwrap();
    let mut batch = Vec::with_capacity(f1.len() + f2.len() + f3.len());
    batch.extend_from_slice(&f1);
    batch.extend_from_slice(&f2);
    batch.extend_from_slice(&f3);

    let mut decoder = FrameDecoder::new();

    let decoded_frames = ALLOC.assert_zero_allocs("steady-state FrameDecoder decoding", || {
        let mut count = 0usize;
        for _ in 0..64 {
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
}

pub(crate) fn assert_binary_vm_zero_allocs() {
    // 1) Countdown loop with conditional jump and linear memory: sum(5..=1) = 15.
    let countdown_sum = [
        OP_PUSH_U8, 5, OP_STORE, 0, OP_PUSH_U8, 0, OP_STORE, 1, OP_LOAD, 1, OP_LOAD, 0, OP_ADD,
        OP_STORE, 1, OP_LOAD, 0, OP_PUSH_U8, 1, OP_SUB, OP_STORE, 0, OP_LOAD, 0, OP_JNZ, 8,
        OP_LOAD, 1, OP_HALT,
    ];

    let verified_loop = ALLOC
        .assert_zero_allocs("VerifiedProgram::verify(countdown_sum)", || {
            VerifiedProgram::verify(&countdown_sum)
        })
        .expect("countdown_sum must verify");

    let (loop_val, loop_out) = ALLOC
        .assert_zero_allocs("VerifiedProgram::execute(countdown_sum)", || {
            verified_loop.execute(200, 0)
        })
        .expect("countdown_sum must execute");
    assert_eq!(loop_val, 15);
    assert!(loop_out.is_empty());

    // 2) MAX_STACK workload: push MAX_STACK values (1 each), reduce them with MAX_STACK - 1 adds.
    let mut max_stack_prog = Vec::with_capacity(MAX_STACK * 3);
    for _ in 0..MAX_STACK {
        max_stack_prog.extend_from_slice(&[OP_PUSH_U8, 1]);
    }
    max_stack_prog.extend(std::iter::repeat_n(OP_ADD, MAX_STACK - 1));
    max_stack_prog.push(OP_HALT);

    let verified_stack = ALLOC
        .assert_zero_allocs("VerifiedProgram::verify(MAX_STACK)", || {
            VerifiedProgram::verify(&max_stack_prog)
        })
        .expect("MAX_STACK workload must verify");

    let (stack_sum, stack_out) = ALLOC
        .assert_zero_allocs("VerifiedProgram::execute(MAX_STACK)", || {
            verified_stack.execute(500, 0)
        })
        .expect("MAX_STACK workload must succeed");
    assert_eq!(stack_sum, MAX_STACK as i64);
    assert!(stack_out.is_empty());

    // 3) MAX_EMIT workload: emit MAX_EMIT distinct values into inline VmOutput.
    let mut max_emit_prog = Vec::with_capacity(MAX_EMIT * 3 + 3);
    let mut expected_emitted = [0i64; MAX_EMIT];
    for (i, slot) in expected_emitted.iter_mut().enumerate() {
        max_emit_prog.extend_from_slice(&[OP_PUSH_U8, i as u8, OP_HOST_EMIT]);
        *slot = i as i64;
    }
    max_emit_prog.extend_from_slice(&[OP_PUSH_U8, 99, OP_HALT]);

    let verified_emit = ALLOC
        .assert_zero_allocs("VerifiedProgram::verify(MAX_EMIT)", || {
            VerifiedProgram::verify(&max_emit_prog)
        })
        .expect("MAX_EMIT workload must verify");

    let emit_denied = ALLOC.assert_zero_allocs("VerifiedProgram::execute(denied)", || {
        verified_emit.execute(200, 0)
    });
    assert_eq!(emit_denied, Err(VmError::CapabilityDenied));

    let (emit_top, emit_out) = ALLOC
        .assert_zero_allocs("VerifiedProgram::execute(MAX_EMIT)", || {
            verified_emit.execute(200, CAP_EMIT)
        })
        .expect("MAX_EMIT workload must succeed with CAP_EMIT");
    assert_eq!(emit_top, 99);
    assert_eq!(emit_out.len(), MAX_EMIT);
    assert_eq!(emit_out.as_slice(), &expected_emitted);

    // 4) Error paths during verification.
    let bad_jmp = [OP_PUSH_U8, 0, OP_JMP, 1, OP_HALT];
    assert_eq!(
        ALLOC.assert_zero_allocs("VerifiedProgram::verify(bad_jmp)", || {
            VerifiedProgram::verify(&bad_jmp)
        }),
        Err(VmError::InvalidJumpTarget)
    );

    let bad_store = [OP_PUSH_U8, 1, OP_STORE, MAX_MEM as u8, OP_HALT];
    assert_eq!(
        ALLOC.assert_zero_allocs("VerifiedProgram::verify(bad_store)", || {
            VerifiedProgram::verify(&bad_store)
        }),
        Err(VmError::MemoryOutOfBounds)
    );

    let bad_load = [OP_LOAD, MAX_MEM as u8, OP_HALT];
    assert_eq!(
        ALLOC.assert_zero_allocs("VerifiedProgram::verify(bad_load)", || {
            VerifiedProgram::verify(&bad_load)
        }),
        Err(VmError::MemoryOutOfBounds)
    );

    let oversized = vec![OP_HALT; MAX_CODE_LEN + 1];
    assert_eq!(
        ALLOC.assert_zero_allocs("VerifiedProgram::verify(oversized)", || {
            VerifiedProgram::verify(&oversized)
        }),
        Err(VmError::CodeTooLarge)
    );
}

fn build_sample_elf64_with_phdrs() -> Vec<u8> {
    let mut elf = vec![0u8; 0x3000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EI_VERSION
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[32..40].copy_from_slice(&(ELF64_HEADER_LEN as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
    elf[54..56].copy_from_slice(&ELF64_PHDR_MIN_SIZE.to_le_bytes());
    elf[56..58].copy_from_slice(&3u16.to_le_bytes());

    let phdr_len = usize::from(ELF64_PHDR_MIN_SIZE);
    let write_phdr = |buf: &mut [u8],
                      index: usize,
                      p_type: u32,
                      p_flags: u32,
                      p_offset: u64,
                      p_vaddr: u64,
                      p_filesz: u64,
                      p_memsz: u64,
                      p_align: u64| {
        let base = ELF64_HEADER_LEN + index * phdr_len;
        buf[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        buf[base + 24..base + 32].copy_from_slice(&p_vaddr.to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
        buf[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
        buf[base + 48..base + 56].copy_from_slice(&p_align.to_le_bytes());
    };

    write_phdr(
        &mut elf,
        0,
        PT_LOAD,
        PF_R | PF_X,
        0x1000,
        0x40_1000,
        0x200,
        0x200,
        0x1000,
    );
    write_phdr(
        &mut elf,
        1,
        PT_LOAD,
        PF_R | PF_W,
        0x2000,
        0x40_2000,
        0x100,
        0x400,
        0x1000,
    );
    write_phdr(&mut elf, 2, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 0, 16);
    elf
}

pub(crate) fn assert_binary_header_parsers_and_display_zero_allocs() {
    let mut formatted = String::with_capacity(256);

    let err_zero = BinaryParseError::InvalidSectionStringIndex {
        shstrndx: 1,
        shnum: 0,
    };
    formatted.clear();
    ALLOC
        .assert_zero_allocs(
            "BinaryParseError::InvalidSectionStringIndex (shnum == 0) Display",
            || write!(&mut formatted, "{err_zero}"),
        )
        .expect("formatting into pre-allocated String must succeed");
    assert_eq!(
        formatted,
        "invalid ELF64 e_shstrndx 1 (must be 0 / SHN_UNDEF, < shdr[0].sh_size, or 0xFFFF / SHN_XINDEX when e_shnum == 0)"
    );

    let err_nonzero = BinaryParseError::InvalidSectionStringIndex {
        shstrndx: 5,
        shnum: 3,
    };
    formatted.clear();
    ALLOC
        .assert_zero_allocs(
            "BinaryParseError::InvalidSectionStringIndex (shnum > 0) Display",
            || write!(&mut formatted, "{err_nonzero}"),
        )
        .expect("formatting into pre-allocated String must succeed");
    assert_eq!(
        formatted,
        "invalid ELF64 e_shstrndx 5 (must be < e_shnum 3)"
    );

    let elf_raw = build_sample_elf64_with_phdrs();
    let elf_hdr = parse_elf64_header(&elf_raw).expect("sample ELF64 header must parse");
    let mut phdrs: Vec<Elf64ProgramHeader> = Vec::with_capacity(4);
    let mut scratch = HeaderParseScratch::with_capacity(4);
    parse_elf64_program_headers_into(&elf_raw, &elf_hdr, &mut phdrs, &mut scratch)
        .expect("warmup ELF64 program header parse must succeed");
    assert_eq!(phdrs.len(), 3);

    ALLOC
        .assert_zero_allocs("steady-state parse_elf64_program_headers_into", || {
            for _ in 0..32 {
                parse_elf64_program_headers_into(&elf_raw, &elf_hdr, &mut phdrs, &mut scratch)?;
                assert_eq!(phdrs.len(), 3);
            }
            Ok::<(), level_09_crypto_pqc::binary_vm::PhdrError>(())
        })
        .expect("steady-state ELF64 program header parsing must succeed");
}
