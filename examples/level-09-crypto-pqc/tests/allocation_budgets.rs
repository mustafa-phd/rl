#![forbid(unsafe_code)]

use level_09_crypto_pqc::aead::{
    AES_GCM_TAG_LEN, AeadError, AeadSealer, DEFAULT_MAX_PLAINTEXT_LEN, DEFAULT_MAX_WRAPPED_DEK_LEN,
    FixedBuf, KekHandle, KekProvider, KmsError, NonceSequence, PeerRole, SecretKey, SecretKeyBytes,
    SecretStackBuf, derive_directional_channels_with_limit, derive_inbound_nonce,
    open_aes_256_gcm_in_place, open_record, seal_aes_256_gcm_in_place, seal_record,
};
use level_09_crypto_pqc::binary_vm::{
    BinaryParseError, CAP_EMIT, ELF64_HEADER_LEN, ELF64_PHDR_MIN_SIZE, Elf64ProgramHeader,
    HeaderParseScratch, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    MAX_CODE_LEN, MAX_EMIT, MAX_MEM, MAX_STACK, OP_ADD, OP_HALT, OP_HOST_EMIT, OP_JMP, OP_JNZ,
    OP_LOAD, OP_PUSH_U8, OP_STORE, OP_SUB, PE_COFF_HEADER_LEN, PE_SECTION_HEADER_LEN,
    PE32_PLUS_OPTIONAL_HEADER_MIN_LEN, PE32_PLUS_OPTIONAL_MAGIC, PF_R, PF_W, PF_X, PT_GNU_STACK,
    PT_LOAD, PeSectionHeader, VerifiedProgram, VmError, parse_elf64_header,
    parse_elf64_program_headers_into, parse_pe_coff_header, parse_pe_section_headers_into,
};
use level_09_crypto_pqc::framing::{
    FrameDecoder, PROTOCOL_VERSION, QUIC_VARINT_MAX, QuicVarintError, decode_quic_varint,
    encode_frame, encode_quic_varint,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};
use std::fmt::Write as _;
use std::num::NonZeroU64;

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
}

struct BudgetKms;

impl BudgetKms {
    fn mask(kek: &KekHandle, idx: usize) -> u8 {
        ((kek.slot_id as u8).wrapping_mul(29))
            ^ ((kek.key_version as u8).wrapping_mul(13))
            ^ (idx as u8)
    }
}

impl KekProvider for BudgetKms {
    fn wrap_dek_into(
        &self,
        kek: &KekHandle,
        dek: &SecretKey,
        out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
    ) -> Result<(), KmsError> {
        out.clear();
        for (i, &b) in dek.as_bytes().iter().enumerate() {
            out.push_byte(b ^ Self::mask(kek, i))
                .map_err(|_| KmsError::BufferTooSmall {
                    capacity: out.capacity(),
                })?;
        }
        Ok(())
    }

    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError> {
        if wrapped.len() != 32 {
            return Err(KmsError::InvalidWrappedDek);
        }
        Ok(SecretKey::from_writer(|dek| {
            for (i, dst) in dek.iter_mut().enumerate() {
                *dst = wrapped[i] ^ Self::mask(kek, i);
            }
        }))
    }
}

fn assert_envelope_aad_zero_allocs() {
    let kms = BudgetKms;
    let kek = KekHandle::new(7, 3);
    let plaintext = b"envelope-zero-aad-alloc-budget-payload";

    // Direct KekProvider::wrap_dek_into and unwrap_dek must perform zero heap allocations.
    let dek = SecretKey::new([0x33u8; 32]);
    let mut wrapped_buf = FixedBuf::<DEFAULT_MAX_WRAPPED_DEK_LEN>::new();
    let (wrap_res, wrap_delta) = measure_allocs(|| kms.wrap_dek_into(&kek, &dek, &mut wrapped_buf));
    wrap_res.expect("BudgetKms::wrap_dek_into must succeed");
    assert_eq!(wrapped_buf.len(), 32);
    assert_eq!(
        wrap_delta,
        AllocDelta::ZERO,
        "KekProvider::wrap_dek_into must perform zero heap allocations: {wrap_delta:?}"
    );
    let (unwrap_res, unwrap_delta) =
        measure_allocs(|| kms.unwrap_dek(&kek, wrapped_buf.as_bytes()));
    let unwrapped = unwrap_res.expect("BudgetKms::unwrap_dek must succeed");
    assert_eq!(unwrapped.as_bytes(), dek.as_bytes());
    assert_eq!(
        unwrap_delta,
        AllocDelta::ZERO,
        "KekProvider::unwrap_dek must perform zero heap allocations: {unwrap_delta:?}"
    );

    // Stack fast-path cases: total AAD = 75 (v2 domain + slot + ver + 32B key_commitment + lens) + record_id.len() + 32 (wrapped_dek) <= 256.
    // `seal_record` allocates only `wrapped_dek` (1) + `ciphertext` (1) = 2 allocs (0 HKDF/AAD allocs).
    // `open_record` allocates only `plaintext` (1) = 1 alloc (0 HKDF/AAD allocs).
    let typical_ids: [Vec<u8>; 2] = [b"tenant-9/invoice-42".to_vec(), vec![0xABu8; 149]];
    for record_id in &typical_ids {
        let (env, seal_delta) = measure_allocs(|| seal_record(&kms, &kek, record_id, plaintext));
        let env = env.expect("typical envelope seal must succeed");
        assert_eq!(
            seal_delta,
            AllocDelta {
                allocs: 2,
                reallocs: 0,
            },
            "seal_record with record_id len {} must perform 0 HKDF/AAD heap allocations (expected 2 total: wrapped_dek + ciphertext): {seal_delta:?}",
            record_id.len()
        );

        let (opened, open_delta) =
            measure_allocs(|| open_record(&kms, &kek, record_id, &env, plaintext.len()));
        let opened = opened.expect("typical envelope open must succeed");
        assert_eq!(opened.as_slice(), plaintext);
        assert_eq!(
            open_delta,
            AllocDelta {
                allocs: 1,
                reallocs: 0,
            },
            "open_record with record_id len {} must perform 0 HKDF/AAD heap allocations (expected 1 total: plaintext): {open_delta:?}",
            record_id.len()
        );
    }

    // Heap fallback cases: total AAD = 75 + record_id.len() + 32 > 256 (+1 AAD Vec allocation).
    let oversized_ids: [Vec<u8>; 2] = [vec![0xCDu8; 150], vec![0xEFu8; 512]];
    for record_id in &oversized_ids {
        let (env, seal_delta) = measure_allocs(|| seal_record(&kms, &kek, record_id, plaintext));
        let env = env.expect("oversized envelope seal must succeed");
        assert_eq!(
            seal_delta,
            AllocDelta {
                allocs: 3,
                reallocs: 0,
            },
            "seal_record with oversized record_id len {} must allocate exactly 1 fallback AAD Vec (3 total): {seal_delta:?}",
            record_id.len()
        );

        let (opened, open_delta) =
            measure_allocs(|| open_record(&kms, &kek, record_id, &env, plaintext.len()));
        let opened = opened.expect("oversized envelope open must succeed");
        assert_eq!(opened.as_slice(), plaintext);
        assert_eq!(
            open_delta,
            AllocDelta {
                allocs: 2,
                reallocs: 0,
            },
            "open_record with oversized record_id len {} must allocate exactly 1 fallback AAD Vec (2 total): {open_delta:?}",
            record_id.len()
        );
    }
}

fn assert_aead_in_place_zero_allocs() {
    let master = [0x42u8; 32];
    let limit = NonZeroU64::new(32).unwrap();
    let (mut sealer, _init_opener) =
        derive_directional_channels_with_limit(SecretKey::new(master), PeerRole::Initiator, limit)
            .expect("directional initiator channels must derive");
    let (_resp_sealer, mut opener) =
        derive_directional_channels_with_limit(SecretKey::new(master), PeerRole::Responder, limit)
            .expect("directional responder channels must derive");

    let plaintext = b"zero-alloc-aead-in-place-hot-path-payload";
    let aad = b"v1|flags=0x01|stream=7";
    let mut buf = Vec::with_capacity(plaintext.len() + AES_GCM_TAG_LEN);

    for expected_seq in 0..32u64 {
        buf.clear();
        buf.extend_from_slice(plaintext);

        let (seal_res, seal_delta) = measure_allocs(|| sealer.seal_in_place(aad, &mut buf));
        let (seq, step) = seal_res.expect("seal_in_place must succeed within max_messages");
        assert_eq!(seq, expected_seq);
        assert_eq!(
            seal_delta,
            AllocDelta::ZERO,
            "AeadSealer::seal_in_place must perform zero heap allocations: {seal_delta:?}"
        );

        let (open_res, open_delta) = measure_allocs(|| opener.open_in_place(seq, aad, &mut buf));
        open_res.expect("open_in_place must authenticate and decrypt");
        assert_eq!(buf.as_slice(), plaintext);
        assert_eq!(
            open_delta,
            AllocDelta::ZERO,
            "AeadOpener::open_in_place must perform zero heap allocations: {open_delta:?}"
        );

        if expected_seq + 1 == 32 {
            assert!(step.is_rekey_needed());
            let _locked = step
                .into_rekey_needed()
                .expect("must transition to RekeyNeeded");
            break;
        }
        sealer = step.into_active().expect("must remain Active before limit");
    }

    // Rejected short, oversized, and replayed inputs in AeadOpener must allocate zero heap bytes.
    let short_empty: &[u8] = &[];
    let short_15 = [0xAAu8; AES_GCM_TAG_LEN - 1];
    let oversized_default = vec![0xBBu8; DEFAULT_MAX_PLAINTEXT_LEN + AES_GCM_TAG_LEN + 1];
    let oversized_custom = [0xCCu8; 32];

    for short in [short_empty, short_15.as_slice()] {
        let expected = AeadError::CiphertextTooShort {
            ciphertext_len: short.len(),
            min_ciphertext_len: AES_GCM_TAG_LEN,
        };
        let (res, delta) = measure_allocs(|| opener.open(32, aad, short));
        assert_eq!(res.unwrap_err(), expected);
        assert_eq!(
            delta,
            AllocDelta::ZERO,
            "AeadOpener::open rejecting short ciphertext ({}B) must perform zero heap allocations: {delta:?}",
            short.len()
        );

        let (res_bounded, delta_bounded) =
            measure_allocs(|| opener.open_bounded(32, aad, short, 64));
        assert_eq!(res_bounded.unwrap_err(), expected);
        assert_eq!(
            delta_bounded,
            AllocDelta::ZERO,
            "AeadOpener::open_bounded rejecting short ciphertext ({}B) must perform zero heap allocations: {delta_bounded:?}",
            short.len()
        );

        buf.clear();
        buf.extend_from_slice(short);
        let (res_in_place, delta_in_place) =
            measure_allocs(|| opener.open_in_place(32, aad, &mut buf));
        assert_eq!(res_in_place.unwrap_err(), expected);
        assert_eq!(
            delta_in_place,
            AllocDelta::ZERO,
            "AeadOpener::open_in_place rejecting short buffer ({}B) must perform zero heap allocations: {delta_in_place:?}",
            short.len()
        );
    }

    let (oversized_res, oversized_delta) =
        measure_allocs(|| opener.open(32, aad, &oversized_default));
    assert_eq!(
        oversized_res.unwrap_err(),
        AeadError::CiphertextTooLarge {
            ciphertext_len: oversized_default.len(),
            max_ciphertext_len: DEFAULT_MAX_PLAINTEXT_LEN + AES_GCM_TAG_LEN,
        }
    );
    assert_eq!(
        oversized_delta,
        AllocDelta::ZERO,
        "AeadOpener::open rejecting oversized ciphertext must perform zero heap allocations: {oversized_delta:?}"
    );

    let (bounded_res, bounded_delta) =
        measure_allocs(|| opener.open_bounded(32, aad, &oversized_custom, 8));
    assert_eq!(
        bounded_res.unwrap_err(),
        AeadError::CiphertextTooLarge {
            ciphertext_len: oversized_custom.len(),
            max_ciphertext_len: 8 + AES_GCM_TAG_LEN,
        }
    );
    assert_eq!(
        bounded_delta,
        AllocDelta::ZERO,
        "AeadOpener::open_bounded rejecting oversized ciphertext must perform zero heap allocations: {bounded_delta:?}"
    );

    let (replay_res, replay_delta) = measure_allocs(|| opener.open(0, aad, &oversized_custom));
    assert_eq!(replay_res.unwrap_err(), AeadError::ReplayDetected);
    assert_eq!(
        replay_delta,
        AllocDelta::ZERO,
        "AeadOpener::open rejecting replayed seq must perform zero heap allocations: {replay_delta:?}"
    );

    let (replay_bounded_res, replay_bounded_delta) =
        measure_allocs(|| opener.open_bounded(0, aad, &oversized_custom, 64));
    assert_eq!(replay_bounded_res.unwrap_err(), AeadError::ReplayDetected);
    assert_eq!(
        replay_bounded_delta,
        AllocDelta::ZERO,
        "AeadOpener::open_bounded rejecting replayed seq must perform zero heap allocations: {replay_bounded_delta:?}"
    );

    // Exhausted AeadSealer::seal must transition affinely to SealerStep::RekeyNeeded with exact 1 ciphertext alloc (0 reallocs).
    let exhausted_sealer = AeadSealer::with_limit(
        SecretKey::new([0x51u8; 32]),
        SecretKeyBytes::new([0x19u8; 12]),
        NonZeroU64::new(1).unwrap(),
    );
    let (seal_res, seal_delta) = measure_allocs(|| exhausted_sealer.seal(aad, plaintext));
    let (_ct, seq0, step0) = seal_res.expect("first seal within NonZeroU64(1) must succeed");
    assert_eq!(seq0, 0);
    assert_eq!(
        seal_delta,
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        "AeadSealer::seal reaching max_messages must allocate only the output ciphertext buffer: {seal_delta:?}"
    );
    assert!(step0.is_rekey_needed());
    let (locked, locked_delta) = measure_allocs(|| {
        step0
            .into_rekey_needed()
            .expect("must transition to RekeyNeeded")
    });
    assert!(locked.needs_rekey());
    assert_eq!(
        locked_delta,
        AllocDelta::ZERO,
        "SealerStep::into_rekey_needed must perform zero heap allocations: {locked_delta:?}"
    );

    // Overflowed AeadSealer::seal (u64::MAX exhausted) must transition affinely to SealerStep::RekeyNeeded with exact 1 ciphertext alloc.
    #[cfg(feature = "test-vectors")]
    {
        let at_max = AeadSealer::starting_at(
            SecretKey::new([0x61u8; 32]),
            SecretKeyBytes::new([0x29u8; 12]),
            u64::MAX,
        );
        let (max_res, max_delta) = measure_allocs(|| at_max.seal(aad, plaintext));
        let (_ct_max, seq_max, step_max) = max_res.expect("seal at u64::MAX must succeed");
        assert_eq!(seq_max, u64::MAX);
        assert_eq!(
            max_delta,
            AllocDelta {
                allocs: 1,
                reallocs: 0,
            },
            "AeadSealer::seal at u64::MAX must allocate only the output ciphertext buffer: {max_delta:?}"
        );
        assert!(step_max.is_rekey_needed());
        let locked_max = step_max
            .into_rekey_needed()
            .expect("u64::MAX exhaustion must transition to RekeyNeeded");
        assert_eq!(locked_max.next_seq(), None);
    }
}

fn build_sample_elf64_with_phdrs() -> Vec<u8> {
    let mut elf = vec![0u8; 0x3000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EI_VERSION
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    elf[32..40].copy_from_slice(&(ELF64_HEADER_LEN as u64).to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&ELF64_PHDR_MIN_SIZE.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum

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

fn build_sample_pe_with_sections() -> Vec<u8> {
    let opt_start = 80 + 4 + PE_COFF_HEADER_LEN;
    let sec_start = opt_start + PE32_PLUS_OPTIONAL_HEADER_MIN_LEN;
    let mut pe = vec![0u8; 0x600];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&80u32.to_le_bytes());
    pe[80..84].copy_from_slice(b"PE\0\0");
    pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[86..88].copy_from_slice(&2u16.to_le_bytes());
    pe[100..102].copy_from_slice(&(PE32_PLUS_OPTIONAL_HEADER_MIN_LEN as u16).to_le_bytes());

    pe[opt_start..opt_start + 2].copy_from_slice(&PE32_PLUS_OPTIONAL_MAGIC.to_le_bytes());
    pe[opt_start + 32..opt_start + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[opt_start + 36..opt_start + 40].copy_from_slice(&0x200u32.to_le_bytes());
    pe[opt_start + 56..opt_start + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    pe[opt_start + 60..opt_start + 64].copy_from_slice(&0x200u32.to_le_bytes());

    let write_section = |buf: &mut [u8],
                         index: usize,
                         name: &[u8; 8],
                         vsize: u32,
                         vaddr: u32,
                         raw_size: u32,
                         raw_ptr: u32,
                         chars: u32| {
        let base = sec_start + index * PE_SECTION_HEADER_LEN;
        buf[base..base + 8].copy_from_slice(name);
        buf[base + 8..base + 12].copy_from_slice(&vsize.to_le_bytes());
        buf[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 16..base + 20].copy_from_slice(&raw_size.to_le_bytes());
        buf[base + 20..base + 24].copy_from_slice(&raw_ptr.to_le_bytes());
        buf[base + 36..base + 40].copy_from_slice(&chars.to_le_bytes());
    };

    write_section(
        &mut pe,
        0,
        b".text\0\0\0",
        0x200,
        0x1000,
        0x200,
        0x200,
        IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
    );
    write_section(
        &mut pe,
        1,
        b".data\0\0\0",
        0x200,
        0x2000,
        0x200,
        0x400,
        IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
    );
    pe
}

fn assert_binary_header_parsers_and_display_zero_allocs() {
    // 1) BinaryParseError::InvalidSectionStringIndex Display must allocate zero bytes.
    let mut formatted = String::with_capacity(256);

    let err_zero = BinaryParseError::InvalidSectionStringIndex {
        shstrndx: 1,
        shnum: 0,
    };
    formatted.clear();
    let (fmt_zero_res, fmt_zero_delta) = measure_allocs(|| write!(&mut formatted, "{err_zero}"));
    fmt_zero_res.expect("formatting into pre-allocated String must succeed");
    assert_eq!(
        formatted,
        "invalid ELF64 e_shstrndx 1 (must be 0 / SHN_UNDEF, < shdr[0].sh_size, or 0xFFFF / SHN_XINDEX when e_shnum == 0)"
    );
    assert_eq!(
        fmt_zero_delta,
        AllocDelta::ZERO,
        "BinaryParseError::InvalidSectionStringIndex (shnum == 0) Display must perform zero heap allocations: {fmt_zero_delta:?}"
    );

    let err_nonzero = BinaryParseError::InvalidSectionStringIndex {
        shstrndx: 5,
        shnum: 3,
    };
    formatted.clear();
    let (fmt_nonzero_res, fmt_nonzero_delta) =
        measure_allocs(|| write!(&mut formatted, "{err_nonzero}"));
    fmt_nonzero_res.expect("formatting into pre-allocated String must succeed");
    assert_eq!(
        formatted,
        "invalid ELF64 e_shstrndx 5 (must be < e_shnum 3)"
    );
    assert_eq!(
        fmt_nonzero_delta,
        AllocDelta::ZERO,
        "BinaryParseError::InvalidSectionStringIndex (shnum > 0) Display must perform zero heap allocations: {fmt_nonzero_delta:?}"
    );

    // 2) Steady-state parse_elf64_program_headers_into with warm buffers must allocate zero bytes.
    let elf_raw = build_sample_elf64_with_phdrs();
    let elf_hdr = parse_elf64_header(&elf_raw).expect("sample ELF64 header must parse");
    let mut phdrs: Vec<Elf64ProgramHeader> = Vec::with_capacity(4);
    let mut scratch = HeaderParseScratch::with_capacity(4);
    parse_elf64_program_headers_into(&elf_raw, &elf_hdr, &mut phdrs, &mut scratch)
        .expect("warmup ELF64 program header parse must succeed");
    assert_eq!(phdrs.len(), 3);

    let (elf_res, elf_delta) = measure_allocs(|| {
        for _ in 0..32 {
            parse_elf64_program_headers_into(&elf_raw, &elf_hdr, &mut phdrs, &mut scratch)?;
            assert_eq!(phdrs.len(), 3);
        }
        Ok::<(), level_09_crypto_pqc::binary_vm::PhdrError>(())
    });
    elf_res.expect("steady-state ELF64 program header parsing must succeed");
    assert_eq!(
        elf_delta,
        AllocDelta::ZERO,
        "steady-state parse_elf64_program_headers_into must perform zero heap allocations: {elf_delta:?}"
    );

    // 3) Steady-state parse_pe_section_headers_into with warm buffers must allocate zero bytes.
    let pe_raw = build_sample_pe_with_sections();
    let pe_coff = parse_pe_coff_header(&pe_raw).expect("sample PE COFF header must parse");
    let mut sections: Vec<PeSectionHeader> = Vec::with_capacity(4);
    parse_pe_section_headers_into(&pe_raw, &pe_coff, &mut sections, &mut scratch)
        .expect("warmup PE section header parse must succeed");
    assert_eq!(sections.len(), 2);

    let (pe_res, pe_delta) = measure_allocs(|| {
        for _ in 0..32 {
            parse_pe_section_headers_into(&pe_raw, &pe_coff, &mut sections, &mut scratch)?;
            assert_eq!(sections.len(), 2);
        }
        Ok::<(), level_09_crypto_pqc::binary_vm::PeSectionError>(())
    });
    pe_res.expect("steady-state PE section header parsing must succeed");
    assert_eq!(
        pe_delta,
        AllocDelta::ZERO,
        "steady-state parse_pe_section_headers_into must perform zero heap allocations: {pe_delta:?}"
    );
}

fn assert_oneshot_in_place_zero_allocs() {
    let key = SecretKey::new([0x5Au8; 32]);
    let iv = [0x17u8; 12];
    let aad = b"oneshot-in-place-zero-alloc-aad";
    let plaintext = [0xC3u8; 32];
    let mut seq = NonceSequence::new(SecretKeyBytes::new(iv));
    let mut buf = SecretStackBuf::<{ 32 + AES_GCM_TAG_LEN }>::new();

    for expected_seq in 0..32u64 {
        let (out_nonce, s) = seq.next_nonce().expect("nonce sequence must succeed");
        assert_eq!(s, expected_seq);
        buf.clear();
        buf.try_extend_from_slice(&plaintext).unwrap();

        let (seal_res, seal_delta) =
            measure_allocs(|| seal_aes_256_gcm_in_place(&key, out_nonce, aad, &mut buf));
        seal_res.expect("seal_aes_256_gcm_in_place must succeed");
        assert_eq!(buf.len(), 32 + AES_GCM_TAG_LEN);
        assert_eq!(
            seal_delta,
            AllocDelta::ZERO,
            "seal_aes_256_gcm_in_place must perform zero heap allocations: {seal_delta:?}"
        );

        let inbound = derive_inbound_nonce(&iv, s);
        let (open_res, open_delta) =
            measure_allocs(|| open_aes_256_gcm_in_place(&key, &inbound, aad, &mut buf));
        open_res.expect("open_aes_256_gcm_in_place must succeed");
        assert_eq!(buf.as_bytes(), plaintext.as_slice());
        assert_eq!(
            open_delta,
            AllocDelta::ZERO,
            "open_aes_256_gcm_in_place must perform zero heap allocations: {open_delta:?}"
        );
    }

    // Fail-closed error paths (short buffer and tampered tag) must also allocate zero bytes.
    let inbound = derive_inbound_nonce(&iv, 0);
    buf.clear();
    buf.try_extend_from_slice(&[0xEEu8; AES_GCM_TAG_LEN - 1])
        .unwrap();
    let (short_res, short_delta) =
        measure_allocs(|| open_aes_256_gcm_in_place(&key, &inbound, aad, &mut buf));
    assert_eq!(
        short_res,
        Err(AeadError::CiphertextTooShort {
            ciphertext_len: AES_GCM_TAG_LEN - 1,
            min_ciphertext_len: AES_GCM_TAG_LEN,
        })
    );
    assert_eq!(short_delta, AllocDelta::ZERO);

    buf.clear();
    buf.try_extend_from_slice(&[0xFFu8; AES_GCM_TAG_LEN])
        .unwrap();
    let (auth_res, auth_delta) =
        measure_allocs(|| open_aes_256_gcm_in_place(&key, &inbound, aad, &mut buf));
    assert_eq!(auth_res, Err(AeadError::AuthenticationFailed));
    assert_eq!(auth_delta, AllocDelta::ZERO);
}

/// Runs all level-09-crypto-pqc allocation budget assertions in a single test thread so the
/// global `CountingAllocator` observes deterministic counts without parallel test noise.
#[test]
fn framing_allocation_budgets() {
    assert_quic_varint_zero_allocs();
    assert_frame_decoder_zero_allocs();
    assert_binary_vm_zero_allocs();
    assert_binary_header_parsers_and_display_zero_allocs();
    assert_aead_in_place_zero_allocs();
    assert_oneshot_in_place_zero_allocs();
    assert_envelope_aad_zero_allocs();
}
