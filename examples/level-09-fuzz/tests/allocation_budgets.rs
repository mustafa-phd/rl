#![cfg(test)]
#![forbid(unsafe_code)]

use level_09_crypto_pqc::aead::{
    DEFAULT_MAX_WRAPPED_DEK_LEN, FixedBuf, KekHandle, KekProvider, KmsError, SecretKey,
};
use level_09_crypto_pqc::binary_vm::{
    ELF64_HEADER_LEN, ELF64_PHDR_MIN_SIZE, MAX_CODE_LEN, MAX_EMIT, MAX_STACK, OP_ADD, OP_HALT,
    OP_HOST_EMIT, OP_JMP, OP_JNZ, OP_LOAD, OP_PUSH_U8, OP_STORE, OP_SUB, PF_R, PF_W, PF_X, PT_LOAD,
};
use level_09_fuzz::{
    FuzzKms, TokenFuzzBranchCoverage, fuzz_aead_open, fuzz_aead_roundtrip_mutation,
    fuzz_differential_binary, fuzz_directional_and_in_place_aead, fuzz_frame_decoder,
    fuzz_nonce_sequence, fuzz_parse_binary, fuzz_parse_raw, fuzz_paseto_v4_public,
    fuzz_read_bounded_frame, fuzz_run_vm, fuzz_tokens_with_coverage,
};
use rl_alloc_counter::AllocDelta;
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
        ALLOC.assert_zero_allocs("fuzz_run_vm", || fuzz_run_vm(sample));
    }
}

fn assert_binary_fuzz_steady_state_zero_allocs() {
    let elf = build_minimal_valid_elf64();

    // Warm up thread-local BinaryFuzzBuffers
    fuzz_parse_binary(&elf);

    ALLOC.assert_zero_allocs("fuzz_parse_binary(ELF64) steady-state", || {
        fuzz_parse_binary(&elf)
    });
    ALLOC.assert_zero_allocs("fuzz_differential_binary(ELF64) steady-state", || {
        fuzz_differential_binary(&elf)
    });
}

fn assert_tokens_fuzz_steady_state_bounded_allocs() {
    // Multi-tier steady-state allocation budget probe across all length gates:
    //   - 24B  (< 36):  raw surface + PASETO/PAE/revocation only (0/5 gated sub-harnesses)
    //   - 36B  (36-39): triggers 4/5 gated sub-harnesses (SafeJwtHeader, claims hooks,
    //                   primitives roundtrips, EdDSA roundtrips)
    //   - 48B  (40-63): triggers all 5/5 gated sub-harnesses including JWS signing roundtrip
    //   - 128B (>=128): triggers all 5/5 gated sub-harnesses with larger structured payloads
    let sample_24 = b"https://auth.example.com";
    assert_eq!(sample_24.len(), 24);

    let sample_36 = b"https://auth.example.com/jwks.json?v";
    assert_eq!(sample_36.len(), 36);

    let mut sample_48 = [0x42u8; 48];
    sample_48[32..36].copy_from_slice(&[0, 1, 1, 1]);

    let mut sample_128 = [0x42u8; 128];
    sample_128[32..36].copy_from_slice(&[0, 1, 1, 1]);

    // Warm up OnceLock ALLOWED_HOSTS + thread-local TokenFuzzScratch across all tiers first
    // so steady-state measurements reflect per-iteration allocations with 0 reallocs.
    for sample in [
        sample_24.as_slice(),
        sample_36.as_slice(),
        sample_48.as_slice(),
        sample_128.as_slice(),
    ] {
        let _ = fuzz_tokens_with_coverage(sample);
    }

    let cases: &[(&str, &[u8], usize, TokenFuzzBranchCoverage)] = &[
        (
            "fuzz_tokens(24B < 36 gate) steady-state",
            sample_24.as_slice(),
            8,
            TokenFuzzBranchCoverage {
                encoding_safe_header_ran: false,
                claims_hooks_ran: false,
                primitives_roundtrips_ran: false,
                eddsa_roundtrips_ran: false,
                jws_signing_roundtrip_ran: false,
            },
        ),
        (
            "fuzz_tokens(36B >= 36 gate) steady-state",
            sample_36.as_slice(),
            48,
            TokenFuzzBranchCoverage {
                encoding_safe_header_ran: true,
                claims_hooks_ran: true,
                primitives_roundtrips_ran: true,
                eddsa_roundtrips_ran: true,
                jws_signing_roundtrip_ran: false,
            },
        ),
        (
            "fuzz_tokens(48B >= 40 gate) steady-state",
            sample_48.as_slice(),
            91,
            TokenFuzzBranchCoverage {
                encoding_safe_header_ran: true,
                claims_hooks_ran: true,
                primitives_roundtrips_ran: true,
                eddsa_roundtrips_ran: true,
                jws_signing_roundtrip_ran: true,
            },
        ),
        (
            "fuzz_tokens(128B full structured) steady-state",
            sample_128.as_slice(),
            91,
            TokenFuzzBranchCoverage {
                encoding_safe_header_ran: true,
                claims_hooks_ran: true,
                primitives_roundtrips_ran: true,
                eddsa_roundtrips_ran: true,
                jws_signing_roundtrip_ran: true,
            },
        ),
    ];

    let mut combined = TokenFuzzBranchCoverage::default();
    for &(label, sample, max_allocs, expected_cov) in cases {
        let cov = ALLOC.assert_max_allocs(label, AllocDelta::new(max_allocs, 0), || {
            fuzz_tokens_with_coverage(sample)
        });
        assert_eq!(cov, expected_cov, "{label} branch coverage mismatch");
        combined.encoding_safe_header_ran |= cov.encoding_safe_header_ran;
        combined.claims_hooks_ran |= cov.claims_hooks_ran;
        combined.primitives_roundtrips_ran |= cov.primitives_roundtrips_ran;
        combined.eddsa_roundtrips_ran |= cov.eddsa_roundtrips_ran;
        combined.jws_signing_roundtrip_ran |= cov.jws_signing_roundtrip_ran;
    }
    assert!(
        combined.all_gated_branches_ran(),
        "multi-tier token fuzz budget suite must execute all 5 gated sub-harnesses: {combined:?}"
    );
}

fn assert_fuzz_kms_zero_allocs() {
    let kms = FuzzKms::new([0x5Au8; 32], false, false);
    let kek = KekHandle::new(7, 3).unwrap();
    let dek = SecretKey::new([0x33u8; 32]);
    let mut wrapped = FixedBuf::<DEFAULT_MAX_WRAPPED_DEK_LEN>::new();

    for _ in 0..32 {
        ALLOC
            .assert_zero_allocs("FuzzKms::wrap_dek_into", || {
                kms.wrap_dek_into(&kek, &dek, &mut wrapped)
            })
            .expect("FuzzKms::wrap_dek_into must succeed");
        assert_eq!(wrapped.len(), 60);

        let unwrapped = ALLOC
            .assert_zero_allocs("FuzzKms::unwrap_dek", || {
                kms.unwrap_dek(&kek, wrapped.as_bytes())
            })
            .expect("FuzzKms::unwrap_dek must succeed");
        assert_eq!(unwrapped.as_bytes(), dek.as_bytes());
    }

    // Tampered wrapped DEK rejection must also perform zero heap allocations.
    let mut tampered = [0u8; 60];
    tampered.copy_from_slice(wrapped.as_bytes());
    tampered[59] ^= 0x01;
    let bad_res = ALLOC.assert_zero_allocs("FuzzKms::unwrap_dek tampered payload", || {
        kms.unwrap_dek(&kek, &tampered)
    });
    assert_eq!(bad_res.unwrap_err(), KmsError::InvalidWrappedDek);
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
    ALLOC.assert_zero_allocs("fuzz_parse_raw", || fuzz_parse_raw(&framed));

    // 2) fuzz_read_bounded_frame: warmup thread-local FramingFuzzScratch, then steady-state
    //    expired-deadline, invalid-header, and EOF rejections perform zero heap allocations.
    fuzz_read_bounded_frame(&single_frame);
    ALLOC.assert_max_allocs(
        "fuzz_read_bounded_frame steady-state after warmup",
        AllocDelta::new(0, 0),
        || fuzz_read_bounded_frame(&single_frame),
    );

    let mut scratch_buf = Vec::new();
    let expired = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_millis(1))
        .unwrap();
    let timeout_err = ALLOC
        .assert_zero_allocs("read_bounded_frame_with_deadline expired", || {
            framing::read_bounded_frame_with_deadline(
                &mut std::io::Cursor::new(&single_frame),
                &mut scratch_buf,
                expired,
            )
        })
        .unwrap_err();
    assert_eq!(timeout_err.kind(), std::io::ErrorKind::TimedOut);

    let future = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let bad_hdr_err = ALLOC
        .assert_zero_allocs("read_bounded_frame invalid header", || {
            framing::read_bounded_frame(
                &mut std::io::Cursor::new(&[0x09, 0x00, 0x00, 0x00]),
                &mut scratch_buf,
            )
        })
        .unwrap_err();
    assert_eq!(bad_hdr_err.kind(), std::io::ErrorKind::InvalidData);

    let eof_err = ALLOC
        .assert_zero_allocs("read_bounded_frame_with_deadline unexpected EOF", || {
            framing::read_bounded_frame_with_deadline(
                &mut std::io::Cursor::new(&[0x01, 0x00]),
                &mut scratch_buf,
                future,
            )
        })
        .unwrap_err();
    assert_eq!(eof_err.kind(), std::io::ErrorKind::UnexpectedEof);

    // 3) fuzz_frame_decoder: warmup thread-local FramingFuzzScratch, then verify strictly bounded
    //    decoder-internal allocations (FrameDecoder internal Vec) with zero harness reallocations.
    fuzz_frame_decoder(&framed);
    ALLOC.assert_max_allocs(
        "fuzz_frame_decoder steady-state after warmup",
        AllocDelta::new(4, 0),
        || fuzz_frame_decoder(&framed),
    );
}

fn assert_aead_fuzz_steady_state_budgets() {
    // 1) fuzz_nonce_sequence uses stack array -> zero allocations
    let mut nonce_input = vec![0x11u8; 12];
    nonce_input.push(0); // mode = with_limit
    nonce_input.push(24); // steps = 24
    nonce_input.push(16); // limit = 16
    ALLOC.assert_zero_allocs("fuzz_nonce_sequence", || fuzz_nonce_sequence(&nonce_input));

    // 2) fuzz_aead_open reuses thread-local AeadFuzzScratch -> zero steady-state allocations
    let mut open_input = vec![0x42u8; 32];
    open_input.extend_from_slice(&[0x01u8; 12]);
    open_input.extend_from_slice(&[0xAAu8; 40]);
    fuzz_aead_open(&open_input);
    ALLOC.assert_zero_allocs("fuzz_aead_open steady-state after warmup", || {
        fuzz_aead_open(&open_input)
    });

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
    ALLOC.assert_max_allocs(
        "fuzz_aead_roundtrip_mutation steady-state",
        AllocDelta::new(2, 0),
        || fuzz_aead_roundtrip_mutation(&rt_input),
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
    ALLOC.assert_max_allocs(
        "fuzz_directional_and_in_place_aead steady-state",
        AllocDelta::new(2, 0),
        || fuzz_directional_and_in_place_aead(&dir_input),
    );
}

rl_alloc_counter::allocation_budget_suite! {
    modules {
        #[path = "allocation_budgets/pqc_and_envelope.rs"]
        mod pqc_and_envelope;
    }
    /// Runs all level-09-fuzz allocation budget assertions in a single test thread so the
    /// global `CountingAllocator` observes deterministic counts without parallel test noise.
    runner level_09_fuzz_allocation_budgets {
        assert_fuzz_run_vm_zero_allocs,
        assert_binary_fuzz_steady_state_zero_allocs,
        assert_framing_fuzz_steady_state_budgets,
        assert_aead_fuzz_steady_state_budgets,
        assert_tokens_fuzz_steady_state_bounded_allocs,
        assert_paseto_v4_public_fuzz_steady_state_zero_allocs,
        assert_paseto_into_stack_and_spillover_budgets,
        assert_fuzz_kms_zero_allocs,
        pqc_and_envelope::assert_pqc_hkdf_hmac_and_envelope_fuzz_budgets,
    }
}

fn assert_paseto_into_stack_and_spillover_budgets() {
    use level_09_fuzz::tokens_paseto_into::{
        PASETO_STACK_MAX_FOOTER_LEN, PASETO_STACK_MAX_PLAINTEXT_LEN,
    };
    use token_primitives::{
        PASETO_V4_LOCAL_NONCE_LEN, PasetoLocalKey, PasetoLocalOutboundNonce, PrimitiveError,
        open_paseto_v4_local_into, seal_paseto_v4_local_into,
    };

    let key = PasetoLocalKey::new([0x77u8; 32]);
    let nonce = [0x21u8; PASETO_V4_LOCAL_NONCE_LEN];

    // 1) مسار المكدس عند الحد الأقصى الدقيق (2048 B للجسم و 512 B للتذييل): صفر تخصيصات كومة
    let stack_pt = [0x41u8; PASETO_STACK_MAX_PLAINTEXT_LEN];
    let stack_footer = [0x42u8; PASETO_STACK_MAX_FOOTER_LEN];
    let mut stack_tok_buf = [0u8; 4096];
    let mut stack_pt_out = [0u8; PASETO_STACK_MAX_PLAINTEXT_LEN];
    let mut stack_footer_out = [0u8; PASETO_STACK_MAX_FOOTER_LEN];

    let tok_len = ALLOC
        .assert_zero_allocs("seal_paseto_v4_local_into stack boundary", || {
            seal_paseto_v4_local_into(
                &key,
                PasetoLocalOutboundNonce::from_bytes(nonce),
                &stack_pt,
                &stack_footer,
                b"ctx",
                &mut stack_tok_buf,
            )
        })
        .expect("stack boundary seal must succeed")
        .len();
    let tok_str = std::str::from_utf8(&stack_tok_buf[..tok_len]).unwrap();

    let (opened_pt, opened_footer) = ALLOC
        .assert_zero_allocs("open_paseto_v4_local_into stack boundary", || {
            open_paseto_v4_local_into(
                &key,
                tok_str,
                b"ctx",
                &mut stack_pt_out,
                &mut stack_footer_out,
            )
        })
        .expect("stack boundary open must succeed");
    assert_eq!(opened_pt, stack_pt.as_slice());
    assert_eq!(opened_footer, stack_footer.as_slice());

    let bad = ALLOC.assert_zero_allocs("open_paseto_v4_local_into MAC failure", || {
        open_paseto_v4_local_into(
            &key,
            tok_str,
            b"wrong-ctx",
            &mut stack_pt_out,
            &mut stack_footer_out,
        )
    });
    assert_eq!(bad, Err(PrimitiveError::PasetoDecryptionFailed));

    // 2) مسار التراجع إلى الكومة (PasetoScratchBuf::Heap): تخصيصات محدودة بدقة دون realloc
    let heap_pt = vec![0x51u8; PASETO_STACK_MAX_PLAINTEXT_LEN + 1];
    let heap_footer = vec![0x52u8; PASETO_STACK_MAX_FOOTER_LEN + 1];
    let mut heap_tok_buf = vec![0u8; 4096];
    let mut heap_pt_out = vec![0u8; heap_pt.len()];
    let mut heap_footer_out = vec![0u8; heap_footer.len()];

    let heap_tok_len = ALLOC
        .assert_max_allocs(
            "seal_paseto_v4_local_into heap spillover",
            AllocDelta::new(1, 0),
            || {
                seal_paseto_v4_local_into(
                    &key,
                    PasetoLocalOutboundNonce::from_bytes(nonce),
                    &heap_pt,
                    &heap_footer,
                    b"ctx",
                    &mut heap_tok_buf,
                )
            },
        )
        .expect("heap spillover seal must succeed")
        .len();
    let heap_tok_str = std::str::from_utf8(&heap_tok_buf[..heap_tok_len]).unwrap();

    let (hp_pt, hp_footer) = ALLOC
        .assert_max_allocs(
            "open_paseto_v4_local_into heap spillover",
            AllocDelta::new(2, 0),
            || {
                open_paseto_v4_local_into(
                    &key,
                    heap_tok_str,
                    b"ctx",
                    &mut heap_pt_out,
                    &mut heap_footer_out,
                )
            },
        )
        .expect("heap spillover open must succeed");
    assert_eq!(hp_pt, heap_pt.as_slice());
    assert_eq!(hp_footer, heap_footer.as_slice());
}

fn assert_paseto_v4_public_fuzz_steady_state_zero_allocs() {
    use ed25519_dalek::SigningKey;
    use level_09_crypto_pqc::tokens::{
        CanonicalEd25519Key, sign_paseto_v4_public_into, verify_paseto_v4_public_into,
    };

    let sk = SigningKey::from_bytes(&[0x3Cu8; 32]);
    let vk = CanonicalEd25519Key::try_from_verifying_key(sk.verifying_key()).unwrap();
    let mut tok_buf = [0u8; 256];
    let mut msg_out = [0u8; 64];
    let mut footer_out = [0u8; 32];

    let tok_len = ALLOC
        .assert_zero_allocs("sign_paseto_v4_public_into stack path", || {
            sign_paseto_v4_public_into(&sk, b"session-payload", b"kid-1", b"ctx", &mut tok_buf)
        })
        .expect("stack sign_paseto_v4_public_into must succeed")
        .expose_secret()
        .len();
    let tok_str = std::str::from_utf8(&tok_buf[..tok_len]).unwrap();

    let (v_msg, v_ftr) = ALLOC
        .assert_zero_allocs("verify_paseto_v4_public_into stack path", || {
            verify_paseto_v4_public_into(&vk, tok_str, b"ctx", &mut msg_out, &mut footer_out)
        })
        .expect("stack verify_paseto_v4_public_into must succeed");
    assert_eq!(v_msg, b"session-payload");
    assert_eq!(v_ftr, b"kid-1");

    let mut sample = vec![0x3Cu8; 32];
    sample.extend_from_slice(&[
        6, b's', b'e', b's', b's', b'i', b'n', 4, b'k', b'i', b'd', b'1', 0, 9, 0,
    ]);
    // Warm up thread-local PasetoPublicFuzzScratch; steady-state incurs at most 3 tiny
    // ed25519::Error source allocations on intentionally rejected signatures and 0 reallocs.
    fuzz_paseto_v4_public(&sample);
    ALLOC.assert_max_allocs(
        "fuzz_paseto_v4_public steady-state",
        AllocDelta::new(3, 0),
        || fuzz_paseto_v4_public(&sample),
    );
}
