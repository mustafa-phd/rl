use std::io::ErrorKind;

use aes_gcm::{Aes256Gcm, aead::KeyInit};
use level_09_crypto_pqc::{aead, framing, tokens};
use rl_test_utils::assert_zeroize_on_drop;
use secret_primitives::{AesGcmNonceCounter, SecretKeyBytes};
use stack_buf_primitives::FixedBuf;

use super::*;

#[test]
fn l91_differential_parity_against_companion_framing_crate() {
    // 1) parse_frame parity
    let cases: &[&[u8]] = &[
        &[0x01, 0x03, 0x00, 0x02, b'h', b'i'],
        &[0x01, 0x00, 0x00, 0x00],
        &[0x02, 0x00, 0x00, 0x00],
        &[0x01, 0x10, 0x00, 0x00],
        &[0x01, 0x00, 0x00, 0x05, 1, 2],
    ];
    for raw in cases {
        let snippet_res = l91_parse_frame::parse_frame(raw);
        let crate_res = framing::parse_frame(raw);
        assert_eq!(snippet_res.is_ok(), crate_res.is_ok(), "raw={raw:?}");
        if let (Ok((s_frame, s_rest)), Ok((c_frame, c_rest))) = (snippet_res, crate_res) {
            assert_eq!(s_frame.version, c_frame.version);
            assert_eq!(s_frame.flags, c_frame.flags);
            assert_eq!(s_frame.payload, c_frame.payload);
            assert_eq!(s_rest, c_rest);
        }
    }

    // 2) read_bounded_frame parity (valid, bad version, reserved flags, oversized, EOF)
    let stream_cases: &[&[u8]] = &[
        &[1, 0x05, 0, 2, b'o', b'k'],
        &[2, 0, 0, 0],
        &[1, 0x80, 0, 0],
        &[1, 0, 4, 1],
        &[1, 0, 0, 4, 0xAA, 0xBB],
    ];
    for wire in stream_cases {
        let mut s_buf = vec![0xEE; 3];
        let mut c_buf = vec![0xEE; 3];
        let s_res = l91_read_bounded_frame::read_bounded_frame(&mut &wire[..], &mut s_buf);
        let c_res = framing::read_bounded_frame(&mut &wire[..], &mut c_buf);
        match (s_res, c_res) {
            (Ok(()), Ok(())) => assert_eq!(s_buf.as_slice(), &c_buf[4..]),
            (Err(se), Err(ce)) => {
                assert_eq!(se.kind(), ce.kind(), "wire={wire:?}");
                assert!(s_buf.is_empty(), "snippet must clear buf on error");
                assert!(c_buf.is_empty(), "crate must clear buf on error");
            }
            other => panic!("read_bounded_frame parity mismatch on {wire:?}: {other:?}"),
        }
    }

    // 3) parse_tlv and decode_quic_varint parity
    let tlv_cases: &[&[u8]] = &[
        &[0x05, 0, 0xAA],
        &[0x05, 2, b'a', b'b', 0xFF],
        &[0x05],
        &[0x05, 3, 1],
    ];
    for raw in tlv_cases {
        assert_eq!(l91_parse_tlv::parse_tlv(raw), framing::parse_tlv(raw));
    }

    let varint_cases: &[&[u8]] = &[
        &[],
        &[0x25, 0x99],
        &[0x7B, 0xBD, 0x01],
        &[0x9D, 0x7F, 0x3E, 0x7D],
        &[0xC0, 1, 2, 3],
    ];
    for raw in varint_cases {
        assert_eq!(
            l91_decode_quic_varint::decode_quic_varint(raw),
            framing::decode_quic_varint(raw).ok()
        );
    }
}

#[test]
fn l92_ext_snippets_and_differential_parity_against_companion_aead_and_hkdf() {
    assert_eq!(l92_ext_aes_gcm_demo::run(), Ok(()));
    let demo_key = aead::SecretKey::new([0x42u8; 32]);
    let demo_iv = [0x24u8; 12];
    let demo_aad = b"v1|c2s|seq=1";
    let (demo_out_nonce, _) = AesGcmNonceCounter::new(demo_iv)
        .next_nonce()
        .expect("companion AES-256-GCM outbound nonce");
    let mut demo_ct = aead::seal_aes_256_gcm(&demo_key, demo_out_nonce, demo_aad, b"pay:500")
        .expect("companion AES-256-GCM seal");
    assert_eq!(demo_ct.len(), 23);
    let demo_in_nonce = aead::derive_inbound_nonce(&demo_iv, 0);
    let demo_pt = aead::open_aes_256_gcm(&demo_key, &demo_in_nonce, demo_aad, &demo_ct, 64)
        .expect("companion AES-256-GCM open");
    assert_eq!(demo_pt.as_slice(), b"pay:500");
    demo_ct[0] ^= 0x01;
    assert!(aead::open_aes_256_gcm(&demo_key, &demo_in_nonce, demo_aad, &demo_ct, 64).is_err());

    let tag = [0x5Au8; 32];
    let mut bad_tag = tag;
    bad_tag[31] ^= 0x01;
    assert_eq!(l92_ext_verify_mac_ct::verify_mac_ct(&tag, &tag), Ok(1));
    assert_eq!(
        l92_ext_verify_mac_ct::verify_mac_ct(&tag, &bad_tag),
        Err(l92_ext_verify_mac_ct::MacError::Mismatch)
    );
    assert_eq!(
        l92_ext_verify_mac_ct::verify_mac_ct(&tag, &tag).is_ok(),
        tokens::constant_time_eq(&tag, &tag)
    );

    assert_eq!(l92_ext_zeroize_demo::zeroize_demo(), (32, 64));
    assert_zeroize_on_drop::<l92_ext_zeroize_demo::EphemeralSeed>();

    // HKDF determinism and domain separation
    let salt = b"wave46-salt";
    let ikm = [0x33u8; 32];
    let snippet_key = l92_ext_derive_c2s_key::derive_c2s_key(salt, &ikm).expect("hkdf snippet");
    let snippet_key_2 = l92_ext_derive_c2s_key::derive_c2s_key(salt, &ikm).expect("hkdf snippet");
    let diff_salt_key =
        l92_ext_derive_c2s_key::derive_c2s_key(b"other-salt", &ikm).expect("hkdf snippet");
    assert_eq!(&*snippet_key, &*snippet_key_2);
    assert_ne!(&*snippet_key, &*diff_salt_key);

    // Counter nonce & ReplayWindow differential parity
    let static_iv = [0xA5u8; 12];
    for seq in [0u64, 1, 7, 42, 1023] {
        let s_nonce = l92_derive_counter_nonce::derive_counter_nonce(static_iv, seq, 2048).unwrap();
        let c_nonce = aead::derive_inbound_nonce(&static_iv, seq);
        assert_eq!(&s_nonce, c_nonce.as_bytes());
    }
    let mut s_win = l92_replay_window::ReplayWindow::default();
    let mut c_win = aead::ReplayWindow::default();
    for seq in [0u64, 0, 5, 64, 0, 1, 1, 65] {
        assert_eq!(
            s_win.check(seq).is_ok(),
            c_win.check(seq).is_ok(),
            "seq={seq}"
        );
        if s_win.check(seq).is_ok() {
            s_win.accept(seq);
            c_win.accept(seq);
        }
    }

    // NonceSequence external snippet
    assert_zeroize_on_drop::<l92_ext_nonce_sequence::NonceSequence>();
    let mut seq = l92_ext_nonce_sequence::NonceSequence {
        counter: AesGcmNonceCounter::new([0x11u8; 12]),
        emitted: 0,
        max_messages: 2,
    };
    assert_eq!(seq.next_nonce().unwrap().1, 0);
    assert_eq!(seq.next_nonce().unwrap().1, 1);
    assert_eq!(
        seq.next_nonce().unwrap_err(),
        aead::AeadError::RekeyRequired
    );

    // AeadOpener external snippet
    assert_zeroize_on_drop::<l92_ext_aead_opener::AeadOpener>();
    let opener = l92_ext_aead_opener::AeadOpener {
        cipher: Aes256Gcm::new(&[0x22u8; 32].into()),
        static_iv: SecretKeyBytes::new([0x33u8; 12]),
        replay_window: aead::ReplayWindow::default(),
    };
    assert_eq!(opener.static_iv.as_slice(), &[0x33u8; 12]);

    // KekProvider trait external snippet
    struct DummyKms;
    impl l92_ext_kek_provider::KekProvider for DummyKms {
        fn wrap_dek_into(
            &self,
            _kek: &aead::KekHandle,
            dek: &aead::SecretKey,
            out: &mut FixedBuf<1024>,
        ) -> Result<(), l92_ext_kek_provider::KmsError> {
            out.clear();
            for &byte in dek.as_bytes() {
                out.push_byte(byte).map_err(|_| {
                    l92_ext_kek_provider::KmsError::BufferTooSmall {
                        capacity: out.capacity(),
                    }
                })?;
            }
            Ok(())
        }
        fn unwrap_dek(
            &self,
            _kek: &aead::KekHandle,
            wrapped: &[u8],
        ) -> Result<aead::SecretKey, l92_ext_kek_provider::KmsError> {
            let arr: [u8; 32] = wrapped
                .try_into()
                .map_err(|_| l92_ext_kek_provider::KmsError::InvalidWrappedDek)?;
            Ok(aead::SecretKey::new(arr))
        }
    }
    let kms_obj: &dyn l92_ext_kek_provider::KekProvider = &DummyKms;
    let kek = aead::KekHandle::new(1, 2).unwrap();
    let dek = aead::SecretKey::new([0x77u8; 32]);
    let mut wrapped = FixedBuf::<1024>::new();
    kms_obj.wrap_dek_into(&kek, &dek, &mut wrapped).unwrap();
    assert_eq!(
        kms_obj
            .unwrap_dek(&kek, wrapped.as_bytes())
            .unwrap()
            .as_bytes(),
        dek.as_bytes()
    );
}

#[test]
fn l92_ext_validate_record_before_kms_matches_companion_open_record_preflight_errors() {
    struct FailIfCalledKms;
    impl aead::KekProvider for FailIfCalledKms {
        fn wrap_dek_into(
            &self,
            _kek: &aead::KekHandle,
            _dek: &aead::SecretKey,
            _out: &mut FixedBuf<{ aead::DEFAULT_MAX_WRAPPED_DEK_LEN }>,
        ) -> Result<(), aead::KmsError> {
            unreachable!("KMS must not be called")
        }
        fn unwrap_dek(
            &self,
            _kek: &aead::KekHandle,
            _wrapped: &[u8],
        ) -> Result<aead::SecretKey, aead::KmsError> {
            unreachable!("preflight rejection must happen before KMS unwrap")
        }
    }

    let kms = FailIfCalledKms;
    let kek = aead::KekHandle::new(3, 5).unwrap();
    let base_env = aead::SealedEnvelope {
        slot_id: 3,
        key_version: 5,
        nonce: [0x11u8; 12],
        key_commitment: [0x22u8; 32],
        wrapped_dek: vec![0x33u8; 32],
        ciphertext: vec![0x44u8; aead::AES_GCM_TAG_LEN + 8],
    };

    let mut bad_slot = base_env.clone();
    bad_slot.slot_id = 99;
    let mut bad_ver = base_env.clone();
    bad_ver.key_version = 99;
    let mut empty_dek = base_env.clone();
    empty_dek.wrapped_dek.clear();
    let mut large_dek = base_env.clone();
    large_dek.wrapped_dek = vec![0x33u8; aead::DEFAULT_MAX_WRAPPED_DEK_LEN + 1];
    let mut short_ct = base_env.clone();
    short_ct.ciphertext.truncate(aead::AES_GCM_TAG_LEN - 1);
    let mut large_ct = base_env.clone();
    large_ct.ciphertext = vec![0u8; aead::AES_GCM_TAG_LEN + 32];

    for (record_id, env, max_pt) in [
        (
            vec![b'x'; aead::DEFAULT_MAX_RECORD_ID_LEN + 1],
            base_env.clone(),
            16usize,
        ),
        (b"rec-1".to_vec(), bad_slot, 16),
        (b"rec-1".to_vec(), bad_ver, 16),
        (b"rec-1".to_vec(), empty_dek, 16),
        (b"rec-1".to_vec(), large_dek, 16),
        (b"rec-1".to_vec(), short_ct, 16),
        (b"rec-1".to_vec(), large_ct, 16),
    ] {
        let snippet_err =
            l92_ext_validate_record_before_kms::open_record(&kms, &kek, &record_id, &env, max_pt)
                .unwrap_err();
        let crate_err = aead::open_record(&kms, &kek, &record_id, &env, max_pt).unwrap_err();
        assert_eq!(snippet_err, crate_err);
    }
    // Safe zero-allocation boundary check for the AadLengthOverflow guard
    // (open_record caps record_id <= 256 and wrapped_dek <= 1024 before checked_add).
    let overhead = l92_ext_validate_record_before_kms::ENVELOPE_AAD_FIXED_OVERHEAD;
    assert_eq!(
        overhead
            .checked_add(aead::DEFAULT_MAX_RECORD_ID_LEN)
            .and_then(|t| t.checked_add(aead::DEFAULT_MAX_WRAPPED_DEK_LEN)),
        Some(overhead + aead::DEFAULT_MAX_RECORD_ID_LEN + aead::DEFAULT_MAX_WRAPPED_DEK_LEN)
    );
    assert_eq!(
        overhead
            .checked_add(usize::MAX - overhead + 1)
            .ok_or(aead::EnvelopeError::AadLengthOverflow),
        Err(aead::EnvelopeError::AadLengthOverflow)
    );
    assert_eq!(
        overhead
            .checked_add(1)
            .and_then(|t| t.checked_add(usize::MAX - overhead))
            .ok_or(aead::EnvelopeError::AadLengthOverflow),
        Err(aead::EnvelopeError::AadLengthOverflow)
    );
}

#[test]
fn l92b_and_l93_ext_snippets_and_differential_parity_against_companion_crate() {
    // 1) PAE wire parity
    let pieces: &[&[u8]] = &[b"v4.public.", b"payload", b"footer", b"implicit"];
    assert_eq!(
        l92b_encode_pae::encode_pae(pieces).unwrap(),
        tokens::pae_encode(pieces).unwrap()
    );

    // 2) PASETO v4.local external demo
    let (paseto_res, paseto_lines) =
        rl_snippet_harness::capture_stdout(l92b_ext_paseto_v4_local_demo::run);
    assert!(paseto_res.is_ok());
    assert_eq!(
        paseto_lines,
        vec!["sub=user-42 kid=k1", "wrong_context_rejected=true"]
    );
    let local_key = tokens::PasetoLocalKey::new([0x42u8; 32]);
    let outbound_nonce =
        tokens::PasetoLocalOutboundNonce::generate().expect("generate PASETO v4.local nonce");
    let token =
        tokens::seal_paseto_v4_local(&local_key, outbound_nonce, b"user-42", b"k1", b"acme")
            .expect("companion PASETO v4.local seal");
    let (plaintext, footer) = tokens::open_paseto_v4_local(&local_key, token.as_str(), b"acme")
        .expect("companion PASETO v4.local open");
    assert_eq!(plaintext.as_slice(), b"user-42");
    assert_eq!(footer.as_slice(), b"k1");
    assert!(tokens::open_paseto_v4_local(&local_key, token.as_str(), b"evil").is_err());

    // 3) PKCE S256 differential parity (RFC 7636 Appendix B + edge cases)
    let rfc_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let rfc_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    for (verifier, challenge) in [
        (rfc_verifier, rfc_challenge),
        (rfc_verifier, "wrong-challenge"),
        ("too-short", rfc_challenge),
        (
            "bad space in verifier 123456789012345678901234567890",
            rfc_challenge,
        ),
    ] {
        let snippet_ok = l92b_ext_verify_pkce_s256::verify_pkce_s256(verifier, challenge);
        let crate_ok = tokens::verify_pkce_s256(verifier, challenge).unwrap_or(false);
        assert_eq!(snippet_ok, crate_ok, "verifier={verifier}");
    }

    // 4) LeaseWindow vs token_primitives temporal claims leeway parity
    let max_ttl_lease = l92b_lease_window::LeaseWindow {
        principal: "svc-a",
        iat: 1_000,
        nbf: Some(1_000),
        exp: 1_900,
    };
    let temporal = tokens::JwtTemporalClaims {
        iat: Some(1_000),
        nbf: Some(1_000),
        exp: 1_900,
    };
    for now in [1_000u64, 1_900, 1_914, 1_915] {
        let s_ok = l92b_lease_window::validate_lease(&max_ttl_lease, now).is_ok();
        let pol = tokens::JwtTemporalPolicy::with_uniform_leeway(now, 15)
            .unwrap()
            .with_max_token_age(900)
            .unwrap();
        let c_ok = tokens::validate_jwt_temporal_claims(&temporal, &pol).is_ok();
        assert_eq!(s_ok, c_ok, "now={now}");
    }

    // 5) PQC external snippets & hybrid IKM parity
    assert_eq!(l93_ext_mlkem768_demo::run(), Ok(()));
    let (ct, ss) = l93_ext_run_mlkem768_round::run_mlkem768_round().expect("ml-kem-768 round");
    assert_eq!(ct.len(), 1088);
    assert_eq!(ss.len(), 32);

    let x_sec = [0x11u8; 32];
    let p_sec = [0x22u8; 32];
    let assembled = l93_ext_assemble_hybrid_ikm::assemble_hybrid_ikm(&x_sec, &p_sec).unwrap();
    let built =
        l93_ext_build_hybrid_ikm::build_hybrid_ikm(&SecretKeyBytes::new(x_sec), &p_sec).unwrap();
    assert_eq!(&*assembled, &*built);
    assert!(l93_ext_assemble_hybrid_ikm::assemble_hybrid_ikm(&[0u8; 32], &p_sec).is_none());
    assert_eq!(
        l93_ext_build_hybrid_ikm::build_hybrid_ikm(&SecretKeyBytes::new(x_sec), &[0u8; 32]),
        Err(l93_ext_build_hybrid_ikm::HybridIkmError::ZeroSharedSecret)
    );
}

#[test]
fn l91_stream_guard_and_l94_external_snippets_enforce_bounds() {
    // StreamBufferGuard: non-poisoning BufferOverflow, consume_frame advancing pos, and EOF poisoning
    let mut guard = l91_stream_buffer_guard::StreamBufferGuard::new();
    let oversized = vec![0xAAu8; 4 + 1025];
    assert_eq!(
        guard.feed(&oversized),
        Err(l91_stream_buffer_guard::BufferError::BufferOverflow)
    );
    // Overflow must NOT poison the guard.
    assert_eq!(guard.feed(&[0x01, 0x00, 0x00, 0x02, b'o', b'k']), Ok(()));
    assert_eq!(
        guard.consume_frame(6),
        Ok(Some(&[0x01, 0x00, 0x00, 0x02, b'o', b'k'][..]))
    );
    assert_eq!(guard.consume_frame(1), Ok(None));
    assert_eq!(guard.finish(), Ok(()));
    // Trailing unconsumed bytes at EOF must poison.
    assert_eq!(guard.feed(&[0x01, 0x00]), Ok(()));
    assert_eq!(
        guard.finish(),
        Err(l91_stream_buffer_guard::BufferError::TruncatedAtEof)
    );
    assert_eq!(
        guard.feed(&[0x00]),
        Err(l91_stream_buffer_guard::BufferError::Poisoned)
    );
}

#[test]
fn l95_split_vm_and_elf64_snippets_behavioral_coverage() {
    // Level 9.5 split VM & ELF64 snippets (100% coverage)
    l95_host_emit::run();
    let mut emit_out = [0i64; 2];
    let mut emit_len = 0usize;
    assert_eq!(
        l95_host_emit::host_emit(0, &mut emit_out, &mut emit_len, 1),
        Err(l95_host_emit::HostEmitError::MissingCapability)
    );
    assert_eq!(
        l95_host_emit::host_emit(l95_host_emit::CAP_EMIT, &mut emit_out, &mut emit_len, 10),
        Ok(())
    );
    assert_eq!(
        l95_host_emit::host_emit(l95_host_emit::CAP_EMIT, &mut emit_out, &mut emit_len, 20),
        Ok(())
    );
    assert_eq!(
        l95_host_emit::host_emit(l95_host_emit::CAP_EMIT, &mut emit_out, &mut emit_len, 30),
        Err(l95_host_emit::HostEmitError::OutputBufferFull)
    );

    assert_eq!(
        l95_run_sandbox::decode_instruction(&[9], 0),
        Some((l95_run_sandbox::DecodedInstr::Emit, 1))
    );
    assert_eq!(
        l95_run_sandbox::decode_instruction(&[11, 4], 0),
        Some((l95_run_sandbox::DecodedInstr::Jnz(4), 2))
    );
    assert_eq!(l95_run_sandbox::decode_instruction(&[99], 0), None);

    assert_eq!(
        l95_run_sandbox::VerifiedProgram::verify(&[6, 3, 1, 9, 0]).err(),
        Some(l95_run_sandbox::VmError::InvalidJumpTarget)
    );
    assert_eq!(
        l95_run_sandbox::VerifiedProgram::verify(&[6, 10]).err(),
        Some(l95_run_sandbox::VmError::InvalidJumpTarget)
    );
    assert_eq!(
        l95_run_sandbox::VerifiedProgram::verify(&[99]).err(),
        Some(l95_run_sandbox::VmError::BadOpcode)
    );
    assert_eq!(
        l95_run_sandbox::VerifiedProgram::verify(&[1]).err(),
        Some(l95_run_sandbox::VmError::BadOpcode)
    );
    assert_eq!(
        l95_run_sandbox::VerifiedProgram::verify(&[0u8; 257]).err(),
        Some(l95_run_sandbox::VmError::CodeTooLarge)
    );
    let verified = l95_run_sandbox::VerifiedProgram::verify(&[1, 7, 11, 0, 0]).expect("valid Jnz");
    assert_eq!(verified.as_bytes().len(), 5);

    let mut stack = l95_run_sandbox::VmStack::new();
    assert_eq!(stack.pop(), Err(l95_run_sandbox::VmError::StackUnderflow));
    for val in 1..=4 {
        assert_eq!(stack.push(val), Ok(()));
    }
    assert_eq!(stack.push(5), Err(l95_run_sandbox::VmError::StackOverflow));
    assert_eq!(stack.pop(), Ok(4));

    let sandbox_prog =
        l95_run_sandbox::VerifiedProgram::verify(&[1, 42, 1, 1, 11, 8, 1, 99, 1, 7, 9, 0])
            .expect("valid sandbox program with Jnz and Emit");
    assert_eq!(
        l95_run_sandbox::run_sandbox(&sandbox_prog, 16, l95_run_sandbox::CAP_EMIT),
        Ok((42, 1))
    );
    assert_eq!(
        l95_run_sandbox::run_sandbox(&sandbox_prog, 16, 0),
        Err(l95_run_sandbox::VmError::CapabilityDenied)
    );
    let loop_prog = l95_run_sandbox::VerifiedProgram::verify(&[6, 0]).expect("valid self-loop Jmp");
    assert_eq!(
        l95_run_sandbox::run_sandbox(&loop_prog, 4, 0),
        Err(l95_run_sandbox::VmError::OutOfFuel)
    );
    let no_halt =
        l95_run_sandbox::VerifiedProgram::verify(&[1, 42]).expect("verified without halt");
    assert_eq!(
        l95_run_sandbox::run_sandbox(&no_halt, 8, 0),
        Err(l95_run_sandbox::VmError::MissingHalt)
    );
}

#[test]
fn l95_split_elf64_and_l91_l94_external_snippets_behavioral_coverage() {
    use l95_elf64_parser::{
        Elf64HeaderInfo, locate_phdr_table, summarize_pt_load, validate_elf64_header,
    };
    assert!(validate_elf64_header(&[0u8; 64]).is_none());
    let mut valid_elf = [0u8; 64];
    valid_elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    valid_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    valid_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    valid_elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    valid_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    valid_elf[56..58].copy_from_slice(&2u16.to_le_bytes());
    let hdr = |phdr_offset, phdr_entry_size, phdr_count| Elf64HeaderInfo {
        phdr_offset,
        phdr_entry_size,
        phdr_count,
    };
    assert_eq!(validate_elf64_header(&valid_elf), Some(hdr(64, 56, 2)));

    let phdr_img = [0u8; 176];
    assert_eq!(
        locate_phdr_table(&phdr_img, hdr(64, 56, 2)).map(<[u8]>::len),
        Some(112)
    );
    assert_eq!(locate_phdr_table(&phdr_img, hdr(0, 0, 0)), Some(&[][..]));
    for bad_hdr in [
        hdr(32, 56, 1),           // overlaps header
        hdr(64, 55, 1),           // bad entry size
        hdr(64, 56, 3),           // past EOF
        hdr(u64::MAX - 8, 56, 1), // overflow
    ] {
        assert_eq!(locate_phdr_table(&phdr_img, bad_hdr), None);
    }

    let mut phdr_entry = [0u8; 56];
    phdr_entry[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    phdr_entry[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    phdr_entry[8..16].copy_from_slice(&64u64.to_le_bytes()); // offset
    phdr_entry[32..40].copy_from_slice(&128u64.to_le_bytes()); // filesz
    phdr_entry[40..48].copy_from_slice(&256u64.to_le_bytes()); // memsz
    assert_eq!(summarize_pt_load(&phdr_entry, 256), Some((1, 128)));
    assert_eq!(summarize_pt_load(&phdr_entry, 191), None); // offset + filesz > file_len
    let mut bad_wx = phdr_entry;
    bad_wx[4..8].copy_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X (W^X violation)
    assert_eq!(summarize_pt_load(&bad_wx, 256), None);
    let mut bad_sizes = phdr_entry;
    bad_sizes[32..40].copy_from_slice(&300u64.to_le_bytes()); // filesz > memsz
    assert_eq!(summarize_pt_load(&bad_sizes, 512), None);
    let mut bad_overflow = phdr_entry;
    bad_overflow[8..16].copy_from_slice(&u64::MAX.to_le_bytes()); // offset + filesz overflow
    assert_eq!(summarize_pt_load(&bad_overflow, 512), None);

    // 8) External-crate snippets: bytes (Lesson 9.1) and arbitrary (Lesson 9.4)
    let mut bbuf = bytes::BytesMut::from(&[0x01u8, 0x05, 0x00, 0x02, b'o', b'k'][..]);
    let decoded_frame = l91_ext_try_decode_zero_copy::try_decode_zero_copy(&mut bbuf, 1024)
        .expect("valid bytes frame")
        .expect("complete frame");
    assert_eq!(&decoded_frame[..], b"ok");
    assert!(bbuf.is_empty());
    let mut bad_bbuf = bytes::BytesMut::from(&[0x01u8, 0x80, 0x00, 0x00][..]);
    assert_eq!(
        l91_ext_try_decode_zero_copy::try_decode_zero_copy(&mut bad_bbuf, 1024),
        Err(l91_ext_try_decode_zero_copy::ZeroCopyFrameError::InvalidFlags)
    );
    assert!(bad_bbuf.is_empty());

    let mut arb_in = arbitrary::Unstructured::new(&[0xFF, 0x02, b'a', b'b', b'c']);
    let spec: l94_ext_bounded_frame_spec::BoundedFrameSpec<'_> =
        arbitrary::Arbitrary::arbitrary(&mut arb_in).expect("arbitrary BoundedFrameSpec");
    assert_eq!(spec.flags & !0x0F, 0);
    assert!(spec.payload.len() <= 1024);
    let mut empty_arb = arbitrary::Unstructured::new(&[]);
    let empty_spec: l94_ext_bounded_frame_spec::BoundedFrameSpec<'_> =
        arbitrary::Arbitrary::arbitrary(&mut empty_arb)
            .expect("empty unstructured input yields zeroed empty BoundedFrameSpec");
    assert_eq!(empty_spec.flags, 0);
    assert!(empty_spec.payload.is_empty());

    let oversized = vec![0xFFu8; 2048];
    let mut big_arb = arbitrary::Unstructured::new(&oversized);
    let big_spec: l94_ext_bounded_frame_spec::BoundedFrameSpec<'_> =
        arbitrary::Arbitrary::arbitrary(&mut big_arb).expect("oversized arbitrary input");
    assert_eq!(big_spec.flags & !0x0F, 0);
    assert!(big_spec.payload.len() <= 1024);

    // Verify ErrorKind import used for clarity
    let mut buf = vec![0xAA; 4];
    let err = l91_read_bounded_frame::read_bounded_frame(&mut &[1u8, 0x80, 0, 0][..], &mut buf)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(buf.is_empty());
}
