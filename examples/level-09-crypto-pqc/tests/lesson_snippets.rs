#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 9 المستخرجة حيًّا عبر `rl-snippet-harness`.

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

const COMBINE_HYBRID_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l93_combine_hybrid.rs"));

#[test]
fn l91_extracted_parse_frame_enforces_version_flags_and_bounds() {
    l91_parse_frame::run();
    assert!(l91_parse_frame::parse_frame(&[0x02, 0x00, 0x00, 0x00]).is_err());
    assert!(l91_parse_frame::parse_frame(&[0x01, 0x10, 0x00, 0x00]).is_err());
    assert!(l91_parse_frame::parse_frame(&[0x01, 0x00, 0x00, 0x05, 1, 2]).is_err());
}

#[test]
fn l92_extracted_ct_tag_match_mask_returns_full_mask_only_on_exact_match() {
    l92_ct_tag_match_mask::run();
    let base = [0x5Au8; 16];
    assert_eq!(l92_ct_tag_match_mask::ct_tag_match_mask(&base, &base), 0xFF);
    for index in 0..16 {
        let mut flipped = base;
        flipped[index] ^= 0x01;
        assert_eq!(
            l92_ct_tag_match_mask::ct_tag_match_mask(&base, &flipped),
            0x00
        );
    }
}

#[test]
fn l92_extracted_build_record_aad_is_injective_across_fields() {
    l92_build_record_aad::run();
    let v1 = l92_build_record_aad::build_record_aad(1, 0, 42, b"tenant-a").expect("valid AAD");
    let v2 = l92_build_record_aad::build_record_aad(2, 0, 42, b"tenant-a").expect("valid AAD");
    let seq_diff =
        l92_build_record_aad::build_record_aad(1, 0, 43, b"tenant-a").expect("valid AAD");
    let empty_tenant =
        l92_build_record_aad::build_record_aad(1, 0, 42, b"").expect("empty tenant valid");
    assert_eq!(v1.len(), 14 + b"tenant-a".len());
    assert_eq!(empty_tenant.len(), 14);
    assert_ne!(v1, v2);
    assert_ne!(v1, seq_diff);
}

#[test]
fn l92_extracted_derive_counter_nonce_enforces_limit_and_monotonic_uniqueness() {
    l92_derive_counter_nonce::run();
    let static_iv = [0xA5u8; 12];
    let n0 = l92_derive_counter_nonce::derive_counter_nonce(static_iv, 0, 3)
        .expect("seq 0 within limit");
    let n1 = l92_derive_counter_nonce::derive_counter_nonce(static_iv, 1, 3)
        .expect("seq 1 within limit");
    let n2 = l92_derive_counter_nonce::derive_counter_nonce(static_iv, 2, 3)
        .expect("seq 2 within limit");
    assert_eq!(n0, static_iv);
    assert_ne!(n0, n1);
    assert_ne!(n1, n2);
    assert_eq!(
        l92_derive_counter_nonce::derive_counter_nonce(static_iv, 3, 3),
        None
    );
    assert_eq!(
        l92_derive_counter_nonce::derive_counter_nonce(static_iv, u64::MAX, 3),
        None
    );
}

#[test]
fn l92_ext_demo_kek_handle_rejects_zero_slot_and_version() {
    assert_eq!(l92_ext_demo_kek_handle::demo_kek_handle(), Ok((2, 5)));
}

#[test]
fn l92b_extracted_verify_pinned_alg_rejects_none_and_mismatches() {
    l92b_verify_pinned_alg::run();
    assert!(l92b_verify_pinned_alg::verify_pinned_alg("HS256", "HS256"));
    assert!(!l92b_verify_pinned_alg::verify_pinned_alg("none", "none"));
    assert!(!l92b_verify_pinned_alg::verify_pinned_alg("RS256", "HS256"));
    assert!(!l92b_verify_pinned_alg::verify_pinned_alg("", "EdDSA"));
}

#[test]
fn l92b_extracted_is_safe_kid_enforces_length_and_allowlist() {
    l92b_is_safe_kid::run();
    let max_len_kid = "a".repeat(128);
    let too_long_kid = "a".repeat(129);
    assert!(l92b_is_safe_kid::is_safe_kid(&max_len_kid));
    assert!(!l92b_is_safe_kid::is_safe_kid(&too_long_kid));
    assert!(!l92b_is_safe_kid::is_safe_kid("kid..next"));
    assert!(!l92b_is_safe_kid::is_safe_kid("kid\n"));
}

#[test]
fn l92b_extracted_encode_pae_matches_le64_wire_format_and_is_injective() {
    l92b_encode_pae::run();
    let empty = l92b_encode_pae::encode_pae(&[]).expect("empty PAE");
    assert_eq!(empty, 0u64.to_le_bytes());
    let one = l92b_encode_pae::encode_pae(&[b"hi"]).expect("single piece PAE");
    let mut expected = Vec::new();
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(&2u64.to_le_bytes());
    expected.extend_from_slice(b"hi");
    assert_eq!(one, expected);
    assert_ne!(
        l92b_encode_pae::encode_pae(&[b"", b"x"]),
        l92b_encode_pae::encode_pae(&[b"x", b""])
    );
}

#[test]
fn l92b_extracted_split_paseto_v4_public_enforces_header_and_signature_len() {
    l92b_split_paseto_v4_public::run();
    let empty_msg = [0x11u8; 64];
    let (msg, sig) = l92b_split_paseto_v4_public::split_paseto_v4_public("v4.public.", &empty_msg)
        .expect("64-byte body with empty message is valid");
    assert!(msg.is_empty());
    assert_eq!(sig, &[0x11u8; 64]);
    assert!(
        l92b_split_paseto_v4_public::split_paseto_v4_public("v4.public.", &[0x11u8; 63]).is_none()
    );
    assert!(l92b_split_paseto_v4_public::split_paseto_v4_public("v4.local.", &empty_msg).is_none());
}

#[test]
fn l92b_extracted_is_expired_saturates_and_rejects_exact_boundary() {
    l92b_is_expired::run();
    assert!(!l92b_is_expired::is_expired(1_029, 1_000, 30));
    assert!(l92b_is_expired::is_expired(1_030, 1_000, 30));
    assert!(l92b_is_expired::is_expired(u64::MAX, u64::MAX, 30));
}

#[test]
fn l93_extracted_all_coeffs_canonical_rejects_non_canonical_12bit_values() {
    l93_all_coeffs_canonical::run();
    assert!(l93_all_coeffs_canonical::all_coeffs_canonical(&[]));
    assert!(l93_all_coeffs_canonical::all_coeffs_canonical(&[
        0, 1, 3328
    ]));
    assert!(!l93_all_coeffs_canonical::all_coeffs_canonical(&[3329]));
    assert!(!l93_all_coeffs_canonical::all_coeffs_canonical(&[0, 4095]));
}

#[test]
fn l93_extracted_build_public_info_frames_suite_context_and_ciphertext() {
    use l93_build_public_info::{KemSuite, MlKem768Ciphertext, build_public_info};

    l93_build_public_info::run();
    let info = build_public_info(
        KemSuite::X25519MlKem768,
        MlKem768Ciphertext(&[0x55; 1088]),
        b"tls13-hybrid",
    )
    .expect("non-empty context must build public info");
    assert_eq!(info.len(), 2 + 4 + b"tls13-hybrid".len() + 4 + 1088);
    assert_eq!(&info[..2], &0x11ECu16.to_be_bytes());
    assert_eq!(&info[2..6], &(b"tls13-hybrid".len() as u32).to_be_bytes());
}

#[test]
fn l93_extracted_combine_hybrid_prevents_secret_swapping_at_compile_time() {
    rl_snippet_harness::assert_std_snippet_compile_fails(
        "l93_combine_hybrid",
        COMBINE_HYBRID_SNIPPET,
        "",
        Some("E0308"),
    );
}

#[test]
fn l93_ext_hkdf_extract_and_expand_is_deterministic_and_domain_separated() {
    let ikm = [0x42u8; 64];
    let k1 = l93_ext_hkdf_extract_and_expand::hkdf_extract_and_expand(&ikm, b"ctx-a", b"ct");
    let k2 = l93_ext_hkdf_extract_and_expand::hkdf_extract_and_expand(&ikm, b"ctx-a", b"ct");
    let k3 = l93_ext_hkdf_extract_and_expand::hkdf_extract_and_expand(&ikm, b"ctx-b", b"ct");
    assert_eq!(&*k1, &*k2);
    assert_ne!(&*k1, &*k3);
}

#[test]
fn l94_extracted_parse_tlv_fast_matches_oracle_on_edge_cases() {
    l94_parse_tlv_differential::run();
    let cases: &[&[u8]] = &[
        &[],
        &[0x01],
        &[0x01, 0x00, 0x99],
        &[0x02, 0x03, 0xAA, 0xBB],
        &[0x02, 0x03, 0xAA, 0xBB, 0xCC, 0xDD],
    ];
    for sample in cases {
        assert_eq!(
            l94_parse_tlv_differential::parse_tlv_fast(sample)
                .map(|(tag, val)| (tag, val.to_vec())),
            l94_parse_tlv_differential::parse_tlv_oracle(sample),
        );
    }
}

#[test]
fn l94_extracted_parse_frame_safe_enforces_cap_and_exact_bounds() {
    l94_parse_frame_safe::run();
    assert_eq!(l94_parse_frame_safe::parse_frame_safe(&[]), None);
    assert_eq!(l94_parse_frame_safe::parse_frame_safe(&[0x00]), None);
    assert_eq!(
        l94_parse_frame_safe::parse_frame_safe(&[0x00, 0x00]),
        Some((0, &[][..]))
    );
    let mut max_frame = vec![0x04, 0x00];
    max_frame.extend_from_slice(&[0x7Fu8; 1024]);
    let (len, body) =
        l94_parse_frame_safe::parse_frame_safe(&max_frame).expect("1024-byte frame allowed");
    assert_eq!(len, 1024);
    assert_eq!(body.len(), 1024);
}

#[test]
fn l95_extracted_phdr_wx_and_nx_ok_rejects_wx_and_exec_stack() {
    l95_phdr_wx_and_nx_ok::run();
    let mut load_wx = [0u8; 56];
    load_wx[0..8].copy_from_slice(&[1, 0, 0, 0, 7, 0, 0, 0]);
    assert!(!l95_phdr_wx_and_nx_ok::phdr_wx_and_nx_ok(&load_wx));

    let mut exec_stack = [0u8; 56];
    exec_stack[0..4].copy_from_slice(&0x6474_E551u32.to_le_bytes());
    exec_stack[4..8].copy_from_slice(&7u32.to_le_bytes());
    assert!(!l95_phdr_wx_and_nx_ok::phdr_wx_and_nx_ok(&exec_stack));
}

#[test]
fn l95_ext_run_verified_demo_executes_verified_vm_program() {
    let (top, out_len) =
        l95_ext_run_verified_demo::run_verified_demo().expect("verified VM demo succeeds");
    assert_eq!(top, 42);
    assert_eq!(out_len, 1);
}

#[test]
fn l91_extracted_find_tlv_skips_unknown_tags_and_rejects_truncated_records() {
    l91_find_tlv::run();
    let stream = [0x10, 2, b'a', b'b', 0x20, 3, b'x', b'y', b'z'];
    assert_eq!(l91_find_tlv::find_tlv(&stream, 0x20), Some(&b"xyz"[..]));
    assert_eq!(l91_find_tlv::find_tlv(&stream, 0x99), None);
    assert_eq!(l91_find_tlv::find_tlv(&[0x10, 5, b'a'], 0x10), None);
    assert_eq!(l91_find_tlv::find_tlv(&[0x10], 0x10), None);
}

#[test]
fn l91_extracted_read_bounded_frame_rejects_bad_version_oversized_and_eof() {
    use std::io::ErrorKind;

    l91_read_bounded_frame::run();
    let mut buf = Vec::new();
    let bad_ver =
        l91_read_bounded_frame::read_bounded_frame(&mut &[2u8, 0, 0, 0][..], &mut buf).unwrap_err();
    assert_eq!(bad_ver.kind(), ErrorKind::InvalidData);

    let oversized =
        l91_read_bounded_frame::read_bounded_frame(&mut &[1u8, 0, 2, 1][..], &mut buf).unwrap_err();
    assert_eq!(oversized.kind(), ErrorKind::InvalidData);

    let eof = l91_read_bounded_frame::read_bounded_frame(&mut &[1u8, 0, 0, 4, 0xAA][..], &mut buf)
        .unwrap_err();
    assert_eq!(eof.kind(), ErrorKind::UnexpectedEof);
}

#[test]
fn l91_extracted_parse_tlv_splits_header_value_and_tail_safely() {
    l91_parse_tlv::run();
    assert_eq!(
        l91_parse_tlv::parse_tlv(&[0x05, 0, 0xAA]),
        Some((0x05, &[][..], &[0xAA][..]))
    );
    assert_eq!(l91_parse_tlv::parse_tlv(&[0x05]), None);
    assert_eq!(l91_parse_tlv::parse_tlv(&[0x05, 3, 1, 2]), None);
}

#[test]
fn l91_extracted_decode_quic_varint_decodes_all_widths_and_rejects_truncated() {
    l91_decode_quic_varint::run();
    assert_eq!(l91_decode_quic_varint::decode_quic_varint(&[]), None);
    assert_eq!(
        l91_decode_quic_varint::decode_quic_varint(&[0x7B, 0xBD, 0x01]),
        Some((15_293, &[0x01][..]))
    );
    assert_eq!(
        l91_decode_quic_varint::decode_quic_varint(&[0x9D, 0x7F, 0x3E, 0x7D]),
        Some((494_878_333, &[][..]))
    );
    assert_eq!(l91_decode_quic_varint::decode_quic_varint(&[0x40]), None);
    assert_eq!(
        l91_decode_quic_varint::decode_quic_varint(&[0xC0, 1, 2, 3]),
        None
    );
}

#[test]
fn l91_extracted_decode_quic_frame_type_enforces_minimal_canonical_encoding() {
    l91_decode_quic_frame_type::run();
    assert_eq!(
        l91_decode_quic_frame_type::decode_quic_frame_type(&[0x40, 0x40]),
        Some((0x40, &[][..]))
    );
    assert_eq!(
        l91_decode_quic_frame_type::decode_quic_frame_type(&[0x40, 0x3F]),
        None
    );
    assert_eq!(
        l91_decode_quic_frame_type::decode_quic_frame_type(&[0x80, 0x00, 0x3F, 0xFF]),
        None
    );
    assert_eq!(
        l91_decode_quic_frame_type::decode_quic_frame_type(&[0x80, 0x00, 0x40, 0x00]),
        Some((0x4000, &[][..]))
    );
}

#[test]
fn l91_extracted_mini_decoder_enforces_poisoning_and_empty_frame_flood_cap() {
    use l91_mini_decoder::{MiniDecoder, MiniError};

    let mut dec = MiniDecoder::new();
    for _ in 0..8 {
        assert_eq!(dec.validate_header([1, 0, 0, 0]), Ok(0));
    }
    assert_eq!(
        dec.validate_header([1, 0, 0, 0]),
        Err(MiniError::EmptyFrameFlood)
    );
    assert_eq!(dec.validate_header([1, 0, 0, 2]), Err(MiniError::Poisoned));
    assert_eq!(dec.finish(), Err(MiniError::Poisoned));

    let mut bad_ver = MiniDecoder::new();
    assert_eq!(
        bad_ver.validate_header([2, 0, 0, 0]),
        Err(MiniError::BadVersion)
    );
    assert_eq!(
        bad_ver.validate_header([1, 0, 0, 0]),
        Err(MiniError::Poisoned)
    );

    let mut bad_flags = MiniDecoder::new();
    assert_eq!(
        bad_flags.validate_header([1, 0x80, 0, 0]),
        Err(MiniError::ReservedFlagsSet)
    );

    let mut too_large = MiniDecoder::new();
    assert_eq!(
        too_large.validate_header([1, 0, 0x04, 0x01]),
        Err(MiniError::BodyTooLarge)
    );
}

#[test]
fn l92_extracted_replay_window_blocks_duplicates_and_out_of_window_packets() {
    use l92_replay_window::ReplayWindow;

    l92_replay_window::run();
    let mut win = ReplayWindow::default();
    assert!(win.check(0));
    win.accept(0);
    assert!(!win.check(0));
    win.accept(64);
    assert!(!win.check(0));
    assert!(win.check(1));
    win.accept(1);
    assert!(!win.check(1));
    assert!(win.check(65));
}

#[test]
fn l92_ext_open_in_place_authenticates_and_updates_replay_window_only_on_success() {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{AeadInOut, KeyInit},
    };
    use level_09_crypto_pqc::aead::{
        AeadError, ReplayWindow, SecretKeyBytes, derive_inbound_nonce,
    };

    let key = [0x42u8; 32];
    let cipher = Aes256Gcm::new_from_slice(&key).expect("32-byte AES-256 key");
    let static_iv = SecretKeyBytes::new([0x19u8; 12]);
    let mut window = ReplayWindow::default();

    let mut short = vec![0u8; 15];
    assert!(matches!(
        l92_ext_open_in_place::open_in_place(
            &cipher,
            &static_iv,
            &mut window,
            1,
            b"aad",
            &mut short
        ),
        Err(AeadError::CiphertextTooShort { .. })
    ));

    let nonce = derive_inbound_nonce(static_iv.as_bytes(), 7);
    let mut ct = b"secret-msg".to_vec();
    cipher
        .encrypt_in_place(&Nonce::from(*nonce.as_bytes()), b"aad", &mut ct)
        .expect("encrypt succeeds");

    // Wrong AAD must fail without poisoning replay window for seq 7.
    let mut bad_ct = ct.clone();
    assert_eq!(
        l92_ext_open_in_place::open_in_place(
            &cipher,
            &static_iv,
            &mut window,
            7,
            b"wrong",
            &mut bad_ct
        ),
        Err(AeadError::AuthenticationFailed)
    );

    // Valid open succeeds and marks seq 7 as seen.
    l92_ext_open_in_place::open_in_place(&cipher, &static_iv, &mut window, 7, b"aad", &mut ct)
        .expect("valid open_in_place must succeed");
    assert_eq!(ct, b"secret-msg");

    // Replay of seq 7 must now be rejected.
    assert!(matches!(
        l92_ext_open_in_place::open_in_place(
            &cipher,
            &static_iv,
            &mut window,
            7,
            b"aad",
            &mut bad_ct
        ),
        Err(AeadError::ReplayDetected)
    ));
}

#[test]
fn l92b_extracted_normalize_typ_and_verify_sender_bound_enforce_rfc9068() {
    l92b_normalize_typ::run();
    assert_eq!(
        l92b_normalize_typ::normalize_typ("application/at+jwt"),
        "at+jwt"
    );
    assert_eq!(l92b_normalize_typ::normalize_typ("APPLICATION/JWT"), "JWT");
    assert_eq!(
        l92b_normalize_typ::normalize_typ("text/at+jwt"),
        "text/at+jwt"
    );
    assert!(!l92b_normalize_typ::verify_sender_bound("at+jwt", b"", b""));
    assert!(!l92b_normalize_typ::verify_sender_bound(
        "at+jwt", b"ab", b"abc"
    ));
    assert!(l92b_normalize_typ::verify_sender_bound(
        "at+jwt", b"fp-1", b"fp-1"
    ));
}

#[test]
fn l92b_extracted_frame_aad_envelope_prevents_concatenation_ambiguity() {
    l92b_frame_aad_envelope::run();
    let a = l92b_frame_aad_envelope::frame_aad_envelope(1, b"", b"x").expect("valid envelope");
    let b = l92b_frame_aad_envelope::frame_aad_envelope(1, b"x", b"").expect("valid envelope");
    assert_ne!(a, b);
    assert_eq!(a.len(), 2 + 4 + 4 + 1);
}

#[test]
fn l92b_extracted_validated_jwt_header_enforces_kid_and_header_b64() {
    use l92b_validated_jwt_header::{HeaderPolicy, SafeJwtHeader, ValidatedJwtHeader};

    l92b_validated_jwt_header::run();
    assert!(SafeJwtHeader::eddsa().with_kid("").is_none());
    assert!(SafeJwtHeader::eddsa().with_kid("a..b").is_none());
    let hdr = SafeJwtHeader::eddsa()
        .with_kid("ed-2026-v2")
        .expect("safe kid accepted");
    assert_eq!(hdr.alg, "EdDSA");
    assert_eq!(hdr.kid, Some("ed-2026-v2"));

    let policy = HeaderPolicy {
        expected_b64: "eyJhbGciOiJFZERTQSJ9",
        pinned_kid: hdr.kid,
    };
    assert!(ValidatedJwtHeader::validate_eddsa("eyJhbGciOiJIUzI1NiJ9", &policy).is_none());
    let proof = ValidatedJwtHeader::validate_eddsa("eyJhbGciOiJFZERTQSJ9", &policy)
        .expect("matching header_b64 accepted");
    assert_eq!(proof.header_b64, "eyJhbGciOiJFZERTQSJ9");
    assert_eq!(proof.kid, Some("ed-2026-v2"));
}

#[test]
fn l92b_extracted_lease_window_enforces_all_five_temporal_gates() {
    use l92b_lease_window::{LeaseErr, LeaseWindow, validate_lease};

    let valid = LeaseWindow {
        principal: "svc-a",
        iat: 1_000,
        nbf: Some(1_000),
        exp: 1_600,
    };
    assert_eq!(validate_lease(&valid, 1_100), Ok(()));

    let inverted = LeaseWindow {
        principal: "svc-a",
        iat: 1_600,
        nbf: None,
        exp: 1_600,
    };
    assert_eq!(validate_lease(&inverted, 1_500), Err(LeaseErr::Inverted));

    let future = LeaseWindow {
        principal: "svc-a",
        iat: 1_050,
        nbf: None,
        exp: 1_600,
    };
    assert_eq!(validate_lease(&future, 1_000), Err(LeaseErr::Future));

    assert_eq!(validate_lease(&valid, 1_615), Err(LeaseErr::Expired));

    let inactive = LeaseWindow {
        principal: "svc-a",
        iat: 1_000,
        nbf: Some(1_200),
        exp: 1_600,
    };
    assert_eq!(validate_lease(&inactive, 1_100), Err(LeaseErr::Inactive));

    let too_long = LeaseWindow {
        principal: "svc-a",
        iat: 1_000,
        nbf: None,
        exp: 2_500,
    };
    assert_eq!(validate_lease(&too_long, 1_100), Err(LeaseErr::TtlCap));
}

#[test]
fn l93_extracted_stateful_leaf_counter_never_reuses_or_overflows() {
    use l93_stateful_leaf_counter::StatefulLeafCounter;

    let mut ctr = StatefulLeafCounter {
        next: 0,
        max_leaves: 2,
    };
    assert_eq!(ctr.reserve_leaf(), Some(0));
    assert_eq!(ctr.reserve_leaf(), Some(1));
    assert_eq!(ctr.reserve_leaf(), None);

    let mut near_max = StatefulLeafCounter {
        next: u64::MAX,
        max_leaves: u64::MAX,
    };
    assert_eq!(near_max.reserve_leaf(), None);
}

#[test]
fn l93_ext_ml_dsa_sign_and_verify_release_succeeds_with_context_separation() {
    assert_eq!(
        l93_ext_ml_dsa_sign_release::sign_and_verify_release(),
        Ok(())
    );
}

#[test]
fn l95_extracted_parse_elf64_arch_validates_magic_class_endian_and_version() {
    l95_parse_elf64_arch::run();
    let mut elf = [0u8; 64];
    elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(l95_parse_elf64_arch::parse_elf64_arch(&elf), Some(0xB7));

    elf[20] = 2;
    assert_eq!(l95_parse_elf64_arch::parse_elf64_arch(&elf), None);
    assert_eq!(l95_parse_elf64_arch::parse_elf64_arch(&elf[..63]), None);
}

#[test]
fn l95_extracted_slice_phdrs_rejects_overlap_bad_size_and_overflow() {
    l95_slice_phdrs::run();
    let img = [0u8; 176];
    assert_eq!(l95_slice_phdrs::slice_phdrs(&img, 0, 56, 0), Some(&[][..]));
    assert_eq!(l95_slice_phdrs::slice_phdrs(&img, 63, 56, 1), None);
    assert_eq!(l95_slice_phdrs::slice_phdrs(&img, 64, 55, 1), None);
    assert_eq!(l95_slice_phdrs::slice_phdrs(&img, 64, 56, 3), None);
}

#[test]
fn l95_extracted_check_pt_load_enforces_wx_filesz_and_bounds() {
    l95_check_pt_load::run();
    assert!(l95_check_pt_load::check_pt_load(6, 0, 64, 128, 64));
    assert!(!l95_check_pt_load::check_pt_load(3, 0, 64, 64, 64));
    assert!(!l95_check_pt_load::check_pt_load(4, 0, 65, 64, 128));
    assert!(!l95_check_pt_load::check_pt_load(4, 100, 64, 64, 150));
}
