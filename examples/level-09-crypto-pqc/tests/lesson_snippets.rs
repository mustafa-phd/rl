#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 9 المستخرجة حيًّا عبر `rl-snippet-harness`.

const PARSE_FRAME_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l91_parse_frame.rs"));
const CT_TAG_MATCH_MASK_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l92_ct_tag_match_mask.rs"));
const BUILD_RECORD_AAD_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l92_build_record_aad.rs"));
const DERIVE_COUNTER_NONCE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l92_derive_counter_nonce.rs"));
const VERIFY_PINNED_ALG_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l92b_verify_pinned_alg.rs"));
const IS_SAFE_KID_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l92b_is_safe_kid.rs"));
const ENCODE_PAE_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l92b_encode_pae.rs"));
const SPLIT_PASETO_V4_PUBLIC_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l92b_split_paseto_v4_public.rs"));
const IS_EXPIRED_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l92b_is_expired.rs"));
const ALL_COEFFS_CANONICAL_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l93_all_coeffs_canonical.rs"));
const BUILD_PUBLIC_INFO_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l93_build_public_info.rs"));
const COMBINE_HYBRID_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l93_combine_hybrid.rs"));
const PARSE_TLV_DIFFERENTIAL_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l94_parse_tlv_differential.rs"));
const PARSE_FRAME_SAFE_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l94_parse_frame_safe.rs"));
const PHDR_WX_NX_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l95_phdr_wx_and_nx_ok.rs"));

#[test]
fn l91_extracted_parse_frame_enforces_version_flags_and_bounds() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l91_parse_frame",
        PARSE_FRAME_SNIPPET,
        r#"
        assert!(parse_frame(&[0x02, 0x00, 0x00, 0x00]).is_err());
        assert!(parse_frame(&[0x01, 0x10, 0x00, 0x00]).is_err());
        assert!(parse_frame(&[0x01, 0x00, 0x00, 0x05, 1, 2]).is_err());
        "#,
    );
}

#[test]
fn l92_extracted_ct_tag_match_mask_returns_full_mask_only_on_exact_match() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l92_ct_tag_match_mask",
        CT_TAG_MATCH_MASK_SNIPPET,
        r#"
        let base = [0x5Au8; 16];
        assert_eq!(ct_tag_match_mask(&base, &base), 0xFF);
        for index in 0..16 {
            let mut flipped = base;
            flipped[index] ^= 0x01;
            assert_eq!(ct_tag_match_mask(&base, &flipped), 0x00);
        }
        "#,
    );
}

#[test]
fn l92_extracted_build_record_aad_is_injective_across_fields() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l92_build_record_aad",
        BUILD_RECORD_AAD_SNIPPET,
        r#"
        let v1 = build_record_aad(1, 0, 42, b"tenant-a").expect("valid AAD");
        let v2 = build_record_aad(2, 0, 42, b"tenant-a").expect("valid AAD");
        let seq_diff = build_record_aad(1, 0, 43, b"tenant-a").expect("valid AAD");
        let empty_tenant = build_record_aad(1, 0, 42, b"").expect("empty tenant valid");
        assert_eq!(v1.len(), 14 + b"tenant-a".len());
        assert_eq!(empty_tenant.len(), 14);
        assert_ne!(v1, v2);
        assert_ne!(v1, seq_diff);
        "#,
    );
}

#[test]
fn l92_extracted_derive_counter_nonce_enforces_limit_and_monotonic_uniqueness() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l92_derive_counter_nonce",
        DERIVE_COUNTER_NONCE_SNIPPET,
        r#"
        let static_iv = [0xA5u8; 12];
        let n0 = derive_counter_nonce(static_iv, 0, 3).expect("seq 0 within limit");
        let n1 = derive_counter_nonce(static_iv, 1, 3).expect("seq 1 within limit");
        let n2 = derive_counter_nonce(static_iv, 2, 3).expect("seq 2 within limit");
        assert_eq!(n0, static_iv);
        assert_ne!(n0, n1);
        assert_ne!(n1, n2);
        assert_eq!(derive_counter_nonce(static_iv, 3, 3), None);
        assert_eq!(derive_counter_nonce(static_iv, u64::MAX, 3), None);
        "#,
    );
}

#[test]
fn l92b_extracted_verify_pinned_alg_rejects_none_and_mismatches() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l92b_verify_pinned_alg",
        VERIFY_PINNED_ALG_SNIPPET,
        r#"
        assert!(verify_pinned_alg("HS256", "HS256"));
        assert!(!verify_pinned_alg("none", "none"));
        assert!(!verify_pinned_alg("RS256", "HS256"));
        assert!(!verify_pinned_alg("", "EdDSA"));
        "#,
    );
}

#[test]
fn l92b_extracted_is_safe_kid_enforces_length_and_allowlist() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l92b_is_safe_kid",
        IS_SAFE_KID_SNIPPET,
        r#"
        let max_len_kid = "a".repeat(128);
        let too_long_kid = "a".repeat(129);
        assert!(is_safe_kid(&max_len_kid));
        assert!(!is_safe_kid(&too_long_kid));
        assert!(!is_safe_kid("kid..next"));
        assert!(!is_safe_kid("kid\n"));
        "#,
    );
}

#[test]
fn l92b_extracted_encode_pae_matches_le64_wire_format_and_is_injective() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l92b_encode_pae",
        ENCODE_PAE_SNIPPET,
        r#"
        let empty = encode_pae(&[]).expect("empty PAE");
        assert_eq!(empty, 0u64.to_le_bytes());
        let one = encode_pae(&[b"hi"]).expect("single piece PAE");
        let mut expected = Vec::new();
        expected.extend_from_slice(&1u64.to_le_bytes());
        expected.extend_from_slice(&2u64.to_le_bytes());
        expected.extend_from_slice(b"hi");
        assert_eq!(one, expected);
        assert_ne!(encode_pae(&[b"", b"x"]), encode_pae(&[b"x", b""]));
        "#,
    );
}

#[test]
fn l92b_extracted_split_paseto_v4_public_enforces_header_and_signature_len() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l92b_split_paseto_v4_public",
        SPLIT_PASETO_V4_PUBLIC_SNIPPET,
        r#"
        let empty_msg = [0x11u8; 64];
        let (msg, sig) = split_paseto_v4_public("v4.public.", &empty_msg)
            .expect("64-byte body with empty message is valid");
        assert!(msg.is_empty());
        assert_eq!(sig, &[0x11u8; 64]);
        assert!(split_paseto_v4_public("v4.public.", &[0x11u8; 63]).is_none());
        assert!(split_paseto_v4_public("v4.local.", &empty_msg).is_none());
        "#,
    );
}

#[test]
fn l92b_extracted_is_expired_saturates_and_rejects_exact_boundary() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l92b_is_expired",
        IS_EXPIRED_SNIPPET,
        r#"
        assert!(!is_expired(1_029, 1_000, 30));
        assert!(is_expired(1_030, 1_000, 30));
        assert!(is_expired(u64::MAX, u64::MAX, 30));
        "#,
    );
}

#[test]
fn l93_extracted_all_coeffs_canonical_rejects_non_canonical_12bit_values() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l93_all_coeffs_canonical",
        ALL_COEFFS_CANONICAL_SNIPPET,
        r#"
        assert!(all_coeffs_canonical(&[]));
        assert!(all_coeffs_canonical(&[0, 1, 3328]));
        assert!(!all_coeffs_canonical(&[3329]));
        assert!(!all_coeffs_canonical(&[0, 4095]));
        "#,
    );
}

#[test]
fn l93_extracted_build_public_info_frames_suite_context_and_ciphertext() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l93_build_public_info",
        BUILD_PUBLIC_INFO_SNIPPET,
        r#"
        let info = build_public_info(
            KemSuite::X25519MlKem768,
            MlKem768Ciphertext(&[0x55; 1088]),
            b"tls13-hybrid",
        )
        .expect("non-empty context must build public info");
        assert_eq!(info.len(), 2 + 4 + b"tls13-hybrid".len() + 4 + 1088);
        assert_eq!(&info[..2], &0x11ECu16.to_be_bytes());
        assert_eq!(&info[2..6], &(b"tls13-hybrid".len() as u32).to_be_bytes());
        "#,
    );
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
fn l94_extracted_parse_tlv_fast_matches_oracle_on_edge_cases() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l94_parse_tlv_differential",
        PARSE_TLV_DIFFERENTIAL_SNIPPET,
        r#"
        let cases: &[&[u8]] = &[
            &[],
            &[0x01],
            &[0x01, 0x00, 0x99],
            &[0x02, 0x03, 0xAA, 0xBB],
            &[0x02, 0x03, 0xAA, 0xBB, 0xCC, 0xDD],
        ];
        for sample in cases {
            assert_eq!(
                parse_tlv_fast(sample).map(|(tag, val)| (tag, val.to_vec())),
                parse_tlv_oracle(sample),
            );
        }
        "#,
    );
}

#[test]
fn l94_extracted_parse_frame_safe_enforces_cap_and_exact_bounds() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l94_parse_frame_safe",
        PARSE_FRAME_SAFE_SNIPPET,
        r#"
        assert_eq!(parse_frame_safe(&[]), None);
        assert_eq!(parse_frame_safe(&[0x00]), None);
        assert_eq!(parse_frame_safe(&[0x00, 0x00]), Some((0, &[][..])));
        let mut max_frame = vec![0x04, 0x00];
        max_frame.extend_from_slice(&[0x7Fu8; 1024]);
        let (len, body) = parse_frame_safe(&max_frame).expect("1024-byte frame allowed");
        assert_eq!(len, 1024);
        assert_eq!(body.len(), 1024);
        "#,
    );
}

#[test]
fn l95_extracted_phdr_wx_and_nx_ok_rejects_wx_and_exec_stack() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l95_phdr_wx_and_nx_ok",
        PHDR_WX_NX_SNIPPET,
        r#"
        let mut load_wx = [0u8; 56];
        load_wx[0..8].copy_from_slice(&[1, 0, 0, 0, 7, 0, 0, 0]);
        assert!(!phdr_wx_and_nx_ok(&load_wx));

        let mut exec_stack = [0u8; 56];
        exec_stack[0..4].copy_from_slice(&0x6474_E551u32.to_le_bytes());
        exec_stack[4..8].copy_from_slice(&7u32.to_le_bytes());
        assert!(!phdr_wx_and_nx_ok(&exec_stack));
        "#,
    );
}
