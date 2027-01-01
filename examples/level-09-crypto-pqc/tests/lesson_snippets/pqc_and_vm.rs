use super::*;

const COMBINE_HYBRID_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l93_combine_hybrid.rs"));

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
    let k1 = l93_ext_hkdf_extract_and_expand::hkdf_extract_and_expand(&ikm, b"ctx-a", b"ct")
        .expect("HKDF derivation succeeds");
    let k2 = l93_ext_hkdf_extract_and_expand::hkdf_extract_and_expand(&ikm, b"ctx-a", b"ct")
        .expect("HKDF derivation succeeds");
    let k3 = l93_ext_hkdf_extract_and_expand::hkdf_extract_and_expand(&ikm, b"ctx-b", b"ct")
        .expect("HKDF derivation succeeds");
    assert_eq!(&*k1, &*k2);
    assert_ne!(&*k1, &*k3);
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
