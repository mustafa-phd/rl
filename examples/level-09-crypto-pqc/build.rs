#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-09-networking-crypto-and-pqc");

    let mut specs = protocol_and_token_specs();
    specs.extend(pqc_and_parser_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn protocol_and_token_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l91_parse_frame",
            "01-binary-protocols-and-zero-copy.md",
            &["fn parse_frame("],
        )
        .with_replacements(&[
            (
                "enum PacketParseError {",
                "pub(crate) enum PacketParseError {",
            ),
            ("fn parse_frame(", "pub(crate) fn parse_frame("),
        ])
        .with_module_and_run_from("let raw = [0x01,"),
        SnippetSpec::new(
            "l92_ct_tag_match_mask",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["fn ct_tag_match_mask("],
        )
        .with_replacements(&[("fn ct_tag_match_mask(", "pub(crate) fn ct_tag_match_mask(")])
        .with_module_and_run_from("assert_eq!(ct_tag_match_mask("),
        SnippetSpec::new(
            "l92_build_record_aad",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["fn build_record_aad("],
        )
        .with_replacements(&[
            ("enum AadError {", "pub(crate) enum AadError {"),
            ("fn build_record_aad(", "pub(crate) fn build_record_aad("),
        ])
        .with_module_and_run_from("let Ok(c2s) ="),
        SnippetSpec::new(
            "l92_derive_counter_nonce",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["fn derive_counter_nonce("],
        )
        .with_replacements(&[(
            "fn derive_counter_nonce(",
            "pub(crate) fn derive_counter_nonce(",
        )])
        .with_module_and_run_from("let iv = [0x10u8; 12];"),
        SnippetSpec::new(
            "l92_ext_demo_kek_handle",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["pub fn demo_kek_handle()"],
        ),
        SnippetSpec::new(
            "l92b_verify_pinned_alg",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn verify_pinned_alg("],
        )
        .with_replacements(&[("fn verify_pinned_alg(", "pub(crate) fn verify_pinned_alg(")])
        .with_module_and_run_from("assert!(verify_pinned_alg("),
        SnippetSpec::new(
            "l92b_is_safe_kid",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn is_safe_kid("],
        )
        .with_replacements(&[("fn is_safe_kid(", "pub(crate) fn is_safe_kid(")])
        .with_module_and_run_from("assert!(is_safe_kid("),
        SnippetSpec::new(
            "l92b_encode_pae",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn encode_pae("],
        )
        .with_replacements(&[("fn encode_pae(", "pub(crate) fn encode_pae(")])
        .with_module_and_run_from("let Some(encoded_first) ="),
        SnippetSpec::new(
            "l92b_split_paseto_v4_public",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn split_paseto_v4_public<"],
        )
        .with_replacements(&[(
            "fn split_paseto_v4_public<",
            "pub(crate) fn split_paseto_v4_public<",
        )])
        .with_module_and_run_from("let mut raw = b\"user-42\""),
        SnippetSpec::new(
            "l92b_is_expired",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn is_expired("],
        )
        .with_replacements(&[("fn is_expired(", "pub(crate) fn is_expired(")])
        .with_module_and_run_from("let past_leeway ="),
    ]
}

fn pqc_and_parser_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l93_all_coeffs_canonical",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["fn all_coeffs_canonical("],
        )
        .with_replacements(&[(
            "fn all_coeffs_canonical(",
            "pub(crate) fn all_coeffs_canonical(",
        )])
        .with_module_and_run_from("assert!(all_coeffs_canonical("),
        SnippetSpec::new(
            "l93_build_public_info",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["fn build_public_info("],
        )
        .with_replacements(&[
            (
                "struct MlKem768Ciphertext<'a>(&'a [u8; 1088]);",
                "pub(crate) struct MlKem768Ciphertext<'a>(pub(crate) &'a [u8; 1088]);",
            ),
            ("enum KemSuite {", "pub(crate) enum KemSuite {"),
            ("fn build_public_info(", "pub(crate) fn build_public_info("),
        ])
        .with_module_and_run_from("assert!(build_public_info("),
        SnippetSpec::new(
            "l93_combine_hybrid",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["fn combine_hybrid("],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l93_ext_hkdf_extract_and_expand",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["pub fn hkdf_extract_and_expand("],
        ),
        SnippetSpec::new(
            "l94_parse_tlv_differential",
            "04-fuzzing-and-supply-chain-hardening.md",
            &["fn parse_tlv_fast(", "fn parse_tlv_oracle("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn parse_tlv_fast(", "pub(crate) fn parse_tlv_fast("),
            ("fn parse_tlv_oracle(", "pub(crate) fn parse_tlv_oracle("),
        ])
        .with_module_and_run_from("for sample in ["),
        SnippetSpec::new(
            "l94_parse_frame_safe",
            "04-fuzzing-and-supply-chain-hardening.md",
            &["fn parse_frame_safe("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn parse_frame_safe(", "pub(crate) fn parse_frame_safe("),
        ])
        .with_module_and_run_from("assert_eq!(parse_frame_safe("),
        SnippetSpec::new(
            "l95_phdr_wx_and_nx_ok",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["fn phdr_wx_and_nx_ok("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn phdr_wx_and_nx_ok(", "pub(crate) fn phdr_wx_and_nx_ok("),
        ])
        .with_module_and_run_from("let mut load_rx ="),
        SnippetSpec::new(
            "l95_ext_run_verified_demo",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["pub fn run_verified_demo()"],
        ),
    ]
}
