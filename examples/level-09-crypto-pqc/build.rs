#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-09-networking-crypto-and-pqc");

    let specs = [
        SnippetSpec::new(
            "l91_parse_frame",
            "01-binary-protocols-and-zero-copy.md",
            &["fn parse_frame("],
        ),
        SnippetSpec::new(
            "l92_ct_tag_match_mask",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["fn ct_tag_match_mask("],
        ),
        SnippetSpec::new(
            "l92_build_record_aad",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["fn build_record_aad("],
        ),
        SnippetSpec::new(
            "l92_derive_counter_nonce",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["fn derive_counter_nonce("],
        ),
        SnippetSpec::new(
            "l92b_verify_pinned_alg",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn verify_pinned_alg("],
        ),
        SnippetSpec::new(
            "l92b_is_safe_kid",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn is_safe_kid("],
        ),
        SnippetSpec::new(
            "l92b_encode_pae",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn encode_pae("],
        ),
        SnippetSpec::new(
            "l92b_split_paseto_v4_public",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn split_paseto_v4_public<"],
        ),
        SnippetSpec::new(
            "l92b_is_expired",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn is_expired("],
        ),
        SnippetSpec::new(
            "l93_all_coeffs_canonical",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["fn all_coeffs_canonical("],
        ),
        SnippetSpec::new(
            "l93_build_public_info",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["fn build_public_info("],
        ),
        SnippetSpec::new(
            "l93_combine_hybrid",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["fn combine_hybrid("],
        ),
        SnippetSpec::new(
            "l94_parse_tlv_differential",
            "04-fuzzing-and-supply-chain-hardening.md",
            &["fn parse_tlv_fast(", "fn parse_tlv_oracle("],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")]),
        SnippetSpec::new(
            "l94_parse_frame_safe",
            "04-fuzzing-and-supply-chain-hardening.md",
            &["fn parse_frame_safe("],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")]),
        SnippetSpec::new(
            "l95_phdr_wx_and_nx_ok",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["fn phdr_wx_and_nx_ok("],
        )
        .with_replacements(&[("#![forbid(unsafe_code)]\n", "")]),
    ];

    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}
