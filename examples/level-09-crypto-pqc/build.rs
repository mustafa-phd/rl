#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

#[path = "build_specs/external_and_extra.rs"]
mod external_and_extra;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-09-networking-crypto-and-pqc");

    let mut specs = lesson_91_specs();
    specs.extend(lesson_92_specs());
    specs.extend(lesson_92b_specs());
    specs.extend(lesson_93_and_94_specs());
    specs.extend(lesson_95_specs());
    specs.extend(external_and_extra::extra_specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn lesson_91_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l91_parse_frame",
            "01-binary-protocols-and-zero-copy.md",
            &["fn parse_frame("],
        )
        .with_replacements(&[
            ("enum ParseError {", "pub(crate) enum ParseError {"),
            ("struct Frame<'a> {", "pub(crate) struct Frame<'a> {"),
            ("    version: u8,", "    pub(crate) version: u8,"),
            ("    flags: u8,", "    pub(crate) flags: u8,"),
            (
                "    payload: &'a [u8],",
                "    pub(crate) payload: &'a [u8],",
            ),
            ("fn parse_frame(", "pub(crate) fn parse_frame("),
        ])
        .with_module_and_run_from("let raw = [0x01,"),
        SnippetSpec::new(
            "l91_find_tlv",
            "01-binary-protocols-and-zero-copy.md",
            &["fn find_tlv<"],
        )
        .with_replacements(&[("fn find_tlv<", "pub(crate) fn find_tlv<")])
        .with_module_and_run_from("let stream = [0x99,"),
        SnippetSpec::new(
            "l91_read_bounded_frame",
            "01-binary-protocols-and-zero-copy.md",
            &["fn read_bounded_frame<"],
        )
        .with_replacements(&[(
            "fn read_bounded_frame<",
            "pub(crate) fn read_bounded_frame<",
        )])
        .with_module_and_run_from("let mut out = Vec::new();"),
        SnippetSpec::new(
            "l91_parse_tlv",
            "01-binary-protocols-and-zero-copy.md",
            &["fn parse_tlv<"],
        )
        .with_replacements(&[("fn parse_tlv<", "pub(crate) fn parse_tlv<")])
        .with_module_and_run_from("assert_eq!(\n    parse_tlv("),
        SnippetSpec::new(
            "l91_decode_quic_varint",
            "01-binary-protocols-and-zero-copy.md",
            &["fn decode_quic_varint("],
        )
        .with_replacements(&[(
            "fn decode_quic_varint(",
            "pub(crate) fn decode_quic_varint(",
        )])
        .with_module_and_run_from("assert_eq!(decode_quic_varint("),
        SnippetSpec::new(
            "l91_decode_quic_frame_type",
            "01-binary-protocols-and-zero-copy.md",
            &["fn decode_quic_frame_type("],
        )
        .with_replacements(&[(
            "fn decode_quic_frame_type(",
            "pub(crate) fn decode_quic_frame_type(",
        )])
        .with_module_and_run_from("assert_eq!(decode_quic_frame_type("),
        SnippetSpec::new(
            "l91_mini_decoder",
            "01-binary-protocols-and-zero-copy.md",
            &["pub struct MiniDecoder"],
        ),
        SnippetSpec::new(
            "l91_stream_buffer_guard",
            "01-binary-protocols-and-zero-copy.md",
            &["pub struct StreamBufferGuard"],
        ),
    ]
}

fn lesson_92_specs() -> Vec<SnippetSpec<'static>> {
    vec![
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
            "l92_replay_window",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["enum ReplayWindow {"],
        )
        .with_replacements(&[
            ("enum AeadError {", "pub(crate) enum AeadError {"),
            ("enum ReplayWindow {", "pub(crate) enum ReplayWindow {"),
            ("fn check(&self,", "pub(crate) fn check(&self,"),
            ("fn accept(&mut self,", "pub(crate) fn accept(&mut self,"),
        ])
        .with_module_and_run_from("let mut window = ReplayWindow::default();"),
        SnippetSpec::new(
            "l92_ext_open_in_place",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["pub fn open_in_place("],
        ),
    ]
}

fn lesson_92b_specs() -> Vec<SnippetSpec<'static>> {
    vec![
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
            "l92b_normalize_typ",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn normalize_typ("],
        )
        .with_replacements(&[
            ("fn normalize_typ(", "pub(crate) fn normalize_typ("),
            (
                "fn verify_sender_bound(",
                "pub(crate) fn verify_sender_bound(",
            ),
        ])
        .with_module_and_run_from("assert!(verify_sender_bound("),
        SnippetSpec::new(
            "l92b_is_expired",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn is_expired("],
        )
        .with_replacements(&[("fn is_expired(", "pub(crate) fn is_expired(")])
        .with_module_and_run_from("let past_leeway ="),
        SnippetSpec::new(
            "l92b_frame_aad_envelope",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn frame_aad_envelope("],
        )
        .with_replacements(&[(
            "fn frame_aad_envelope(",
            "pub(crate) fn frame_aad_envelope(",
        )])
        .with_module_and_run_from("let Some(m1) = frame_aad_envelope("),
        SnippetSpec::new(
            "l92b_validated_jwt_header",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["struct SafeJwtHeader {", "struct ValidatedJwtHeader<"],
        )
        .with_replacements(&[
            (
                "struct SafeJwtHeader {",
                "pub(crate) struct SafeJwtHeader {",
            ),
            (
                "    alg: &'static str,",
                "    pub(crate) alg: &'static str,",
            ),
            (
                "    kid: Option<&'static str>,",
                "    pub(crate) kid: Option<&'static str>,",
            ),
            (
                "const fn eddsa() -> Self {",
                "pub(crate) const fn eddsa() -> Self {",
            ),
            ("fn with_kid(", "pub(crate) fn with_kid("),
            (
                "struct HeaderPolicy<'a> {",
                "pub(crate) struct HeaderPolicy<'a> {",
            ),
            (
                "    expected_b64: &'a str,",
                "    pub(crate) expected_b64: &'a str,",
            ),
            (
                "    pinned_kid: Option<&'a str>,",
                "    pub(crate) pinned_kid: Option<&'a str>,",
            ),
            (
                "struct ValidatedJwtHeader<'a> {",
                "pub(crate) struct ValidatedJwtHeader<'a> {",
            ),
            (
                "    header_b64: &'a str,",
                "    pub(crate) header_b64: &'a str,",
            ),
            (
                "    kid: Option<&'a str>,",
                "    pub(crate) kid: Option<&'a str>,",
            ),
            ("fn validate_eddsa(", "pub(crate) fn validate_eddsa("),
        ])
        .with_module_and_run_from("let Some(hdr) = SafeJwtHeader::eddsa()"),
        SnippetSpec::new(
            "l92b_lease_window",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["pub struct LeaseWindow<"],
        ),
    ]
}

fn lesson_93_and_94_specs() -> Vec<SnippetSpec<'static>> {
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
            "l93_stateful_leaf_counter",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["pub struct StatefulLeafCounter {"],
        )
        .with_replacements(&[
            ("next: u64,", "pub(crate) next: u64,"),
            ("max_leaves: u64,", "pub(crate) max_leaves: u64,"),
        ]),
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
            "l93_ext_ml_dsa_sign_release",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &[
                "pub enum MlDsaSignError",
                "pub fn sign_and_verify_release()",
            ],
        ),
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
    ]
}

fn lesson_95_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l95_parse_elf64_arch",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["fn parse_elf64_arch("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn parse_elf64_arch(", "pub(crate) fn parse_elf64_arch("),
            ("fn main() {", "pub(crate) fn run() {"),
        ]),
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
            "l95_slice_phdrs",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["fn slice_phdrs("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn slice_phdrs(", "pub(crate) fn slice_phdrs("),
        ])
        .with_module_and_run_from("let img = [0u8; 176];"),
        SnippetSpec::new(
            "l95_host_emit",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["fn host_emit("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("const CAP_EMIT: u32 =", "pub(crate) const CAP_EMIT: u32 ="),
            ("enum HostEmitError {", "pub(crate) enum HostEmitError {"),
            ("fn host_emit(", "pub(crate) fn host_emit("),
        ])
        .with_module_and_run_from("let mut output = [0i64; 2];"),
        SnippetSpec::new(
            "l95_check_pt_load",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["fn check_pt_load("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn check_pt_load(", "pub(crate) fn check_pt_load("),
        ])
        .with_module_and_run_from("assert!(check_pt_load("),
        SnippetSpec::new(
            "l95_ext_run_verified_demo",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["pub fn run_verified_demo()"],
        ),
        SnippetSpec::new(
            "l95_decode_instruction",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["fn decode_instruction(", "assert_eq!(decode_instruction("],
        )
        .with_replacements(&[
            ("enum DecodedInstr {", "pub(crate) enum DecodedInstr {"),
            (
                "fn decode_instruction(",
                "pub(crate) fn decode_instruction(",
            ),
        ])
        .with_module_and_run_from("assert_eq!(decode_instruction("),
        SnippetSpec::new(
            "l95_verify_program",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["fn verify_program("],
        )
        .with_replacements(&[
            ("enum DecodedInstr {", "pub(crate) enum DecodedInstr {"),
            (
                "fn decode_instruction(",
                "pub(crate) fn decode_instruction(",
            ),
            (
                "struct VerifiedProgram<'a>(&'a [u8]);",
                "pub(crate) struct VerifiedProgram<'a>(&'a [u8]);",
            ),
            ("fn as_bytes(", "pub(crate) fn as_bytes("),
            ("fn verify_program(", "pub(crate) fn verify_program("),
        ])
        .with_module_and_run_from("assert!(verify_program(&[6, 3, 1, 9, 0]).is_none());"),
        SnippetSpec::new(
            "l95_vm_stack",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &[
                "struct VmStack {",
                "assert_eq!(stack.pop(), Err(SandboxError::StackUnderflow));",
            ],
        )
        .with_replacements(&[
            ("enum SandboxError {", "pub(crate) enum SandboxError {"),
            ("struct VmStack {", "pub(crate) struct VmStack {"),
            ("fn new() -> Self {", "pub(crate) fn new() -> Self {"),
            ("fn push(", "pub(crate) fn push("),
            ("fn pop(", "pub(crate) fn pop("),
        ])
        .with_module_and_run_from("let mut stack = VmStack::new();"),
        SnippetSpec::new(
            "l95_run_sandbox",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["pub fn run_sandbox("],
        ),
        SnippetSpec::new(
            "l95_validate_elf64_header",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["pub fn validate_elf64_header("],
        ),
        SnippetSpec::new(
            "l95_locate_phdr_table",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["pub fn locate_phdr_table("],
        ),
        SnippetSpec::new(
            "l95_summarize_pt_load",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["pub fn summarize_pt_load("],
        ),
    ]
}
