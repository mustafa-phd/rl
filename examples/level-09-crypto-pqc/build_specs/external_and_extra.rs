use rl_snippet_harness::SnippetSpec;

pub(crate) fn extra_specs() -> Vec<SnippetSpec<'static>> {
    let mut specs = lesson_92_external_specs();
    specs.extend(lesson_92b_and_93_external_specs());
    specs.extend(additional_std_specs());
    specs
}

fn lesson_92_external_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l92_ext_aes_gcm_demo",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["enum AeadDemoError {"],
        )
        .with_replacements(&[
            ("enum AeadDemoError {", "pub(crate) enum AeadDemoError {"),
            (
                "fn main() -> Result<(), AeadDemoError> {",
                "pub(crate) fn run() -> Result<(), AeadDemoError> {",
            ),
        ]),
        SnippetSpec::new(
            "l92_ext_verify_mac_ct",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["pub fn verify_mac_ct("],
        ),
        SnippetSpec::new(
            "l92_ext_zeroize_demo",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["pub fn zeroize_demo()"],
        ),
        SnippetSpec::new(
            "l92_ext_derive_c2s_key",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["pub fn derive_c2s_key("],
        ),
        SnippetSpec::new(
            "l92_ext_nonce_sequence",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["pub struct NonceSequence {", "counter: AesGcmNonceCounter,"],
        )
        .with_replacements(&[
            (
                "counter: AesGcmNonceCounter,",
                "pub(crate) counter: AesGcmNonceCounter,",
            ),
            (
                "#[zeroize(skip)] emitted: u64,",
                "#[zeroize(skip)] pub(crate) emitted: u64,",
            ),
            (
                "#[zeroize(skip)] max_messages: u64,",
                "#[zeroize(skip)] pub(crate) max_messages: u64,",
            ),
        ]),
        SnippetSpec::new(
            "l92_ext_aead_opener",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["impl ZeroizeOnDrop for AeadOpener {}"],
        )
        .with_replacements(&[
            ("cipher: Aes256Gcm,", "pub(crate) cipher: Aes256Gcm,"),
            (
                "static_iv: SecretKeyBytes<12>,",
                "pub(crate) static_iv: SecretKeyBytes<12>,",
            ),
            (
                "replay_window: ReplayWindow,",
                "pub(crate) replay_window: ReplayWindow,",
            ),
        ]),
        SnippetSpec::new(
            "l92_ext_kek_provider",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["pub trait KekProvider: Send + Sync {"],
        ),
        SnippetSpec::new(
            "l92_ext_validate_record_before_kms",
            "02-classical-crypto-constant-time-and-zeroize.md",
            &["pub fn open_record("],
        ),
    ]
}

fn lesson_92b_and_93_external_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l92b_ext_paseto_v4_local_demo",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["let local_key = PasetoLocalKey::new([0x42u8; 32]);"],
        )
        .with_replacements(&[(
            "fn main() -> Result<(), Box<dyn std::error::Error>> {",
            "pub(crate) fn run() -> Result<(), Box<dyn std::error::Error>> {",
        )]),
        SnippetSpec::new(
            "l92b_ext_verify_pkce_s256",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["fn verify_pkce_s256("],
        )
        .with_replacements(&[("fn verify_pkce_s256(", "pub(crate) fn verify_pkce_s256(")]),
        SnippetSpec::new(
            "l93_ext_mlkem768_demo",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["enum KemRoundError {"],
        )
        .with_replacements(&[
            ("enum KemRoundError {", "pub(crate) enum KemRoundError {"),
            (
                "fn main() -> Result<(), KemRoundError> {",
                "pub(crate) fn run() -> Result<(), KemRoundError> {",
            ),
        ]),
        SnippetSpec::new(
            "l93_ext_assemble_hybrid_ikm",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["pub fn assemble_hybrid_ikm("],
        ),
        SnippetSpec::new(
            "l93_ext_run_mlkem768_round",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["pub fn run_mlkem768_round()"],
        ),
        SnippetSpec::new(
            "l93_ext_build_hybrid_ikm",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["pub fn build_hybrid_ikm("],
        ),
        SnippetSpec::new(
            "l91_ext_try_decode_zero_copy",
            "01-binary-protocols-and-zero-copy.md",
            &["pub fn try_decode_zero_copy("],
        ),
        SnippetSpec::new(
            "l94_ext_bounded_frame_spec",
            "04-fuzzing-and-supply-chain-hardening.md",
            &["pub struct BoundedFrameSpec<'a>"],
        ),
    ]
}

fn additional_std_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l91_parse_wire",
            "01-binary-protocols-and-zero-copy.md",
            &["fn parse_wire("],
        )
        .with_replacements(&[
            ("fn parse_wire(", "pub(crate) fn parse_wire("),
            ("fn main() {", "pub(crate) fn run() {"),
        ]),
        SnippetSpec::new(
            "l91_check_flags",
            "01-binary-protocols-and-zero-copy.md",
            &["fn check_flags("],
        )
        .with_replacements(&[("fn check_flags(", "pub(crate) fn check_flags(")])
        .with_module_and_run_from("assert!(check_flags("),
        SnippetSpec::new(
            "l91_effective_mss",
            "01-binary-protocols-and-zero-copy.md",
            &["fn effective_mss("],
        )
        .with_replacements(&[("fn effective_mss(", "pub(crate) fn effective_mss(")])
        .with_module_and_run_from("assert_eq!(effective_mss("),
        SnippetSpec::new(
            "l91_valid_quic_initial",
            "01-binary-protocols-and-zero-copy.md",
            &["fn valid_quic_initial("],
        )
        .with_replacements(&[(
            "fn valid_quic_initial(",
            "pub(crate) fn valid_quic_initial(",
        )])
        .with_module_and_run_from("assert!(valid_quic_initial("),
        SnippetSpec::new(
            "l92b_pinned_alg",
            "02b-cryptographic-token-security-jwt-paseto-oauth.md",
            &["pub enum PinnedAlg {"],
        ),
        SnippetSpec::new(
            "l93_hndl_urgent_today",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["fn hndl_urgent_today("],
        )
        .with_replacements(&[("fn hndl_urgent_today(", "pub(crate) fn hndl_urgent_today(")])
        .with_module_and_run_from("assert!(hndl_urgent_today("),
        SnippetSpec::new(
            "l93_accept_sig_coeffs",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["fn accept_sig_coeffs("],
        )
        .with_replacements(&[("fn accept_sig_coeffs(", "pub(crate) fn accept_sig_coeffs(")])
        .with_module_and_run_from("assert!(accept_sig_coeffs("),
        SnippetSpec::new(
            "l93_hybrid_policy",
            "03-quantum-threats-and-post-quantum-crypto.md",
            &["pub enum HybridPolicyError {"],
        ),
        SnippetSpec::new(
            "l94_parse_tlv",
            "04-fuzzing-and-supply-chain-hardening.md",
            &["fn parse_tlv(input: &[u8])"],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("fn parse_tlv(", "pub(crate) fn parse_tlv("),
            ("fn main() {", "pub(crate) fn run() {"),
        ]),
        SnippetSpec::new(
            "l95_arith_err",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["pub enum ArithErr {"],
        ),
        SnippetSpec::new(
            "l95_fuel_error",
            "05-hardened-binary-parsers-and-bytecode-vms.md",
            &["enum FuelError {"],
        )
        .with_replacements(&[
            ("enum FuelError {", "pub(crate) enum FuelError {"),
            ("fn step_fuel(", "pub(crate) fn step_fuel("),
        ])
        .with_module_and_run_from("println!(\"fuel=2"),
    ]
}
