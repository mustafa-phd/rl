use rl_snippet_harness::SnippetSpec;

pub fn specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l121_ext_vec_and_valid_index",
            "01-property-based-testing-proptest.md",
            &["fn vec_and_valid_index()", "fn distinct_sorted_pair()"],
        )
        .with_replacements(&[
            (
                "fn vec_and_valid_index()",
                "pub(crate) fn vec_and_valid_index()",
            ),
            (
                "fn distinct_sorted_pair()",
                "pub(crate) fn distinct_sorted_pair()",
            ),
        ]),
        SnippetSpec::new(
            "l121_ext_op_enum_strategy",
            "01-property-based-testing-proptest.md",
            &["enum Op {", "fn op_strategy() -> impl Strategy<Value = Op>"],
        )
        .with_replacements(&[
            ("enum Op {", "pub(crate) enum Op {"),
            ("fn op_strategy()", "pub(crate) fn op_strategy()"),
        ]),
        SnippetSpec::new(
            "l121_ext_ring_proptest_macro",
            "01-property-based-testing-proptest.md",
            &[
                "fn op_strategy() -> impl Strategy<Value = Option<u8>>",
                "fn ring_buffer_matches_model(",
            ],
        )
        .with_replacements(&[
            ("fn op_strategy()", "pub(crate) fn op_strategy()"),
            (
                "fn verify_trace<const N: usize>(",
                "pub(crate) fn verify_trace<const N: usize>(",
            ),
        ]),
        SnippetSpec::new(
            "l121_ext_valid_port_strategy",
            "01-property-based-testing-proptest.md",
            &["fn valid_port() -> impl Strategy<Value = u16>"],
        )
        .with_replacements(&[("fn valid_port()", "pub(crate) fn valid_port()")]),
        SnippetSpec::new(
            "l122_ceil_div_u32",
            "02-bounded-model-checking-kani.md",
            &["fn ceil_div_u32(dividend: u32, divisor: u32)"],
        )
        .with_replacements(&[("fn ceil_div_u32(", "pub(crate) fn ceil_div_u32(")]),
        SnippetSpec::new(
            "l124_hw_register_id",
            "04-proof-oriented-invariant-design.md",
            &[
                "pub struct RegisterId<const N: usize>",
                "pub fn from_wire<const N: usize>",
            ],
        )
        .with_replacements(&[("mod hw {", "pub(crate) mod hw {")]),
        SnippetSpec::new(
            "l124_nonzero_quota",
            "04-proof-oriented-invariant-design.md",
            &["pub struct NonZeroQuota(u64);", "let try_use ="],
        )
        .with_replacements(&[("mod quota {", "pub(crate) mod quota {")])
        .with_module_and_run_from("let try_use ="),
        SnippetSpec::new(
            "l124_ext_handshake_verifier_demo",
            "04-proof-oriented-invariant-design.md",
            &["use level_12_verification::handshake::{Authenticated, HandshakeVerifier, Session};"],
        )
        .with_replacements(&[
            (
                "enum HandshakeDemoError {",
                "pub(crate) enum HandshakeDemoError {",
            ),
            (
                "fn main() -> Result<(), HandshakeDemoError>",
                "pub(crate) fn demo() -> Result<(), HandshakeDemoError>",
            ),
        ]),
        SnippetSpec::new(
            "l125_admit_frame",
            "05-capstone-principal-systems-architecture.md",
            &["enum AdmitError {", "fn admit_frame("],
        )
        .with_replacements(&[
            ("enum AdmitError {", "pub(crate) enum AdmitError {"),
            ("fn admit_frame(", "pub(crate) fn admit_frame("),
        ]),
        SnippetSpec::new(
            "l125_ext_capstone_gate_hmac",
            "05-capstone-principal-systems-architecture.md",
            &["pub mod capstone_gate {", "pub fn sign_order("],
        )
        .with_replacements(&[
            ("#![cfg_attr(not(test), no_std)]", ""),
            ("#![forbid(unsafe_code)]", ""),
        ]),
        SnippetSpec::new(
            "l125_ext_spawn_contract",
            "05-capstone-principal-systems-architecture.md",
            &["fn spawn_contract<FrameLease, ServiceConfig, F, Fut>("],
        )
        .with_replacements(&[(
            "fn spawn_contract<FrameLease, ServiceConfig, F, Fut>(",
            "pub(crate) fn spawn_contract<FrameLease, ServiceConfig, F, Fut>(",
        )]),
        SnippetSpec::new(
            "l125_ext_wait_for_space",
            "05-capstone-principal-systems-architecture.md",
            &["async fn wait_for_space(space_available: &tokio::sync::Notify)"],
        )
        .with_replacements(&[(
            "async fn wait_for_space(",
            "pub(crate) async fn wait_for_space(",
        )]),
    ]
}
