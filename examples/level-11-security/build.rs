#![forbid(unsafe_code)]

#[path = "build_specs/external_blocks.rs"]
mod external_blocks;

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-11-reverse-engineering-and-hardening");
    println!("cargo::rerun-if-changed=build_specs/external_blocks.rs");

    let mut specs = asm_and_side_channel_specs();
    specs.extend(linux_and_supply_chain_specs());
    specs.extend(expanded_security_specs());
    specs.extend(external_blocks::specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn asm_and_side_channel_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l111_verifier_vtable",
            "01-reverse-engineering-and-assembly.md",
            &["trait Verifier", "struct Gate"],
        )
        .with_replacements(&[
            ("trait Verifier {", "pub(crate) trait Verifier {"),
            (
                "struct Gate { key: u64 }",
                "pub(crate) struct Gate { pub(crate) key: u64 }",
            ),
        ])
        .with_module_and_run_from("let gate = Gate"),
        SnippetSpec::new(
            "l111_niche_sizes",
            "01-reverse-engineering-and-assembly.md",
            &[
                "size_of::<Option<&u64>>()",
                "size_of::<Option<NonZeroU64>>()",
            ],
        )
        .with_run_fn_return(
            "(size_of::<Option<&u64>>(), size_of::<Option<NonZeroU64>>(), size_of::<Option<bool>>())",
            "(usize, usize, usize)",
        ),
        SnippetSpec::new(
            "l112_ct_lookup",
            "02-memory-mitigations-and-side-channels.md",
            &["fn ct_lookup<"],
        )
        .with_replacements(&[("fn ct_lookup<", "pub(crate) fn ct_lookup<")])
        .with_module_and_run_from("let sbox ="),
        SnippetSpec::new(
            "l112_spectre_read_window",
            "02-memory-mitigations-and-side-channels.md",
            &["fn spectre_read_window("],
        )
        .with_replacements(&[(
            "fn spectre_read_window(",
            "pub(crate) fn spectre_read_window(",
        )])
        .with_module_and_run_from("let frame = [0xAA,"),
        SnippetSpec::new(
            "l112_ct_swap",
            "02-memory-mitigations-and-side-channels.md",
            &["fn ct_swap("],
        )
        .with_replacements(&[("fn ct_swap(", "pub(crate) fn ct_swap(")])
        .with_module_and_run_from("let mut left = 11;"),
        SnippetSpec::new(
            "l112_ext_verify_tag_and_select",
            "02-memory-mitigations-and-side-channels.md",
            &["fn verify_tag_and_select("],
        )
        .with_replacements(&[(
            "fn verify_tag_and_select(",
            "pub(crate) fn verify_tag_and_select(",
        )]),
        SnippetSpec::new(
            "l112_ext_secret_primitives_demo",
            "02-memory-mitigations-and-side-channels.md",
            &["fn secret_primitives_demo()"],
        )
        .with_replacements(&[(
            "fn secret_primitives_demo()",
            "pub(crate) fn secret_primitives_demo()",
        )]),
        SnippetSpec::new(
            "l113_verify_pinned_key",
            "03-secure-transport-and-hardware-keys.md",
            &["fn verify_pinned_key("],
        )
        .with_replacements(&[("fn verify_pinned_key(", "pub(crate) fn verify_pinned_key(")])
        .with_module_and_run_from("let ok = verify_pinned_key("),
    ]
}

fn linux_and_supply_chain_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l114_check_quota",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["fn check_quota("],
        )
        .with_replacements(&[
            ("enum QuotaError {", "pub(crate) enum QuotaError {"),
            ("fn check_quota(", "pub(crate) fn check_quota("),
        ])
        .with_module_and_run_from("let ok = check_quota("),
        SnippetSpec::new(
            "l114_io_uring_sim",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["struct IoUringSim", "fn submit_batch("],
        )
        .with_replacements(&[
            ("struct SqEntry {", "pub(crate) struct SqEntry {"),
            ("struct CqEntry {", "pub(crate) struct CqEntry {"),
            ("    user_data: u32,", "    pub(crate) user_data: u32,"),
            ("    result: i32,", "    pub(crate) result: i32,"),
            ("struct IoUringSim {", "pub(crate) struct IoUringSim {"),
            ("fn new()", "pub(crate) fn new()"),
            ("fn push_sqe(", "pub(crate) fn push_sqe("),
            ("fn submit_batch(", "pub(crate) fn submit_batch("),
            ("fn pop_cqe(", "pub(crate) fn pop_cqe("),
        ])
        .with_module_and_run_from("let mut ring = IoUringSim::new();"),
        SnippetSpec::new(
            "l114_container_quota",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["struct ContainerQuota", "fn reserve("],
        )
        .with_replacements(&[
            ("enum QuotaError {", "pub(crate) enum QuotaError {"),
            (
                "struct ContainerQuota {",
                "pub(crate) struct ContainerQuota {",
            ),
            ("mem_max: u64,", "pub(crate) mem_max: u64,"),
            ("pids_max: u32,", "pub(crate) pids_max: u32,"),
            ("mem_used: u64,", "pub(crate) mem_used: u64,"),
            ("pids_used: u32,", "pub(crate) pids_used: u32,"),
            ("fn reserve(", "pub(crate) fn reserve("),
        ])
        .with_module_and_run_from("let mut quota = ContainerQuota"),
        SnippetSpec::new(
            "l114_is_valid_syscall_name",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["fn is_valid_syscall_name("],
        )
        .with_replacements(&[(
            "fn is_valid_syscall_name(",
            "pub(crate) fn is_valid_syscall_name(",
        )])
        .with_module_and_run_from("assert!(is_valid_syscall_name("),
        SnippetSpec::new(
            "l114_collect_bounded_syscalls",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["fn collect_bounded_syscalls("],
        )
        .with_replacements(&[
            (
                "enum SyscallListError {",
                "pub(crate) enum SyscallListError {",
            ),
            (
                "fn collect_bounded_syscalls(",
                "pub(crate) fn collect_bounded_syscalls(",
            ),
        ])
        .with_module_and_run_from("assert_eq!(collect_bounded_syscalls("),
        SnippetSpec::new(
            "l115_otel_span",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["struct OtelSpan", "fn child_span("],
        )
        .with_replacements(&[
            ("struct OtelSpan {", "pub(crate) struct OtelSpan {"),
            ("trace_id: u128,", "pub(crate) trace_id: u128,"),
            ("span_id: u64,", "pub(crate) span_id: u64,"),
            (
                "parent_id: Option<u64>,",
                "pub(crate) parent_id: Option<u64>,",
            ),
            ("    op: &'static str,", "    pub(crate) op: &'static str,"),
            ("fn child_span(", "pub(crate) fn child_span("),
        ])
        .with_module_and_run_from("let trace_id ="),
    ]
}

fn expanded_security_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l112_gate_value",
            "02-memory-mitigations-and-side-channels.md",
            &["fn gate_value("],
        )
        .with_replacements(&[("fn gate_value(", "pub(crate) fn gate_value(")])
        .with_module_and_run_from("let (m_on, v_on) ="),
        SnippetSpec::new(
            "l114_cq_drain",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["let mut cq = vec![10, 20, 30, 40];"],
        )
        .with_run_fn_return("(taken, cq)", "(Vec<i32>, Vec<i32>)"),
        SnippetSpec::new(
            "l114_cgroup_v2",
            "04-advanced-linux-internals-io-uring-and-isolation.md",
            &["struct CgroupV2", "fn try_alloc("],
        )
        .with_replacements(&[
            ("struct CgroupV2 {", "pub(crate) struct CgroupV2 {"),
            ("mem_max_kb: u64,", "pub(crate) mem_max_kb: u64,"),
            ("mem_used_kb: u64,", "pub(crate) mem_used_kb: u64,"),
            ("fn try_alloc(", "pub(crate) fn try_alloc("),
            ("fn release(", "pub(crate) fn release("),
        ])
        .with_module_and_run_from("let mut cg = CgroupV2"),
        SnippetSpec::new(
            "l115_traceparent_format",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["let parent = \"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00\";"],
        )
        .with_run_fn_return("(parent, child)", "(&'static str, String)"),
        SnippetSpec::new(
            "l115_parse_span_link",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["pub fn parse_span_link("],
        ),
        SnippetSpec::new(
            "l115_encode_dsse_pae",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["fn encode_dsse_pae(payload_type: &str", "fn main()"],
        )
        .with_replacements(&[
            ("fn encode_dsse_pae(", "pub(crate) fn encode_dsse_pae("),
            ("fn main()", "pub(crate) fn run()"),
        ]),
        SnippetSpec::new(
            "l113_noise_pin",
            "03-secure-transport-and-hardware-keys.md",
            &["mod noise_pin"],
        )
        .with_replacements(&[("mod noise_pin {", "pub(crate) mod noise_pin {")])
        .with_module_and_run_from("let expected_peer_key ="),
        SnippetSpec::new(
            "l113_pinned_noise_session",
            "03-secure-transport-and-hardware-keys.md",
            &["const NOISE_XX_PATTERN", "struct PinnedNoiseSession"],
        )
        .with_replacements(&[
            (
                "struct PinnedNoiseSession {",
                "pub(crate) struct PinnedNoiseSession {",
            ),
            (
                "remote_static: [u8; 32],",
                "pub(crate) remote_static: [u8; 32],",
            ),
            ("fn encrypt(", "pub(crate) fn encrypt("),
        ])
        .with_module_and_run_from("let mut pinned ="),
        SnippetSpec::new(
            "l113_ext_hsm_signing_key",
            "03-secure-transport-and-hardware-keys.md",
            &[
                "struct HsmSigningKey<S>",
                "impl<S: Signer + Clone + 'static> SigningKey for HsmSigningKey<S>",
            ],
        )
        .with_replacements(&[
            ("enum HsmKeyError {", "pub(crate) enum HsmKeyError {"),
            (
                "struct HsmSigningKey<S> {",
                "pub(crate) struct HsmSigningKey<S> {",
            ),
            ("fn try_new(", "pub(crate) fn try_new("),
        ]),
        SnippetSpec::new(
            "l115_ext_verify_and_decode",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["fn verify_and_decode<'a>(", "fn demo_verify_before_parse()"],
        )
        .with_replacements(&[
            (
                "const DSSE_PAYLOAD_TYPE: &str =",
                "pub(crate) const DSSE_PAYLOAD_TYPE: &str =",
            ),
            (
                "enum ProvenanceError {",
                "pub(crate) enum ProvenanceError {",
            ),
            ("fn encode_dsse_pae(", "pub(crate) fn encode_dsse_pae("),
            (
                "fn verify_and_decode<'a>(",
                "pub(crate) fn verify_and_decode<'a>(",
            ),
        ]),
        SnippetSpec::new(
            "l115_ext_slsa_verifier",
            "05-supply-chain-sbom-slsa-and-observability.md",
            &["struct SlsaVerifier", "fn verify_fields("],
        )
        .with_replacements(&[
            (
                "enum ProvenanceError {",
                "pub(crate) enum ProvenanceError {",
            ),
            (
                "fn encode_canonical_fields(",
                "pub(crate) fn encode_canonical_fields(",
            ),
            ("struct SlsaVerifier {", "pub(crate) struct SlsaVerifier {"),
            ("fn new(", "pub(crate) fn new("),
            ("fn verify_fields(", "pub(crate) fn verify_fields("),
        ]),
    ]
}
