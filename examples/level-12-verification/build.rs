#![forbid(unsafe_code)]

#[path = "build_specs/external_and_extra.rs"]
mod external_and_extra;

use std::env;
use std::path::PathBuf;

use rl_snippet_harness::{SnippetSpec, emit_snippet_modules};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let lessons_dir = manifest_dir.join("../../level-12-formal-verification-and-capstone");
    println!("cargo::rerun-if-changed=build_specs/external_and_extra.rs");

    let mut specs = verification_specs();
    specs.extend(proof_specs());
    specs.extend(capstone_specs());
    specs.extend(external_and_extra::specs());
    emit_snippet_modules(&lessons_dir, &out_dir, &specs);
}

fn verification_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l121_canonicalize_slug",
            "01-property-based-testing-proptest.md",
            &["fn canonicalize_slug("],
        )
        .with_replacements(&[("fn canonicalize_slug(", "pub(crate) fn canonicalize_slug(")])
        .with_module_and_run_from("let encode ="),
        SnippetSpec::new(
            "l121_ring_buffer",
            "01-property-based-testing-proptest.md",
            &["struct RingBuffer<const N: usize>"],
        )
        .with_replacements(&[
            (
                "struct RingBuffer<const N: usize> {",
                "pub(crate) struct RingBuffer<const N: usize> {",
            ),
            ("fn new()", "pub(crate) fn new()"),
            ("fn push(", "pub(crate) fn push("),
            ("fn pop(", "pub(crate) fn pop("),
            ("fn len(", "pub(crate) fn len("),
        ])
        .with_module_and_run_from("let mut ring: RingBuffer<2> ="),
        SnippetSpec::new(
            "l121_delta_codec",
            "01-property-based-testing-proptest.md",
            &["fn delta_encode(", "fn delta_decode("],
        )
        .with_replacements(&[
            ("fn delta_encode(", "pub(crate) fn delta_encode("),
            ("fn delta_decode(", "pub(crate) fn delta_decode("),
        ])
        .with_module_and_run_from("let samples: [&[u16]; 5] ="),
        SnippetSpec::new(
            "l121_checked_decoded_len",
            "01-property-based-testing-proptest.md",
            &["fn checked_decoded_len("],
        )
        .with_replacements(&[
            ("enum RleDecodeError {", "pub(crate) enum RleDecodeError {"),
            (
                "fn checked_decoded_len(",
                "pub(crate) fn checked_decoded_len(",
            ),
        ])
        .with_module_and_run_from("assert_eq!(checked_decoded_len("),
        SnippetSpec::new(
            "l121_verify_trace",
            "01-property-based-testing-proptest.md",
            &["pub fn verify_trace<const N: usize>("],
        ),
        SnippetSpec::new(
            "l121_ext_proptest_boundary_u32",
            "01-property-based-testing-proptest.md",
            &["pub fn boundary_u32()", "fn roundtrip_and_slug("],
        ),
        SnippetSpec::new(
            "l122_snap_to_step",
            "02-bounded-model-checking-kani.md",
            &["fn snap_to_step("],
        )
        .with_replacements(&[("fn snap_to_step(", "pub(crate) fn snap_to_step(")])
        .with_module_and_run_from("let cases ="),
        SnippetSpec::new(
            "l122_is_power_of_two_buggy",
            "02-bounded-model-checking-kani.md",
            &["fn is_power_of_two_buggy("],
        )
        .with_replacements(&[(
            "fn is_power_of_two_buggy(",
            "pub(crate) fn is_power_of_two_buggy(",
        )])
        .with_module_and_run_from("println!(\"buggy(0)="),
        SnippetSpec::new(
            "l122_saturate_add_capped",
            "02-bounded-model-checking-kani.md",
            &["fn saturate_add_capped("],
        )
        .with_replacements(&[(
            "fn saturate_add_capped(",
            "pub(crate) fn saturate_add_capped(",
        )]),
        SnippetSpec::new(
            "l123_linear_max",
            "03-deductive-verification-verus-creusot-prusti.md",
            &["fn linear_max("],
        )
        .with_replacements(&[("fn linear_max(", "pub(crate) fn linear_max(")])
        .with_module_and_run_from("assert_eq!(linear_max("),
        SnippetSpec::new(
            "l123_overflow_safe_mid",
            "03-deductive-verification-verus-creusot-prusti.md",
            &["fn binary_search("],
        )
        .with_replacements(&[
            ("fn binary_search(", "pub(crate) fn binary_search("),
            ("fn main()", "pub(crate) fn run()"),
        ]),
        SnippetSpec::new(
            "l123_midpoint_overflow_guard",
            "03-deductive-verification-verus-creusot-prusti.md",
            &["let lo = usize::MAX - 4;", "let mid = lo + (hi - lo) / 2;"],
        )
        .with_run_fn_return("mid", "usize"),
        SnippetSpec::new(
            "l123_halving_termination",
            "03-deductive-verification-verus-creusot-prusti.md",
            &["let mut hi = 10usize;", "let mut steps = 0;"],
        )
        .with_run_fn_return("steps", "usize"),
    ]
}

fn proof_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l124_api_token",
            "04-proof-oriented-invariant-design.md",
            &["pub struct ApiToken(String);", "pub fn key_id("],
        )
        .with_replacements(&[("mod auth {", "pub(crate) mod auth {")])
        .with_module_and_run_from("assert_eq!(auth::ApiToken::parse("),
        SnippetSpec::new(
            "l124_api_token_raw",
            "04-proof-oriented-invariant-design.md",
            &["pub struct ApiToken(String);", "pub fn key_id("],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l124_server_gate",
            "04-proof-oriented-invariant-design.md",
            &["pub struct ServerGate([u8; 32]);", "pub fn verify("],
        )
        .with_replacements(&[("mod gate {", "pub(crate) mod gate {")])
        .with_module_and_run_from("let gate = gate::ServerGate::new("),
        SnippetSpec::new(
            "l124_server_gate_raw",
            "04-proof-oriented-invariant-design.md",
            &["pub struct ServerGate([u8; 32]);", "pub fn verify("],
        )
        .with_raw_only(),
        SnippetSpec::new(
            "l124_quota_state",
            "04-proof-oriented-invariant-design.md",
            &["struct QuotaState", "fn request("],
        )
        .with_replacements(&[
            ("enum Effect {", "pub(crate) enum Effect {"),
            ("struct QuotaState {", "pub(crate) struct QuotaState {"),
            ("fn new(", "pub(crate) fn new("),
            ("fn request(", "pub(crate) fn request("),
        ])
        .with_module_and_run_from("let mut quota = QuotaState::new("),
        SnippetSpec::new(
            "l124_closed_interval",
            "04-proof-oriented-invariant-design.md",
            &["pub struct ClosedInterval", "pub fn span("],
        )
        .with_replacements(&[("mod interval {", "pub(crate) mod interval {")])
        .with_module_and_run_from("assert_eq!(interval::ClosedInterval::new("),
        SnippetSpec::new(
            "l124_ext_keyed_tx_verifier",
            "04-proof-oriented-invariant-design.md",
            &["pub struct KeyedTxVerifier"],
        ),
    ]
}

fn capstone_specs() -> Vec<SnippetSpec<'static>> {
    vec![
        SnippetSpec::new(
            "l125_parse_header",
            "05-capstone-principal-systems-architecture.md",
            &["fn parse_header("],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            ("enum ProtoErr {", "pub(crate) enum ProtoErr {"),
            ("fn parse_header(", "pub(crate) fn parse_header("),
        ])
        .with_module_and_run_from("assert!(matches!(parse_header("),
        SnippetSpec::new(
            "l125_bounded_stack",
            "05-capstone-principal-systems-architecture.md",
            &["struct BoundedStack<T, const N: usize>"],
        )
        .with_replacements(&[
            ("#![forbid(unsafe_code)]\n", ""),
            (
                "struct BoundedStack<T, const N: usize> {",
                "pub(crate) struct BoundedStack<T, const N: usize> {",
            ),
            ("fn new()", "pub(crate) fn new()"),
            ("fn push(", "pub(crate) fn push("),
            ("fn pop(", "pub(crate) fn pop("),
            ("fn len(", "pub(crate) fn len("),
            ("fn is_empty(", "pub(crate) fn is_empty("),
        ])
        .with_module_and_run_from("let mut stack: BoundedStack<String, 2> ="),
        SnippetSpec::new(
            "l125_unified_state",
            "05-capstone-principal-systems-architecture.md",
            &[
                "struct PoolState",
                "struct UnifiedSlotPool",
                "fn try_enqueue(",
            ],
        )
        .with_replacements(&[
            ("enum EnqueueError {", "pub(crate) enum EnqueueError {"),
            ("struct PoolState {", "pub(crate) struct PoolState {"),
            ("free_slots: Vec<u32>,", "pub(crate) free_slots: Vec<u32>,"),
            ("reserved_len: usize,", "pub(crate) reserved_len: usize,"),
            (
                "queue_capacity: usize,",
                "pub(crate) queue_capacity: usize,",
            ),
            (
                "struct UnifiedSlotPool {",
                "pub(crate) struct UnifiedSlotPool {",
            ),
            (
                "state: Mutex<PoolState>,",
                "pub(crate) state: Mutex<PoolState>,",
            ),
            (
                "slab: Box<[Mutex<u8>]>,",
                "pub(crate) slab: Box<[Mutex<u8>]>,",
            ),
            (
                "queue: Mutex<Vec<u32>>,",
                "pub(crate) queue: Mutex<Vec<u32>>,",
            ),
            ("fn try_enqueue(", "pub(crate) fn try_enqueue("),
        ])
        .with_module_and_run_from("let pool = UnifiedSlotPool"),
        SnippetSpec::new(
            "l121_check_sort_properties",
            "01-property-based-testing-proptest.md",
            &["fn check_sort_properties("],
        )
        .with_replacements(&[(
            "fn check_sort_properties(",
            "pub(crate) fn check_sort_properties(",
        )])
        .with_module_and_run_from("let orig = [3, 1, 2];"),
        SnippetSpec::new(
            "l124_bank_slot",
            "04-proof-oriented-invariant-design.md",
            &["struct Bank<const N: usize>", "fn parse_slot("],
        )
        .with_replacements(&[
            (
                "struct Bank<const N: usize>([u32; N]);",
                "pub(crate) struct Bank<const N: usize>(pub(crate) [u32; N]);",
            ),
            ("fn capacity(", "pub(crate) fn capacity("),
            ("fn parse_slot(", "pub(crate) fn parse_slot("),
        ])
        .with_module_and_run_from("let small = Bank([1, 2, 3, 4]);"),
        SnippetSpec::new(
            "l124_core_quota",
            "04-proof-oriented-invariant-design.md",
            &["mod core_quota {", "pub fn bounds("],
        )
        .with_replacements(&[("mod core_quota {", "pub(crate) mod core_quota {")])
        .with_module_and_run_from("assert_eq!(core_quota::QuotaState::new("),
        SnippetSpec::new(
            "l125_order_state",
            "05-capstone-principal-systems-architecture.md",
            &["pub mod capstone_gate {", "pub struct Order<S: State>"],
        )
        .with_replacements(&[
            ("#![cfg_attr(not(test), no_std)]\n", ""),
            ("#![forbid(unsafe_code)]\n", ""),
        ]),
        SnippetSpec::new(
            "l125_shutdown_phase",
            "05-capstone-principal-systems-architecture.md",
            &["enum Phase", "fn next_step("],
        )
        .with_replacements(&[
            ("enum Phase {", "pub(crate) enum Phase {"),
            ("fn next_step(", "pub(crate) fn next_step("),
        ])
        .with_module_and_run_from("let next = next_step("),
    ]
}
